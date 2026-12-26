#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Single-database SQLite ACID storage engine for Agent Guardrails Kit v3.3.

Uses Python standard-library `sqlite3` (zero external dependencies) with:
  - Runtime SQLite WAL-reset fix version gate: enables WAL ONLY on verified fixed
    versions (`>= 3.51.3`, `3.50.7+`, or `3.44.6+`); otherwise enforces
    `PRAGMA journal_mode=DELETE` and strictly asserts the returned mode is `"delete"`
    (raising `sqlite3.OperationalError` for Fail-Closed DENY if switch fails).
  - `synchronous=FULL`, explicit `busy_timeout=1500` ms on authorization connections,
    and `BEGIN IMMEDIATE` transactions across 7 orthogonal tables.
  - Zero-table-rebuild v4 -> v5 migration (with backup + atomic transaction) adding
    `audit_events.rule_id` + `idx_audit_stat` and `turn_ledgers.delegate_mode`.
  - Independent non-blocking audit writer (`busy_timeout=0`, drop-on-lock to stderr).
"""
from __future__ import annotations

import json
import shutil
import sqlite3
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from . import state_root

MAX_LEASE_USES = 1000
DEFAULT_BUSY_TIMEOUT_MS = 1500

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS leases (
    lease_id                            TEXT PRIMARY KEY,
    status                              TEXT NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED', 'EXHAUSTED', 'TRIPPED')),
    issued_at_ms                        INTEGER NOT NULL,
    expires_at_ms                       INTEGER NOT NULL CHECK (expires_at_ms > issued_at_ms AND expires_at_ms - issued_at_ms <= 43200000),
    revoked_at_ms                       INTEGER,
    allowed_hosts_json                  TEXT NOT NULL,
    write_prefixes_json                 TEXT NOT NULL,
    allowed_cmds_json                   TEXT NOT NULL,
    claude_auto_allow                   INTEGER NOT NULL DEFAULT 0 CHECK (claude_auto_allow IN (0, 1)),
    max_uses                            INTEGER NOT NULL CHECK (max_uses BETWEEN 1 AND 1000),
    used_count                          INTEGER NOT NULL DEFAULT 0 CHECK (used_count >= 0 AND used_count <= max_uses),
    max_cmd_runs                        INTEGER NOT NULL DEFAULT 0 CHECK (max_cmd_runs >= 0 AND max_cmd_runs <= max_uses),
    cmd_runs_count                      INTEGER NOT NULL DEFAULT 0 CHECK (cmd_runs_count >= 0 AND cmd_runs_count <= max_cmd_runs),
    max_calls_per_min                   INTEGER NOT NULL DEFAULT 6 CHECK (max_calls_per_min >= 1),
    max_consecutive_cmd_fails           INTEGER NOT NULL DEFAULT 3 CHECK (max_consecutive_cmd_fails >= 1),
    consecutive_cmd_fail_count          INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_cmd_fail_count >= 0),
    max_stale_unconfirmed               INTEGER NOT NULL DEFAULT 5 CHECK (max_stale_unconfirmed >= 1),
    consecutive_stale_unconfirmed_count INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_stale_unconfirmed_count >= 0),
    dry_run_passed_json                 TEXT NOT NULL DEFAULT '[]',
    reason                              TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS lease_ops (
    op_id               TEXT PRIMARY KEY,
    lease_id            TEXT NOT NULL REFERENCES leases(lease_id),
    host                TEXT NOT NULL,
    session_id          TEXT NOT NULL,
    raw_call_id         TEXT NOT NULL,
    kind                TEXT NOT NULL CHECK (kind IN ('PATH_WRITE', 'CMD_LAUNCH')),
    target_summary      TEXT NOT NULL,
    is_dry_run          INTEGER NOT NULL DEFAULT 0 CHECK (is_dry_run IN (0, 1)),
    cmd_key             TEXT,
    auto_exec_context   INTEGER NOT NULL DEFAULT 0 CHECK (auto_exec_context IN (0, 1)),
    state               TEXT NOT NULL CHECK (state IN ('IN_FLIGHT', 'SUCCEEDED', 'FAILED', 'UNKNOWN_STALE')),
    created_at_ms       INTEGER NOT NULL,
    stale_after_ms      INTEGER NOT NULL CHECK (stale_after_ms > created_at_ms),
    settled_at_ms       INTEGER
);
CREATE INDEX IF NOT EXISTS idx_ops_lease_window ON lease_ops(lease_id, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_ops_inflight     ON lease_ops(lease_id, state, stale_after_ms);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms           INTEGER NOT NULL,
    event_type      TEXT NOT NULL,
    lease_id        TEXT,
    op_id           TEXT,
    host            TEXT,
    session_id      TEXT,
    decision        TEXT NOT NULL,
    rule_id         TEXT NOT NULL DEFAULT '',
    detail_json     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ts      ON audit_events(ts_ms);
CREATE INDEX IF NOT EXISTS idx_audit_type_ts ON audit_events(event_type, ts_ms);

CREATE TABLE IF NOT EXISTS turn_ledgers (
    host                    TEXT NOT NULL,
    session_id              TEXT NOT NULL,
    turn_seq                INTEGER NOT NULL DEFAULT 0,
    active_prompt_sha256    TEXT,
    turn_open               INTEGER NOT NULL DEFAULT 0 CHECK (turn_open IN (0, 1)),
    session_paused          INTEGER NOT NULL DEFAULT 0 CHECK (session_paused IN (0, 1)),
    delegate_mode           INTEGER NOT NULL DEFAULT 0 CHECK (delegate_mode IN (0, 1)),
    last_code_edit_ms       INTEGER NOT NULL DEFAULT 0,
    last_verify_ok_ms       INTEGER NOT NULL DEFAULT 0,
    last_verify_tier        INTEGER NOT NULL DEFAULT 0,
    last_verify_cmd         TEXT NOT NULL DEFAULT '',
    last_verify_related     INTEGER NOT NULL DEFAULT 1 CHECK (last_verify_related IN (0, 1)),
    last_e2e_verify_ok_ms   INTEGER NOT NULL DEFAULT 0,
    last_e2e_exit_code      INTEGER,
    last_e2e_verify_cmd     TEXT NOT NULL DEFAULT '',
    e2e_verified_after_edit INTEGER NOT NULL DEFAULT 0 CHECK (e2e_verified_after_edit IN (0, 1)),
    last_skill_ab_ok_ms     INTEGER NOT NULL DEFAULT 0,
    last_skill_ab_exit_code INTEGER,
    last_skill_ab_cmd       TEXT NOT NULL DEFAULT '',
    skill_ab_verified_after_edit INTEGER NOT NULL DEFAULT 0 CHECK (skill_ab_verified_after_edit IN (0, 1)),
    skill_ab_evidence_json  TEXT NOT NULL DEFAULT '{}',
    edited_files_json       TEXT NOT NULL DEFAULT '[]',
    seen_call_ids_json      TEXT NOT NULL DEFAULT '[]',
    code_gate_retries       INTEGER NOT NULL DEFAULT 0,
    research_required       INTEGER NOT NULL DEFAULT 0 CHECK (research_required IN (0, 1)),
    research_level          INTEGER NOT NULL DEFAULT 0 CHECK (research_level IN (0, 1, 2)),
    dup_search_count        INTEGER NOT NULL DEFAULT 0,
    search_hashes_json      TEXT NOT NULL DEFAULT '[]',
    search_offline_error    INTEGER NOT NULL DEFAULT 0 CHECK (search_offline_error IN (0, 1)),
    research_gate_retried   INTEGER NOT NULL DEFAULT 0 CHECK (research_gate_retried IN (0, 1)),
    updated_at_ms           INTEGER NOT NULL,
    PRIMARY KEY (host, session_id)
);

CREATE TABLE IF NOT EXISTS complexity_blocks (
    block_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    host           TEXT NOT NULL,
    session_id     TEXT NOT NULL,
    prompt_sha256  TEXT NOT NULL,
    model_seen     TEXT NOT NULL,
    score          INTEGER NOT NULL,
    blocked_at_ms  INTEGER NOT NULL,
    consumed_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_cblocks_lookup
    ON complexity_blocks(host, session_id, prompt_sha256, blocked_at_ms);

CREATE TABLE IF NOT EXISTS workspace_pauses (
    cwd_key         TEXT NOT NULL,
    source_host     TEXT NOT NULL,
    source_session  TEXT NOT NULL,
    paused_until_ms INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL,
    PRIMARY KEY (cwd_key, source_host, source_session)
);

CREATE TABLE IF NOT EXISTS subagent_bindings (
    host               TEXT NOT NULL,
    actor_id           TEXT NOT NULL,
    parent_session_id  TEXT NOT NULL,
    parent_turn_seq    INTEGER NOT NULL,
    bound_at_ms        INTEGER NOT NULL,
    PRIMARY KEY (host, actor_id)
);

CREATE TABLE IF NOT EXISTS hook_daily_metrics (
    day_key         TEXT NOT NULL,
    host            TEXT NOT NULL,
    hook_name       TEXT NOT NULL,
    checks_count    INTEGER NOT NULL DEFAULT 0,
    total_ms        INTEGER NOT NULL DEFAULT 0,
    updated_at_ms   INTEGER NOT NULL,
    PRIMARY KEY (day_key, host, hook_name)
);
"""


def now_ms() -> int:
    return int(time.time() * 1000)


def is_sqlite_wal_safe(version_info: tuple[int, ...] | None = None) -> bool:
    """Return True ONLY when SQLite includes the WAL-reset corruption fix
    (`>= 3.51.3`, `3.50.x >= 3.50.7`, or `3.44.x >= 3.44.6`)."""
    v = tuple(version_info) if version_info is not None else tuple(sqlite3.sqlite_version_info)
    if v >= (3, 51, 3):
        return True
    if len(v) >= 3 and v[:2] == (3, 50) and v >= (3, 50, 7):
        return True
    if len(v) >= 3 and v[:2] == (3, 44) and v >= (3, 44, 6):
        return True
    return False


def db_path(root: Path | None = None) -> Path:
    base = root if root is not None else state_root()
    base.mkdir(parents=True, exist_ok=True)
    return base / "guardrails.db"


def _enforce_journal_mode(conn: sqlite3.Connection) -> str:
    """Enforce WAL on fixed SQLite versions or strictly assert DELETE on older versions."""
    if is_sqlite_wal_safe():
        row = conn.execute("PRAGMA journal_mode=WAL;").fetchone()
        return str(row[0] if row else "").strip().lower()
    row = conn.execute("PRAGMA journal_mode=DELETE;").fetchone()
    actual = str(row[0] if row else "").strip().lower()
    if actual != "delete":
        raise sqlite3.OperationalError(
            f"SQLite {sqlite3.sqlite_version} failed to enforce journal_mode=DELETE (active={actual!r})"
        )
    return actual


def _backup_db_before_migration(db_file: Path, tag: str = "v4", *, strict: bool = False) -> str:
    if not db_file.is_file() or db_file.stat().st_size == 0:
        return ""
    bak = db_file.with_name(f"{db_file.name}.{tag}.bak")
    if not bak.exists():
        try:
            shutil.copy2(db_file, bak)
        except OSError as exc:
            if strict:
                raise RuntimeError(f"Mandatory pre-migration DB backup failed: {bak}") from exc
            return ""
    if strict and (not bak.is_file() or bak.stat().st_size == 0):
        raise RuntimeError(f"Mandatory pre-migration DB backup is missing or empty: {bak}")
    return str(bak)


def _apply_v5_migration_tx(conn: sqlite3.Connection, db_file: Path, *, backup: bool = True) -> tuple[bool, str]:
    cur_ver = int(conn.execute("PRAGMA user_version;").fetchone()[0] or 0)
    if cur_ver >= 5:
        return False, ""
    bak_path = _backup_db_before_migration(db_file, "v4") if (backup and cur_ver > 0) else ""
    with immediate_tx(conn) as cur:
        re_ver = int(cur.execute("PRAGMA user_version;").fetchone()[0] or 0)
        if re_ver >= 5:
            return False, bak_path
        audit_cols = {r[1] for r in cur.execute("PRAGMA table_info(audit_events)")}
        if "rule_id" not in audit_cols:
            cur.execute("ALTER TABLE audit_events ADD COLUMN rule_id TEXT NOT NULL DEFAULT ''")
        cur.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_stat ON audit_events(ts_ms, host, decision, rule_id)"
        )
        ledger_cols = {r[1] for r in cur.execute("PRAGMA table_info(turn_ledgers)")}
        if "delegate_mode" not in ledger_cols:
            cur.execute(
                "ALTER TABLE turn_ledgers ADD COLUMN delegate_mode INTEGER NOT NULL DEFAULT 0 CHECK (delegate_mode IN (0, 1))"
            )
        cur.execute("PRAGMA user_version = 5;")
    return True, bak_path


def _ensure_v34_ledger_columns(conn: sqlite3.Connection) -> None:
    """Idempotent zero-rebuild additive column ensure for v3.4 verification tiers."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(turn_ledgers)")}
    missing = [
        (name, ddl)
        for name, ddl in (
            ("quality_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("last_verify_tier", "INTEGER NOT NULL DEFAULT 0"),
            ("last_verify_cmd", "TEXT NOT NULL DEFAULT ''"),
            ("last_verify_related", "INTEGER NOT NULL DEFAULT 1 CHECK (last_verify_related IN (0, 1))"),
        )
        if name not in cols
    ]
    if not missing:
        return
    with immediate_tx(conn) as cur:
        cur_cols = {r[1] for r in cur.execute("PRAGMA table_info(turn_ledgers)")}
        for name, ddl in missing:
            if name not in cur_cols:
                cur.execute(f"ALTER TABLE turn_ledgers ADD COLUMN {name} {ddl}")


def _ensure_v35_gate_abc_columns(conn: sqlite3.Connection, db_file: Path | None = None) -> None:
    """Idempotent zero-rebuild additive column ensure for Gate A + Gate C proofs."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(turn_ledgers)")}
    missing = [
        (name, ddl)
        for name, ddl in (
            ("last_e2e_verify_ok_ms", "INTEGER NOT NULL DEFAULT 0"),
            ("last_e2e_exit_code", "INTEGER"),
            ("last_e2e_verify_cmd", "TEXT NOT NULL DEFAULT ''"),
            ("e2e_verified_after_edit", "INTEGER NOT NULL DEFAULT 0 CHECK (e2e_verified_after_edit IN (0, 1))"),
            ("last_skill_ab_ok_ms", "INTEGER NOT NULL DEFAULT 0"),
            ("last_skill_ab_exit_code", "INTEGER"),
            ("last_skill_ab_cmd", "TEXT NOT NULL DEFAULT ''"),
            ("skill_ab_verified_after_edit", "INTEGER NOT NULL DEFAULT 0 CHECK (skill_ab_verified_after_edit IN (0, 1))"),
            ("skill_ab_evidence_json", "TEXT NOT NULL DEFAULT '{}'"),
        )
        if name not in cols
    ]
    if not missing:
        return
    if db_file is not None and db_file.is_file() and db_file.stat().st_size > 0:
        bak_path = _backup_db_before_migration(db_file, "v35", strict=True)
        if not bak_path:
            raise RuntimeError(f"Mandatory v35 pre-migration backup returned empty path for {db_file}")
    with immediate_tx(conn) as cur:
        cur_cols = {r[1] for r in cur.execute("PRAGMA table_info(turn_ledgers)")}
        for name, ddl in missing:
            if name not in cur_cols:
                cur.execute(f"ALTER TABLE turn_ledgers ADD COLUMN {name} {ddl}")


def migrate_v4_to_v5(root: Path | None = None, *, backup: bool = True) -> dict[str, Any]:
    """Explicit standalone zero-rebuild v4 -> v5 migration entry point (backup + atomic tx)."""
    p = db_path(root)
    conn = connect(root, auto_migrate_v5=False)
    try:
        migrated, bak_path = _apply_v5_migration_tx(conn, p, backup=backup)
        ver = int(conn.execute("PRAGMA user_version;").fetchone()[0] or 0)
        mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0] or "").strip().lower()
        return {
            "migrated": migrated,
            "backup_path": bak_path,
            "user_version": ver,
            "journal_mode": mode,
        }
    finally:
        conn.close()


def connect(
    root: Path | None = None,
    timeout_sec: float = DEFAULT_BUSY_TIMEOUT_MS / 1000.0,
    *,
    busy_timeout_ms: int | None = None,
    auto_migrate_v5: bool = True,
) -> sqlite3.Connection:
    p = db_path(root)
    eff_busy = int(busy_timeout_ms) if busy_timeout_ms is not None else max(0, int(timeout_sec * 1000))
    conn = sqlite3.connect(str(p), timeout=max(0.0, eff_busy / 1000.0), isolation_level=None)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout={eff_busy};")
        _enforce_journal_mode(conn)
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.executescript(SCHEMA_SQL)

        cur_ver = int(conn.execute("PRAGMA user_version;").fetchone()[0] or 0)
        if cur_ver < 3:
            with immediate_tx(conn) as cur:
                re_ver = int(cur.execute("PRAGMA user_version;").fetchone()[0] or 0)
                if re_ver < 3:
                    existing_cols = {r[1] for r in cur.execute("PRAGMA table_info(turn_ledgers)")}
                    if "research_level" not in existing_cols:
                        cur.execute(
                            "ALTER TABLE turn_ledgers ADD COLUMN research_level INTEGER NOT NULL DEFAULT 0 CHECK (research_level IN (0, 1, 2))"
                        )
                    if "dup_search_count" not in existing_cols:
                        cur.execute("ALTER TABLE turn_ledgers ADD COLUMN dup_search_count INTEGER NOT NULL DEFAULT 0")
                    cur.execute(
                        "UPDATE turn_ledgers SET research_level = 1 WHERE research_required = 1 AND research_level = 0"
                    )
                    pk_cols = [r[1] for r in cur.execute("PRAGMA table_info(workspace_pauses)") if int(r[5] or 0) > 0]
                    if pk_cols == ["cwd_key"]:
                        cur.execute(
                            """
                            CREATE TABLE workspace_pauses_v3 (
                                cwd_key         TEXT NOT NULL,
                                source_host     TEXT NOT NULL,
                                source_session  TEXT NOT NULL,
                                paused_until_ms INTEGER NOT NULL,
                                updated_at_ms   INTEGER NOT NULL,
                                PRIMARY KEY (cwd_key, source_host, source_session)
                            )
                            """
                        )
                        cur.execute(
                            """
                            INSERT OR REPLACE INTO workspace_pauses_v3 (cwd_key, source_host, source_session, paused_until_ms, updated_at_ms)
                            SELECT cwd_key, source_host, source_session, paused_until_ms, updated_at_ms FROM workspace_pauses
                            """
                        )
                        cur.execute("DROP TABLE workspace_pauses")
                        cur.execute("ALTER TABLE workspace_pauses_v3 RENAME TO workspace_pauses")
                    cur.execute("PRAGMA user_version = 3;")

        cur_ver = int(conn.execute("PRAGMA user_version;").fetchone()[0] or 0)
        if cur_ver < 4:
            conn.execute("PRAGMA foreign_keys=OFF;")
            try:
                with immediate_tx(conn) as cur:
                    re_ver = int(cur.execute("PRAGMA user_version;").fetchone()[0] or 0)
                    if re_ver < 4:
                        ddl_row = cur.execute(
                            "SELECT sql FROM sqlite_master WHERE type='table' AND name='leases'"
                        ).fetchone()
                        ddl_sql = str(ddl_row[0] or "") if ddl_row else ""
                        if "BETWEEN 1 AND 500" in ddl_sql:
                            cur.execute(
                                """
                                CREATE TABLE leases_v4 (
                                    lease_id                            TEXT PRIMARY KEY,
                                    status                              TEXT NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED', 'EXHAUSTED', 'TRIPPED')),
                                    issued_at_ms                        INTEGER NOT NULL,
                                    expires_at_ms                       INTEGER NOT NULL CHECK (expires_at_ms > issued_at_ms AND expires_at_ms - issued_at_ms <= 43200000),
                                    revoked_at_ms                       INTEGER,
                                    allowed_hosts_json                  TEXT NOT NULL,
                                    write_prefixes_json                 TEXT NOT NULL,
                                    allowed_cmds_json                   TEXT NOT NULL,
                                    claude_auto_allow                   INTEGER NOT NULL DEFAULT 0 CHECK (claude_auto_allow IN (0, 1)),
                                    max_uses                            INTEGER NOT NULL CHECK (max_uses BETWEEN 1 AND 1000),
                                    used_count                          INTEGER NOT NULL DEFAULT 0 CHECK (used_count >= 0 AND used_count <= max_uses),
                                    max_cmd_runs                        INTEGER NOT NULL DEFAULT 0 CHECK (max_cmd_runs >= 0 AND max_cmd_runs <= max_uses),
                                    cmd_runs_count                      INTEGER NOT NULL DEFAULT 0 CHECK (cmd_runs_count >= 0 AND cmd_runs_count <= max_cmd_runs),
                                    max_calls_per_min                   INTEGER NOT NULL DEFAULT 6 CHECK (max_calls_per_min >= 1),
                                    max_consecutive_cmd_fails           INTEGER NOT NULL DEFAULT 3 CHECK (max_consecutive_cmd_fails >= 1),
                                    consecutive_cmd_fail_count          INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_cmd_fail_count >= 0),
                                    max_stale_unconfirmed               INTEGER NOT NULL DEFAULT 5 CHECK (max_stale_unconfirmed >= 1),
                                    consecutive_stale_unconfirmed_count INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_stale_unconfirmed_count >= 0),
                                    dry_run_passed_json                 TEXT NOT NULL DEFAULT '[]',
                                    reason                              TEXT NOT NULL
                                )
                                """
                            )
                            cols = (
                                "lease_id, status, issued_at_ms, expires_at_ms, revoked_at_ms, "
                                "allowed_hosts_json, write_prefixes_json, allowed_cmds_json, claude_auto_allow, "
                                "max_uses, used_count, max_cmd_runs, cmd_runs_count, max_calls_per_min, "
                                "max_consecutive_cmd_fails, consecutive_cmd_fail_count, max_stale_unconfirmed, "
                                "consecutive_stale_unconfirmed_count, dry_run_passed_json, reason"
                            )
                            cur.execute(f"INSERT INTO leases_v4 ({cols}) SELECT {cols} FROM leases")
                            cur.execute("DROP TABLE leases")
                            cur.execute("ALTER TABLE leases_v4 RENAME TO leases")
                            fk_errs = cur.execute("PRAGMA foreign_key_check").fetchall()
                            if fk_errs:
                                raise sqlite3.IntegrityError(f"v4 migration foreign_key_check failed: {fk_errs[:2]}")
                        cur.execute("PRAGMA user_version = 4;")
            finally:
                conn.execute("PRAGMA foreign_keys=ON;")

        if auto_migrate_v5:
            _apply_v5_migration_tx(conn, p, backup=True)
            _ensure_v34_ledger_columns(conn)
            _ensure_v35_gate_abc_columns(conn, p)
        return conn
    except BaseException:
        try:
            conn.close()
        except Exception:
            pass
        raise


@contextmanager
def immediate_tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Cursor]:
    cur = conn.cursor()
    cur.execute("BEGIN IMMEDIATE")
    try:
        yield cur
        cur.execute("COMMIT")
    except BaseException:
        try:
            cur.execute("ROLLBACK")
        except Exception:
            pass
        raise


def append_audit(
    cur: sqlite3.Cursor,
    event_type: str,
    decision: str,
    detail: dict[str, Any],
    *,
    rule_id: str = "",
    lease_id: str | None = None,
    op_id: str | None = None,
    host: str | None = None,
    session_id: str | None = None,
    ts_ms: int | None = None,
) -> None:
    cur.execute(
        """
        INSERT INTO audit_events (ts_ms, event_type, lease_id, op_id, host, session_id, decision, rule_id, detail_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ts_ms if ts_ms is not None else now_ms(),
            event_type,
            lease_id,
            op_id,
            host,
            session_id,
            decision,
            rule_id or "",
            json.dumps(detail, ensure_ascii=False, separators=(",", ":")),
        ),
    )


def append_nonblocking_audit(
    event_type: str,
    decision: str,
    detail: dict[str, Any],
    *,
    rule_id: str = "",
    lease_id: str | None = None,
    op_id: str | None = None,
    host: str | None = None,
    session_id: str | None = None,
    ts_ms: int | None = None,
    root: Path | None = None,
) -> bool:
    """Best-effort non-blocking audit writer (`busy_timeout=0`, drop-on-lock to stderr).

    Never called on `neutral` decisions and never double-writes lease transactions.
    """
    p = db_path(root)
    if not p.is_file():
        try:
            init_conn = connect(root, timeout_sec=0.0, busy_timeout_ms=0)
            init_conn.close()
        except Exception as exc:
            print(f"[guardrails] WARN: nonblocking audit init dropped: {exc}", file=sys.stderr)
            return False

    conn = None
    try:
        conn = sqlite3.connect(str(p), timeout=0.0, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=0;")
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                """
                INSERT INTO audit_events (ts_ms, event_type, lease_id, op_id, host, session_id, decision, rule_id, detail_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts_ms if ts_ms is not None else now_ms(),
                    event_type,
                    lease_id,
                    op_id,
                    host,
                    session_id,
                    decision,
                    rule_id or "",
                    json.dumps(detail, ensure_ascii=False, separators=(",", ":")),
                ),
            )
            conn.execute("COMMIT")
            return True
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
    except Exception as exc:
        print(f"[guardrails] WARN: nonblocking audit dropped (busy/err): {exc}", file=sys.stderr)
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def record_hook_metric_nonblocking(
    host: str,
    hook_name: str,
    elapsed_ms: int,
    *,
    ts_ms: int | None = None,
    root: Path | None = None,
) -> bool:
    """Best-effort non-blocking daily hook check & latency accumulator (`busy_timeout=0`).

    Opens strictly with SQLite URI `mode=rw` (never creates `guardrails.db` on its own,
    eliminating TOCTOU races) and drops silently on lock contention or invalid inputs while
    allowing `KeyboardInterrupt`/`SystemExit` to propagate.
    """
    conn = None
    try:
        p = db_path(root)
        now_val = int(ts_ms) if ts_ms is not None else now_ms()
        day_key = time.strftime("%Y-%m-%d", time.localtime(now_val / 1000.0))
        ms_val = max(0, min(int(elapsed_ms), 600_000))
        host_val = (host or "unknown").strip() or "unknown"
        hook_val = (hook_name or "unknown").strip() or "unknown"

        db_uri = f"{p.resolve().as_uri()}?mode=rw"
        conn = sqlite3.connect(db_uri, uri=True, timeout=0.0, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=0;")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS hook_daily_metrics (
                day_key         TEXT NOT NULL,
                host            TEXT NOT NULL,
                hook_name       TEXT NOT NULL,
                checks_count    INTEGER NOT NULL DEFAULT 0,
                total_ms        INTEGER NOT NULL DEFAULT 0,
                updated_at_ms   INTEGER NOT NULL,
                PRIMARY KEY (day_key, host, hook_name)
            )
            """
        )
        conn.execute(
            """
            INSERT INTO hook_daily_metrics (day_key, host, hook_name, checks_count, total_ms, updated_at_ms)
            VALUES (?, ?, ?, 1, ?, ?)
            ON CONFLICT(day_key, host, hook_name) DO UPDATE SET
                checks_count  = checks_count + 1,
                total_ms      = total_ms + excluded.total_ms,
                updated_at_ms = excluded.updated_at_ms
            """,
            (day_key, host_val, hook_val, ms_val, now_val),
        )
        conn.execute("COMMIT")
        return True
    except Exception:
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def query_audit_stats(
    *,
    since_ms: int = 0,
    root: Path | None = None,
) -> dict[str, Any]:
    """Return aggregated audit statistics grouped by decision, host, and rule_id."""
    conn = connect(root)
    try:
        total = int(
            conn.execute("SELECT COUNT(*) FROM audit_events WHERE ts_ms >= ?", (since_ms,)).fetchone()[0] or 0
        )
        by_decision = {
            str(r[0]): int(r[1])
            for r in conn.execute(
                "SELECT decision, COUNT(*) FROM audit_events WHERE ts_ms >= ? GROUP BY decision ORDER BY COUNT(*) DESC",
                (since_ms,),
            ).fetchall()
        }
        by_host = {
            str(r[0] or "unknown"): int(r[1])
            for r in conn.execute(
                "SELECT host, COUNT(*) FROM audit_events WHERE ts_ms >= ? GROUP BY host ORDER BY COUNT(*) DESC",
                (since_ms,),
            ).fetchall()
        }
        by_rule = [
            {"rule_id": str(r[0] or ""), "decision": str(r[1]), "host": str(r[2] or ""), "count": int(r[3])}
            for r in conn.execute(
                """
                SELECT rule_id, decision, host, COUNT(*) AS cnt
                FROM audit_events
                WHERE ts_ms >= ?
                GROUP BY rule_id, decision, host
                ORDER BY cnt DESC, rule_id ASC
                LIMIT 50
                """,
                (since_ms,),
            ).fetchall()
        ]
        return {
            "since_ms": since_ms,
            "total": total,
            "by_decision": by_decision,
            "by_host": by_host,
            "by_rule": by_rule,
        }
    finally:
        conn.close()


def prune_history(*, days: int = 30, root: Path | None = None) -> dict[str, int]:
    """Prune expired historical audit/ledger records older than `days` (explicit CLI only)."""
    if type(days) is not int or days < 1:
        raise ValueError("days must be an integer >= 1")
    ts = now_ms()
    cutoff = ts - days * 86400 * 1000
    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            n_audit = cur.execute("DELETE FROM audit_events WHERE ts_ms < ?", (cutoff,)).rowcount
            n_ops = cur.execute(
                """
                DELETE FROM lease_ops
                WHERE settled_at_ms IS NOT NULL
                  AND settled_at_ms < ?
                  AND lease_id IN (SELECT lease_id FROM leases WHERE status != 'ACTIVE')
                """,
                (cutoff,),
            ).rowcount
            n_cblocks = cur.execute("DELETE FROM complexity_blocks WHERE blocked_at_ms < ?", (cutoff,)).rowcount
            n_pauses = cur.execute("DELETE FROM workspace_pauses WHERE paused_until_ms < ?", (ts,)).rowcount
            n_ledgers = cur.execute(
                "DELETE FROM turn_ledgers WHERE turn_open = 0 AND session_paused = 0 AND updated_at_ms < ?",
                (cutoff,),
            ).rowcount
            n_bindings = cur.execute("DELETE FROM subagent_bindings WHERE bound_at_ms < ?", (cutoff,)).rowcount
        return {
            "audit_events": max(0, int(n_audit)),
            "lease_ops": max(0, int(n_ops)),
            "complexity_blocks": max(0, int(n_cblocks)),
            "workspace_pauses": max(0, int(n_pauses)),
            "turn_ledgers": max(0, int(n_ledgers)),
            "subagent_bindings": max(0, int(n_bindings)),
        }
    finally:
        conn.close()


def export_audit_jsonl(
    *,
    since_ms: int = 0,
    root: Path | None = None,
    limit: int = 10000,
) -> list[str]:
    conn = connect(root)
    try:
        rows = conn.execute(
            """
            SELECT event_id, ts_ms, event_type, lease_id, op_id, host, session_id, decision, rule_id, detail_json
            FROM audit_events
            WHERE ts_ms >= ?
            ORDER BY event_id ASC
            LIMIT ?
            """,
            (since_ms, limit),
        ).fetchall()
        out: list[str] = []
        for r in rows:
            try:
                detail = json.loads(r["detail_json"])
            except Exception:
                detail = {"raw": r["detail_json"]}
            obj = {
                "event_id": r["event_id"],
                "ts_ms": r["ts_ms"],
                "event_type": r["event_type"],
                "lease_id": r["lease_id"],
                "op_id": r["op_id"],
                "host": r["host"],
                "session_id": r["session_id"],
                "decision": r["decision"],
                "rule_id": r["rule_id"],
                "detail": detail,
            }
            out.append(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
        return out
    finally:
        conn.close()
