#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Stage-Only SQLite Temporary Lease & Atomic Settlement Engine (v3.3).

Key security invariants:
  1. Live hooks, global/workspace trust configs, rules, MCP configs, PowerShell profiles,
     state_root, site-packages, and credentials are NEVER unlockable (`NEVER_UNLOCK_DENY`).
  2. `REVOKED` is a strictly irreversible terminal state (`WHERE status='ACTIVE'`).
  3. Cross-event real call ID (`toolCall.id` / `tool_use_id` / `call_id`) is mandatory
     for lease consumption; duplicate `op_id` is checked FIRST inside `BEGIN IMMEDIATE`
     and hard-denied (`REPLAY_OP_ID_DENIED`).
  4. Disk `sha256` computation happens OUTSIDE `BEGIN IMMEDIATE` to keep lock hold minimal.
  5. `PATH_WRITE` and `CMD_LAUNCH` maintain separate counters & trip isolation;
     `--dry-run` is stripped from canonical `cmd_key` so a passed dry-run matches live run.
  6. Settlement uses `WHERE op_id=? AND state='IN_FLIGHT'` with `rowcount == 1`.
  7. Active `session_paused == 1` freezes BOTH `PATH_WRITE` and `CMD_LAUNCH` leases.
  8. Single-lease full coverage: all protected target paths in one call must be covered
     by ONE single active lease (cross-lease split returns fallback with 0 deduction).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shlex
import sqlite3
from pathlib import Path
from typing import Any

from .db import MAX_LEASE_USES, append_audit, connect, immediate_tx, now_ms
from .path_guard import (
    GuardPolicyConfig,
    canonical_path,
    is_never_unlockable_path,
    is_same_or_under,
    norm_slash,
)

MAX_LEASE_TTL_MS = 12 * 3600 * 1000
DEFAULT_STALE_MS = 15 * 60 * 1000
DRY_RUN_TOKENS = {"--dry-run", "-n"}


def compute_file_sha256(path: Path) -> str:
    """Compute SHA256 of a regular non-directory file outside DB lock."""
    if not path.is_file():
        return ""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def make_op_id(host: str, session_id: str, raw_call_id: str) -> str:
    return hashlib.sha256(f"{host}:{session_id}:{raw_call_id}".encode("utf-8")).hexdigest()


def canonicalize_cmd_args(raw_args: list[str]) -> tuple[list[str], str, bool]:
    """Return (structured_argv_without_dry_run, display_args, is_dry_run)."""
    is_dry = False
    kept: list[str] = []
    for tok in raw_args:
        t = tok.strip()
        if not t:
            continue
        if t.lower() in DRY_RUN_TOKENS:
            is_dry = True
            continue
        kept.append(t)
    return kept, " ".join(kept), is_dry


def make_cmd_key(script_sha256: str, structured_argv: list[str], interpreter: str = "") -> str:
    payload = json.dumps(
        {"interp": interpreter.lower(), "sha": script_sha256, "argv": structured_argv},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def parse_single_script_invocation(cmd: str, cwd: str) -> tuple[str, Path, list[str]] | None:
    """Parse a single foreground non-chained interpreter + script invocation."""
    s = cmd.strip()
    if not s:
        return None
    if re.search(r"(?:&&|\|\||[;|<>\r\n]|\$\(|@\(|`|\$(?:\{(?:OUT|FILE)_|(?:OUT|FILE)_))", s):
        return None
    try:
        toks = shlex.split(s, posix=(os.name != "nt"))
    except ValueError:
        return None
    if not toks:
        return None
    head = Path(toks[0].strip("\"'")).name.lower()
    if head.endswith(".exe"):
        head = head[:-4]
    interpreters = {"python", "python3", "py", "powershell", "pwsh", "bash", "sh", "node"}
    if head not in interpreters:
        return None
    idx = 1
    while idx < len(toks):
        t = toks[idx].strip("\"'")
        if t in ("-I", "-u", "-B", "-E", "-s", "-S", "-NoProfile", "-ExecutionPolicy"):
            idx += 2 if t == "-ExecutionPolicy" else 1
            continue
        if t == "-X" and idx + 1 < len(toks):
            idx += 2
            continue
        if t in ("-c", "-e", "-m", "-Command", "-EncodedCommand", "-f", "--%"):
            return None
        if t.startswith("-"):
            idx += 1
            continue
        script_p = canonical_path(t, cwd)
        if script_p is None:
            return None
        return head, script_p, toks[idx + 1 :]
    return None


def _is_broad_root(p: Path) -> bool:
    home = canonical_path(str(Path.home()))
    if home is not None and norm_slash(p) == norm_slash(home):
        return True
    if len(p.parts) <= 1:
        return True
    return False


def grant_lease(
    *,
    write_prefixes: list[str],
    allowed_cmds: list[dict[str, Any]],
    allowed_hosts: list[str],
    ttl_seconds: int,
    max_uses: int,
    max_cmd_runs: int,
    max_calls_per_min: int = 6,
    claude_auto_allow: bool = False,
    reason: str = "Stage-only maintenance lease",
    cfg: GuardPolicyConfig,
    root: Path | None = None,
) -> dict[str, Any]:
    """Validate and insert a new Stage-Only lease into SQLite."""
    ttl_ms = int(ttl_seconds) * 1000
    if ttl_ms <= 0 or ttl_ms > MAX_LEASE_TTL_MS:
        raise ValueError(f"TTL must be between 1s and {MAX_LEASE_TTL_MS // 1000}s (12h).")
    if type(max_uses) is not int or not (1 <= max_uses <= MAX_LEASE_USES):
        raise ValueError(f"max_uses must be between 1 and {MAX_LEASE_USES}.")
    if not (0 <= max_cmd_runs <= max_uses):
        raise ValueError("max_cmd_runs must be between 0 and max_uses.")
    if not allowed_hosts:
        raise ValueError("allowed_hosts must be non-empty.")

    norm_prefixes: list[str] = []
    canon_prefixes: list[Path] = []
    for raw_p in write_prefixes:
        cp = canonical_path(raw_p)
        if cp is None:
            raise ValueError(f"Invalid write prefix: {raw_p!r}")
        if _is_broad_root(cp):
            raise ValueError(f"Refusing broad root directory: {cp}")
        nu = is_never_unlockable_path(str(cp), "", cfg, check_ancestors=False)
        if nu:
            raise ValueError(f"Refusing NEVER_UNLOCK protected path: {cp} ({nu})")
        ns = norm_slash(cp)
        for forbidden_seg in (
            "/.gemini/config", "/.codex", "/.claude", "/.cursor/hooks", "/.cursor/rules",
            "/.agents/hooks", "/.git/hooks", "/.ssh", "/ai-guardrails-state",
        ):
            if forbidden_seg in ns:
                raise ValueError(f"Stage-Only lease refuses live hook/config path: {cp}")
        canon_prefixes.append(cp)
        norm_prefixes.append(ns)

    locked_cmds: list[dict[str, Any]] = []
    for spec in allowed_cmds:
        raw_script = str(spec.get("script_path") or "").strip()
        sp = canonical_path(raw_script)
        if sp is None or not sp.is_file():
            raise ValueError(f"Whitelisted script does not exist: {raw_script!r}")
        for wp in canon_prefixes:
            if is_same_or_under(sp, wp):
                raise ValueError(f"Whitelisted script cannot reside inside writable prefix {wp}: {sp}")
        sha = compute_file_sha256(sp)
        if not sha:
            raise ValueError(f"Unable to hash script: {sp}")
        args_re = str(spec.get("args_regex") or "^$")
        re.compile(args_re)
        locked_cmds.append({
            "script_realpath": norm_slash(sp),
            "script_sha256": sha,
            "args_regex": args_re,
            "require_dry_run": 1 if spec.get("require_dry_run", True) else 0,
        })

    if not norm_prefixes and not locked_cmds:
        raise ValueError("Lease must specify at least one --repo write prefix or --allow-cmd script.")

    ts = now_ms()
    lease_id = f"ls_{ts}_{secrets.token_hex(4)}"
    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            cur.execute(
                """
                INSERT INTO leases (
                    lease_id, status, issued_at_ms, expires_at_ms,
                    allowed_hosts_json, write_prefixes_json, allowed_cmds_json,
                    claude_auto_allow, max_uses, max_cmd_runs, max_calls_per_min, reason
                ) VALUES (?, 'ACTIVE', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    lease_id,
                    ts,
                    ts + ttl_ms,
                    json.dumps(sorted(set(allowed_hosts))),
                    json.dumps(norm_prefixes),
                    json.dumps(locked_cmds),
                    1 if claude_auto_allow else 0,
                    max_uses,
                    max_cmd_runs,
                    max(1, int(max_calls_per_min)),
                    reason.strip() or "Stage-only maintenance lease",
                ),
            )
            append_audit(
                cur,
                "LEASE_GRANTED",
                "ALLOW",
                {
                    "expires_at_ms": ts + ttl_ms,
                    "write_prefixes": norm_prefixes,
                    "allowed_cmds": [c["script_realpath"] for c in locked_cmds],
                    "allowed_hosts": sorted(set(allowed_hosts)),
                    "max_uses": max_uses,
                    "max_cmd_runs": max_cmd_runs,
                    "reason": reason,
                },
                rule_id="LEASE_GRANTED",
                lease_id=lease_id,
                ts_ms=ts,
            )
        return {
            "lease_id": lease_id,
            "issued_at_ms": ts,
            "expires_at_ms": ts + ttl_ms,
            "write_prefixes": norm_prefixes,
            "allowed_cmds": locked_cmds,
            "allowed_hosts": sorted(set(allowed_hosts)),
            "max_uses": max_uses,
            "max_cmd_runs": max_cmd_runs,
        }
    finally:
        conn.close()


def _sweep_lease_stale(cur: sqlite3.Cursor, lease_row: sqlite3.Row, ts: int) -> sqlite3.Row:
    lid = lease_row["lease_id"]
    stale_rows = cur.execute(
        """
        SELECT op_id, kind, auto_exec_context
        FROM lease_ops
        WHERE lease_id = ? AND state = 'IN_FLIGHT' AND stale_after_ms <= ?
        """,
        (lid, ts),
    ).fetchall()
    if not stale_rows:
        return lease_row

    cur.execute(
        """
        UPDATE lease_ops
        SET state = 'UNKNOWN_STALE', settled_at_ms = ?
        WHERE lease_id = ? AND state = 'IN_FLIGHT' AND stale_after_ms <= ?
        """,
        (ts, lid, ts),
    )
    cmd_auto_inc = sum(1 for r in stale_rows if r["kind"] == "CMD_LAUNCH" and r["auto_exec_context"] == 1)
    cmd_unconf_inc = sum(1 for r in stale_rows if r["kind"] == "CMD_LAUNCH" and r["auto_exec_context"] == 0)

    if cmd_auto_inc or cmd_unconf_inc:
        new_fail = lease_row["consecutive_cmd_fail_count"] + cmd_auto_inc
        new_unconf = lease_row["consecutive_stale_unconfirmed_count"] + cmd_unconf_inc
        should_trip = (
            new_fail >= lease_row["max_consecutive_cmd_fails"]
            or new_unconf >= lease_row["max_stale_unconfirmed"]
        )
        cur.execute(
            """
            UPDATE leases
            SET consecutive_cmd_fail_count = ?,
                consecutive_stale_unconfirmed_count = ?,
                status = CASE WHEN ? = 1 AND status = 'ACTIVE' THEN 'TRIPPED' ELSE status END
            WHERE lease_id = ?
            """,
            (new_fail, new_unconf, 1 if should_trip else 0, lid),
        )
        if should_trip and lease_row["status"] == "ACTIVE":
            append_audit(
                cur,
                "LEASE_TRIPPED_STALE",
                "DENY",
                {"cmd_fail_count": new_fail, "stale_unconfirmed_count": new_unconf},
                rule_id="LEASE_TRIPPED_STALE",
                lease_id=lid,
                ts_ms=ts,
            )
        return cur.execute("SELECT * FROM leases WHERE lease_id = ?", (lid,)).fetchone()
    return lease_row


def try_consume_lease(
    *,
    host: str,
    session_id: str,
    raw_call_id: str,
    kind: str,
    target_paths: list[Path] | None = None,
    cmd_info: tuple[Path, list[str], str] | None = None,
    auto_exec_context: bool = False,
    root: Path | None = None,
) -> tuple[str, str, dict[str, Any]]:
    """Attempt atomic Stage-Only lease consumption.

    Returns `(outcome, reason, meta)`:
      - `outcome == "allow"`: single lease covers all targets, pre-deducted & committed
      - `outcome == "deny"`: hard violation (replay op_id or active pause brake)
      - `outcome == "fallback"`: no single active lease covers this call (0 deduction)
    """
    if not host or not session_id or not raw_call_id:
        return "fallback", "missing_cross_event_call_id", {}

    op_id = make_op_id(host, session_id, raw_call_id)

    cmd_script_norm = ""
    cmd_actual_sha = ""
    cmd_canon_args = ""
    cmd_is_dry = False
    cmd_key: str | None = None
    if kind == "CMD_LAUNCH":
        if cmd_info is None:
            return "fallback", "missing_cmd_info", {}
        if len(cmd_info) == 4:
            interp, sp, raw_args, pre_sha = cmd_info  # type: ignore[misc]
        else:
            interp = ""
            sp, raw_args, pre_sha = cmd_info  # type: ignore[misc]
        canon_sp = canonical_path(str(sp))
        if canon_sp is None:
            return "fallback", "unresolvable_script", {}
        cmd_script_norm = norm_slash(canon_sp)
        cmd_actual_sha = pre_sha or compute_file_sha256(canon_sp)
        if not cmd_actual_sha:
            return "fallback", "unhashable_script", {}
        structured_argv, cmd_canon_args, cmd_is_dry = canonicalize_cmd_args(raw_args)
        cmd_key = make_cmd_key(cmd_actual_sha, structured_argv, interp)

    target_norms: list[str] = []
    for p in (target_paths or []):
        cp = canonical_path(str(p))
        if cp is None:
            return "fallback", "unresolvable_target_path", {}
        target_norms.append(norm_slash(cp))
    if kind == "PATH_WRITE" and not target_norms:
        return "fallback", "no_target_paths", {}

    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            ts = now_ms()
            # 1. Check replay op_id FIRST (before pause/expiry/exhausted!)
            dup = cur.execute("SELECT lease_id, state FROM lease_ops WHERE op_id = ?", (op_id,)).fetchone()
            if dup is not None:
                append_audit(
                    cur,
                    "REPLAY_OP_ID_DENIED",
                    "DENY",
                    {"existing_state": dup["state"], "kind": kind},
                    rule_id="REPLAY_OP_ID_DENIED",
                    lease_id=dup["lease_id"],
                    op_id=op_id,
                    host=host,
                    session_id=session_id,
                    ts_ms=ts,
                )
                return "deny", "[护栏重放拦截] 检测到重复的调用 ID（op_id）尝试复用通行证授权，已强制拒绝。", {}

            # 2. Respect explicit user pause brake (`session_paused == 1`) for BOTH PATH_WRITE and CMD_LAUNCH!
            trow = cur.execute(
                "SELECT session_paused FROM turn_ledgers WHERE host = ? AND session_id = ?",
                (host, session_id),
            ).fetchone()
            if trow is not None and int(trow["session_paused"]) == 1:
                append_audit(
                    cur,
                    "LEASE_PAUSED_BY_USER_BRAKE",
                    "DENY",
                    {"kind": kind, "target": cmd_script_norm or ";".join(target_norms[:3])},
                    rule_id="PAUSE_BRAKE_DENY",
                    op_id=op_id,
                    host=host,
                    session_id=session_id,
                    ts_ms=ts,
                )
                return (
                    "deny",
                    "[USER_PAUSE_BRAKE 急停拦截] 当前会话处于喊停冻结状态，PATH_WRITE 与 CMD_LAUNCH 通行证均已同步冻结。",
                    {},
                )

            # 3. Scan active non-expired leases matching host & full single-lease scope
            rows = cur.execute(
                """
                SELECT * FROM leases
                WHERE status = 'ACTIVE' AND expires_at_ms > ?
                ORDER BY issued_at_ms DESC
                """,
                (ts,),
            ).fetchall()

            for raw_row in rows:
                allowed_hosts = json.loads(raw_row["allowed_hosts_json"] or "[]")
                if host not in allowed_hosts:
                    continue

                row = _sweep_lease_stale(cur, raw_row, ts)
                if row["status"] != "ACTIVE" or row["expires_at_ms"] <= ts:
                    continue
                if row["used_count"] >= row["max_uses"]:
                    continue

                recent = cur.execute(
                    "SELECT COUNT(*) AS c FROM lease_ops WHERE lease_id = ? AND created_at_ms >= ?",
                    (row["lease_id"], ts - 60_000),
                ).fetchone()["c"]
                if recent >= row["max_calls_per_min"]:
                    continue

                write_prefixes = json.loads(row["write_prefixes_json"] or "[]")
                matched_cmd_spec: dict[str, Any] | None = None

                if kind == "PATH_WRITE":
                    if not write_prefixes:
                        continue
                    all_covered = all(
                        any(tp == wp or tp.startswith(wp + "/") for wp in write_prefixes)
                        for tp in target_norms
                    )
                    if not all_covered:
                        continue
                    target_summary = ";".join(target_norms[:5])[:240]
                else:
                    if row["cmd_runs_count"] >= row["max_cmd_runs"]:
                        continue
                    if any(cmd_script_norm == wp or cmd_script_norm.startswith(wp + "/") for wp in write_prefixes):
                        continue
                    for spec in json.loads(row["allowed_cmds_json"] or "[]"):
                        if spec.get("script_realpath") != cmd_script_norm:
                            continue
                        if spec.get("script_sha256") != cmd_actual_sha:
                            continue
                        if not re.fullmatch(str(spec.get("args_regex") or "^$"), cmd_canon_args):
                            continue
                        if int(spec.get("require_dry_run", 1)) == 1 and not cmd_is_dry:
                            passed = json.loads(row["dry_run_passed_json"] or "[]")
                            if cmd_key not in passed:
                                continue
                        matched_cmd_spec = spec
                        break
                    if matched_cmd_spec is None:
                        continue
                    target_summary = f"{cmd_script_norm} {cmd_canon_args}".strip()[:240]

                # 4. Atomic insert + dual counter increment
                lid = row["lease_id"]
                cur.execute(
                    """
                    INSERT INTO lease_ops (
                        op_id, lease_id, host, session_id, raw_call_id, kind,
                        target_summary, is_dry_run, cmd_key, auto_exec_context,
                        state, created_at_ms, stale_after_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'IN_FLIGHT', ?, ?)
                    """,
                    (
                        op_id,
                        lid,
                        host,
                        session_id,
                        raw_call_id,
                        kind,
                        target_summary,
                        1 if cmd_is_dry else 0,
                        cmd_key,
                        1 if auto_exec_context else 0,
                        ts,
                        ts + DEFAULT_STALE_MS,
                    ),
                )
                new_used = row["used_count"] + 1
                new_cmd_runs = row["cmd_runs_count"] + (1 if kind == "CMD_LAUNCH" else 0)
                exhausted = new_used >= row["max_uses"]
                cur.execute(
                    """
                    UPDATE leases
                    SET used_count = ?,
                        cmd_runs_count = ?,
                        status = CASE WHEN ? = 1 AND status = 'ACTIVE' THEN 'EXHAUSTED' ELSE status END
                    WHERE lease_id = ? AND status = 'ACTIVE'
                    """,
                    (new_used, new_cmd_runs, 1 if exhausted else 0, lid),
                )
                append_audit(
                    cur,
                    "LEASE_PRE_DEDUCTED",
                    "ALLOW",
                    {
                        "kind": kind,
                        "target": target_summary,
                        "used_count": new_used,
                        "max_uses": row["max_uses"],
                        "cmd_runs_count": new_cmd_runs,
                        "max_cmd_runs": row["max_cmd_runs"],
                        "is_dry_run": cmd_is_dry,
                    },
                    rule_id="STAGE_LEASE_ALLOW",
                    lease_id=lid,
                    op_id=op_id,
                    host=host,
                    session_id=session_id,
                    ts_ms=ts,
                )
                return (
                    "allow",
                    f"[临时通行证放行] {lid} ({new_used}/{row['max_uses']})",
                    {
                        "lease_id": lid,
                        "claude_auto_allow": bool(row["claude_auto_allow"]),
                        "used_count": new_used,
                        "max_uses": row["max_uses"],
                    },
                )

            return "fallback", "no_matching_active_lease", {}
    finally:
        conn.close()


def settle_lease_op(
    *,
    host: str,
    session_id: str,
    raw_call_id: str,
    succeeded: bool,
    root: Path | None = None,
) -> bool:
    """One-way idempotent settlement (`WHERE op_id=? AND state='IN_FLIGHT'`)."""
    if not host or not session_id or not raw_call_id:
        return False
    op_id = make_op_id(host, session_id, raw_call_id)
    new_state = "SUCCEEDED" if succeeded else "FAILED"

    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            ts = now_ms()
            row = cur.execute(
                "SELECT lease_id, kind, is_dry_run, cmd_key, state, stale_after_ms FROM lease_ops WHERE op_id = ?",
                (op_id,),
            ).fetchone()
            if row is None or row["state"] != "IN_FLIGHT":
                return False
            if int(row["stale_after_ms"]) <= ts:
                lrow = cur.execute("SELECT * FROM leases WHERE lease_id = ?", (row["lease_id"],)).fetchone()
                if lrow is not None:
                    _sweep_lease_stale(cur, lrow, ts)
                else:
                    cur.execute(
                        "UPDATE lease_ops SET state = 'UNKNOWN_STALE', settled_at_ms = ? WHERE op_id = ? AND state = 'IN_FLIGHT'",
                        (ts, op_id),
                    )
                return False

            res = cur.execute(
                "UPDATE lease_ops SET state = ?, settled_at_ms = ? WHERE op_id = ? AND state = 'IN_FLIGHT' AND stale_after_ms > ?",
                (new_state, ts, op_id, ts),
            )
            if res.rowcount != 1:
                return False

            lid = row["lease_id"]
            if row["kind"] == "CMD_LAUNCH":
                lrow = cur.execute("SELECT * FROM leases WHERE lease_id = ?", (lid,)).fetchone()
                if lrow is not None:
                    if succeeded:
                        passed = json.loads(lrow["dry_run_passed_json"] or "[]")
                        if row["is_dry_run"] == 1 and row["cmd_key"] and row["cmd_key"] not in passed:
                            passed.append(row["cmd_key"])
                        cur.execute(
                            """
                            UPDATE leases
                            SET consecutive_cmd_fail_count = 0,
                                consecutive_stale_unconfirmed_count = 0,
                                dry_run_passed_json = ?
                            WHERE lease_id = ?
                            """,
                            (json.dumps(passed), lid),
                        )
                    else:
                        new_fails = lrow["consecutive_cmd_fail_count"] + 1
                        should_trip = new_fails >= lrow["max_consecutive_cmd_fails"]
                        cur.execute(
                            """
                            UPDATE leases
                            SET consecutive_cmd_fail_count = ?,
                                status = CASE WHEN ? = 1 AND status = 'ACTIVE' THEN 'TRIPPED' ELSE status END
                            WHERE lease_id = ?
                            """,
                            (new_fails, 1 if should_trip else 0, lid),
                        )
                        if should_trip and lrow["status"] == "ACTIVE":
                            append_audit(
                                cur,
                                "LEASE_TRIPPED_FAIL",
                                "DENY",
                                {"consecutive_cmd_fail_count": new_fails},
                                rule_id="LEASE_TRIPPED_FAIL",
                                lease_id=lid,
                                op_id=op_id,
                                host=host,
                                session_id=session_id,
                                ts_ms=ts,
                            )

            append_audit(
                cur,
                "LEASE_OP_SETTLED",
                new_state,
                {"kind": row["kind"], "is_dry_run": bool(row["is_dry_run"])},
                rule_id="LEASE_OP_SETTLED",
                lease_id=lid,
                op_id=op_id,
                host=host,
                session_id=session_id,
                ts_ms=ts,
            )
            return True
    finally:
        conn.close()


def revoke_leases(*, lease_id: str | None = None, revoke_all: bool = False, root: Path | None = None) -> dict[str, Any]:
    """Immediately transition target lease(s) to irreversible `REVOKED` and report IN_FLIGHT ops."""
    ts = now_ms()
    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            if revoke_all:
                targets = cur.execute(
                    "SELECT lease_id FROM leases WHERE status IN ('ACTIVE', 'TRIPPED')"
                ).fetchall()
                ids = [r["lease_id"] for r in targets]
                cur.execute(
                    "UPDATE leases SET status = 'REVOKED', revoked_at_ms = ? WHERE status IN ('ACTIVE', 'TRIPPED')",
                    (ts,),
                )
            elif lease_id:
                res = cur.execute(
                    "UPDATE leases SET status = 'REVOKED', revoked_at_ms = ? WHERE lease_id = ? AND status != 'REVOKED'",
                    (ts, lease_id),
                )
                ids = [lease_id] if res.rowcount > 0 else []
            else:
                ids = []

            for lid in ids:
                append_audit(cur, "LEASE_REVOKED", "DENY", {"revoked_at_ms": ts}, rule_id="LEASE_REVOKED", lease_id=lid, ts_ms=ts)

            inflight = cur.execute(
                """
                SELECT op_id, lease_id, host, kind, target_summary, created_at_ms
                FROM lease_ops
                WHERE state = 'IN_FLIGHT'
                ORDER BY created_at_ms DESC
                """
            ).fetchall()
            return {
                "revoked_ids": ids,
                "in_flight": [dict(r) for r in inflight],
            }
    finally:
        conn.close()


def reset_trip(lease_id: str, *, root: Path | None = None) -> bool:
    """Reset a non-expired, non-exhausted TRIPPED lease back to ACTIVE (NEVER revives REVOKED)."""
    ts = now_ms()
    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            res = cur.execute(
                """
                UPDATE leases
                SET status = 'ACTIVE',
                    consecutive_cmd_fail_count = 0,
                    consecutive_stale_unconfirmed_count = 0
                WHERE lease_id = ?
                  AND status = 'TRIPPED'
                  AND expires_at_ms > ?
                  AND used_count < max_uses
                """,
                (lease_id, ts),
            )
            if res.rowcount == 1:
                append_audit(cur, "LEASE_TRIP_RESET", "ALLOW", {"reset_at_ms": ts}, rule_id="LEASE_TRIP_RESET", lease_id=lease_id, ts_ms=ts)
                return True
            return False
    finally:
        conn.close()


def list_status(*, root: Path | None = None) -> dict[str, Any]:
    ts = now_ms()
    conn = connect(root)
    try:
        leases = [
            dict(r)
            for r in conn.execute("SELECT * FROM leases ORDER BY issued_at_ms DESC LIMIT 20").fetchall()
        ]
        inflight = [
            dict(r)
            for r in conn.execute(
                "SELECT op_id, lease_id, host, kind, target_summary, created_at_ms FROM lease_ops WHERE state = 'IN_FLIGHT' ORDER BY created_at_ms DESC"
            ).fetchall()
        ]
        return {"now_ms": ts, "leases": leases, "in_flight": inflight}
    finally:
        conn.close()
