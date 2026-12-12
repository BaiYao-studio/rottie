#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SQLite-backed per-session PostToolUse & Turn Ledger (v3.3).

Hardening in v3.3:
  - Unified pause checker `is_session_or_workspace_paused` covering BOTH main agent
    (`turn_ledgers.session_paused`) and subagents (`workspace_pauses` + parent session),
    failing closed on DB/journal_mode errors.
  - Immutable derived-turn subagent rollup (`bind_subagent_turn` + `subagent_bindings`):
    - Rolls up ONLY `search_web`/research queries and non-`scratch/` code edits when
      parent's `(parent_sid, parent_turn_seq)` matches the immutable spawn-time binding.
    - Deduplication key includes `(host, parent_sid, parent_turn_seq, actor_id, call_id)`.
    - STRICTLY FORBIDS subagents from writing back `last_verify_ok_ms`.
    - Subagent `Stop` NEVER closes parent's `turn_open`.
    - Unattributable or stale-turn subagent calls NEVER add research/verify evidence;
      non-`scratch/` code edits conservatively invalidate parent's `last_verify_ok_ms`.
  - Records `delegate_mode` column on `turn_ledgers` (zero history pruning in `reset_turn`).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import sqlite3
import urllib.parse
from pathlib import Path
from typing import Any

from .complexity_gate import is_subagent_call
from .db import connect, db_path, immediate_tx, now_ms
from .lease import settle_lease_op
from .protocol import (
    detect_protocol,
    extract_call_id,
    extract_commands_with_cwd,
    extract_post_tool_outcome,
    extract_research_queries,
    extract_session_id,
    extract_tool_call,
    extract_write_paths,
)

PURE_DOC_EXTS = {".md", ".mdx", ".txt", ".rst"}
TTL_MS = 6 * 3600 * 1000
MAX_EDITED_FILES = 300
MAX_SEEN_CALL_IDS = 300
WORKSPACE_PAUSE_TTL_MS = 10 * 60 * 1000

VERIFY_EXEC_HEADS = {
    "pytest", "mypy", "ruff", "flake8", "pylint", "eslint", "tsc", "vitest", "jest", "mocha",
}
NON_VERIFY_HEADS = {
    "echo", "printf", "write-output", "write-host", "cat", "type", "rg", "grep", "ls", "dir", "git",
}
VERIFY_DISALLOWED_SYNTAX_RE = re.compile(
    r"(?:[|;&\r\n`]|"
    r"\$\(|"
    r"\bcmd(?:\.exe)?\s+/c\b|"
    r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*(?:\s-(?:c|command|encodedcommand|enc)\b)|\btry\s*\{|\bcatch\s*\{|"
    r"ErrorActionPreference|SilentlyContinue|"
    r"(?:2?>|>>)\s*(?:/dev/null|nul\b)|"
    r"\b(?:bash|sh)\s+-c\b)",
    re.I,
)
HOLLOW_VERIFY_FLAGS = {
    "--co", "--collect-only", "--setup-only", "--fixtures", "--markers",
    "--help", "-h", "--version", "-v", "--list-tests", "--list",
}
HOLLOW_VERIFY_OUT_RE = re.compile(
    r"(?:\bno tests ran\b|\b0 passed\b|\bcollected 0 items\b|\bRan 0 tests\b|\b0 tests? ran\b)",
    re.I,
)
OFFLINE_ERR_RE = re.compile(
    r"(?:network\s+(?:unreachable|disabled)|no\s+internet|offline|dns\s+resolution|could\s+not\s+resolve\s+host|sandbox.*network)",
    re.I,
)


def _normalize_cwd_key(raw_cwd: str) -> str:
    s = (raw_cwd or "").strip()
    if not s:
        return ""
    try:
        p = Path(s).expanduser().resolve()
        home = Path.home().resolve()
        if p == home or len(p.parts) <= 1:
            return ""
        return str(p).replace("\\", "/").rstrip("/").lower()
    except Exception:
        return ""


def _extract_cwd_from_data(data: dict[str, Any], explicit_cwd: str = "") -> str:
    if explicit_cwd and explicit_cwd.strip():
        return _normalize_cwd_key(explicit_cwd)
    for k in ("cwd", "workingDirectory", "workspaceRoot"):
        v = data.get(k)
        if isinstance(v, str) and v.strip():
            key = _normalize_cwd_key(v)
            if key:
                return key
    ws = data.get("workspacePaths")
    if isinstance(ws, list):
        for item in ws:
            if isinstance(item, str) and item.strip():
                key = _normalize_cwd_key(item)
                if key:
                    return key
    return ""


def _is_scratch_path(raw_path: str) -> bool:
    parts = [p.lower() for p in Path(str(raw_path)).parts]
    return "scratch" in parts


def _bound_output_text(text: str) -> str:
    if len(text) <= 8192:
        return text
    return text[:2048] + "\n" + text[-6144:]


def _extract_tool_output_text(data: dict[str, Any]) -> str:
    parts: list[str] = []
    for k in ("tool_response", "result", "output", "stdout", "stderr"):
        v = data.get(k)
        if isinstance(v, str) and v:
            parts.append(_bound_output_text(v))
        elif isinstance(v, dict):
            for sk in ("stdout", "stderr", "output", "content"):
                sv = v.get(sk)
                if isinstance(sv, str) and sv:
                    parts.append(_bound_output_text(sv))
                elif sk == "content" and isinstance(sv, list):
                    for item in sv:
                        if isinstance(item, dict) and isinstance(item.get("text"), str) and item["text"]:
                            parts.append(_bound_output_text(item["text"]))
                        elif isinstance(item, str) and item:
                            parts.append(_bound_output_text(item))
    return "\n".join(parts)


def _segment_is_verify(seg: str) -> bool:
    s = seg.strip()
    if not s:
        return False
    if VERIFY_DISALLOWED_SYNTAX_RE.search(s):
        return False
    try:
        toks = shlex.split(s, posix=(os.name != "nt"))
    except ValueError:
        toks = s.split()
    if not toks:
        return False
    head = Path(toks[0].strip("\"'")).name.lower()
    if head.endswith(".exe"):
        head = head[:-4]
    if head in NON_VERIFY_HEADS:
        return False
    rest = [t.lower() for t in toks[1:]]
    if any(t in HOLLOW_VERIFY_FLAGS for t in rest):
        return False
    if head in VERIFY_EXEC_HEADS:
        return True
    if head in ("python", "python3", "py"):
        if "-m" in rest:
            idx = rest.index("-m")
            if idx + 1 < len(rest) and rest[idx + 1] in ("unittest", "pytest", "py_compile", "compileall", "mypy", "ruff"):
                return True
        if any(any(k in t for k in ("test_", "doctor", "check-system-drift", "secrets_scanner", "blind-review", "probe_hosts")) for t in rest):
            return True
        return False
    if head in ("npm", "pnpm", "yarn", "cargo", "go"):
        return any(t in ("test", "check", "clippy", "build", "lint", "vet") for t in rest[:3])
    if head in ("bash", "sh") and "-n" in rest:
        return True
    if head in ("powershell", "pwsh") and "-file" in rest and any("check-system-drift" in t or "sync-ai-kit" in t for t in rest):
        return True
    return False


def _is_verify_command(cmds: list[tuple[str, str]]) -> bool:
    """Strictly require pure single-command verify invocation (no pipes, chains, or exit-code masking)."""
    for cmd, _ in cmds:
        s = (cmd or "").strip()
        if not s or VERIFY_DISALLOWED_SYNTAX_RE.search(s):
            continue
        if _segment_is_verify(s):
            return True
    return False


def is_workspace_paused(
    cwd: str,
    *,
    host: str = "",
    source_session: str = "",
    root: Path | None = None,
) -> tuple[bool, str]:
    """Check if workspace has an active TTL pause lock scoped to (cwd, host, parent session)."""
    cwd_key = _normalize_cwd_key(cwd)
    if not cwd_key:
        return False, ""
    ts = now_ms()
    conn = None
    try:
        conn = connect(root)
        if host and source_session:
            row = conn.execute(
                """
                SELECT source_session FROM workspace_pauses
                WHERE cwd_key = ? AND source_host = ? AND source_session = ? AND paused_until_ms > ?
                LIMIT 1
                """,
                (cwd_key, host, source_session, ts),
            ).fetchone()
        elif host:
            row = conn.execute(
                """
                SELECT source_session FROM workspace_pauses
                WHERE cwd_key = ? AND source_host = ? AND paused_until_ms > ?
                ORDER BY updated_at_ms DESC LIMIT 1
                """,
                (cwd_key, host, ts),
            ).fetchone()
        else:
            row = conn.execute(
                """
                SELECT source_session FROM workspace_pauses
                WHERE cwd_key = ? AND paused_until_ms > ?
                ORDER BY updated_at_ms DESC LIMIT 1
                """,
                (cwd_key, ts),
            ).fetchone()
        if row is not None:
            return True, str(row["source_session"] or "")
        return False, ""
    finally:
        if conn is not None:
            conn.close()


def is_session_or_workspace_paused(
    *,
    host: str,
    session_id: str,
    root_session_id: str = "",
    cwd: str = "",
    is_subagent: bool = False,
    root: Path | None = None,
) -> tuple[bool, str]:
    """Unified pause-brake check covering BOTH main agent and subagents.

    Raises on DB corruption / journal_mode enforcement failure so callers Fail-Closed to DENY.
    """
    p = db_path(root)
    if not p.is_file():
        return False, ""
    ts = now_ms()
    cwd_key = _normalize_cwd_key(cwd)
    conn = connect(root)
    try:
        # 1. Own session pause flag in turn_ledgers
        if host and session_id:
            row = conn.execute(
                "SELECT session_paused FROM turn_ledgers WHERE host = ? AND session_id = ?",
                (host, session_id),
            ).fetchone()
            if row is not None and int(row["session_paused"]) == 1:
                return True, session_id

        # 2. Parent session pause flag (for subagents)
        eff_parent = root_session_id.strip() if root_session_id else ""
        if is_subagent and not eff_parent and host and session_id:
            brow = conn.execute(
                "SELECT parent_session_id FROM subagent_bindings WHERE host = ? AND actor_id = ?",
                (host, session_id),
            ).fetchone()
            if brow is not None:
                eff_parent = str(brow["parent_session_id"] or "")

        if is_subagent and host and eff_parent:
            prow = conn.execute(
                "SELECT session_paused FROM turn_ledgers WHERE host = ? AND session_id = ?",
                (host, eff_parent),
            ).fetchone()
            if prow is not None and int(prow["session_paused"]) == 1:
                return True, eff_parent

        # 3. Workspace TTL pause lock
        if cwd_key:
            if is_subagent:
                src_filter = eff_parent or (session_id if session_id else "")
                if host and src_filter:
                    wrow = conn.execute(
                        """
                        SELECT source_session FROM workspace_pauses
                        WHERE cwd_key = ? AND source_host = ? AND source_session = ? AND paused_until_ms > ?
                        LIMIT 1
                        """,
                        (cwd_key, host, src_filter, ts),
                    ).fetchone()
                elif host:
                    wrow = conn.execute(
                        """
                        SELECT source_session FROM workspace_pauses
                        WHERE cwd_key = ? AND source_host = ? AND paused_until_ms > ?
                        ORDER BY updated_at_ms DESC LIMIT 1
                        """,
                        (cwd_key, host, ts),
                    ).fetchone()
                else:
                    wrow = None
                if wrow is not None:
                    return True, str(wrow["source_session"] or "")
            elif host and session_id:
                # Top-level window only honors its OWN workspace pause lock (never blocks independent windows)
                wrow = conn.execute(
                    """
                    SELECT source_session FROM workspace_pauses
                    WHERE cwd_key = ? AND source_host = ? AND source_session = ? AND paused_until_ms > ?
                    LIMIT 1
                    """,
                    (cwd_key, host, session_id, ts),
                ).fetchone()
                if wrow is not None:
                    return True, str(wrow["source_session"] or "")
        return False, ""
    finally:
        conn.close()


QUERY_JACCARD_DUP_THRESHOLD = 0.70
QUERY_KNOWN_PREFIXES = ("q:", "u:", "b:", "gh:")
QUERY_STOPWORDS = {
    "the", "and", "for", "with", "from", "into", "about", "that", "this", "are", "was", "were",
    "how", "what", "why", "when", "where", "which", "who", "in", "on", "of", "to", "a", "an", "is",
    "info", "information", "detail", "details", "overview", "general", "latest", "2024", "2025", "2026",
    "http", "https", "www", "com", "org", "io", "net", "cn", "site", "inurl", "intitle", "filetype",
    "的", "了", "吗", "呢", "啊", "吧", "和", "与", "在", "是", "有", "个", "一", "下", "相关", "一下", "什么", "怎么",
}
EMPTY_SEARCH_OUT_RE = re.compile(
    r"(?:\bno\s+results?\s+found\b|(?<!\d)0\s+results?\b|\breturned\s+no\s+results?\b|未找到(?:相关)?结果|搜索结果为空)",
    re.I,
)


def _split_known_query_prefix(raw_q: str) -> tuple[str, str]:
    s = (raw_q or "").strip()
    low = s.lower()
    for pfx in QUERY_KNOWN_PREFIXES:
        if low.startswith(pfx):
            return pfx[:-1], s[len(pfx) :].strip()
    return "q", s


def _extract_query_tokens(raw_q: str) -> list[str]:
    """Hybrid CJK (unigrams + space-collapsed bigrams) + normalized ASCII token extractor (<0.1ms)."""
    kind, body = _split_known_query_prefix(raw_q)
    text = body.lower()
    if not text:
        return []
    if kind == "u":
        try:
            sp = urllib.parse.urlsplit(text)
            host_part = sp.hostname or sp.netloc
            norm_url = f"{sp.scheme}://{host_part}{sp.path}" if sp.scheme and host_part else text
        except Exception:
            norm_url = text
        h = hashlib.sha256(norm_url.encode("utf-8")).hexdigest()[:16]
        return [f"u:{h}"]

    text = re.sub(r"(?:^|\s)(?:site|inurl|intitle|filetype):[^\s]+", " ", text)
    text = re.sub(r"https?://|www\.", " ", text)
    text_norm = re.sub(r"[-_/\\]+", " ", text)
    tokens: set[str] = set()

    for tok in re.findall(r"[a-z0-9]+(?:\.[a-z0-9]+)*", text_norm):
        cleaned = tok.strip(".")
        if cleaned and cleaned not in QUERY_STOPWORDS:
            tokens.add(f"a:{cleaned}")

    cjk_collapsed = re.sub(r"(?<=[\u4e00-\u9fff])\s+(?=[\u4e00-\u9fff])", "", text_norm)
    for run in re.findall(r"[\u4e00-\u9fff]+", cjk_collapsed):
        chars = [ch for ch in run if ch not in QUERY_STOPWORDS]
        for ch in chars:
            tokens.add(f"c:{ch}")
        for i in range(len(chars) - 1):
            tokens.add(f"b:{chars[i]}{chars[i + 1]}")

    return sorted(tokens)[:128]


def _jaccard_similarity(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    union = len(a | b)
    return (inter / union) if union else 0.0


def _is_near_duplicate_query(new_toks: list[str], existing_entries: list[Any]) -> bool:
    if not new_toks:
        return True
    new_set = set(new_toks)
    new_legacy_hash = hashlib.sha256(" ".join(new_toks).encode("utf-8")).hexdigest()[:16]
    for item in existing_entries:
        if isinstance(item, list):
            old_set = {str(x) for x in item}
            if new_set == old_set:
                return True
            if len(new_set) <= 3 and len(old_set) <= 3 and (new_set <= old_set or old_set <= new_set):
                return True
            if _jaccard_similarity(new_set, old_set) >= QUERY_JACCARD_DUP_THRESHOLD:
                return True
        elif isinstance(item, str) and item == new_legacy_hash:
            return True
    return False


def _normalize_query_hash(raw_q: str) -> str:
    toks = _extract_query_tokens(raw_q)
    canon = " ".join(toks) if toks else raw_q.strip().lower()
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]


def _resolve_host_session(data: dict[str, Any], explicit_host: str = "") -> tuple[str, str]:
    host = detect_protocol(data, explicit_host)
    sid = extract_session_id(data) or "default"
    return host, sid


def _extract_subagent_identity(data: dict[str, Any], host: str) -> tuple[bool, str, str, int | None]:
    """Return `(is_sub, actor_id, parent_sid, explicit_parent_turn_seq)`."""
    if not is_subagent_call(data):
        return False, "", "", None
    raw_agent_id = data.get("agent_id")
    agent_id = str(raw_agent_id).strip() if (raw_agent_id is not None and not isinstance(raw_agent_id, bool)) else ""
    cid = extract_session_id(data)
    root_sid = str(data.get("rootConversationId") or data.get("parent_session_id") or "").strip()

    if agent_id:
        actor_id = agent_id
        parent_sid = root_sid or (cid if cid and cid != agent_id else "")
    else:
        actor_id = cid
        parent_sid = root_sid if (root_sid and root_sid != cid) else ""

    raw_seq = data.get("parent_turn_seq")
    explicit_seq = raw_seq if type(raw_seq) is int and raw_seq > 0 else None
    return True, actor_id, parent_sid, explicit_seq


def bind_subagent_turn(
    data: dict[str, Any],
    *,
    explicit_host: str = "",
    parent_turn_seq: int | None = None,
    root: Path | None = None,
) -> tuple[str, int] | None:
    """Immutably bind a subagent actor `(host, actor_id)` to `(parent_sid, parent_turn_seq)` ONCE.

    Returns the immutable `(parent_sid, bound_turn_seq)` or `None` if attribution cannot be confirmed.
    """
    host = detect_protocol(data, explicit_host)
    is_sub, actor_id, parent_sid, explicit_seq = _extract_subagent_identity(data, host)
    if not is_sub or not actor_id:
        return None
    req_seq = parent_turn_seq if (type(parent_turn_seq) is int and parent_turn_seq > 0) else explicit_seq

    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            existing = cur.execute(
                "SELECT parent_session_id, parent_turn_seq FROM subagent_bindings WHERE host = ? AND actor_id = ?",
                (host, actor_id),
            ).fetchone()
            if existing is not None:
                return str(existing["parent_session_id"]), int(existing["parent_turn_seq"])

            if not parent_sid:
                return None

            prow = cur.execute(
                "SELECT turn_seq, turn_open FROM turn_ledgers WHERE host = ? AND session_id = ?",
                (host, parent_sid),
            ).fetchone()
            if req_seq is not None:
                eff_seq = req_seq
            elif prow is not None and int(prow["turn_open"] or 0) == 1 and int(prow["turn_seq"] or 0) > 0:
                eff_seq = int(prow["turn_seq"])
            else:
                return None

            cur.execute(
                """
                INSERT OR IGNORE INTO subagent_bindings (host, actor_id, parent_session_id, parent_turn_seq, bound_at_ms)
                VALUES (?, ?, ?, ?, ?)
                """,
                (host, actor_id, parent_sid, eff_seq, now_ms()),
            )
            bound = cur.execute(
                "SELECT parent_session_id, parent_turn_seq FROM subagent_bindings WHERE host = ? AND actor_id = ?",
                (host, actor_id),
            ).fetchone()
            if bound is None:
                return None
            return str(bound["parent_session_id"]), int(bound["parent_turn_seq"])
    finally:
        conn.close()


def reset_turn(
    data: dict[str, Any],
    *,
    explicit_host: str = "",
    prompt_sha256: str = "",
    research_required: bool = False,
    research_level: int = 0,
    session_paused: bool = False,
    preserve_pause_on_ack: bool = False,
    delegate_mode: bool = False,
    root: Path | None = None,
) -> None:
    """Atomically initialize/reset a new user turn in SQLite `turn_ledgers` (never prunes history)."""
    host, sid = _resolve_host_session(data, explicit_host)
    eff_level = int(research_level) if int(research_level) in (0, 1, 2) else (1 if research_required else 0)
    if eff_level == 0 and research_required:
        eff_level = 1
    ts = now_ms()
    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            row = cur.execute(
                "SELECT turn_seq, session_paused FROM turn_ledgers WHERE host = ? AND session_id = ?",
                (host, sid),
            ).fetchone()
            new_seq = (int(row["turn_seq"]) + 1) if row is not None else 1
            prev_paused = bool(row["session_paused"]) if row is not None else False
            effective_paused = True if session_paused else (prev_paused if preserve_pause_on_ack else False)
            cur.execute(
                """
                INSERT INTO turn_ledgers (
                    host, session_id, turn_seq, active_prompt_sha256, turn_open,
                    session_paused, delegate_mode, last_code_edit_ms, last_verify_ok_ms,
                    edited_files_json, seen_call_ids_json, code_gate_retries,
                    research_required, research_level, dup_search_count,
                    search_hashes_json, search_offline_error,
                    research_gate_retried, updated_at_ms
                ) VALUES (?, ?, ?, ?, 1, ?, ?, 0, 0, '[]', '[]', 0, ?, ?, 0, '[]', 0, 0, ?)
                ON CONFLICT(host, session_id) DO UPDATE SET
                    turn_seq = excluded.turn_seq,
                    active_prompt_sha256 = excluded.active_prompt_sha256,
                    turn_open = 1,
                    session_paused = excluded.session_paused,
                    delegate_mode = excluded.delegate_mode,
                    last_code_edit_ms = 0,
                    last_verify_ok_ms = 0,
                    edited_files_json = '[]',
                    seen_call_ids_json = '[]',
                    code_gate_retries = 0,
                    research_required = excluded.research_required,
                    research_level = excluded.research_level,
                    dup_search_count = 0,
                    search_hashes_json = '[]',
                    search_offline_error = 0,
                    research_gate_retried = 0,
                    updated_at_ms = excluded.updated_at_ms
                """,
                (
                    host,
                    sid,
                    new_seq,
                    prompt_sha256,
                    1 if effective_paused else 0,
                    1 if delegate_mode else 0,
                    1 if eff_level > 0 else 0,
                    eff_level,
                    ts,
                ),
            )
            cwd_key = _extract_cwd_from_data(data)
            if cwd_key:
                if effective_paused:
                    cur.execute(
                        """
                        INSERT INTO workspace_pauses (cwd_key, source_host, source_session, paused_until_ms, updated_at_ms)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(cwd_key, source_host, source_session) DO UPDATE SET
                            paused_until_ms = excluded.paused_until_ms,
                            updated_at_ms = excluded.updated_at_ms
                        """,
                        (cwd_key, host, sid, ts + WORKSPACE_PAUSE_TTL_MS, ts),
                    )
                else:
                    cur.execute(
                        "DELETE FROM workspace_pauses WHERE cwd_key = ? AND source_host = ? AND source_session = ?",
                        (cwd_key, host, sid),
                    )
    finally:
        conn.close()


def _record_subagent_rollup(
    *,
    host: str,
    actor_id: str,
    parent_sid_hint: str,
    explicit_parent_seq: int | None,
    call_id: str,
    written: list[str],
    research_qs: list[str],
    definite_ok: bool,
    definite_fail: bool,
    is_offline_err: bool,
    data: dict[str, Any],
    root: Path | None,
) -> None:
    """Immutable derived-turn rollup for subagent PostToolUse events.

    - Rolls up ONLY `search_web` / research queries (when bound turn matches parent's live turn)
      and non-`scratch/` code edits.
    - Dedup key: `(host, parent_sid, parent_turn_seq, actor_id, call_id)`.
    - STRICTLY NEVER writes back `last_verify_ok_ms`.
    - Unattributable subagents never add research/verify evidence; non-`scratch/` code edits
      conservatively invalidate parent's `last_verify_ok_ms`.
    """
    non_scratch_code_writes = [
        wp for wp in written
        if (not definite_fail)
        and Path(wp).suffix.lower() not in PURE_DOC_EXTS
        and not _is_scratch_path(wp)
    ]
    if not non_scratch_code_writes and not research_qs:
        # Subagent verify commands NEVER write back `last_verify_ok_ms` -> nothing to roll up!
        return

    ts = now_ms()
    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            bound_row = cur.execute(
                "SELECT parent_session_id, parent_turn_seq FROM subagent_bindings WHERE host = ? AND actor_id = ?",
                (host, actor_id),
            ).fetchone() if actor_id else None

            if bound_row is not None:
                target_parent = str(bound_row["parent_session_id"])
                bound_seq = int(bound_row["parent_turn_seq"])
            else:
                target_parent = parent_sid_hint
                bound_seq = 0
                if target_parent and actor_id:
                    prow_init = cur.execute(
                        "SELECT turn_seq, turn_open FROM turn_ledgers WHERE host = ? AND session_id = ?",
                        (host, target_parent),
                    ).fetchone()
                    if explicit_parent_seq is not None:
                        bound_seq = explicit_parent_seq
                    elif prow_init is not None and int(prow_init["turn_open"] or 0) == 1 and int(prow_init["turn_seq"] or 0) > 0:
                        bound_seq = int(prow_init["turn_seq"])
                    if bound_seq > 0:
                        cur.execute(
                            """
                            INSERT OR IGNORE INTO subagent_bindings (host, actor_id, parent_session_id, parent_turn_seq, bound_at_ms)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (host, actor_id, target_parent, bound_seq, ts),
                        )

            if not target_parent:
                # Attribution unconfirmed -> never credit research or verify!
                return

            prow = cur.execute(
                "SELECT * FROM turn_ledgers WHERE host = ? AND session_id = ?",
                (host, target_parent),
            ).fetchone()
            if prow is None:
                return

            parent_open = int(prow["turn_open"] or 0) == 1
            parent_seq = int(prow["turn_seq"] or 0)
            confirmed_same_turn = bool(parent_open and bound_seq > 0 and parent_seq == bound_seq)

            seen_ids: list[str] = json.loads(prow["seen_call_ids_json"] or "[]")
            dedup_key = f"sub:{host}:{target_parent}:{bound_seq}:{actor_id}:{call_id}" if call_id else ""
            if dedup_key and dedup_key in seen_ids:
                return

            edited_files: list[str] = json.loads(prow["edited_files_json"] or "[]")
            last_code_edit = int(prow["last_code_edit_ms"])
            last_verify_ok = int(prow["last_verify_ok_ms"])
            search_entries: list[Any] = json.loads(prow["search_hashes_json"] or "[]")
            dup_count = int(prow["dup_search_count"] or 0)
            offline_flag = int(prow["search_offline_error"])
            changed = False

            # 1. Non-scratch code edits: roll up on confirmed same turn, OR conservatively invalidate verify if parent open!
            if non_scratch_code_writes and parent_open:
                for wp in non_scratch_code_writes:
                    if wp not in edited_files:
                        edited_files.append(wp)
                last_code_edit = max(ts, last_code_edit + 1)
                last_verify_ok = 0
                changed = True

            # 2. Research rollup: STRICTLY ONLY when immutable spawn-time turn matches parent's live turn!
            if research_qs and confirmed_same_turn:
                has_explicit_resp = any(k in data for k in ("tool_response", "result", "output", "stdout"))
                out_blob = _extract_tool_output_text(data)
                is_empty_search = bool(
                    (out_blob and EMPTY_SEARCH_OUT_RE.search(out_blob))
                    or (has_explicit_resp and not out_blob.strip() and not definite_ok)
                )
                if is_offline_err:
                    offline_flag = 1
                    changed = True
                elif not definite_fail and not is_empty_search:
                    for rq in research_qs:
                        toks = _extract_query_tokens(rq)
                        if not toks:
                            continue
                        if _is_near_duplicate_query(toks, search_entries):
                            dup_count += 1
                        else:
                            search_entries.append(toks)
                        changed = True

            if not changed:
                return

            if dedup_key:
                seen_ids.append(dedup_key)
                seen_ids = seen_ids[-MAX_SEEN_CALL_IDS:]

            # NEVER increase last_verify_ok_ms from a subagent! (Only keep unchanged or zeroed to 0.)
            cur.execute(
                """
                UPDATE turn_ledgers
                SET edited_files_json = ?,
                    seen_call_ids_json = ?,
                    last_code_edit_ms = ?,
                    last_verify_ok_ms = ?,
                    search_hashes_json = ?,
                    dup_search_count = ?,
                    search_offline_error = ?,
                    updated_at_ms = ?
                WHERE host = ? AND session_id = ?
                """,
                (
                    json.dumps(edited_files[-MAX_EDITED_FILES:], ensure_ascii=False),
                    json.dumps(seen_ids),
                    last_code_edit,
                    last_verify_ok,
                    json.dumps(search_entries[-64:], ensure_ascii=False),
                    dup_count,
                    offline_flag,
                    ts,
                    host,
                    target_parent,
                ),
            )
    finally:
        conn.close()


def record_post_tool(
    data: dict[str, Any],
    *,
    explicit_host: str = "",
    root: Path | None = None,
) -> None:
    host, sid = _resolve_host_session(data, explicit_host)
    call_id = extract_call_id(data)
    definite_ok, definite_fail = extract_post_tool_outcome(host, data)

    # 1. Settle any IN_FLIGHT Lease op first (only when definite success or failure!)
    if call_id and (definite_ok or definite_fail):
        try:
            settle_lease_op(
                host=host,
                session_id=sid,
                raw_call_id=call_id,
                succeeded=definite_ok and not definite_fail,
                root=root,
            )
        except Exception:
            pass

    tool, inp, hook_cwd = extract_tool_call(data)
    if not tool:
        return
    written = extract_write_paths(tool, inp, hook_cwd)
    cmds = extract_commands_with_cwd(tool, inp, hook_cwd)
    research_qs = extract_research_queries(tool, inp)
    if not written and not cmds and not research_qs:
        return

    err_blob = str(data.get("error") or data.get("tool_error") or "")
    is_offline_err = bool(definite_fail and OFFLINE_ERR_RE.search(err_blob))

    # 2. Subagent calls route STRICTLY through immutable derived-turn rollup (NEVER touch verify or own parent reset)
    is_sub, actor_id, parent_sid, explicit_parent_seq = _extract_subagent_identity(data, host)
    if is_sub:
        _record_subagent_rollup(
            host=host,
            actor_id=actor_id,
            parent_sid_hint=parent_sid,
            explicit_parent_seq=explicit_parent_seq,
            call_id=call_id,
            written=written,
            research_qs=research_qs,
            definite_ok=definite_ok,
            definite_fail=definite_fail,
            is_offline_err=is_offline_err,
            data=data,
            root=root,
        )
        return

    ts = now_ms()
    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            row = cur.execute(
                "SELECT * FROM turn_ledgers WHERE host = ? AND session_id = ?",
                (host, sid),
            ).fetchone()
            if row is None:
                cur.execute(
                    """
                    INSERT INTO turn_ledgers (
                        host, session_id, turn_seq, turn_open, updated_at_ms
                    ) VALUES (?, ?, 1, 1, ?)
                    """,
                    (host, sid, ts),
                )
                row = cur.execute(
                    "SELECT * FROM turn_ledgers WHERE host = ? AND session_id = ?",
                    (host, sid),
                ).fetchone()

            seen_ids: list[str] = json.loads(row["seen_call_ids_json"] or "[]")
            if call_id and call_id in seen_ids:
                return
            if call_id:
                seen_ids.append(call_id)
                seen_ids = seen_ids[-MAX_SEEN_CALL_IDS:]

            edited_files: list[str] = json.loads(row["edited_files_json"] or "[]")
            last_code_edit = int(row["last_code_edit_ms"])
            last_verify_ok = int(row["last_verify_ok_ms"])
            search_entries: list[Any] = json.loads(row["search_hashes_json"] or "[]")
            dup_count = int(row["dup_search_count"] or 0)
            offline_flag = int(row["search_offline_error"])

            if written and not definite_fail:
                for wp in written:
                    if wp not in edited_files:
                        edited_files.append(wp)
                    if Path(wp).suffix.lower() not in PURE_DOC_EXTS:
                        last_code_edit = max(ts, last_code_edit + 1)
                        last_verify_ok = 0

            if cmds and _is_verify_command(cmds):
                if definite_fail:
                    last_verify_ok = 0
                elif definite_ok:
                    out_blob = _extract_tool_output_text(data)
                    if not HOLLOW_VERIFY_OUT_RE.search(out_blob):
                        last_verify_ok = max(ts, last_code_edit + 1)

            if research_qs:
                has_explicit_resp = any(k in data for k in ("tool_response", "result", "output", "stdout"))
                out_blob = _extract_tool_output_text(data)
                is_empty_search = bool(
                    (out_blob and EMPTY_SEARCH_OUT_RE.search(out_blob))
                    or (has_explicit_resp and not out_blob.strip() and not definite_ok)
                )
                if is_offline_err:
                    offline_flag = 1
                elif not definite_fail and not is_empty_search:
                    for rq in research_qs:
                        toks = _extract_query_tokens(rq)
                        if not toks:
                            continue
                        if _is_near_duplicate_query(toks, search_entries):
                            dup_count += 1
                        else:
                            search_entries.append(toks)

            cur.execute(
                """
                UPDATE turn_ledgers
                SET edited_files_json = ?,
                    seen_call_ids_json = ?,
                    last_code_edit_ms = ?,
                    last_verify_ok_ms = ?,
                    search_hashes_json = ?,
                    dup_search_count = ?,
                    search_offline_error = ?,
                    updated_at_ms = ?
                WHERE host = ? AND session_id = ?
                """,
                (
                    json.dumps(edited_files[-MAX_EDITED_FILES:], ensure_ascii=False),
                    json.dumps(seen_ids),
                    last_code_edit,
                    last_verify_ok,
                    json.dumps(search_entries[-64:], ensure_ascii=False),
                    dup_count,
                    offline_flag,
                    ts,
                    host,
                    sid,
                ),
            )
    finally:
        conn.close()


def summarize_turn_v3(
    data: dict[str, Any],
    *,
    explicit_host: str = "",
    root: Path | None = None,
) -> dict[str, Any]:
    """Return full turn summary for the unified Stop dual-gate."""
    host, sid = _resolve_host_session(data, explicit_host)
    conn = connect(root)
    try:
        row = conn.execute(
            "SELECT * FROM turn_ledgers WHERE host = ? AND session_id = ?",
            (host, sid),
        ).fetchone()
        if row is None:
            return {
                "turn_seq": 0,
                "edited_paths": set(),
                "code_edited_paths": set(),
                "verified_after_code_edit": True,
                "had_code_edits": False,
                "had_any_events": False,
                "code_gate_retries": 0,
                "research_required": False,
                "research_level": 0,
                "distinct_search_count": 0,
                "dup_search_count": 0,
                "search_offline_error": False,
                "research_gate_retried": False,
                "delegate_mode": False,
            }
        edited: set[Path] = set()
        code_edited: set[Path] = set()
        raw_edited = json.loads(row["edited_files_json"] or "[]")
        for raw_p in raw_edited:
            try:
                fp = Path(str(raw_p))
                if fp.is_file():
                    edited.add(fp)
                    if fp.suffix.lower() not in PURE_DOC_EXTS:
                        code_edited.add(fp)
            except Exception:
                pass
        last_code = int(row["last_code_edit_ms"])
        last_ok = int(row["last_verify_ok_ms"])
        searches = json.loads(row["search_hashes_json"] or "[]")
        res_lvl = int(row["research_level"] or 0)
        if res_lvl == 0 and bool(row["research_required"]):
            res_lvl = 1
        return {
            "turn_seq": int(row["turn_seq"]),
            "edited_paths": edited,
            "code_edited_paths": code_edited,
            "verified_after_code_edit": (last_code == 0) or (last_ok > last_code),
            "had_code_edits": last_code > 0,
            "had_any_events": bool(raw_edited or last_code > 0 or last_ok > 0 or searches),
            "code_gate_retries": int(row["code_gate_retries"]),
            "research_required": res_lvl > 0,
            "research_level": res_lvl,
            "distinct_search_count": len(searches),
            "dup_search_count": int(row["dup_search_count"] or 0),
            "search_offline_error": bool(row["search_offline_error"]),
            "research_gate_retried": bool(row["research_gate_retried"]),
            "delegate_mode": bool(row["delegate_mode"]) if "delegate_mode" in row.keys() else False,
        }
    finally:
        conn.close()


def mark_stop_gate_decision(
    data: dict[str, Any],
    *,
    explicit_host: str = "",
    expected_turn_seq: int | None = None,
    blocked_code: bool = False,
    claims_completion: bool | None = None,
    blocked_research: bool = False,
    min_searches_required: int = 0,
    close_turn: bool = False,
    root: Path | None = None,
) -> tuple[bool, bool]:
    """Atomically re-verify live code & research state and record stop-gate decision in one write tx.

    Subagent calls NEVER modify or close parent's `turn_open`.
    """
    if is_subagent_call(data):
        return False, False
    host, sid = _resolve_host_session(data, explicit_host)
    ts = now_ms()
    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            row = cur.execute(
                """
                SELECT turn_seq, turn_open, last_code_edit_ms, last_verify_ok_ms,
                       code_gate_retries, research_gate_retried,
                       research_level, research_required, search_hashes_json, search_offline_error
                FROM turn_ledgers WHERE host = ? AND session_id = ?
                """,
                (host, sid),
            ).fetchone()
            if row is None or int(row["turn_open"] or 0) != 1:
                return False, False
            cur_seq = int(row["turn_seq"])
            if expected_turn_seq is not None and cur_seq != expected_turn_seq:
                return False, False
            c_ret = int(row["code_gate_retries"])
            r_ret = int(row["research_gate_retried"])

            last_code = int(row["last_code_edit_ms"] or 0)
            last_ok = int(row["last_verify_ok_ms"] or 0)
            live_code_unverified = (last_code > 0 and last_ok <= last_code)
            want_code = (claims_completion if claims_completion is not None else blocked_code)
            do_code = bool(want_code and live_code_unverified and c_ret < 2)

            live_res_need = False
            if blocked_research and r_ret == 0 and not bool(row["search_offline_error"]):
                live_lvl = int(row["research_level"] or 0) or (1 if bool(row["research_required"]) else 0)
                live_min = min_searches_required if min_searches_required > 0 else (3 if live_lvl >= 2 else (2 if live_lvl == 1 else 0))
                live_cnt = len(json.loads(row["search_hashes_json"] or "[]"))
                live_res_need = (live_lvl > 0 and live_cnt < live_min)
            do_res = live_res_need

            new_c = c_ret + (1 if do_code else 0)
            new_r = 1 if do_res else r_ret
            new_open = 0 if (close_turn and not do_code and not do_res) else 1
            res = cur.execute(
                """
                UPDATE turn_ledgers
                SET code_gate_retries = ?,
                    research_gate_retried = ?,
                    turn_open = ?,
                    updated_at_ms = ?
                WHERE host = ? AND session_id = ? AND turn_seq = ? AND turn_open = 1
                """,
                (new_c, new_r, new_open, ts, host, sid, cur_seq),
            )
            if res.rowcount != 1:
                return False, False
            return do_code, do_res
    finally:
        conn.close()


def summarize_turn(data: dict[str, Any]) -> tuple[set[Path], bool, bool]:
    """Backward-compatible wrapper returning (edited_paths, verified_after_code_edit, had_code_edits)."""
    s = summarize_turn_v3(data)
    return s["edited_paths"], s["verified_after_code_edit"], s["had_code_edits"]
