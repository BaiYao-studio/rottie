#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Stage-Only Lease Manager CLI (`guardrails-lease`, v3.4.0).

Subcommands: grant | status | revoke | reset-trip | export-audit | stats | prune

Security boundary (honest positioning):
  Designed as an anti-accidental / anti-non-interactive self-grant safeguard
  (防 Agent 非交互误签发与脚本自动化自签):
  1. Rejects execution when Agent/CI environment variables are present (`exit 77`).
  2. Requires BOTH interactive TTY streams AND a valid console handle (`CONIN$`
     `GetConsoleMode` on Windows, `/dev/tty` on POSIX), failing in <5ms (`exit 77`)
     under pipes or headless tasks.
  3. 30-second timeout 4-character confirmation code before `grant` / `reset-trip`.
  Note: On Windows ConPTY, user-space console checks do NOT cryptographically prove
  human identity or defend against a same-privilege malicious process forging console input.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE.parent) not in sys.path:
    sys.path.insert(0, str(_HERE.parent))

from guardrails.db import (  # noqa: E402
    MAX_LEASE_USES,
    export_audit_jsonl,
    now_ms,
    prune_history,
    query_audit_stats,
)
from guardrails.lease import grant_lease, list_status, reset_trip, revoke_leases  # noqa: E402
from guardrails.path_guard import load_policy_config  # noqa: E402
from guardrails.protocol import VALID_HOSTS  # noqa: E402

AGENT_ENV_PREFIXES = (
    "CLAUDECODE",
    "ANTIGRAVITY_",
    "AGY_",
)
AGENT_ENV_EXACT = frozenset({
    "CI",
    "GITHUB_ACTIONS",
    "GUARDRAILS_AUTOMATION",
    "NONINTERACTIVE",
    "CODEX_CI",
    "CODEX_THREAD_ID",
    "CODEX_SESSION_ID",
    "CODEX_TOOL_CALL_ID",
    "CODEX_SANDBOX",
    "CODEX_SANDBOX_NETWORK_DISABLED",
    "CODEX_MANAGED_BY_NPM",
    "CODEX_MANAGED_BY_BUN",
    "CLAUDE_CODE_ENTRYPOINT",
    "CLAUDE_CODE_SSE_PORT",
})
CONFIRM_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
DEFAULT_SINGLE_HOST = "antigravity"


def parse_duration_seconds(raw: str) -> int:
    s = raw.strip().lower()
    m = re.fullmatch(r"(\d+)\s*([smhd]?)", s)
    if not m:
        raise ValueError(f"Invalid duration {raw!r}; use e.g. 30m, 2h, 7d, 3600s.")
    val = int(m.group(1))
    unit = m.group(2) or "s"
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return val * mult


def _detect_agent_env() -> str | None:
    for k, v in os.environ.items():
        if not v or not str(v).strip():
            continue
        ku = k.upper()
        if ku in AGENT_ENV_EXACT or any(ku.startswith(p) for p in AGENT_ENV_PREFIXES):
            return k
    return None


def _has_real_human_console() -> tuple[bool, str]:
    for stream in (sys.stdin, sys.stdout):
        if stream is None or getattr(stream, "closed", False) or not stream.isatty():
            return False, "stdin/stdout is not an interactive TTY (piped or headless)"
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes as wt

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.LPVOID, wt.DWORD, wt.DWORD, wt.HANDLE]
        k32.CreateFileW.restype = wt.HANDLE
        k32.GetConsoleMode.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
        k32.GetConsoleMode.restype = wt.BOOL
        k32.CloseHandle.argtypes = [wt.HANDLE]
        k32.CloseHandle.restype = wt.BOOL

        h = k32.CreateFileW("CONIN$", 0x80000000, 3, None, 3, 0, None)
        invalid = ctypes.c_void_p(-1).value
        if h in (-1, invalid, 0, None):
            return False, "cannot open CONIN$ interactive console"
        try:
            mode = wt.DWORD(0)
            if not k32.GetConsoleMode(h, ctypes.byref(mode)):
                return False, "CONIN$ GetConsoleMode failed"
            return True, "CONIN$"
        finally:
            k32.CloseHandle(h)
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NONBLOCK)
        os.close(fd)
        return True, "/dev/tty"
    except OSError as exc:
        return False, f"cannot open /dev/tty ({exc})"


def _read_code_with_timeout(prompt_text: str, timeout_sec: float = 30.0) -> str | None:
    sys.stdout.write(prompt_text)
    sys.stdout.flush()
    deadline = time.monotonic() + timeout_sec
    if os.name == "nt":
        import msvcrt

        buf: list[str] = []
        while time.monotonic() < deadline:
            if msvcrt.kbhit():
                ch = msvcrt.getwch()
                if ch in ("\r", "\n"):
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                    return "".join(buf).strip()
                if ch == "\x03":
                    sys.stdout.write("\n")
                    return None
                if ch == "\b":
                    if buf:
                        buf.pop()
                        sys.stdout.write("\b \b")
                        sys.stdout.flush()
                else:
                    buf.append(ch)
                    sys.stdout.write(ch)
                    sys.stdout.flush()
            else:
                time.sleep(0.03)
        sys.stdout.write("\n[TIMEOUT]\n")
        return None
    import select

    rlist, _, _ = select.select([sys.stdin], [], [], timeout_sec)
    if not rlist:
        sys.stdout.write("\n[TIMEOUT]\n")
        return None
    return sys.stdin.readline().strip()


def _require_interactive_confirm(summary_lines: list[str]) -> int:
    env_hit = _detect_agent_env()
    if env_hit:
        print(f"[DENIED exit=77] Refusing interactive grant inside Agent/CI environment ({env_hit}).", file=sys.stderr)
        return 77
    ok, detail = _has_real_human_console()
    if not ok:
        print(f"[DENIED exit=77] Interactive console required (anti-non-interactive self-grant): {detail}.", file=sys.stderr)
        return 77

    code = "".join(secrets.choice(CONFIRM_ALPHABET) for _ in range(4))
    print("=" * 68)
    print("  AGENT GUARDRAILS — INTERACTIVE STAGE-ONLY LEASE CONFIRMATION")
    print("=" * 68)
    for line in summary_lines:
        print(f"  {line}")
    print("-" * 68)
    typed = _read_code_with_timeout(f"  Type confirmation code [{code}] within 30s to approve: ", 30.0)
    if not typed or typed.upper() != code:
        print("[CANCELLED] Confirmation code mismatch or timeout.", file=sys.stderr)
        return 1
    return 0


def resolve_grant_hosts(hosts_arg: str, all_hosts: bool) -> list[str]:
    """Resolve allowed hosts for `grant` (default: single host `antigravity`)."""
    if all_hosts:
        return list(VALID_HOSTS)
    raw = (hosts_arg or "").strip()
    if not raw:
        return [DEFAULT_SINGLE_HOST]
    parsed = [h.strip().lower() for h in raw.split(",") if h.strip()]
    invalid = [h for h in parsed if h not in VALID_HOSTS]
    if invalid:
        raise ValueError(f"Invalid host(s) {invalid!r}; valid values: {', '.join(VALID_HOSTS)}")
    return list(dict.fromkeys(parsed))


def cmd_grant(args: argparse.Namespace) -> int:
    ttl_sec = parse_duration_seconds(args.ttl)
    hosts = resolve_grant_hosts(args.hosts, bool(args.all_hosts))
    args_re = args.args_regex or r"^$"
    try:
        re.compile(args_re)
    except re.error as exc:
        raise ValueError(f"Invalid --args-regex {args_re!r}: {exc}") from exc
    allowed_cmds: list[dict[str, object]] = []
    if args.allow_cmd:
        allowed_cmds.append({
            "script_path": args.allow_cmd,
            "args_regex": args_re,
            "require_dry_run": not args.no_dry_run_gate,
        })
    max_cmd_runs = args.max_runs if args.max_runs is not None else (args.max_uses if allowed_cmds else 0)
    summary = [
        f"Writable repos : {', '.join(args.repo) if args.repo else '(none)'}",
        f"Allowed script : {args.allow_cmd or '(none)'} (max_runs={max_cmd_runs})",
        f"Args regex     : {args_re} | require_dry_run={not args.no_dry_run_gate}",
        f"Allowed hosts  : {', '.join(hosts)} | claude_auto_allow={bool(args.claude_auto_allow)}",
        f"TTL / Limits   : {args.ttl} ({ttl_sec}s) | max_uses={args.max_uses} | rate={args.rate_limit}/min",
        f"Reason         : {args.reason}",
        "NEVER-UNLOCK   : Live hooks, trust configs/rules/MCP, .git/hooks, .ssh, state DB remain HARD-DENIED.",
    ]
    rc = _require_interactive_confirm(summary)
    if rc != 0:
        return rc
    cfg = load_policy_config()
    info = grant_lease(
        write_prefixes=list(args.repo or []),
        allowed_cmds=allowed_cmds,
        allowed_hosts=hosts,
        ttl_seconds=ttl_sec,
        max_uses=args.max_uses,
        max_cmd_runs=max_cmd_runs,
        max_calls_per_min=args.rate_limit,
        claude_auto_allow=bool(args.claude_auto_allow),
        reason=args.reason,
        cfg=cfg,
    )
    print(f"[GRANTED] lease_id={info['lease_id']} hosts={info['allowed_hosts']} max_uses={info['max_uses']} max_cmd_runs={info['max_cmd_runs']}")
    return 0


def cmd_status(_args: argparse.Namespace) -> int:
    st = list_status()
    now = st["now_ms"]
    print(f"=== Guardrails Leases ({len(st['leases'])} recent, {len(st['in_flight'])} IN_FLIGHT) ===")
    for l in st["leases"]:
        rem_min = max(0, (l["expires_at_ms"] - now) // 60000)
        print(
            f"- {l['lease_id']} [{l['status']}] uses={l['used_count']}/{l['max_uses']} "
            f"cmds={l['cmd_runs_count']}/{l['max_cmd_runs']} rem={rem_min}m "
            f"fails={l['consecutive_cmd_fail_count']} hosts={l['allowed_hosts_json']} :: {l['reason']}"
        )
    if st["in_flight"]:
        print("\n[WARN] Active IN_FLIGHT operations:")
        for op in st["in_flight"]:
            print(f"  * {op['op_id'][:12]} lease={op['lease_id']} host={op['host']} kind={op['kind']} target={op['target_summary']}")
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    if not args.all and not args.id:
        print("Specify --id <lease_id> or --all.", file=sys.stderr)
        return 2
    res = revoke_leases(lease_id=args.id, revoke_all=bool(args.all))
    print(f"[REVOKED] count={len(res['revoked_ids'])} ids={res['revoked_ids']}")
    if res["in_flight"]:
        print(f"[WARN] {len(res['in_flight'])} IN_FLIGHT operation(s) were already dispatched before revoke:")
        for op in res["in_flight"]:
            print(f"  * {op['op_id'][:12]} ({op['host']} {op['kind']}): {op['target_summary']}")
    return 0


def cmd_reset_trip(args: argparse.Namespace) -> int:
    rc = _require_interactive_confirm([f"Reset TRIPPED lease: {args.id} (revoked/expired leases cannot be revived)"])
    if rc != 0:
        return rc
    ok = reset_trip(args.id)
    if ok:
        print(f"[RESET_OK] {args.id} is ACTIVE again (consumed counts preserved).")
        return 0
    print(f"[RESET_REFUSED] {args.id} is not TRIPPED, or is REVOKED/EXPIRED/EXHAUSTED.", file=sys.stderr)
    return 1


def cmd_export_audit(args: argparse.Namespace) -> int:
    from guardrails import state_root
    from guardrails.path_guard import canonical_path, is_same_or_under

    since_ms = now_ms() - parse_duration_seconds(args.since) * 1000 if args.since else 0
    lines = export_audit_jsonl(since_ms=since_ms)
    text = ("\n".join(lines) + "\n") if lines else ""
    if args.out:
        out_p = Path(args.out)
        cp_out = canonical_path(str(out_p))
        cp_sr = canonical_path(str(state_root()))
        if cp_out is not None and cp_sr is not None and is_same_or_under(cp_out, cp_sr):
            print(f"[ERROR] Refusing to export audit inside protected state_root: {out_p}", file=sys.stderr)
            return 2
        try:
            with out_p.open("x", encoding="utf-8") as f:
                f.write(text)
        except FileExistsError:
            print(f"[ERROR] Refusing to overwrite existing file: {out_p}", file=sys.stderr)
            return 2
        print(f"[EXPORTED] {len(lines)} audit event(s) -> {out_p}")
    else:
        sys.stdout.write(text)
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    since_ms = now_ms() - parse_duration_seconds(args.since) * 1000 if args.since else 0
    st = query_audit_stats(since_ms=since_ms)
    if args.json:
        print(json.dumps(st, ensure_ascii=False, indent=2))
        return 0
    print(f"=== Guardrails Audit Stats (since={args.since or 'all'}, total={st['total']}) ===")
    print(f"  By decision : {st['by_decision']}")
    print(f"  By host     : {st['by_host']}")
    if st["by_rule"]:
        print("  Top rules   :")
        for r in st["by_rule"][:15]:
            print(f"    - {r['rule_id'] or '(none)'} [{r['decision']}] ({r['host'] or 'unknown'}): {r['count']}")
    return 0


def cmd_prune(args: argparse.Namespace) -> int:
    res = prune_history(days=int(args.days))
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    summary = ", ".join(f"{k}={v}" for k, v in res.items())
    print(f"[PRUNED older than {args.days}d] {summary}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="guardrails-lease",
        description=(
            "Stage-Only Lease Manager (v3.4.0) — anti-accidental / anti-non-interactive self-grant "
            "safeguard (防非交互误签发与脚本自签; default single-host, explicit multi-host opt-in)."
        ),
    )
    sub = p.add_subparsers(dest="command", required=True)

    g = sub.add_parser("grant", help="Issue a time/scope/count-bounded Stage-Only lease (default single-host)")
    g.add_argument("--repo", action="append", default=[], help="Allowed source/staging directory prefix (repeatable)")
    g.add_argument("--allow-cmd", default="", help="Optional read-only script path outside writable prefixes")
    g.add_argument("--args-regex", default="^$", help="Full-match regex for allowed non-dry-run script args")
    g.add_argument("--max-runs", type=int, default=None, help="Max launches for --allow-cmd")
    g.add_argument("--no-dry-run-gate", action="store_true", help="Disable required --dry-run pass before live launch")
    g.add_argument("--ttl", default="2h", help="Duration e.g. 30m, 2h, 4h (max 12h)")
    g.add_argument("--max-uses", type=int, default=30, help=f"Total max lease uses (1..{MAX_LEASE_USES})")
    g.add_argument("--rate-limit", type=int, default=6, help="Max lease uses per 60s window")
    g.add_argument("--hosts", default="", help="Comma-separated allowed hosts (default: single host 'antigravity')")
    g.add_argument("--all-hosts", action="store_true", help="Explicitly allow all 3 hosts (antigravity,claude_code,codex)")
    g.add_argument("--claude-auto-allow", action="store_true", help="Explicitly emit permissionDecision=allow on Claude Code (default: False)")
    g.add_argument("--reason", default="Stage-only maintenance lease", help="Human reason logged in audit")
    g.set_defaults(func=cmd_grant)

    s = sub.add_parser("status", help="Show active/recent leases and IN_FLIGHT operations")
    s.set_defaults(func=cmd_status)

    r = sub.add_parser("revoke", help="Immediately & irreversibly revoke lease(s)")
    r.add_argument("--id", default="", help="Specific lease_id to revoke")
    r.add_argument("--all", action="store_true", help="Revoke all ACTIVE/TRIPPED leases")
    r.set_defaults(func=cmd_revoke)

    rt = sub.add_parser("reset-trip", help="Reset a TRIPPED lease (never revives REVOKED)")
    rt.add_argument("--id", required=True, help="TRIPPED lease_id to reset")
    rt.set_defaults(func=cmd_reset_trip)

    ex = sub.add_parser("export-audit", help="Export immutable SQLite audit log as JSONL")
    ex.add_argument("--since", default="24h", help="Lookback window e.g. 1h, 24h, 7d")
    ex.add_argument("--out", default="", help="Optional output file path")
    ex.set_defaults(func=cmd_export_audit)

    st = sub.add_parser("stats", help="Aggregate audit statistics by decision, host, and rule_id")
    st.add_argument("--since", default="7d", help="Lookback window e.g. 24h, 7d, 30d (empty for all)")
    st.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    st.set_defaults(func=cmd_stats)

    pr = sub.add_parser("prune", help="Prune old historical audit/ledger records (explicit maintenance only)")
    pr.add_argument("--days", type=int, default=30, help="Delete historical records older than N days (default: 30)")
    pr.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    pr.set_defaults(func=cmd_prune)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
