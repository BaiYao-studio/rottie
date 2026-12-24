#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""100% strictly read-only guardrail policy explainer (`guardrails-explain`, v3.3).

Design invariants:
  - Pure Python 3.10+ stdlib (`python -I -S -X utf8` safe).
  - ZERO SQLite writes, ZERO lease consumption, ZERO `audit_events` writes.
  - Reuses the exact live classifiers (`classify_command_ex`, `is_strict_pause_readonly`,
    `BACKGROUND_OR_PERSISTENT_RE`, `classify_path_operation`, `is_never_unlockable_path`,
    `format_pre_tool`) without duplicating regexes.
  - Diagnostic exit code: returns `0` on successful explanation (including `ASK`/`DENY`),
    returns `2` only on CLI usage errors.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
if str(_HERE.parent) not in sys.path:
    sys.path.insert(0, str(_HERE.parent))

from guardrails.cmd_classifier import (  # noqa: E402
    BACKGROUND_OR_PERSISTENT_RE,
    classify_command_ex,
    is_strict_pause_readonly,
)
from guardrails.path_guard import (  # noqa: E402
    GuardPolicyConfig,
    canonical_path,
    classify_path_operation,
    is_never_unlockable_path,
    load_policy_config,
)
from guardrails.protocol import VALID_HOSTS, format_pre_tool  # noqa: E402


def _workspace_roots_from_cwd(cwd: str) -> tuple[Path, ...]:
    """Mirror `policy.py` workspace root derivation from cwd."""
    if not cwd:
        return ()
    cp_cwd = canonical_path(cwd)
    home_cp = canonical_path(str(Path.home()))
    if cp_cwd is not None and len(cp_cwd.parts) > 1 and cp_cwd != home_cp:
        return (cp_cwd,)
    return ()


def _map_host_decision(host: str, decision: str, reason: str) -> str:
    """Map internal decision (`ALLOW`/`ASK`/`DENY`) to the exact host wire decision."""
    internal_lvl = {
        "ALLOW": "neutral",
        "ASK": "ask",
        "DENY": "deny",
    }[decision]
    wire = format_pre_tool(host, internal_lvl, reason)
    if not isinstance(wire, dict):
        raise RuntimeError(f"Unrecognized host wire payload for {host}: {wire!r}")
    if wire == {}:
        return "{}"
    if "decision" in wire and isinstance(wire["decision"], str) and wire["decision"]:
        return wire["decision"]
    if "permission" in wire and isinstance(wire["permission"], str) and wire["permission"]:
        return wire["permission"]
    hso = wire.get("hookSpecificOutput")
    if (
        isinstance(hso, dict)
        and isinstance(hso.get("permissionDecision"), str)
        and hso["permissionDecision"]
    ):
        return hso["permissionDecision"]
    raise RuntimeError(f"Unrecognized host wire payload for {host}: {wire!r}")


def explain_command(
    cmd: str,
    cwd: str,
    host: str = "antigravity",
    *,
    cfg: GuardPolicyConfig | None = None,
) -> dict[str, Any]:
    """Strictly read-only explanation for a shell command."""
    policy_cfg = cfg if cfg is not None else load_policy_config()
    workspace_roots = _workspace_roots_from_cwd(cwd)
    lvl, reason, rule_id = classify_command_ex(cmd, cwd, policy_cfg, workspace_roots)
    is_bg = bool(BACKGROUND_OR_PERSISTENT_RE.search(cmd))
    pause_ro = bool(is_strict_pause_readonly(cmd)) and not is_bg

    if lvl == "deny":
        decision = "DENY"
        eff_rule_id = rule_id or "CMD_HARD_DENY"
        eff_reason = reason or "Command blocked by permanent guardrail red line."
        never_unlockable = True
        if eff_rule_id == "LEASE_SELF_MUTATE_DENY":
            hint = (
                "NEVER_UNLOCK: AI commands cannot issue, revoke, or reset Stage-Only leases. "
                "Run `guardrails-lease` directly in a real interactive human terminal."
            )
        else:
            hint = (
                "NEVER_UNLOCK: Permanent hard-deny red line; cannot be unlocked by any Stage-Only lease. "
                "Run manually in a human terminal only if genuinely intended."
            )
    elif lvl == "ask":
        decision = "ASK"
        eff_rule_id = rule_id or "HIGH_CONSEQUENCE_ASK"
        eff_reason = reason or "Command requires explicit human confirmation."
        never_unlockable = False
        if host == "codex":
            if eff_rule_id == "HIGH_COST_ASK":
                hint = (
                    "Codex hooks do not support interactive confirmation popups, so ASK is translated to `deny` on the wire. "
                    "Execute manually in a human terminal or grant a Stage-Only CMD_LAUNCH lease via "
                    '`guardrails-lease grant --type cmd --script "<path>" --ttl 15m --reason "..."`.'
                )
            else:
                hint = (
                    "Codex hooks do not support interactive confirmation popups, so ASK is translated to `deny` on the wire. "
                    "Run this command directly in a human terminal."
                )
        elif eff_rule_id == "HIGH_COST_ASK":
            hint = (
                "Requires human confirmation before execution (or grant a Stage-Only CMD_LAUNCH lease in a human terminal via "
                '`guardrails-lease grant --type cmd --script "<path>" --ttl 15m --reason "..."`).'
            )
        else:
            hint = "Requires explicit human confirmation before running this high-consequence operation."
    elif lvl in ("neutral", ""):
        decision = "ALLOW"
        eff_rule_id = "NEUTRAL_ALLOW"
        eff_reason = reason or "Command is not matched by any deny or ask guardrail rule."
        never_unlockable = False
        if is_bg:
            hint = (
                "Allowed in normal mode; spawns a background/persistent process, so it is blocked while USER_PAUSE_BRAKE is active."
            )
        elif pause_ro:
            hint = (
                "Allowed in normal mode and also permitted as a strict built-in read-only viewer during USER_PAUSE_BRAKE."
            )
        else:
            hint = (
                "Allowed in normal mode; blocked during USER_PAUSE_BRAKE because it is not a strict built-in read-only viewer."
            )
    else:
        raise RuntimeError(f"Unexpected command classification level: {lvl!r}")

    host_decision = _map_host_decision(host, decision, eff_reason)
    return {
        "mode": "cmd",
        "target": cmd,
        "cwd": cwd,
        "host": host,
        "decision": decision,
        "host_decision": host_decision,
        "rule_id": eff_rule_id,
        "reason": eff_reason,
        "never_unlockable": never_unlockable,
        "pause_readonly": pause_ro,
        "hint": hint,
    }


def explain_path(
    raw_path: str,
    cwd: str,
    host: str = "antigravity",
    *,
    delete: bool = False,
    cfg: GuardPolicyConfig | None = None,
) -> dict[str, Any]:
    """Strictly read-only explanation for a file write/edit/delete path."""
    policy_cfg = cfg if cfg is not None else load_policy_config()
    lvl, hit = classify_path_operation(raw_path, cwd, policy_cfg, check_ancestors=delete)
    op_label = "delete/move" if delete else "write/edit"

    if lvl == "deny":
        decision = "DENY"
        rule_id = "NEVER_UNLOCK_WRITE_DENY"
        never_unlockable = True
        reason = f"Path {op_label} blocked by permanent NEVER_UNLOCK protection (matched: {hit})."
        hint = (
            "NEVER_UNLOCK: Permanent trust entrypoint, credential, or ancestor of protected trust files. "
            "Cannot be unlocked by any Stage-Only lease; edit manually in a human session if required."
        )
    elif lvl == "ask":
        nu = is_never_unlockable_path(raw_path, cwd, policy_cfg, check_ancestors=delete)
        if nu:
            decision = "DENY"
            rule_id = "NEVER_UNLOCK_WRITE_DENY"
            never_unlockable = True
            reason = f"Path {op_label} blocked by permanent NEVER_UNLOCK rule (matched: {nu})."
            hint = (
                "NEVER_UNLOCK: Permanent trust entrypoint or protected configuration path; "
                "cannot be unlocked by any Stage-Only lease."
            )
        else:
            decision = "ASK"
            rule_id = "LEASE_PROTECTED_PATH"
            never_unlockable = False
            reason = f"Path {op_label} targets a lease-protected root (matched: {hit})."
            lease_root = hit or raw_path
            codex_note = (
                " Note: Codex translates ASK to `deny` until an active lease is granted."
                if host == "codex"
                else ""
            )
            hint = (
                "Protected root requires a Stage-Only PATH_WRITE lease. In a real human terminal, run: "
                f'guardrails-lease grant --type path --root "{lease_root}" --ttl 15m --reason "..."'
                f"{codex_note}"
            )
    elif lvl == "":
        decision = "ALLOW"
        rule_id = "NEUTRAL_ALLOW"
        never_unlockable = False
        reason = f"Path {op_label} is not matched by any protected or NEVER_UNLOCK rule."
        hint = "Allowed in normal mode; all file writes/deletes remain blocked while USER_PAUSE_BRAKE is active."
    else:
        raise RuntimeError(f"Unexpected path classification level: {lvl!r}")

    host_decision = _map_host_decision(host, decision, reason)
    return {
        "mode": "path",
        "target": raw_path,
        "cwd": cwd,
        "host": host,
        "decision": decision,
        "host_decision": host_decision,
        "rule_id": rule_id,
        "reason": reason,
        "never_unlockable": never_unlockable,
        "pause_readonly": None,
        "hint": hint,
    }


def format_human(result: dict[str, Any]) -> str:
    """Format an explanation result as a crisp human-readable summary."""
    host_dec = result["host_decision"]
    if result["host"] == "codex" and result["decision"] == "ASK" and host_dec == "deny":
        host_dec_display = "deny (translated from ASK)"
    else:
        host_dec_display = host_dec

    lines = [
        f"Mode:             {result['mode']}",
        f"Target:           {result['target']}",
        f"Host:             {result['host']}",
        f"Decision:         {result['decision']}",
        f"Host Decision:    {host_dec_display}",
        f"Rule ID:          {result['rule_id']}",
        f"Never Unlockable: {result['never_unlockable']}",
    ]
    if result["pause_readonly"] is not None:
        lines.append(f"Pause Readonly:   {result['pause_readonly']}")
    lines.append(f"Reason:           {result['reason']}")
    lines.append(f"Hint:             {result['hint']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="guardrails-explain",
        description=(
            "Strictly read-only guardrail policy explainer (zero SQLite writes, "
            "zero lease consumption, zero audit writes)."
        ),
    )
    parser.add_argument(
        "command",
        nargs="?",
        default=None,
        help="Optional positional shell command (shorthand for --cmd).",
    )
    parser.add_argument(
        "--cmd",
        dest="cmd",
        default=None,
        help="Explain a shell command.",
    )
    parser.add_argument(
        "--path",
        dest="path",
        default=None,
        help="Explain a file write/edit/delete path.",
    )
    parser.add_argument(
        "--delete",
        action="store_true",
        help="With --path, also check ancestor trust markers (delete/move semantics).",
    )
    parser.add_argument(
        "--cwd",
        default=None,
        help="Working directory for relative path and workspace-root evaluation (defaults to current cwd).",
    )
    parser.add_argument(
        "--host",
        choices=VALID_HOSTS,
        default="antigravity",
        help="Target host protocol for wire decision mapping (default: antigravity).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit deterministic JSON output.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code

    has_pos = args.command is not None
    has_cmd = args.cmd is not None
    has_path = args.path is not None

    if has_pos and (has_cmd or has_path):
        print(
            "guardrails-explain: error: positional command cannot be combined with --cmd or --path.",
            file=sys.stderr,
        )
        return 2
    if has_cmd and has_path:
        print(
            "guardrails-explain: error: --cmd and --path are mutually exclusive.",
            file=sys.stderr,
        )
        return 2
    if not (has_pos or has_cmd or has_path):
        print(
            "guardrails-explain: error: provide a command (positional or --cmd) or --path.",
            file=sys.stderr,
        )
        return 2
    if args.delete and not has_path:
        print(
            "guardrails-explain: error: --delete can only be used together with --path.",
            file=sys.stderr,
        )
        return 2

    cwd = args.cwd if args.cwd is not None else os.getcwd()
    try:
        if has_path:
            result = explain_path(args.path, cwd, host=args.host, delete=args.delete)
        else:
            cmd_text = args.cmd if has_cmd else args.command
            result = explain_command(cmd_text, cwd, host=args.host)
    except RuntimeError as exc:
        print(f"guardrails-explain: error: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(format_human(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
