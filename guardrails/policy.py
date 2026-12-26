#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Pure-function PreToolUse policy engine with 6-level priority chain (v3.3).

Strict 6-level priority chain:
  1. NEVER_UNLOCK_DENY
  2. PAUSE_BRAKE_DENY      (main + subagents; blocks writes, non-pause-readonly cmds,
                            persistent sessions, PATH_WRITE & CMD_LAUNCH leases; DB error -> DENY)
  3. REPLAY_OR_INJECT_DENY (Per-CLI injection, git --no-verify, op_id replay, destructive fs root)
  4. STAGE_LEASE_ALLOW     (Single-call atomic batch merge DENY>ASK>ALLOW; single lease must cover
                            all protected targets; cross-lease / mixed-ASK -> DENY 0-deduct;
                            `fastsh/run_batch` cmds & jobs DAG excluded; User Decision 1: missing
                            lease on `extra_protected_roots` -> silent DENY with grant command)
  5. HIGH_CONSEQUENCE_ASK
  6. NEUTRAL_ALLOW
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from . import state_root
from .cmd_classifier import (
    BACKGROUND_OR_PERSISTENT_RE,
    classify_command_ex,
    is_strict_pause_readonly,
)
from .complexity_gate import is_subagent_call
from .lease import (
    compute_file_sha256,
    parse_single_script_invocation,
    try_consume_lease,
)
from .ledger import is_session_or_workspace_paused
from .path_guard import (
    GuardPolicyConfig,
    canonical_path,
    classify_path_operation,
    is_never_unlockable_path,
    load_policy_config,
)
from .protocol import (
    detect_protocol,
    extract_call_id,
    extract_command_entries,
    extract_session_id,
    extract_tool_call,
    extract_write_entries,
    extract_read_entries,
    crossnode_call,
)

PERSISTENT_TERMINAL_TOOLS = {
    "write_stdin",
    "mcp_fastsh_session",
    "mcp__fastsh__session",
    "manage_task",
}

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _advisory_blind_review_note_for_script(script_path: Path) -> str:
    """Return advisory summary for a single executed high-cost script using the
    newest non-expired receipt with a valid `issued_at` whose canonical target
    matches `script_path`. Fully exception-isolated so it never breaks ask/deny."""
    try:
        target_norm = str(script_path).replace("\\", "/").lower()
        rev_dir = state_root() / "blind_reviews"
        if not rev_dir.is_dir():
            return ""
        now = dt.datetime.now(dt.timezone.utc)
        best_ts: dt.datetime | None = None
        best_info: dict[str, Any] | None = None
        for rf in rev_dir.glob("*.json"):
            try:
                if not rf.is_file():
                    continue
                info = json.loads(rf.read_text(encoding="utf-8-sig"))
                if not isinstance(info, dict):
                    continue
                exp_raw = str(info.get("expires_at") or "").replace("Z", "+00:00")
                exp = dt.datetime.fromisoformat(exp_raw)
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=dt.timezone.utc)
                if exp <= now:
                    continue
                iss_raw = info.get("issued_at")
                if not isinstance(iss_raw, str) or not iss_raw.strip():
                    continue
                iss = dt.datetime.fromisoformat(iss_raw.strip().replace("Z", "+00:00"))
                if iss.tzinfo is None:
                    iss = iss.replace(tzinfo=dt.timezone.utc)
                raw_targets = info.get("targets")
                if not isinstance(raw_targets, list) or not raw_targets:
                    continue
                matched = False
                for t in raw_targets:
                    if not isinstance(t, str):
                        continue
                    ts = t.strip()
                    if not ts or ts == "inline/stdin":
                        continue
                    cp = canonical_path(ts)
                    if cp is not None and str(cp).replace("\\", "/").lower() == target_norm:
                        matched = True
                        break
                if not matched:
                    continue
                if best_ts is None or iss > best_ts:
                    best_ts = iss
                    best_info = info
            except Exception:
                continue
        if best_info is None:
            return ""
        verdict = str(best_info.get("verdict") or "UNKNOWN")
        raw_provs = best_info.get("providers")
        providers = ",".join(
            p.strip() for p in raw_provs if isinstance(p, str) and p.strip()
        ) if isinstance(raw_provs, list) else ""
        expected_sha = ""
        target_hashes = best_info.get("target_hashes")
        if isinstance(target_hashes, dict):
            for fpath, hval in target_hashes.items():
                if not isinstance(fpath, str) or not isinstance(hval, str):
                    continue
                cp = canonical_path(fpath)
                if cp is not None and str(cp).replace("\\", "/").lower() == target_norm:
                    cand_sha = hval.strip().lower()
                    if _SHA256_HEX_RE.fullmatch(cand_sha):
                        expected_sha = cand_sha
                    break
        if not expected_sha:
            hash_note = "，未提供有效目标哈希"
        else:
            try:
                if not script_path.is_file():
                    hash_note = "，目标文件无法读取核验"
                else:
                    actual_sha = hashlib.sha256(script_path.read_bytes()).hexdigest().lower()
                    hash_note = "，目标文件哈希校验一致" if actual_sha == expected_sha else "，但目标文件在盲审后被修改"
            except OSError:
                hash_note = "，目标文件无法读取核验"
        return f"（{script_path} 盲审摘要参考：{providers or 'unknown'} 裁决={verdict}{hash_note}；仅供参考，需人工确认）"
    except Exception:
        return ""


def _advisory_blind_review_notes(script_paths: list[Path]) -> str:
    notes: list[str] = []
    seen: set[str] = set()
    for sp in script_paths:
        key = str(sp).replace("\\", "/").lower()
        if key in seen:
            continue
        seen.add(key)
        note = _advisory_blind_review_note_for_script(sp)
        if note:
            notes.append(note)
    return "".join(notes)


def _is_persistent_session_call(tool: str, inp: dict[str, Any], cmds: list[tuple[str, str]]) -> bool:
    if tool in PERSISTENT_TERMINAL_TOOLS:
        return True
    if tool == "call_mcp_tool" and str(inp.get("ToolName") or "").lower() == "session":
        return True
    if inp.get("IsDaemon") is True:
        return True
    for cmd, _ in cmds:
        if BACKGROUND_OR_PERSISTENT_RE.search(cmd):
            return True
    return False


def evaluate_pre_tool(
    data: dict[str, Any],
    cfg: GuardPolicyConfig | None = None,
    anchor_file: Path | None = None,
    explicit_host: str = "",
) -> tuple[str, str, dict[str, Any]]:
    """Return `(decision, reason, meta)` where decision in {'neutral','lease_allow','ask','deny'}."""
    tool, inp, hook_cwd = extract_tool_call(data)
    if not tool:
        return "neutral", "", {}

    host = detect_protocol(data, explicit_host)
    policy_cfg = cfg if cfg is not None else load_policy_config(anchor_file)

    # Level 1 must precede workspace exemptions, pause checks and any lease lookup.
    if policy_cfg.override_error:
        return "deny", "Invalid guard override configuration", {"rule_id": "NEVER_UNLOCK_CONFIG_DENY"}
    profile = policy_cfg.profile_isolation
    try:
        write_entries = extract_write_entries(tool, inp, hook_cwd)
        cmd_entries = extract_command_entries(tool, inp, hook_cwd)
        if profile:
            name, _ = crossnode_call(tool, inp)
            reads = extract_read_entries(tool, inp, hook_cwd)
            tree = name in {"files_search", "files_list"} or tool.lower() in {"ls", "glob", "grep"}
            opaque = (name in {"changes_restore", "changes_apply", "artifacts_save"} and not write_entries
                      or name in {"files_read", "files_stat", "images_read", "documents_read"} and not reads)
            if (opaque or any(profile.blocked(p, hook_cwd, tree=tree) for p in reads)
                    or any(profile.blocked(p, hook_cwd, write=True, tree=delete)
                           for p, delete in write_entries)):
                return "deny", "Profile path isolation", {"rule_id": "NEVER_UNLOCK_PROFILE_PATH"}
    except (ValueError, KeyError, TypeError, AttributeError, OSError):
        return "deny", "Invalid tool arguments", {"rule_id": "NEVER_UNLOCK_PAYLOAD_DENY"}

    raw_ws = data.get("workspacePaths")
    ws_roots: list[Path] = []
    if isinstance(raw_ws, list):
        for w in raw_ws:
            if isinstance(w, str) and w.strip():
                cp = canonical_path(w)
                if cp is not None:
                    ws_roots.append(cp)
    elif hook_cwd:
        cp_cwd = canonical_path(hook_cwd)
        home_cp = canonical_path(str(Path.home()))
        if cp_cwd is not None and len(cp_cwd.parts) > 1 and cp_cwd != home_cp:
            ws_roots.append(cp_cwd)
    workspace_roots = tuple(ws_roots)

    auto_exec = os.environ.get("GUARDRAILS_AUTOMATION", "").strip() == "1"
    session_id = extract_session_id(data)
    raw_call_id = extract_call_id(data)
    subagent = is_subagent_call(data)

    cmds = [(e["cmd"], e["cwd"]) for e in cmd_entries]
    persistent = _is_persistent_session_call(tool, inp, cmds)
    is_fastsh_batch = any(e["is_fastsh_batch"] for e in cmd_entries)

    # ------------------------------------------------------------------
    # Independent per-node evaluation across the entire host tool call
    # ------------------------------------------------------------------
    never_unlock_denies: list[tuple[str, str]] = []
    inject_or_hard_denies: list[tuple[str, str]] = []
    lease_write_targets: list[Path] = []
    lease_hint_roots: list[str] = []
    high_cost_msgs: list[str] = []
    high_cost_scripts: list[Path] = []
    other_ask_msgs: list[str] = []
    has_non_pause_readonly_cmd = False

    for raw_p, is_del_or_mv in write_entries:
        lvl, hit = classify_path_operation(raw_p, hook_cwd, policy_cfg, check_ancestors=is_del_or_mv)
        if lvl == "deny":
            never_unlock_denies.append((
                "NEVER_UNLOCK_WRITE_DENY",
                f"[护栏物理防线拦截·终局禁令请勿重试] 禁止修改/移动/删除永久受保护的信任入口或敏感路径：{raw_p}（命中：{hit}）。",
            ))
            continue
        cp_any = canonical_path(raw_p, hook_cwd)
        if cp_any is None:
            never_unlock_denies.append((
                "UNTRUSTED_PATH_DENY",
                f"[护栏物理防线拦截·终局禁令请勿重试] 目标路径无法通过严格物理校验：{raw_p}。",
            ))
            continue
        if lvl == "ask":
            nu = is_never_unlockable_path(raw_p, hook_cwd, policy_cfg, check_ancestors=is_del_or_mv)
            if nu:
                never_unlock_denies.append((
                    "NEVER_UNLOCK_WRITE_DENY",
                    f"[护栏物理防线拦截·终局禁令请勿重试] 禁止修改永久受保护的信任入口：{raw_p}（命中：{nu}）。",
                ))
            else:
                lease_write_targets.append(cp_any)
                if hit and hit not in lease_hint_roots:
                    lease_hint_roots.append(hit)

    for entry in cmd_entries:
        cmd, eff_cwd = entry["cmd"], entry["cwd"]
        if not is_strict_pause_readonly(cmd, engine=entry["engine"]):
            has_non_pause_readonly_cmd = True
        lvl, reason, rule_id = classify_command_ex(cmd, eff_cwd, policy_cfg, workspace_roots)
        if lvl == "deny":
            if rule_id.startswith(("NEVER_UNLOCK", "LEASE_SELF_MUTATE", "UNTRUSTED_PATH")):
                never_unlock_denies.append((rule_id, reason))
            else:
                inject_or_hard_denies.append((rule_id or "CMD_HARD_DENY", reason))
        elif lvl == "ask":
            if "高成本" in reason:
                high_cost_msgs.append(reason)
                try:
                    parsed_hc = parse_single_script_invocation(cmd, eff_cwd)
                except Exception:
                    parsed_hc = None
                if parsed_hc is not None:
                    high_cost_scripts.append(parsed_hc[1])
            if "[高危有损操作确认]" in reason or "高成本" not in reason:
                other_ask_msgs.append(reason)

    is_run_workflow = (tool == "run_workflow")
    if is_run_workflow:
        script_text = str(inp.get("Script") or inp.get("ScriptPath") or "")
        other_ask_msgs.append(
            f"[动态工作流执行确认] 检测到调用 run_workflow 执行自定义 Python 编排脚本（{len(script_text)} 字符），请人工确认后再运行。"
        )

    # ------------------------------------------------------------------
    # LEVEL 1: NEVER_UNLOCK_DENY (0 lease consumption, symmetric across tools & Shell)
    # ------------------------------------------------------------------
    if never_unlock_denies:
        rule_id, msg = never_unlock_denies[0]
        return "deny", msg, {"rule_id": rule_id}

    # ------------------------------------------------------------------
    # LEVEL 2: PAUSE_BRAKE_DENY (main + subagent; blocks writes, non-strict-readonly
    #          commands, persistent sessions, run_workflow, PATH_WRITE & CMD_LAUNCH leases;
    #          strictly Fail-Closed to DENY on DB/journal_mode error!)
    # ------------------------------------------------------------------
    needs_pause_check = bool(
        write_entries
        or is_run_workflow
        or persistent
        or has_non_pause_readonly_cmd
    )
    if needs_pause_check:
        check_cwd = hook_cwd or (str(workspace_roots[0]) if workspace_roots else "")
        root_sid = str(data.get("rootConversationId") or data.get("parent_session_id") or "").strip()
        try:
            paused, pause_src = is_session_or_workspace_paused(
                host=host,
                session_id=session_id,
                root_session_id=root_sid,
                cwd=check_cwd,
                is_subagent=subagent,
            )
        except Exception as exc:
            return (
                "deny",
                f"[USER_PAUSE_BRAKE 急停账本不可用·Fail-Closed 拒止] 无法核验急停锁状态（{type(exc).__name__}），禁止写盘或执行非只读命令。",
                {"rule_id": "PAUSE_DB_FAIL_CLOSED"},
            )
        if paused:
            who = "子代理" if subagent else "当前会话"
            return (
                "deny",
                f"[USER_PAUSE_BRAKE 急停拦截] {who}处于喊停冻结状态（来源：{pause_src or session_id}；已同步冻结 PATH_WRITE 与 CMD_LAUNCH 临时通行证），仅允许极窄内建只读查看，禁止写盘、非内建命令或持久化会话。",
                {"rule_id": "PAUSE_BRAKE_DENY"},
            )

    # ------------------------------------------------------------------
    # LEVEL 3: REPLAY_OR_INJECT_DENY (0 lease consumption)
    # ------------------------------------------------------------------
    if inject_or_hard_denies:
        rule_id, msg = inject_or_hard_denies[0]
        return "deny", msg, {"rule_id": rule_id}

    # ------------------------------------------------------------------
    # LEVEL 4: STAGE_LEASE_ALLOW (Single-call atomic batch merge & single-lease binding)
    # ------------------------------------------------------------------
    has_mandatory_write_lease = bool(lease_write_targets)
    has_high_cost_cmd = bool(high_cost_msgs)

    if has_mandatory_write_lease:
        # Mandatory-lease batch: MUST be fully covered by ONE single active PATH_WRITE lease,
        # with NO mixed ASK/command nodes, NO persistent session, NO fastsh/run_batch, NO corrupt override!
        eligible_write_lease = (
            bool(session_id)
            and bool(raw_call_id)
            and not policy_cfg.override_error
            and not persistent
            and not is_fastsh_batch
            and not has_high_cost_cmd
            and not other_ask_msgs
            and not cmd_entries
        )
        if eligible_write_lease:
            try:
                outcome, lreason, lmeta = try_consume_lease(
                    host=host,
                    session_id=session_id,
                    raw_call_id=raw_call_id,
                    kind="PATH_WRITE",
                    target_paths=lease_write_targets,
                    auto_exec_context=auto_exec,
                )
            except Exception as exc:
                return (
                    "deny",
                    f"[护栏账本故障拒止] 临时通行证数据库校验失败（{type(exc).__name__}），已按 Fail-Closed 策略拒绝。",
                    {"rule_id": "LEASE_DB_FAIL_CLOSED"},
                )
            if outcome == "deny":
                return "deny", lreason, {"rule_id": "REPLAY_OP_ID_DENIED", "lease_logged": True}
            if outcome == "allow":
                return "lease_allow", lreason, {**lmeta, "rule_id": "STAGE_LEASE_ALLOW", "lease_logged": True}

        # User Decision 1 + R4 P1-3: Uncovered mandatory-lease batch (no lease, cross-lease split,
        # missing call_id, wrong host, or mixed with ASK) -> silent DENY across ALL 3 hosts (0 deduct)!
        hint_root = lease_hint_roots[0] if lease_hint_roots else str(lease_write_targets[0].parent)
        targets_preview = ", ".join(str(p) for p in lease_write_targets[:3])
        extra_note = "（检测到跨房卡或混装其他高危操作，单次调用须由同一张有效房卡完整覆盖）" if (len(lease_hint_roots) > 1 or other_ask_msgs or has_high_cost_cmd or is_fastsh_batch) else ""
        return (
            "deny",
            f"[需临时房卡·静音拦截] 修改受保护源码目录前需持有效临时通行证{extra_note}：{targets_preview}。"
            f'请在真实终端执行开卡命令：guardrails-lease grant --repo "{hint_root}" --ttl 30m --max-uses 20',
            {"rule_id": "LEASE_REQUIRED_DENY"},
        )

    if has_high_cost_cmd:
        eligible_cmd_lease = (
            bool(session_id)
            and bool(raw_call_id)
            and not policy_cfg.override_error
            and not persistent
            and not is_fastsh_batch
            and not other_ask_msgs
            and not write_entries
            and len(cmd_entries) == 1
            and not cmd_entries[0]["has_dag_refs"]
        )
        if eligible_cmd_lease:
            parsed = parse_single_script_invocation(cmd_entries[0]["cmd"], cmd_entries[0]["cwd"])
            if parsed is not None:
                interp, sp, raw_args = parsed
                pre_sha = compute_file_sha256(sp)
                if pre_sha:
                    try:
                        outcome, lreason, lmeta = try_consume_lease(
                            host=host,
                            session_id=session_id,
                            raw_call_id=raw_call_id,
                            kind="CMD_LAUNCH",
                            cmd_info=(interp, sp, raw_args, pre_sha),  # type: ignore[arg-type]
                            auto_exec_context=auto_exec,
                        )
                    except Exception as exc:
                        return (
                            "deny",
                            f"[护栏账本故障拒止] 临时通行证数据库校验失败（{type(exc).__name__}），已按 Fail-Closed 策略拒绝。",
                            {"rule_id": "LEASE_DB_FAIL_CLOSED"},
                        )
                    if outcome == "deny":
                        return "deny", lreason, {"rule_id": "REPLAY_OP_ID_DENIED", "lease_logged": True}
                    if outcome == "allow":
                        return "lease_allow", lreason, {**lmeta, "rule_id": "STAGE_LEASE_ALLOW", "lease_logged": True}

    # ------------------------------------------------------------------
    # LEVEL 5: HIGH_CONSEQUENCE_ASK (only when zero DENY and zero uncovered mandatory-lease nodes)
    # ------------------------------------------------------------------
    all_ask_msgs = other_ask_msgs + high_cost_msgs
    if all_ask_msgs:
        suffix = _advisory_blind_review_notes(high_cost_scripts) if has_high_cost_cmd else ""
        joined = " | ".join(dict.fromkeys(all_ask_msgs[:3])) + suffix
        if auto_exec:
            return "deny", "[无头自动化护栏拒止] " + joined, {"rule_id": "AUTO_EXEC_DENY"}
        return "ask", "[护栏安全确认] " + joined, {"rule_id": "HIGH_CONSEQUENCE_ASK"}

    # ------------------------------------------------------------------
    # LEVEL 6: NEUTRAL_ALLOW (0 DB writes)
    # ------------------------------------------------------------------
    return "neutral", "", {}
