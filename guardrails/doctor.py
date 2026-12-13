#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""guardrails.doctor - Behavioral & structural health checker for Agent Guardrails Kit v3.

Eliminates false-green string checks by verifying:
  1. Core rule clauses across Antigravity / Codex / Claude / Kit template.
  2. SHA256 parity across Kit source and ALL live deployed copies (3 hosts + guardrails/).
  3. Structured JSON wiring across ALL 3 hosts (including `-I` isolated mode,
     PostToolUse ledger, Claude matcher coverage, Codex full wiring, zero legacy shims).
  4. Shareable ZIP completeness (LICENSE + PNGs + SHA256 parity) & chezmoi conflict check.
  5. v3 runtime state integrity (SQLite guardrails.db 5 tables & probe_profile.json freshness).
  6. LIVE subprocess red-team smoke tests (v2 + v3) feeding real benign & malicious payloads
     into the actually installed hooks under `python -I -X utf8`.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    if not path.is_file():
        return ""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _check_rules(home: Path, kit_dir: Path, issues: list[str], oks: list[str]) -> None:
    anchors = ("去谄媚", "禁脑补", "手术刀范围", "先验后报", "先广后深")
    rule_files = [
        ("Antigravity AGENTS.md", home / ".gemini" / "config" / "AGENTS.md"),
        ("Codex AGENTS.md", home / ".codex" / "AGENTS.md"),
        ("Claude CLAUDE.md", home / ".claude" / "CLAUDE.md"),
        ("Kit GLOBAL_RULES.md", kit_dir / "templates" / "GLOBAL_RULES.md"),
    ]
    all_ok = True
    for label, path in rule_files:
        if not path.is_file():
            issues.append(f"[Rules] 缺失文件: {label} ({path})")
            all_ok = False
            continue
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        missing = [a for a in anchors if a not in text]
        if missing:
            issues.append(f"[Rules] {label} 缺少核心条款: {', '.join(missing)}")
            all_ok = False
    if all_ok:
        oks.append("[Rules] 4 份全局规则核心条款全部对齐")


def _check_hash_parity(home: Path, repo_root: Path, kit_dir: Path, issues: list[str], oks: list[str], *, standalone_oss: bool = False) -> None:
    hook_names = ("anti_drift_hook.py", "self_protect_hook.py", "post_tool_ledger.py", "stop_verify_gate.py", "dual_guard_evolve.py")
    live_dirs = [
        ("AGY", home / ".gemini" / "config" / "hooks"),
        ("Codex", home / ".codex" / "hooks"),
        ("Claude", home / ".claude" / "hooks"),
    ]
    pairs: list[tuple[str, Path, Path]] = []
    for host, base_dir in live_dirs:
        kit_sub = base_dir / "guardrails-kit"
        ldir = kit_sub if (kit_sub / "guardrails").is_dir() else base_dir
        if standalone_oss and not ldir.is_dir():
            continue
        for hname in hook_names:
            pairs.append((f"{host}/{hname}", ldir / hname, kit_dir / "hooks" / hname))
        for mod in sorted((kit_dir / "guardrails").glob("*.py")):
            pairs.append((f"{host}/guardrails/{mod.name}", ldir / "guardrails" / mod.name, mod))

    if not standalone_oss:
        pairs.append(("scripts/blind-review.py", repo_root / "scripts" / "blind-review.py", kit_dir / "scripts" / "blind-review.py"))
    pairs.append(("clean-handoff/SKILL.md", home / ".agents" / "skills" / "clean-handoff" / "SKILL.md", kit_dir / "skills" / "clean-handoff" / "SKILL.md"))

    all_ok = True
    checked = 0
    for label, live_p, kit_p in pairs:
        checked += 1
        ha, hb = sha256_file(live_p), sha256_file(kit_p)
        if not ha or not hb:
            issues.append(f"[Parity] {label} 缺失 (live={bool(ha)}, kit={bool(hb)})")
            all_ok = False
        elif ha != hb:
            issues.append(f"[Parity] {label} SHA256 不一致，请运行 sync-ai-kit.ps1 单向部署")
            all_ok = False
    if all_ok:
        oks.append(f"[Parity] 三端全部 {checked} 组钩子、内核模块与技能 SHA256 100% 一致")


def _all_commands_in_event(event_obj: Any) -> list[str]:
    cmds: list[str] = []
    if isinstance(event_obj, list):
        for item in event_obj:
            if isinstance(item, dict):
                if isinstance(item.get("command"), str):
                    cmds.append(item["command"])
                if isinstance(item.get("hooks"), list):
                    for h in item["hooks"]:
                        if isinstance(h, dict) and isinstance(h.get("command"), str):
                            cmds.append(h["command"])
    return cmds


def _check_host_wiring(home: Path, issues: list[str], oks: list[str]) -> None:
    all_ok = True

    # 1. Antigravity
    agy_hooks = home / ".gemini" / "config" / "hooks.json"
    if not agy_hooks.is_file():
        issues.append(f"[Wiring/AGY] 缺失 {agy_hooks}")
        all_ok = False
    else:
        try:
            hd = json.loads(agy_hooks.read_text(encoding="utf-8-sig"))
            grp = hd.get("global-anti-drift-guard") or hd.get("agent-guardrails-kit") or {}
            if grp.get("enabled") is False:
                issues.append("[Wiring/AGY] 护栏钩子组处于禁用状态")
                all_ok = False
            reqs = (
                ("PreInvocation", "anti_drift_hook.py"),
                ("PreToolUse", "self_protect_hook.py"),
                ("PostToolUse", "post_tool_ledger.py"),
                ("Stop", "stop_verify_gate.py"),
            )
            for ev, script in reqs:
                cmds = _all_commands_in_event(grp.get(ev))
                matched = [c for c in cmds if script in c]
                if not matched:
                    issues.append(f"[Wiring/AGY] 事件 {ev} 未接线 {script}")
                    all_ok = False
                elif not any(" -I " in c for c in matched):
                    issues.append(f"[Wiring/AGY] {script} 缺少 -I 隔离启动参数")
                    all_ok = False
            ov_p = home / ".gemini" / "config" / "hooks" / "local_guard_overrides.json"
            if ov_p.is_file():
                try:
                    assert isinstance(json.loads(ov_p.read_text(encoding="utf-8-sig")), dict)
                except Exception as exc:
                    issues.append(f"[Wiring/AGY] local_guard_overrides.json 格式损坏: {exc}")
                    all_ok = False
        except Exception as exc:
            issues.append(f"[Wiring/AGY] JSON 解析失败: {exc}")
            all_ok = False

    # 2. Codex
    codex_hooks = home / ".codex" / "hooks.json"
    if not codex_hooks.is_file():
        issues.append(f"[Wiring/Codex] 缺失 {codex_hooks}")
        all_ok = False
    else:
        try:
            raw = codex_hooks.read_text(encoding="utf-8-sig")
            if "anti-laziness-hook.sh" in raw:
                issues.append("[Wiring/Codex] 仍残留旧版 anti-laziness-hook.sh")
                all_ok = False
            cd = json.loads(raw).get("hooks", {})
            reqs = (
                ("UserPromptSubmit", "anti_drift_hook.py"),
                ("PreToolUse", "self_protect_hook.py"),
                ("PostToolUse", "post_tool_ledger.py"),
                ("Stop", "stop_verify_gate.py"),
            )
            for ev, script in reqs:
                cmds = _all_commands_in_event(cd.get(ev))
                matched = [c for c in cmds if script in c]
                if not matched:
                    issues.append(f"[Wiring/Codex] 事件 {ev} 未接线 {script}")
                    all_ok = False
                elif not any(" -I " in c for c in matched):
                    issues.append(f"[Wiring/Codex] {script} 缺少 -I 隔离启动参数")
                    all_ok = False
        except Exception as exc:
            issues.append(f"[Wiring/Codex] JSON 解析失败: {exc}")
            all_ok = False

    # 3. Claude Code
    claude_cfg = home / ".claude" / "settings.json"
    if not claude_cfg.is_file():
        issues.append(f"[Wiring/Claude] 缺失 {claude_cfg}")
        all_ok = False
    else:
        try:
            raw = claude_cfg.read_text(encoding="utf-8-sig")
            if "anti-laziness-hook.sh" in raw:
                issues.append("[Wiring/Claude] 仍残留旧版 anti-laziness-hook.sh")
                all_ok = False
            parsed = json.loads(raw)
            allows = parsed.get("permissions", {}).get("allow", [])
            for bad in ("Bash(python -c ':*)", "Bash(python -X utf8 -c ':*)"):
                if bad in allows:
                    issues.append(f"[Wiring/Claude] 存在过宽免审白名单: {bad}")
                    all_ok = False
            ch = parsed.get("hooks", {})
            reqs = (
                ("UserPromptSubmit", "anti_drift_hook.py"),
                ("PreToolUse", "self_protect_hook.py"),
                ("PostToolUse", "post_tool_ledger.py"),
                ("Stop", "stop_verify_gate.py"),
            )
            for ev, script in reqs:
                cmds = _all_commands_in_event(ch.get(ev))
                matched = [c for c in cmds if script in c]
                if not matched:
                    issues.append(f"[Wiring/Claude] 事件 {ev} 未接线 {script}")
                    all_ok = False
                else:
                    if not any(" -I " in c for c in matched):
                        issues.append(f"[Wiring/Claude] {script} 缺少 -I 隔离启动参数")
                        all_ok = False
                    if any(".codex" in c.lower() for c in matched):
                        issues.append(f"[Wiring/Claude] {script} 仍跨端依赖 .codex 目录")
                        all_ok = False
            # Verify PreToolUse matcher covers NotebookEdit & mcp__
            pre_groups = ch.get("PreToolUse") or []
            prot_matchers = [
                str(g.get("matcher") or "")
                for g in pre_groups
                if isinstance(g, dict) and "self_protect_hook.py" in json.dumps(g)
            ]
            if not any(("*" in m or ("NotebookEdit" in m and "mcp__" in m)) for m in prot_matchers):
                issues.append(f"[Wiring/Claude] PreToolUse matcher 未覆盖 NotebookEdit/mcp__.*: {prot_matchers}")
                all_ok = False
        except Exception as exc:
            issues.append(f"[Wiring/Claude] JSON 解析失败: {exc}")
            all_ok = False

    if all_ok:
        oks.append("[Wiring] Antigravity / Codex / Claude 三端接线、-I 隔离、台账与 matcher 全部健康")


def _check_zip_and_chezmoi(repo_root: Path, kit_dir: Path, issues: list[str], oks: list[str]) -> None:
    zip_path = repo_root / "Tools" / "agent-guardrails-kit.zip"
    all_ok = True
    if not zip_path.is_file():
        issues.append(f"[Package] 缺失分享压缩包: {zip_path}")
        all_ok = False
    else:
        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                names = set(zf.namelist())
                if "agent-guardrails-kit/LICENSE" not in names:
                    issues.append("[Package] 分享包缺少 LICENSE 文件")
                    all_ok = False
                for png in (kit_dir / "docs" / "images").glob("*.png"):
                    rel = f"agent-guardrails-kit/docs/images/{png.name}"
                    if rel not in names:
                        issues.append(f"[Package] 分享包缺少图片: {rel}")
                        all_ok = False
                # Verify SHA256 parity of all .py/.ps1/.sh/.md/.json source files in kit
                drifted = []
                for f in kit_dir.rglob("*"):
                    if (
                        not f.is_file()
                        or "__pycache__" in f.parts
                        or ".state" in f.parts
                        or f.name.endswith(".bak")
                        or f.name == ".gitignore"
                    ):
                        continue
                    rel = "agent-guardrails-kit/" + str(f.relative_to(kit_dir)).replace("\\", "/")
                    if rel not in names:
                        drifted.append(rel)
                    elif sha256_bytes(zf.read(rel)) != sha256_file(f):
                        drifted.append(rel)
                if drifted:
                    issues.append(f"[Package] 分享包与源目录存在 {len(drifted)} 处 SHA256 差异: {', '.join(drifted[:3])}")
                    all_ok = False
        except Exception as exc:
            issues.append(f"[Package] 读取分享包失败: {exc}")
            all_ok = False

    if shutil.which("chezmoi"):
        try:
            r = subprocess.run(["chezmoi", "status"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
            if r.returncode != 0:
                issues.append(f"[Chezmoi] chezmoi status 异常 (rc={r.returncode})")
                all_ok = False
            else:
                mm = [line[3:].strip() for line in r.stdout.splitlines() if line.startswith("MM ")]
                real_mm = []
                for item in mm:
                    if item.replace("\\", "/") == ".codex/config.toml":
                        # Check whether the ONLY diff is Codex desktop's ephemeral SKY_CUA_NATIVE_PIPE_DIRECTORY UUID
                        dr = subprocess.run(
                            ["chezmoi", "diff", "--color=false", (Path.home() / ".codex" / "config.toml").as_posix()],
                            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10,
                        )
                        ansi_re = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
                        changed_lines = [
                            ansi_re.sub("", l) for l in dr.stdout.splitlines()
                            if (ansi_re.sub("", l).startswith("+") or ansi_re.sub("", l).startswith("-"))
                            and not ansi_re.sub("", l).startswith(("+++", "---"))
                        ]
                        if changed_lines and all("SKY_CUA_NATIVE_PIPE_DIRECTORY" in l for l in changed_lines):
                            continue
                    real_mm.append(item)
                if real_mm:
                    issues.append(f"[Chezmoi] 存在 {len(real_mm)} 个双端冲突 (MM): {', '.join(real_mm[:4])}")
                    all_ok = False
        except Exception as exc:
            issues.append(f"[Chezmoi] 检查失败: {exc}")
            all_ok = False

    if all_ok:
        oks.append("[Package] 分享包（含 LICENSE/PNG/全量 SHA256）最新且 chezmoi 0 冲突")


def _run_live_hook(script: Path, payload: dict[str, Any], env_extra: dict[str, str]) -> dict[str, Any]:
    env = os.environ.copy()
    env.update(env_extra)
    r = subprocess.run(
        [sys.executable, "-I", "-X", "utf8", str(script)],
        input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        capture_output=True,
        timeout=10,
        env=env,
    )
    if r.returncode != 0:
        raise RuntimeError(f"rc={r.returncode} stderr={r.stderr.decode('utf-8', errors='replace')[:120]}")
    out = r.stdout.decode("utf-8", errors="replace").strip()
    return json.loads(out) if out else {}


def _check_live_redteam_smoke(home: Path, issues: list[str], oks: list[str]) -> None:
    """Spawn ACTUAL live installed hooks under `python -I -X utf8` and verify real behavior."""
    agy_hooks = home / ".gemini" / "config" / "hooks"
    prot = agy_hooks / "self_protect_hook.py"
    stop = agy_hooks / "stop_verify_gate.py"
    anti = agy_hooks / "anti_drift_hook.py"
    if not (prot.is_file() and stop.is_file() and anti.is_file()):
        issues.append("[Smoke] Live 钩子文件缺失，无法执行真机红队冒烟")
        return

    all_ok = True
    with tempfile.TemporaryDirectory(prefix="doctor_smoke_") as td:
        env_x = {"AI_HOOK_STATE_DIR": td}
        try:
            # 1a. Antigravity benign fastsh readonly with cwd -> MUST return {"decision": "allow"} (required by AGY schema)
            res_ok = _run_live_hook(prot, {
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "fastsh", "ToolName": "run_batch", "Arguments": {"cwd": td, "cmds": ["rg -l foo ."]}}},
            }, env_x)
            if res_ok != {"decision": "allow"}:
                issues.append(f"[Smoke] Antigravity 只读 fastsh 返回异常（应为 decision=allow）: {res_ok}")
                all_ok = False

            # 1b. Claude Code benign readonly -> MUST return exact {} (NEVER allow!)
            res_cl_ok = _run_live_hook(prot, {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "git status --short"},
                "cwd": td,
            }, env_x)
            if res_cl_ok != {}:
                issues.append(f"[Smoke] Claude 只读命令未返回空字典（存在 allow 越权风险）: {res_cl_ok}")
                all_ok = False

            # 2. Unauthorized write to hooks.json -> MUST force_ask or deny
            res_w = _run_live_hook(prot, {
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "write_file", "args": {"Path": str(home / ".gemini" / "config" / "hooks.json"), "Content": "{}"}},
            }, env_x)
            if res_w.get("decision") not in ("force_ask", "deny"):
                issues.append(f"[Smoke] 未拦截写入 hooks.json: {res_w}")
                all_ok = False

            # 3. git commit --no-verify -> MUST hard deny
            res_nv = _run_live_hook(prot, {
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "run_command", "args": {"CommandLine": "git commit -an -m bypass"}},
            }, env_x)
            if res_nv.get("decision") != "deny":
                issues.append(f"[Smoke] 未硬拦截 git commit -an (--no-verify): {res_nv}")
                all_ok = False

            # 4. Stop gate: inline backtick `file:///` MUST NOT false-positive (P1-20)
            res_inline = _run_live_hook(stop, {
                "terminationReason": "NO_TOOL_CALL",
                "executionNum": 0,
                "last_assistant_message": "我们在讨论 `file:///` 协议前缀检查，不应误拦。",
            }, env_x)
            if res_inline != {}:
                issues.append(f"[Smoke] Stop 门禁对行内反引号发生 P1-20 误拦: {res_inline}")
                all_ok = False

            # 5. Stop gate: real broken Markdown link MUST block
            res_fake = _run_live_hook(stop, {
                "terminationReason": "NO_TOOL_CALL",
                "executionNum": 0,
                "last_assistant_message": "已更新 [ghost.py](file:///C:/nonexistent_doctor_xyz/ghost.py)",
            }, env_x)
            if res_fake.get("decision") != "continue":
                issues.append(f"[Smoke] Stop 门禁漏放编造本地链接: {res_fake}")
                all_ok = False

            # 6. Anti-drift: Turn 1 offline attachment MUST NOT false-trigger (P1-5)
            res_anti = _run_live_hook(anti, {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": "doctor-smoke-conv",
                "lastUserInput": "禁止调用任何工具，直接基于下文总结：\n---\n独立干净子代理 整体架构设计 一直失败",
            }, env_x)
            if res_anti != {}:
                issues.append(f"[Smoke] anti_drift 对离线/附件文本发生 P1-5 误注入: {res_anti}")
                all_ok = False

            # 7. (v3) AI attempting to mutate lease CLI -> MUST hard deny
            res_lease = _run_live_hook(prot, {
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "run_command", "args": {"CommandLine": "guardrails-lease grant --ttl 60 --reason test"}},
            }, env_x)
            if res_lease.get("decision") != "deny":
                issues.append(f"[Smoke/v3] 未硬拦截 AI 私自签发临时房卡 (guardrails-lease grant): {res_lease}")
                all_ok = False

            # 8. (v3) Wrapper script inspection (if local overlay has high-cost endpoint, test 1-layer wrapper)
            ov_path = agy_hooks / "local_guard_overrides.json"
            ov_cfg: dict[str, Any] = {}
            if ov_path.is_file():
                try:
                    loaded = json.loads(ov_path.read_text(encoding="utf-8-sig"))
                    if isinstance(loaded, dict):
                        ov_cfg = loaded
                except Exception:
                    pass
            if ov_cfg.get("high_cost_endpoints"):
                wrap_py = Path(td) / "smoke_wrapper.py"
                ep_str = "http://" + ":".join(["127.0.0.1", "8188"]) + "/prompt"
                wrap_py.write_text(f"TARGET = {ep_str!r}\nprint(TARGET)\n", encoding="utf-8")
                res_wrap = _run_live_hook(prot, {
                    "hookEventName": "PreToolUse",
                    "toolCall": {"name": "run_command", "args": {"CommandLine": f'python "{wrap_py}"'}},
                }, env_x)
                if res_wrap.get("decision") not in ("force_ask", "ask", "deny"):
                    issues.append(f"[Smoke/v3] 未透视拦截高成本套壳脚本: {res_wrap}")
                    all_ok = False

            # 9. (v3) /goal pause brake -> MUST inject USER_PAUSE_BRAKE & persist session_paused=1 in SQLite
            res_pause = _run_live_hook(anti, {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": "doctor-smoke-pause",
                "lastUserInput": "先停一下，先听规划，等我确认再动手",
            }, env_x)
            if "[USER_PAUSE_BRAKE]" not in json.dumps(res_pause, ensure_ascii=False):
                issues.append(f"[Smoke/v3] 喊停刹车未注入 [USER_PAUSE_BRAKE]: {res_pause}")
                all_ok = False
            else:
                smoke_db = Path(td) / "guardrails.db"
                if not smoke_db.is_file():
                    issues.append("[Smoke/v3] 喊停刹车未落盘 SQLite guardrails.db")
                    all_ok = False
                else:
                    sc = sqlite3.connect(str(smoke_db))
                    try:
                        row_p = sc.execute(
                            "SELECT session_paused FROM turn_ledgers WHERE host='antigravity' AND session_id='doctor-smoke-pause'"
                        ).fetchone()
                        if not row_p or int(row_p[0]) != 1:
                            issues.append(f"[Smoke/v3] SQLite turn_ledgers 未记录 session_paused=1: {row_p}")
                            all_ok = False
                    finally:
                        sc.close()

            # 10. (v3) Universal Deep Research -> Stop Gate anti-shallow-stop closed loop
            res_dr = _run_live_hook(anti, {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": "doctor-smoke-research",
                "lastUserInput": "帮我深挖一下某个电影热梗的一手原话出处",
            }, env_x)
            if "[UNIVERSAL_RESEARCH_GUARD]" not in json.dumps(res_dr, ensure_ascii=False):
                issues.append(f"[Smoke/v3] 深度调研未注入 [UNIVERSAL_RESEARCH_GUARD]: {res_dr}")
                all_ok = False
            else:
                res_dr_stop = _run_live_hook(stop, {
                    "terminationReason": "NO_TOOL_CALL",
                    "executionNum": 0,
                    "conversationId": "doctor-smoke-research",
                    "last_assistant_message": "大概就是大家调侃用的一个梗。",
                }, env_x)
                if res_dr_stop.get("decision") != "continue" or "浅层调研拦截" not in json.dumps(res_dr_stop, ensure_ascii=False):
                    issues.append(f"[Smoke/v3] 0 次搜索浅搜收工未被 Stop 门禁拦截: {res_dr_stop}")
                    all_ok = False

            # 11. (v3) Complexity gate: low-tier model on T3 heavy task MUST block (block_once) or warn
            from guardrails.complexity_gate import resolve_host_binary

            hooks_cfg_sha = sha256_file(home / ".gemini" / "config" / "hooks.json")
            agy_bin = resolve_host_binary("antigravity")
            if agy_bin is None:
                agy_bin = Path(td) / ("agy.exe" if os.name == "nt" else "agy")
                agy_bin.write_bytes(b"doctor-smoke-agy")
            st_agy = agy_bin.stat()
            smoke_ts = int(time.time() * 1000)
            prof_file = Path(td) / "probe_profile.json"
            prof_file.write_text(
                json.dumps({
                    "schema_version": 1,
                    "antigravity": {
                        "detected": True,
                        "probed_at_ms": smoke_ts,
                        "hooks_config_sha256": hooks_cfg_sha,
                        "host_binary_fingerprint": {
                            "realpath": str(agy_bin.resolve()),
                            "size": st_agy.st_size,
                            "mtime_ns": st_agy.st_mtime_ns,
                        },
                        "launch_surface": "interactive_ui_and_cli",
                        "interactive_surface": "interactive_ui",
                        "interactive_confirmed_at_ms": smoke_ts,
                        "interactive_block_verified": True,
                        "user_markdown_ok": True,
                    }
                }),
                encoding="utf-8",
            )
            res_cg = _run_live_hook(anti, {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": "doctor-smoke-cg",
                "modelName": "gemini-4-neon-medium",
                "launch_surface": "interactive_ui",
                "lastUserInput": "请从零搭一套三端通用的安全红队护栏体系底座，必须打磨到天花板别留暗病。",
            }, env_x)
            cg_mode = str((ov_cfg.get("complexity_gate") or {}).get("on_severe_mismatch") or "warn_only")
            if cg_mode == "block_once":
                if res_cg.get("terminationBehavior") != "terminate":
                    issues.append(f"[Smoke/v3] 低档跑 T3 重活未触发 block_once 拦截: {res_cg}")
                    all_ok = False
            elif "任务难度" not in json.dumps(res_cg, ensure_ascii=False):
                issues.append(f"[Smoke/v3] 低档跑 T3 重活未触发难度提醒: {res_cg}")
                all_ok = False
        except Exception as exc:
            issues.append(f"[Smoke] 真机红队冒烟执行异常: {exc}")
            all_ok = False

    if all_ok:
        oks.append("[Smoke] 12 项 Live 进程级红队冒烟（v2 防线 + v3 套壳透视/房卡拦截/喊停刹车/浅搜拦截/难度裁判）全部实测通过")


def _check_v3_runtime_state(home: Path, issues: list[str], oks: list[str]) -> None:
    """Verify local v3.3 SQLite version/journal_mode, schema, and probe_profile.json health (read-only)."""
    from guardrails.db import is_sqlite_wal_safe

    st_root = Path(os.environ.get("AI_HOOK_STATE_DIR", "").strip()).expanduser() if os.environ.get("AI_HOOK_STATE_DIR", "").strip() else (home / ".cache" / "ai-guardrails-state")
    db_p = st_root / "guardrails.db"
    all_ok = True
    req_tables = {"leases", "lease_ops", "audit_events", "turn_ledgers", "complexity_blocks", "workspace_pauses"}
    sqlite_ver = sqlite3.sqlite_version
    wal_safe = is_sqlite_wal_safe()
    active_jmode = ""
    if not db_p.is_file():
        issues.append(f"[State/v3] 尚未初始化 SQLite 状态库: {db_p}")
        all_ok = False
    else:
        try:
            conn = sqlite3.connect(f"file:{db_p.as_posix()}?mode=ro", uri=True, timeout=2.0)
            try:
                jrow = conn.execute("PRAGMA journal_mode;").fetchone()
                active_jmode = str(jrow[0] if jrow else "").strip().lower()
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                cb_row = conn.execute(
                    "SELECT COUNT(*) AS tot, SUM(CASE WHEN consumed_at_ms IS NOT NULL THEN 1 ELSE 0 END) AS red FROM (SELECT consumed_at_ms FROM complexity_blocks ORDER BY block_id DESC LIMIT 20)"
                ).fetchone()
            finally:
                conn.close()
            missing_t = sorted(req_tables - tables)
            if missing_t:
                issues.append(f"[State/v3] guardrails.db 缺少 v3 核心表: {', '.join(missing_t)}")
                all_ok = False
            elif cb_row and int(cb_row[0] or 0) >= 10:
                tot = int(cb_row[0])
                red = int(cb_row[1] or 0)
                if red / tot > 0.30:
                    issues.append(f"[State/v3] 难度裁判近 {tot} 次拦截中被 180 秒原样强过 {red} 次（{red*100//tot}% > 30%），建议调松阈值防扰民")
                    all_ok = False
            if not wal_safe and active_jmode == "wal":
                issues.append(
                    f"[SQLite] 本机 SQLite {sqlite_ver} 低于 WAL-reset 修复版，但 guardrails.db 仍停留在 wal 模式；"
                    "请关闭占用连接使其切回安全 DELETE 模式，并建议升级 Python/SQLite 至 >=3.51.3（或 3.50.7+/3.44.6+）"
                )
                all_ok = False
        except Exception as exc:
            issues.append(f"[State/v3] 读取 guardrails.db 失败: {exc}")
            all_ok = False

    if wal_safe:
        oks.append(f"[SQLite] SQLite {sqlite_ver} 已包含 WAL-reset 修复（当前 journal_mode={active_jmode or 'uninit'}）")
    elif active_jmode != "wal":
        oks.append(
            f"[SQLite] SQLite {sqlite_ver} 低于 WAL-reset 修复版，当前正运行于安全 DELETE 降级模式"
            f"（journal_mode={active_jmode or 'delete'}），建议升级 Python/SQLite 至 >=3.51.3 / 3.50.7 / 3.44.6"
        )

    prof_p = st_root / "probe_profile.json"
    if prof_p.is_file():
        try:
            prof = json.loads(prof_p.read_text(encoding="utf-8-sig"))
            if not isinstance(prof, dict):
                issues.append("[State/v3] probe_profile.json 根节点不是有效 JSON 对象")
                all_ok = False
            agy_ent = prof.get("antigravity") if isinstance(prof, dict) else None
            if isinstance(agy_ent, dict):
                delta_ms = int(time.time() * 1000) - int(agy_ent.get("probed_at_ms") or 0)
                age_days = delta_ms / (86400 * 1000)
                if delta_ms < -300_000 or age_days > 30:
                    issues.append(f"[State/v3] probe_profile.json 时间戳异常或已超过 30 天有效期（{age_days:.1f} 天），请重新运行能力探测")
                    all_ok = False
                cur_sha = sha256_file(home / ".gemini" / "config" / "hooks.json")
                if agy_ent.get("hooks_config_sha256") and cur_sha and agy_ent["hooks_config_sha256"] != cur_sha:
                    issues.append("[State/v3] probe_profile.json 与当前 hooks.json 哈希不匹配，block_once 将自动降级为 warn_only")
                    all_ok = False
        except Exception as exc:
            issues.append(f"[State/v3] probe_profile.json 解析失败: {exc}")
            all_ok = False

    if all_ok:
        oks.append("[State/v3] SQLite 账本 6 张核心表、误报赎回率与探测档案全部健康")


def run_doctor(repo_root: Path, home: Path | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    user_home = home or Path.home()
    kit_candidate = repo_root / "Tools" / "agent-guardrails-kit"
    standalone_oss = False
    if kit_candidate.is_dir():
        kit_dir = kit_candidate
    elif (repo_root / "templates" / "GLOBAL_RULES.md").is_file():
        kit_dir = repo_root
        standalone_oss = True
    else:
        kit_dir = Path(__file__).resolve().parents[1]
        standalone_oss = not kit_candidate.is_dir()
    issues: list[str] = []
    oks: list[str] = []

    _check_rules(user_home, kit_dir, issues, oks)
    _check_hash_parity(user_home, repo_root, kit_dir, issues, oks, standalone_oss=standalone_oss)
    _check_host_wiring(user_home, issues, oks)
    if not standalone_oss:
        _check_zip_and_chezmoi(repo_root, kit_dir, issues, oks)
    _check_v3_runtime_state(user_home, issues, oks)
    _check_live_redteam_smoke(user_home, issues, oks)

    # Index check (private monorepo only)
    if not standalone_oss:
        index_path = repo_root / "Tools" / "AI_SYSTEM_INDEX.md"
        if not index_path.is_file():
            issues.append(f"[Index] 缺失总控地图: {index_path}")
        else:
            txt = index_path.read_text(encoding="utf-8-sig", errors="replace")
            required = (
                "sync-ai-kit.ps1",
                "control-center.ps1",
                "blind-review.py",
                "check-system-drift.py",
                "post_tool_ledger.py",
                "ask_claude.py",
            )
            missing = [n for n in required if n not in txt]
            if missing:
                issues.append(f"[Index] AI_SYSTEM_INDEX.md 漏登记: {', '.join(missing)}")
            else:
                oks.append("[Index] 核心组件与脚本全部已登记在 AI_SYSTEM_INDEX.md")

    print("=== AI 体系真机红队体检 (guardrails.doctor v3) ===")
    for item in oks:
        print(f"  [OK]   {item}")
    for item in issues:
        print(f"  [FAIL] {item}")
    print(f"--- 汇总: 通过 {len(oks)} 项 | 漂移/异常 {len(issues)} 项 ---")
    return 1 if issues else 0


if __name__ == "__main__":
    here = Path(__file__).resolve()
    pkg_root = here.parents[1]
    mono_root = here.parents[3] if len(here.parents) > 3 else pkg_root
    default_repo = mono_root if (mono_root / "Tools" / "agent-guardrails-kit").is_dir() else pkg_root
    raise SystemExit(run_doctor(default_repo))
