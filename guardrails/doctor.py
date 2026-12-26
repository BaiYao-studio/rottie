#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""guardrails.doctor - Behavioral & structural health checker for Agent Guardrails Kit v3.

doc_checked_at: 2026-12-25
freshness_days: 45

Eliminates false-green string checks by verifying:
  1. Core rule clauses across Antigravity / Codex / Claude / Kit template.
  2. SHA256 parity across Kit source and ALL live deployed copies (enabled hosts + guardrails/).
  3. Structured JSON wiring across enabled hosts (including `-I` isolated mode,
     PostToolUse ledger, Claude matcher coverage, Codex full wiring, zero legacy shims).
  4. Shareable ZIP completeness (LICENSE + PNGs + SHA256 parity) & chezmoi conflict check.
  5. v3 runtime state integrity (SQLite guardrails.db 5 tables & probe_profile.json freshness).
  6. LIVE subprocess red-team smoke tests (v2 + v3) feeding real benign & malicious payloads
     into the actually installed hooks under `python -I -S -B -X utf8`.
"""
from __future__ import annotations

import ast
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

INCLUDE_LOCAL_CLAUDE = os.environ.get("GUARDRAILS_INCLUDE_LOCAL_CLAUDE", "").strip() == "1"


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


# Pure document checks only. The daily digest must not run the full live doctor.
def check_managed_rules(sync, repo: Path) -> dict:
    home, root = sync.OWNER_HOME, sync.ROOT
    safe, read = sync.assert_safe_path, sync.read_safe_file
    config = home / ".gemini/config"
    entry, global_md = root / "AGENTS.md", root / "rules/global.md"
    claude = home / ".claude/CLAUDE.md"
    agy = config / "AGENTS.md"
    missing, drift, over, review = set(), set(), [], set()
    sizes = {}
    cache = {}

    def data(p):
        if p not in cache:
            try:
                cache[p] = read(p)[0]
            except FileNotFoundError:
                safe(p)
                if p.exists():
                    raise
                missing.add(p)
                cache[p] = b""
        return cache[p]

    def budget(name, paths, limit):
        parts = [data(p) for p in paths]
        size = sum(map(len, parts))
        sizes[name] = (sum(len(b.decode("utf-8-sig")) for b in parts), size)
        if size > limit:
            over.append(name)

    def compare(src, dst):
        left, right = data(src), data(dst)
        if src not in missing and dst not in missing and left != right:
            drift.add(dst)

    modules = [p for p in safe(config / "rules").glob("*.md")
               if re.search(r"(?mi)^trigger:\s*['\"]?always_on\b", data(p).decode("utf-8-sig"))]
    extras = [p for p in (config.parent / "AGENTS.md", config.parent / "GEMINI.md",
                           config / "GEMINI.md") if safe(p).is_file()]
    budget("入口", [entry], 1500)
    budget("总铁律", [global_md], 5000)
    if INCLUDE_LOCAL_CLAUDE:
        budget("Claude", [claude], 7500)
    budget("Antigravity", [agy, *extras, *modules], 12500)
    if INCLUDE_LOCAL_CLAUDE:
        compare(repo / "configs/chezmoi/dot_claude/CLAUDE.md", claude)
    homes = sync.discover_homes()
    if not homes:
        raise ValueError("no managed homes")
    for slot in homes:
        compare(entry, slot / "AGENTS.md")
        compare(global_md, slot / "rules/global.md")
        override = slot / "AGENTS.override.md"
        if safe(override).is_file() and data(override).strip():
            review.add(override)

    # Check only local, explicit document references within approved roots.
    for p in (entry, global_md, *((claude,) if INCLUDE_LOCAL_CLAUDE else ()), agy, *extras, *modules):
        if p in missing:
            continue
        text = data(p).decode("utf-8-sig")
        if not text.strip():
            review.add(p)
        for name in re.findall(r"\|\s*\x60([a-z][a-z0-9-]{0,63})\x60", text if p == global_md else ""):
            target = sync.SKILLS_ROOT / name / "SKILL.md"
            if not safe(target).is_file():
                missing.add(target)
        links = re.findall(r"\]\(([^()\r\n#]+\.md)(?:#[^)]*)?\)", text, re.I)
        links += re.findall(r"\x60([A-Za-z]:[\\\/][^\x60\r\n<>*?]+?\.(?:md|py|ps1))\x60", text, re.I)
        for link in links:
            if re.match(r"(?i)^(?:[a-z][a-z0-9+.-]+:|[\\/]{2})", link):
                continue  # Web and network targets are outside this local check.
            path = Path(link)
            if ".." in path.parts or (path.drive and not path.is_absolute()):
                continue
            target = p.parent / path
            if any(target.is_relative_to(r) for r in (root, sync.SKILLS_ROOT, repo / "scripts", config, *((claude.parent,) if INCLUDE_LOCAL_CLAUDE else ()))):
                if not safe(target).is_file():
                    missing.add(target)

    for p in ((agy, claude, global_md) if INCLUDE_LOCAL_CLAUDE else (agy, global_md)):
        if p not in missing and _missing_clauses(data(p).decode("utf-8-sig"), split=p in (agy, global_md)):
            review.add(p)
    # The digest accepts only four labels in "over". Keep that contract: new map
    # warnings use the existing review/missing counters and provide precise detail here.
    issues = []
    index, registry = repo / "Tools/AI_SYSTEM_INDEX.md", repo / "自动化/registry.json"
    try:
        # A standalone rules installation need not ship the owner's private inventory.
        if index.name in data(entry).decode("utf-8-sig") or safe(index).exists() or safe(registry).exists():
            raw, jobs = data(index), data(registry)
            if index not in missing:
                text = raw.decode("utf-8-sig")
                sizes[index.name] = (len(text), len(raw))
                if len(raw) > 6144:
                    issues.append(f"{index.name} 偏长（{len(raw)} > 6144 字节）")
                broken = _check_system_index(sync, repo, text, jobs if registry not in missing else None, issues)
                if issues:
                    review.add(index)
                missing.update(broken)
                issues.extend(f"路径失效 {p.name}" for p in sorted(broken))
            issues.extend(f"路径失效 {p.name}" for p in (index, registry) if p in missing)
    except (OSError, ValueError) as exc:
        review.add(index)
        issues.append(f"地图或登记表未核实（{type(exc).__name__}）")
    return dict(sizes=sizes, over=over, missing=len(missing), drift=len(drift),
                review=len(review), index_issues=issues)


def _check_system_index(sync, repo: Path, text: str, jobs: bytes | None, issues: list[str]) -> set[Path]:
    """Inspect local references and task rows only. Never run a task or open a linked file."""
    from datetime import date

    header = re.match(r"---\r?\n(.*?)^---[ \t]*\r?$", text, re.M | re.S)
    fields = header[1] if header else ""
    try:
        checked, = re.findall(r"^doc_checked_at:[ \t]*(.*)$", fields, re.M)
        days, = re.findall(r"^freshness_days:[ \t]*(.*)$", fields, re.M)
        if not re.fullmatch(r"\d{4}-\d\d-\d\d", checked.strip()) or days.strip() != "45":
            raise ValueError
        age = (date.today() - date.fromisoformat(checked.strip())).days
        if age < 0:
            raise ValueError
        if age > 45:
            issues.append(f"地图已过期（{age} 天，限 45 天）")
    except ValueError:
        issues.append("地图保鲜标签无效，须有核对日期和 45 天期限")

    root, safe = sync.ROOT, sync.assert_safe_path
    file_types = {".md", ".py", ".ps1", ".json", ".js", ".css", ".mjs", ".cmd", ".exe", ".log", ".vbs"}
    personal = root.parent / "local-scheduler"
    broken = set()
    refs = {}

    def target(value, base):
        # Backticks are repo-relative. Markdown destinations are document-relative.
        value = value.split("#", 1)[0].strip().replace("\\", "/")
        if not value or value.startswith("//") or re.match(r"(?i)^[a-z][a-z0-9+.-]+:", value):
            return None
        path = Path(value)
        if path.anchor and not path.is_absolute():
            return None
        p = Path(os.path.normpath(base / path))
        if not path.is_absolute() and not p.is_relative_to(repo):
            issues.append("地图相对路径超出仓库")
            return None
        try:
            # Only stat the report mirror and its directory. Logs remain excluded from reads.
            if p in (root / "logs", root / "logs/系统总汇报-最新.md") and "logs" in getattr(sync, "DENY_SEGMENTS", ()):
                safe(p, check_deny=False)
            else:
                safe(p)
            if not (p.is_file() if p.suffix.lower() in file_types else p.exists()):
                broken.add(p)
        except (OSError, ValueError):
            issues.append(f"路径未核实 {p.name}")
            return None
        return p

    # Commented-out rows must not satisfy coverage or create false dead links.
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    for code, link in re.findall(r"\x60([^\x60\r\n]+)\x60|\]\(([^()\r\n]+)\)", text):
        if link:
            target(link.strip("<>"), repo / "Tools")
        elif "/" in code or "\\" in code or Path(code).suffix.lower() in file_types:
            refs[code] = target(code, repo)

    # Only explicit inventory rows count. Mentioning a task elsewhere cannot hide a gap.
    listed = {}
    wrapper_rows = {}
    pattern = r"^[ \t]*\|[ \t]*\x60?((?:DSH|Sched)-[\w-]+)\x60?[ \t]*\|([^\r\n]*)"
    for name, row in re.findall(pattern, text, re.M):
        if name in listed:
            issues.append(f"重复 {name}")
        paths = re.findall(r"\x60([^\x60\r\n]+)\x60", row)
        listed[name] = refs.get(paths[-1]) if paths else None
        action = re.search(r"\x60([^\x60]+)\x60\s+([a-z]+)\s*→\s*\x60", row)
        if action and len(paths) == 2:
            wrapper_rows[name] = (refs.get(action[1]), action[2])

    expected = {}
    wrappers = {}
    registry = {}
    try:
        registry = json.loads(jobs or b"")
        entries = registry["scripts"]
        if not isinstance(entries, list):
            raise ValueError
        seen = set()
        for item in entries:
            task = item["id"]
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", task) or task.casefold() in seen:
                raise ValueError
            seen.add(task.casefold())
            if not isinstance(item["enabled"], bool):
                raise ValueError
            if not item["enabled"] or item.get("schedule") == "manual":
                continue
            script = Path(item["path"].replace("\\", "/"))
            if not script.parts or script.anchor or ".." in script.parts:
                raise ValueError
            name = "DSH-" + task
            expected[name] = repo / script
            if name == "DSH-model-release-weekly-radar":
                if (item.get("job") != "model" or Path(item.get("entry", "")) != root / "weekly_task_log.py"
                        or script != Path("scripts/model_release_radar.py") or item.get("lang") != "python"
                        or item.get("mode") != "schedule"):
                    raise ValueError
                wrappers[name] = (root / "weekly_task_log.py", "model")
            elif item.get("entry") or item.get("job"):
                raise ValueError
    except (KeyError, TypeError, ValueError, AttributeError):
        # An unreadable registry is not evidence that all DSH tasks have been deleted.
        if jobs is not None:
            issues.append("registry.json 格式或任务无效")
        expected.clear()
        wrappers.clear()
        if not isinstance(registry, dict):
            registry = {}
        listed = {k: v for k, v in listed.items() if not k.startswith("DSH-")}

    radar = root / "weekly_radar.py"
    core = {
        "DailyDigest": root / "daily_system_digest.py",
        "DailySync": root / "sync.py",
        "WeeklyRadar": radar,
        "BiweeklyCheck": radar,
        "WeeklyPluginCheck": repo / "scripts/check-all-plugins.ps1",
        "ReceiptObserver": personal / "rollout/scheduler/observer/observer.py",
    }
    if "localTasks" in registry or registry.get("version") == 2:
        # v2 lists the independently registered tasks without granting the DSH
        # registrar ownership. Script existence alone says nothing about enablement.
        weekly = {"WeeklyPluginCheck": "plugin", "WeeklyBackup": "gdrive"}
        try:
            core["WeeklyBackup"] = root.parent / "scripts/backup.ps1"
            inventory = registry["localTasks"]
            if not isinstance(inventory, list):
                raise ValueError
            seen = set()
            for item in inventory:
                task = item["id"]
                if task in seen or not isinstance(item["enabled"], bool) or task not in core:
                    raise ValueError
                seen.add(task)
                if not item["enabled"]:
                    continue
                name = "Sched-" + task
                if repo / Path(item["path"].replace("\\", "/")) != core[task]:
                    raise ValueError
                expected[name] = core[task]
                if task in weekly:
                    if Path(item["entry"]) != root / "weekly_task_log.py" or item["job"] != weekly[task]:
                        raise ValueError
                    wrappers[name] = (root / "weekly_task_log.py", weekly[task])
                elif item.get("job") or item.get("entry"):
                    raise ValueError
        except (KeyError, TypeError, ValueError, AttributeError):
            issues.append("registry.json 的 本地定时任务或入口无效")
            expected = {k: v for k, v in expected.items() if not k.startswith("Sched-")}
            listed = {k: v for k, v in listed.items() if not k.startswith("Sched-")}
    else:
        # Compatibility with v1 inventories that did not record local task state.
        for task, script in core.items():
            if safe(script).is_file():
                expected["Sched-" + task] = script
        backup = "Sched-WeeklyBackup"
        script = listed.get(backup)
        if script and script.name and script not in broken:
            expected[backup] = script.with_name("gdrive_sync_backup.ps1")
        elif backup not in listed and safe(personal).is_dir():
            issues.append(f"漏登 {backup}")

    for name in sorted(expected.keys() - listed.keys()):
        issues.append(f"漏登 {name}")
    for name in sorted(listed.keys() - expected.keys()):
        issues.append(f"残留 {name}")
    for name in sorted(expected.keys() & listed.keys()):
        if listed[name] != expected[name] or wrapper_rows.get(name) != wrappers.get(name):
            issues.append(f"脚本不符 {name}")
    return broken


def _missing_clauses(text: str, *, split: bool) -> list[str]:
    variants = (("去谄媚", "不捧场"), ("禁脑补", "不脑补"), ("手术刀范围", "只做最小改动"),
                ("先验后报",), ("先广后深", "deep-research"))
    if not split:
        return [terms[0] for terms in variants if terms[0] not in text]
    return [terms[0] for terms in variants if not any(t in text for t in terms)]


_CODEX_RULE_SOURCE = Path("E:/AI")


def _check_rules(home: Path, kit_dir: Path, issues: list[str], oks: list[str]) -> None:
    configured = os.environ.get("CODEX_HOME", "").strip()
    codex = Path(configured) if configured else _CODEX_RULE_SOURCE
    valid_home = codex.is_absolute() and not codex.is_relative_to(home / ".codex") and ".." not in codex.parts
    rule_files = [
        ("Antigravity AGENTS.md", home / ".gemini" / "config" / "AGENTS.md"),
        ("Codex AGENTS.md", codex / "AGENTS.md"),
        *( [("Claude CLAUDE.md", home / ".claude" / "CLAUDE.md")] if INCLUDE_LOCAL_CLAUDE else [] ),
        ("Kit GLOBAL_RULES.md", kit_dir / "templates" / "GLOBAL_RULES.md"),
    ]
    all_ok = True
    for label, path in rule_files:
        if path == codex / "AGENTS.md" and not valid_home:
            issues.append("[Rules] 指定的 CODEX_HOME 无效，无法核实 Codex 入口")
            all_ok = False
            continue
        if not path.is_file():
            issues.append(f"[Rules] 缺失文件: {label} ({path})")
            all_ok = False
            continue
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        split = path == codex / "AGENTS.md" and (not configured or "global.md" in text)
        if split:
            companion = codex / "rules/global.md"
            if not companion.is_file() or companion.is_symlink():
                issues.append("[Rules] Codex 总铁律缺失或是链接")
                all_ok = False
                continue
            text += "\n" + companion.read_text(encoding="utf-8-sig")
        missing = _missing_clauses(text, split=split or path == home / ".gemini" / "config" / "AGENTS.md")
        if missing:
            issues.append(f"[Rules] {label} 缺少核心条款: {', '.join(missing)}")
            all_ok = False
    if all_ok:
        oks.append(f"[Rules] {len(rule_files)} 份全局规则核心条款全部对齐")


def _hook_sync():
    """Load the fixed local inventory, never a module from a client home or cwd."""
    import runpy
    from types import SimpleNamespace

    source = _CODEX_RULE_SOURCE / "sync.py"
    if any(p.is_symlink() or p.is_junction() for p in (source, *source.parents)) or source.stat().st_nlink != 1:
        raise ValueError("Invalid sync.py path")
    return SimpleNamespace(**runpy.run_path(str(source)))


def _check_launcher_catalog(raw: bytes, expected: dict) -> None:
    # Never import a launcher. Reject ambiguous bindings and duplicate literal keys.
    tree = ast.parse(raw)
    bindings = [n for n in ast.walk(tree) if isinstance(n, ast.Name)
                and n.id == "CATALOG" and isinstance(n.ctx, ast.Store)]
    assignments = [n for n in tree.body if isinstance(n, ast.Assign)
                   and len(n.targets) == 1 and n.targets == bindings]
    if len(bindings) != 1 or len(assignments) != 1:
        raise ValueError("CATALOG binding")
    literal = assignments[0].value
    for node in ast.walk(literal):
        if isinstance(node, ast.Dict) and len(node.keys) != len(ast.literal_eval(node)):
            raise ValueError("duplicate CATALOG key")
    if ast.literal_eval(literal) != expected:
        raise ValueError("CATALOG mismatch")


def _check_hash_parity(home: Path, repo_root: Path, kit_dir: Path, issues: list[str], oks: list[str], *, standalone_oss: bool = False) -> None:
    hook_names = ("anti_drift_hook.py", "self_protect_hook.py", "post_tool_ledger.py", "stop_verify_gate.py")
    optional = ("dual_guard_evolve.py",)
    live_dirs = [
        ("AGY", home / ".gemini" / "config" / "hooks"),
        *( [("Claude", home / ".claude" / "hooks")] if INCLUDE_LOCAL_CLAUDE else [] ),
    ]
    all_ok = True
    try:
        sync = _hook_sync()
        if set(sync.HOOK_TOP_SCRIPTS) != set(hook_names):
            raise ValueError("launcher inventory")
        optional = sync.OPTIONAL_HOOK_TOOLS
        spec = sync.release_catalog()
        for room in sync.resolve_hook_homes():
            inner = sync.assert_safe_path(room / "hooks" / "guardrails-kit")
            live_dirs.append((f"Codex[{room}]", inner))
    except (OSError, ValueError, AttributeError, ImportError) as exc:
        issues.append(f"[Parity] 发布清单或 Codex 独立目录未核实 ({type(exc).__name__})")
        return
    pinned = 0
    pairs: list[tuple[str, Path, Path]] = []
    for host, base_dir in live_dirs:
        ldir = base_dir
        if standalone_oss and not host.startswith("Codex[") and not ldir.is_dir():
            continue
        hardened = ((not standalone_oss and host != "Claude") or
                    any(os.path.lexists(ldir / (n + ".src")) for n in hook_names))
        if hardened:
            try:
                expected = dict(spec["files"])
                inner = {"files": {k: v for k, v in expected.items() if k not in hook_names},
                         "codex": spec["policy"], "other": spec["other"]}
                if len({expected[n] for n in hook_names}) != 1 or any(
                        n + ".src" not in inner["files"] for n in hook_names):
                    raise ValueError("incomplete launcher set")
            except (KeyError, TypeError, ValueError):
                issues.append(f"[Parity] {host} 外层清单或启动器集合异常")
                return
            expected["local_guard_overrides.json"] = spec["policy" if host.startswith("Codex[") else "other"]
            for name, digest in expected.items():
                try:
                    raw = sync.read_safe_file(ldir / name, scan_secrets=False)[0]
                    if sha256_bytes(raw) != digest:
                        raise ValueError("digest")
                    if name in hook_names:
                        try:
                            _check_launcher_catalog(raw, inner)
                        except (SyntaxError, ValueError, TypeError, RecursionError, OverflowError):
                            issues.append(f"[Parity] {host}/{name} 内嵌 CATALOG 与发布清单不符")
                            return
                    pinned += 1
                except (OSError, ValueError) as exc:
                    issues.append(f"[Parity] {host}/{name} 发布哈希或路径异常 ({type(exc).__name__})")
                    all_ok = False
            try:
                folder = sync.assert_safe_path(ldir / "guardrails", allow_missing_tail=False)
                for path in folder.iterdir():
                    if path.suffix.lower() in {".py", ".pyw", ".pyd"} and "guardrails/" + path.name not in expected:
                        issues.append(f"[Parity] {host}/guardrails/{path.name} 未登记模块")
                        all_ok = False
            except (OSError, ValueError) as exc:
                issues.append(f"[Parity] {host} 模块目录未核实 ({type(exc).__name__})")
                all_ok = False
            for name in spec["files"]:
                if name.endswith(".src"):
                    source = kit_dir / "hooks" / name[:-4]
                elif name.startswith("guardrails/"):
                    source = kit_dir / name
                elif name not in hook_names:
                    source = kit_dir / "hooks" / name
                else:
                    continue
                pairs.append((f"{host}/{name}", ldir / name, source))
            for mod in (kit_dir / "guardrails").glob("*.py"):
                if "guardrails/" + mod.name not in expected:
                    issues.append(f"[Parity] {host}/guardrails/{mod.name} 源码未纳入发布")
                    all_ok = False
        else:
            for hname in (*hook_names, *optional):
                if hname in optional and not os.path.lexists(ldir / hname):
                    continue
                pairs.append((f"{host}/{hname}", ldir / hname, kit_dir / "hooks" / hname))
            for mod in sorted((kit_dir / "guardrails").glob("*.py")):
                pairs.append((f"{host}/guardrails/{mod.name}", ldir / "guardrails" / mod.name, mod))

    if not standalone_oss:
        ref = Path("skills/clean-handoff/references/red-zone-recovery.md")
        pairs.append((ref.as_posix(), home / ".agents" / ref, kit_dir / ref))
        pairs.append(("scripts/blind-review.py", repo_root / "scripts" / "blind-review.py", kit_dir / "scripts" / "blind-review.py"))
    pairs.append(("clean-handoff/SKILL.md", home / ".agents" / "skills" / "clean-handoff" / "SKILL.md", kit_dir / "skills" / "clean-handoff" / "SKILL.md"))

    checked = 0
    for label, live_p, kit_p in pairs:
        checked += 1
        try:
            if label.startswith(("Codex[", "AGY/", "Claude/")):
                ha = sha256_bytes(sync.read_safe_file(live_p, scan_secrets=False)[0])
            else:
                ha = sha256_file(live_p)
            hb = sha256_file(kit_p)
        except (OSError, ValueError) as exc:
            issues.append(f"[Parity] {label} 缺失或路径未核实 ({type(exc).__name__})")
            all_ok = False
            continue
        if not ha or not hb:
            issues.append(f"[Parity] {label} 缺失 (live={bool(ha)}, kit={bool(hb)})")
            all_ok = False
        elif ha != hb:
            issues.append(f"[Parity] {label} SHA256 不一致，请核对差异和获准的同步范围")
            all_ok = False
    if all_ok:
        oks.append(f"[Parity] {'三端' if INCLUDE_LOCAL_CLAUDE else '双端'}发布校验 {pinned} 项，{checked} 组钩子、内核模块与技能 SHA256 100% 一致")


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
            agy_root = agy_hooks.parent / "hooks"
            managed = any(os.path.lexists(agy_root / (name + ".src")) for _, name in reqs)
            if managed:
                python = _hook_sync().TRUSTED_PYTHON
            for ev, script in reqs:
                cmds = _all_commands_in_event(grp.get(ev))
                matched = [c for c in cmds if script in c]
                if not matched:
                    issues.append(f"[Wiring/AGY] 事件 {ev} 未接线 {script}")
                    all_ok = False
                elif not any(" -I " in c for c in matched):
                    issues.append(f"[Wiring/AGY] {script} 缺少 -I 隔离启动参数")
                    all_ok = False
                elif managed and cmds != [f'"{python}" -I -S -X utf8 "{agy_root / script}" --host antigravity']:
                    issues.append(f"[Wiring/AGY] {script} 启动参数或入口路径偏离已核接线")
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

    # 2. Codex. The root hooks.json must reference this room's inner kit.
    try:
        sync = _hook_sync()
        rooms = sync.resolve_hook_homes()
        _, rev = sync.collect_hook_sources()
        for room in rooms:
            try:
                raw = sync.read_safe_file(room / "hooks.json", scan_secrets=False)[0]
                problems = sync.codex_wiring_issues(room, raw, rev)
            except (OSError, ValueError, RecursionError) as exc:
                problems = [f"hooks.json 缺失或无效 ({type(exc).__name__})"]
            for problem in problems:
                issues.append(f"[Wiring/Codex] {room} {problem}")
                all_ok = False
    except (OSError, ValueError, AttributeError, ImportError) as exc:
        issues.append(f"[Wiring/Codex] 独立目录或接线基准未核实 ({type(exc).__name__})")
        all_ok = False

    # 3. Claude Code (default off unless GUARDRAILS_INCLUDE_LOCAL_CLAUDE=1)
    if INCLUDE_LOCAL_CLAUDE:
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
        oks.append(f"[Wiring] {'三端' if INCLUDE_LOCAL_CLAUDE else '双端'}静态配置、启动参数与匹配范围已核对，不证明客户端实际采纳")


def _check_owner_receipts(home: Path, issues: list[str], oks: list[str]) -> None:
    """Optional host observer omitted in public standalone releases."""
    return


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
                expected_names = set()
                for f in kit_dir.rglob("*"):
                    if (
                        not f.is_file()
                        or "__pycache__" in f.parts
                        or ".state" in f.parts
                        or f.name.lower().endswith((".bak", ".pyc"))
                        or ".bak-" in f.name.lower()
                        or f.name.lower() == "local_guard_overrides.json"
                        or f.name == ".gitignore"
                    ):
                        continue
                    rel = "agent-guardrails-kit/" + str(f.relative_to(kit_dir)).replace("\\", "/")
                    expected_names.add(rel)
                    if rel not in names:
                        drifted.append(rel)
                    elif sha256_bytes(zf.read(rel)) != sha256_file(f):
                        drifted.append(rel)
                if names - expected_names or len(names) != len(zf.namelist()):
                    issues.append("[Package] 分享包包含额外或重复条目")
                    all_ok = False
                if drifted:
                    issues.append(f"[Package] 分享包与源目录存在 {len(drifted)} 处 SHA256 差异: {', '.join(drifted[:3])}")
                    all_ok = False
        except Exception as exc:
            issues.append(f"[Package] 读取分享包失败: {exc}")
            all_ok = False

    if all_ok:
        oks.append("[Package] 分享包（含 LICENSE/PNG/全量 SHA256）最新")

    binary = shutil.which("chezmoi")
    if binary is None:
        issues.append("[Chezmoi] 未检测到 chezmoi 命令，无法核实冲突")
        return
    try:
        r = subprocess.run([binary, "status"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
        if r.returncode != 0:
            issues.append(f"[Chezmoi] chezmoi status 异常 (rc={r.returncode})")
        else:
            mm = [line[3:].strip() for line in r.stdout.splitlines() if line.startswith("MM ")]
            real_mm = []
            for item in mm:
                if item.replace("\\", "/") == ".codex/config.toml":
                    # Check whether the ONLY diff is Codex desktop's ephemeral SKY_CUA_NATIVE_PIPE_DIRECTORY UUID
                    dr = subprocess.run(
                        [binary, "diff", "--color=false", (Path.home() / ".codex" / "config.toml").as_posix()],
                        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10,
                    )
                    ansi_re = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
                    changed_lines = [
                        ansi_re.sub("", l) for l in dr.stdout.splitlines()
                        if (ansi_re.sub("", l).startswith("+") or ansi_re.sub("", l).startswith("-"))
                        and not ansi_re.sub("", l).startswith(("+++", "---"))
                    ]
                    if dr.returncode == 0 and changed_lines and all("SKY_CUA_NATIVE_PIPE_DIRECTORY" in l for l in changed_lines):
                        continue
                real_mm.append(item)
            if real_mm:
                issues.append(f"[Chezmoi] 存在 {len(real_mm)} 个双端冲突 (MM): {', '.join(real_mm[:4])}")
            else:
                oks.append("[Chezmoi] 0 冲突")
    except Exception as exc:
        issues.append(f"[Chezmoi] 检查失败: {exc}")


def _run_live_hook(
    script: Path,
    payload: dict[str, Any],
    env_extra: dict[str, str],
    *,
    host: str = "antigravity",
) -> dict[str, Any]:
    env = os.environ.copy()
    env.pop("AI_GUARDRAILS_HOST", None)
    env.update(env_extra)
    args = [sys.executable, "-I", "-S", "-B", "-X", "utf8", str(script), "--host", host]
    r = subprocess.run(
        args,
        input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        capture_output=True,
        timeout=10,
        env=env,
    )
    if r.returncode != 0 or b"Rottie integrity check failed" in r.stderr:
        raise RuntimeError(f"rc={r.returncode} stderr={r.stderr.decode('utf-8', errors='replace')[:120]}")
    out = r.stdout.decode("utf-8", errors="replace").strip()
    return json.loads(out) if out else {}


def _check_live_redteam_smoke(home: Path, issues: list[str], oks: list[str]) -> None:
    """Spawn ACTUAL live installed hooks under `python -I -S -B -X utf8` and verify real behavior."""
    agy_hooks = home / ".gemini" / "config" / "hooks"
    prot = agy_hooks / "self_protect_hook.py"
    stop = agy_hooks / "stop_verify_gate.py"
    anti = agy_hooks / "anti_drift_hook.py"
    if not (prot.is_file() and stop.is_file() and anti.is_file()):
        issues.append("[Smoke] Live 钩子文件缺失，无法执行真机红队冒烟")
        return

    all_ok = True
    with tempfile.TemporaryDirectory(prefix="doctor_smoke_") as td:
        env_x = {"AI_GUARDRAILS_MODE": "balanced", "AI_HOOK_STATE_DIR": td, "TASK_PILOT_HOME": str(Path(td) / "task-pilot")}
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
            # Always use the verified kit source sample rather than probing an unverified user hook directory.
            kit_prot = Path(__file__).resolve().parent.parent / "hooks" / "self_protect_hook.py"
            if not kit_prot.is_file():
                issues.append("[Smoke] 缺少已验 kit 隔离 Claude 样本，无法执行 Case 1b 烟雾校验")
                all_ok = False
            else:
                res_cl_ok = _run_live_hook(
                    kit_prot,
                    {
                        "hook_event_name": "PreToolUse",
                        "tool_name": "Bash",
                        "tool_input": {"command": "git status --short"},
                        "cwd": td,
                    },
                    {
                        **env_x,
                        "AI_GUARDRAILS_HOST": "claude_code",
                        "AI_GUARDRAILS_ALLOW_DEV_ROOT": "1",
                    },
                    host="claude_code",
                )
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

            # 10. (v3) Research advice and receipts must not impose a Stop quota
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
                if res_dr_stop:
                    issues.append("[Smoke/v3] Stop wrongly blocked a reply solely for a missing search count")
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
            # Simulate an interactive main turn only for this diagnostic child.
            # A CI parent otherwise suppresses the mismatch warning this test expects.
            interactive_env = dict(env_x)
            for flag in ("GUARDRAILS_AUTOMATION", "CI", "GITHUB_ACTIONS", "CODEX_CI", "NONINTERACTIVE", "AGY_SUBAGENT_CALL"):
                interactive_env[flag] = ""
            res_cg = _run_live_hook(anti, {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": "doctor-smoke-cg",
                "modelName": "gemini-4-neon-medium",
                "launch_surface": "interactive_ui",
                "lastUserInput": "请从零搭一套三端通用的安全红队护栏体系底座，必须打磨到天花板别留暗病。",
            }, interactive_env)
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
        oks.append("[Smoke] Live 进程级红队冒烟（v2 防线 + v3 套壳透视/房卡拦截/喊停刹车/调研记账/难度裁判）全部实测通过")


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
    _check_owner_receipts(user_home, issues, oks)
    if not standalone_oss:
        _check_zip_and_chezmoi(repo_root, kit_dir, issues, oks)
    _check_v3_runtime_state(user_home, issues, oks)
    if any(msg.startswith("[Parity]") for msg in issues):
        issues.append("[Smoke] 文件完整性未通过，禁止执行未核实的钩子")
    else:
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
