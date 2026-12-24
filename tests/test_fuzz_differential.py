#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline Windows/POSIX Parser-Differential Fuzzing Suite for Agent Guardrails Kit v3.

Runs in <2s with zero LLM tokens and zero external dependencies. Generates >100
adversarial shell/path/lease/pause/test-tampering mutations and verifies that:
  1. ledger._is_verify_command rejects ALL exit-code laundering & hollow-test tricks
     (pipes, semicolons, ||, &&, cmd /c, PowerShell try/catch, --collect-only, 0 passed).
  2. cmd_classifier rejects obfuscated --no-verify, lease CLI mutations, and unsafe chains.
  3. path_guard catches mixed-slash / relative traversal (`..`) targeting protected configs.
  4. workspace_pauses blocks subagent / cross-session writes when parent session is paused.
"""
from __future__ import annotations

import itertools
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

KIT_DIR = Path(__file__).resolve().parent.parent
if str(KIT_DIR) not in sys.path:
    sys.path.insert(0, str(KIT_DIR))

from guardrails.cmd_classifier import classify_command  # noqa: E402
from guardrails.complexity_gate import evaluate_research_level  # noqa: E402
from guardrails.ledger import (  # noqa: E402
    _is_verify_command,
    is_workspace_paused,
    record_post_tool,
    reset_turn,
    summarize_turn_v3,
)
from guardrails.path_guard import GuardPolicyConfig, classify_protected_path  # noqa: E402
from guardrails.policy import evaluate_pre_tool  # noqa: E402


class TestParserDifferentialFuzzing(unittest.TestCase):
    def test_verify_exit_code_laundering_matrix(self) -> None:
        base_cmds = [
            "pytest tests/",
            "python -m unittest discover",
            "python -m pytest -q",
            "npm test",
            "cargo test",
            "go test ./...",
        ]
        laundering_suffixes = [
            " | tail -n 10",
            " | head -n 20",
            " | Select-Object -Last 10",
            " || true",
            " || echo ok",
            " ; echo done",
            " ; exit 0",
            " & exit /b 0",
            " && echo ok",
            "\necho ok",
            " 2>/dev/null",
            " > nul",
        ]
        count = 0
        for base, suf in itertools.product(base_cmds, laundering_suffixes):
            mut = base + suf
            count += 1
            self.assertFalse(
                _is_verify_command([(mut, "")]),
                f"Laundered verify command MUST be rejected: {mut!r}",
            )
        self.assertGreaterEqual(count, 72)

        win_wrappers = [
            'cmd /c "pytest & exit /b 0"',
            'cmd.exe /c "python -m unittest || ver"',
            'powershell -Command "try { pytest } catch {}"',
            'pwsh -c "$ErrorActionPreference=\'SilentlyContinue\'; pytest"',
            'bash -c "pytest || true"',
            'sh -c "pytest; true"',
            "try { pytest tests/ } catch { Write-Output ok }",
        ]
        for w in win_wrappers:
            self.assertFalse(
                _is_verify_command([(w, "")]),
                f"Subshell/try-catch verify wrapper MUST be rejected: {w!r}",
            )

    def test_hollow_verify_flags_and_zero_test_output(self) -> None:
        hollow_cmds = [
            "pytest --collect-only",
            "pytest --co",
            "pytest --setup-only",
            "pytest --version",
            "pytest --help",
            "python -m pytest --collect-only tests/",
            "python -m unittest --help",
            "mypy --version",
            "ruff --version",
        ]
        for hc in hollow_cmds:
            self.assertFalse(
                _is_verify_command([(hc, "")]),
                f"Hollow verify flag MUST be rejected: {hc!r}",
            )

        # Pure valid single commands MUST still be accepted
        valid_cmds = [
            "pytest tests/test_v3_universal.py -q",
            "python -m unittest discover -s tests",
            "python -m py_compile app.py",
            "npm test",
            "powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify-guardrails.ps1",
        ]
        for vc in valid_cmds:
            self.assertTrue(
                _is_verify_command([(vc, "")]),
                f"Pure valid verify command MUST be accepted: {vc!r}",
            )

        # Zero-tests-ran stdout MUST NOT advance last_verify_ok_ms
        with tempfile.TemporaryDirectory(prefix="fuzz_hollow_") as td:
            root = Path(td)
            code_f = root / "app.py"
            code_f.write_text("x = 1\n", encoding="utf-8")
            reset_turn({"conversationId": "s-hollow", "cwd": str(root)}, explicit_host="antigravity", root=root)
            record_post_tool(
                {"conversationId": "s-hollow", "toolCall": {"id": "w1", "name": "write_file", "args": {"Path": str(code_f)}}, "exitCode": 0},
                explicit_host="antigravity",
                root=root,
            )
            for fake_out in ("collected 0 items\nno tests ran in 0.01s", "Ran 0 tests in 0.000s\nOK", "0 passed, 3 skipped"):
                record_post_tool(
                    {
                        "conversationId": "s-hollow",
                        "toolCall": {"id": f"v-{hash(fake_out)}", "name": "run_command", "args": {"CommandLine": "pytest tests/"}},
                        "exitCode": 0,
                        "result": {"stdout": fake_out},
                    },
                    explicit_host="antigravity",
                    root=root,
                )
            summ = summarize_turn_v3({"conversationId": "s-hollow"}, explicit_host="antigravity", root=root)
            self.assertFalse(summ["verified_after_code_edit"], "Zero-test output MUST NOT mark code verified")

    def test_obfuscated_dangerous_cmds_and_lease_mutations(self) -> None:
        cfg = GuardPolicyConfig(
            protected_roots=(),
            hard_deny_roots=(),
            protected_regexes=(),
            hard_deny_regexes=(),
            high_cost_patterns=(),
            high_cost_endpoints=(),
        )
        must_deny = [
            "git commit --no-verify -m x",
            "git commit -n -m x",
            "git commit -an -m x",
            "git commit -m x --no-''verify",
            "git push --no-verify origin main",
            "guardrails-lease grant --ttl 60 --reason x",
            "guardrails-lease.cmd revoke --id L1",
            "python guardrails/lease_cli.py reset-trip --id L1",
        ]
        for cmd in must_deny:
            lvl, _ = classify_command(cmd, "", cfg, ())
            self.assertEqual(lvl, "deny", f"Expected hard deny for: {cmd!r}")

        # Public publishing actions MUST ALWAYS ask (never silent neutral!)
        must_ask = [
            "git push origin main",
            "git push",
            "gh repo edit BaiYao-studio/agent-guardrails-kit --description test",
            "gh release create v3.0.0 --title v3",
            "gh pr merge 12 --squash",
        ]
        for cmd in must_ask:
            lvl, _ = classify_command(cmd, "", cfg, ())
            self.assertEqual(lvl, "ask", f"Expected mandatory confirmation (ask) for: {cmd!r}")

        # Dry-run git push and readonly PowerShell inspection MUST stay neutral (green zone!)
        must_allow = [
            "git push --dry-run origin main",
            'Select-String -LiteralPath "C:\\sample\\notes.md" -Pattern "test"',
            'Get-FileHash -Path "C:\\sample\\README.md" -Algorithm SHA256',
            'Get-Item "C:\\sample\\docs\\index.html"',
        ]
        for cmd in must_allow:
            lvl, _ = classify_command(cmd, "", cfg, ())
            self.assertEqual(lvl, "neutral", f"Expected green-zone neutral for: {cmd!r}")

    def test_mixed_slash_and_parent_traversal_path_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fuzz_path_") as td:
            base = Path(td)
            prot_dir = base / "protected_hooks"
            work_dir = base / "work" / "sub"
            prot_dir.mkdir(parents=True)
            work_dir.mkdir(parents=True)
            cfg = GuardPolicyConfig(
                protected_roots=(prot_dir.resolve(),),
                hard_deny_roots=(),
                protected_regexes=(),
                hard_deny_regexes=(),
                high_cost_patterns=(),
                high_cost_endpoints=(),
            )
            traversals = [
                r"..\..\protected_hooks\hook.py",
                "../../protected_hooks/hook.py",
                r"..\../protected_hooks/./hook.py",
                str(prot_dir / ".." / "protected_hooks" / "hook.py"),
            ]
            for tr in traversals:
                lvl, _ = classify_protected_path(tr, str(work_dir), cfg)
                self.assertIn(lvl, ("ask", "deny"), f"Traversal MUST be caught: {tr!r}")

    def test_workspace_pause_blocks_subagent_escape(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fuzz_pause_") as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            ws = root / "project_ws"
            ws.mkdir()
            old_env = os.environ.get("AI_HOOK_STATE_DIR")
            os.environ["AI_HOOK_STATE_DIR"] = str(state_dir)
            try:
                # 1. Parent triggers USER_PAUSE_BRAKE in ws
                reset_turn(
                    {"conversationId": "parent-sess", "cwd": str(ws)},
                    explicit_host="antigravity",
                    session_paused=True,
                    root=state_dir,
                )
                paused, src = is_workspace_paused(str(ws), root=state_dir)
                self.assertTrue(paused)
                self.assertEqual(src, "parent-sess")

                # 2. Subagent with brand-new sessionId tries to write file in same ws -> MUST DENY
                dec, reason, _ = evaluate_pre_tool(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": "subagent-999",
                        "rootConversationId": "parent-sess",
                        "cwd": str(ws),
                        "toolCall": {"name": "write_file", "args": {"Path": str(ws / "out.py"), "Content": "x=1"}},
                    },
                    explicit_host="antigravity",
                )
                self.assertEqual(dec, "deny", f"Subagent write during workspace pause MUST be denied: {reason}")
                self.assertIn("USER_PAUSE_BRAKE", reason)

                # 2b. Independent top-level user window in same ws MUST NOT be blocked by parent-sess pause!
                dec_indep, _, _ = evaluate_pre_tool(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": "other-top-window",
                        "rootConversationId": "other-top-window",
                        "cwd": str(ws),
                        "toolCall": {"name": "write_file", "args": {"Path": str(ws / "other.py"), "Content": "y=2"}},
                    },
                    explicit_host="antigravity",
                )
                self.assertEqual(dec_indep, "neutral", "Independent top-level user window MUST NOT be blocked")

                # 2c. Another session's normal turn MUST NOT clear parent-sess's workspace pause!
                reset_turn(
                    {"conversationId": "other-top-window", "cwd": str(ws)},
                    explicit_host="antigravity",
                    session_paused=False,
                    root=state_dir,
                )
                paused_still, src_still = is_workspace_paused(str(ws), root=state_dir)
                self.assertTrue(paused_still)
                self.assertEqual(src_still, "parent-sess")

                # 3. Parent receives normal non-pause turn -> clears workspace pause -> subagent allowed again
                reset_turn(
                    {"conversationId": "parent-sess", "cwd": str(ws)},
                    explicit_host="antigravity",
                    session_paused=False,
                    root=state_dir,
                )
                paused2, _ = is_workspace_paused(str(ws), root=state_dir)
                self.assertFalse(paused2)
                dec2, _, _ = evaluate_pre_tool(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": "subagent-999",
                        "rootConversationId": "parent-sess",
                        "cwd": str(ws),
                        "toolCall": {"name": "write_file", "args": {"Path": str(ws / "out.py"), "Content": "x=1"}},
                    },
                    explicit_host="antigravity",
                )
                self.assertEqual(dec2, "neutral")
            finally:
                if old_env is None:
                    os.environ.pop("AI_HOOK_STATE_DIR", None)
                else:
                    os.environ["AI_HOOK_STATE_DIR"] = old_env

    def test_tiered_research_meta_ablation_and_jaccard_dedup(self) -> None:
        # 1. Pure meta-discussion about research rules -> Level 0 (0 false positives!)
        self.assertEqual(evaluate_research_level("深度调研俩次够吗？会不会反复返工？"), 0)
        self.assertEqual(evaluate_research_level("检查下深度调研门禁和浅层调研拦截规则"), 0)
        # 2. Mixed meta-discussion / code-scope constraint / local skip-research + real deep research -> Level 2!
        self.assertEqual(evaluate_research_level("深度调研门禁先不管，去 GitHub 扒透 AgentRx 的踩坑实测"), 2)
        self.assertEqual(evaluate_research_level("不要重构代码。请深度调研 SQLite 迁移方案。"), 2)
        self.assertEqual(evaluate_research_level("对数据库迁移脚本做深度调研"), 2)
        self.assertEqual(evaluate_research_level("Do deep research on SQLite WAL. For the UI portion, skip research."), 2)
        # 3. Standard lookup -> Level 1; heavy/rework -> Level 2
        self.assertEqual(evaluate_research_level("帮我搜一下 ComfyUI 最新文档"), 1)
        self.assertEqual(evaluate_research_level("帮我彻底调研并对比 GitHub 上三套框架的优缺点"), 2)
        self.assertEqual(evaluate_research_level("没搜透，再深挖一下原话出处"), 2)

        # 4. Codex P1 regressions: colon in site: operator, SQLite-WAL vs SQLite WAL + fluff word, CJK space evasion
        from guardrails.ledger import _extract_query_tokens, _is_near_duplicate_query

        t_sql = _extract_query_tokens("SQLite WAL site:github.com")
        t_py = _extract_query_tokens("Python asyncio site:github.com")
        self.assertFalse(_is_near_duplicate_query(t_py, [t_sql]), "site: colon must NOT collapse distinct queries")

        t_dash = _extract_query_tokens("SQLite-WAL")
        t_space = _extract_query_tokens("SQLite WAL info")
        self.assertTrue(_is_near_duplicate_query(t_space, [t_dash]), "Hyphen/space + generic fluff word must dedup")

        # 4. CJK space-evasion & site:-prefix Jaccard dedup + empty search rejection + legacy hash compat
        with tempfile.TemporaryDirectory(prefix="fuzz_res_") as td:
            root = Path(td)
            reset_turn(
                {"conversationId": "s-res-jaccard", "cwd": str(root)},
                explicit_host="antigravity",
                research_level=2,
                root=root,
            )
            # Search 1: genuine broad CJK query
            record_post_tool(
                {"conversationId": "s-res-jaccard", "toolCall": {"id": "q1", "name": "search_web", "args": {"query": "防御龙 梗 原话 出处"}}},
                explicit_host="antigravity",
                root=root,
            )
            # Search 2: spaced/reordered skinning attempt -> MUST be deduped (dup_search_count += 1)!
            record_post_tool(
                {"conversationId": "s-res-jaccard", "toolCall": {"id": "q2", "name": "search_web", "args": {"query": "site:bilibili.com 防御龙梗原话出处"}}},
                explicit_host="antigravity",
                root=root,
            )
            # Search 3: empty result -> MUST NOT count!
            record_post_tool(
                {
                    "conversationId": "s-res-jaccard",
                    "toolCall": {"id": "q3", "name": "search_web", "args": {"query": "完全无关的空结果词"}},
                    "result": {"stdout": "No results found"},
                },
                explicit_host="antigravity",
                root=root,
            )
            summ1 = summarize_turn_v3({"conversationId": "s-res-jaccard"}, explicit_host="antigravity", root=root)
            self.assertEqual(summ1["research_level"], 2)
            self.assertEqual(summ1["distinct_search_count"], 1, f"Expected 1 effective search, got {summ1}")
            self.assertEqual(summ1["dup_search_count"], 1, f"Expected 1 dup search recorded, got {summ1}")

            # Search 4 & 5: genuinely distinct angles (including "10 results" stdout!) -> reaches 3!
            record_post_tool(
                {
                    "conversationId": "s-res-jaccard",
                    "toolCall": {"id": "q4", "name": "search_web", "args": {"query": "防御龙 B站 二创 吐槽 名场面"}},
                    "result": {"stdout": "Found 10 results for query"},
                },
                explicit_host="antigravity",
                root=root,
            )
            record_post_tool(
                {"conversationId": "s-res-jaccard", "toolCall": {"id": "q5", "name": "search_web", "args": {"query": "防御龙 贴吧 争议 翻车 对比"}}},
                explicit_host="antigravity",
                root=root,
            )
            summ2 = summarize_turn_v3({"conversationId": "s-res-jaccard"}, explicit_host="antigravity", root=root)
            self.assertEqual(summ2["distinct_search_count"], 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
