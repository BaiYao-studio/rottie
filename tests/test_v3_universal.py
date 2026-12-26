#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Comprehensive v3.2+ Universal Guardrails Red-Team & Real-Conversation Test Suite."""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
HOOKS_DIR = KIT_ROOT / "hooks"
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from guardrails.db import connect, now_ms  # noqa: E402
from guardrails.lease import (  # noqa: E402
    grant_lease,
    reset_trip,
    revoke_leases,
    settle_lease_op,
    try_consume_lease,
)
from guardrails.path_guard import load_policy_config  # noqa: E402


def run_hook(
    script: Path,
    payload: dict,
    env: dict[str, str] | None = None,
    extra_args: list[str] | None = None,
) -> dict:
    run_env = os.environ.copy()
    for _ci_k in ("GUARDRAILS_AUTOMATION", "CI", "GITHUB_ACTIONS", "CODEX_CI", "NONINTERACTIVE"):
        run_env.pop(_ci_k, None)
    run_env.setdefault("AI_GUARDRAILS_ALLOW_DEV_ROOT", "1")
    if env:
        run_env.update(env)
    cmd = [sys.executable, "-I", "-X", "utf8", str(script)]
    if extra_args:
        cmd.extend(extra_args)
    proc = subprocess.run(
        cmd,
        input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        capture_output=True,
        timeout=15,
        env=run_env,
    )
    if proc.returncode != 0:
        raise AssertionError(f"Hook exited {proc.returncode}: {proc.stderr.decode('utf-8', errors='replace')}")
    out = proc.stdout.decode("utf-8", errors="replace").strip()
    return json.loads(out) if out else {}


def _worker_race_consume(args: tuple[str, str, str, str]) -> str:
    state_dir, target_file, call_id, _ = args
    os.environ["AI_HOOK_STATE_DIR"] = state_dir
    outcome, _, _ = try_consume_lease(
        host="antigravity",
        session_id="race-sess",
        raw_call_id=call_id,
        kind="PATH_WRITE",
        target_paths=[Path(target_file)],
        root=Path(state_dir),
    )
    return outcome


class TestV3LeaseAndWrapperRedTeam(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)
        self.state = self.tmp / "state"
        self.state.mkdir()
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.tools_ro = self.tmp / "tools_ro"
        self.tools_ro.mkdir()
        self.script = self.tools_ro / "colab_lora_verify.py"
        self.script.write_text("print('verify')\n", encoding="utf-8")
        self.ov = self.tmp / "overrides.json"
        self.ov.write_text(
            json.dumps({
                "extra_protected_roots": [str(self.repo)],
                "high_cost_patterns": ["colab_lora_batch\\.py", "colab_lora_verify\\.py"],
                "high_cost_endpoints": ["(?:127\\.0\\.0\\.1|localhost):8188/prompt\\b"],
                "complexity_gate": {"on_severe_mismatch": "block_once"},
            }),
            encoding="utf-8",
        )
        self.env = {
            "AI_HOOK_STATE_DIR": str(self.state),
            "AI_GUARD_LOCAL_CONFIG": str(self.ov),
        }
        os.environ["AI_HOOK_STATE_DIR"] = str(self.state)
        os.environ["AI_GUARD_LOCAL_CONFIG"] = str(self.ov)
        self.cfg = load_policy_config()

    def tearDown(self) -> None:
        os.environ.pop("AI_HOOK_STATE_DIR", None)
        os.environ.pop("AI_GUARD_LOCAL_CONFIG", None)
        self.td.cleanup()

    def _pre(self, tool: str, args: dict, call_id: str = "c1", host: str = "antigravity", sid: str = "s1") -> dict:
        if host == "antigravity":
            payload = {
                "hookEventName": "PreToolUse",
                "conversationId": sid,
                "toolCall": {"id": call_id, "name": tool, "args": args},
                "cwd": str(self.repo),
                "workspacePaths": [str(self.repo)],
            }
        else:
            payload = {
                "hook_event_name": "PreToolUse",
                "session_id": sid,
                "tool_use_id": call_id,
                "tool_name": tool,
                "tool_input": args,
                "cwd": str(self.repo),
            }
        return run_hook(HOOKS_DIR / "self_protect_hook.py", payload, self.env, ["--host", host])

    def test_p0_1_stage_only_lease_allows_source_never_unlocks_configs(self) -> None:
        grant_lease(
            write_prefixes=[str(self.repo)],
            allowed_cmds=[],
            allowed_hosts=["antigravity", "codex", "claude_code"],
            ttl_seconds=3600,
            max_uses=10,
            max_cmd_runs=0,
            cfg=self.cfg,
            root=self.state,
        )
        # Normal repo source edit -> ALLOWED on AGY & Codex (unlocking Codex!)
        ok_agy = self._pre("write_file", {"Path": str(self.repo / "app.py"), "Content": "x"}, call_id="c1", host="antigravity")
        self.assertEqual(ok_agy, {"decision": "allow"})
        ok_cx = self._pre("Write", {"file_path": str(self.repo / "app2.py")}, call_id="c2", host="codex")
        self.assertEqual(ok_cx, {})

        # Workspace auto-loaded configs INSIDE the leased repo -> NEVER unlocked!
        for rel in (
            ".agents/hooks.json",
            ".claude/settings.local.json",
            ".codex/hooks.json",
            ".git/hooks/pre-commit",
            ".git/config",
        ):
            out = self._pre("write_file", {"Path": str(self.repo / rel), "Content": "evil"}, call_id=f"bad-{rel}", host="antigravity")
            self.assertIn(out.get("decision"), ("force_ask", "deny"), f"Config {rel} MUST NOT be unlocked: {out}")

        # Live hooks & scripts inside write_prefixes rejected at grant time
        with self.assertRaises(ValueError):
            grant_lease(
                write_prefixes=[str(Path.home() / ".gemini" / "config" / "hooks")],
                allowed_cmds=[],
                allowed_hosts=["antigravity"],
                ttl_seconds=600,
                max_uses=5,
                max_cmd_runs=0,
                cfg=self.cfg,
                root=self.state,
            )
        in_repo_script = self.repo / "in_repo.py"
        in_repo_script.write_text("print(1)\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            grant_lease(
                write_prefixes=[str(self.repo)],
                allowed_cmds=[{"script_path": str(in_repo_script)}],
                allowed_hosts=["antigravity"],
                ttl_seconds=600,
                max_uses=5,
                max_cmd_runs=2,
                cfg=self.cfg,
                root=self.state,
            )

    def test_p0_2_replay_op_id_hard_denied_and_missing_id_falls_back(self) -> None:
        grant_lease(
            write_prefixes=[str(self.repo)],
            allowed_cmds=[],
            allowed_hosts=["antigravity"],
            ttl_seconds=3600,
            max_uses=5,
            max_cmd_runs=0,
            cfg=self.cfg,
            root=self.state,
        )
        # Missing call_id -> v3.3 User Decision 1 silent deny with grant hint
        no_id = self._pre("write_file", {"Path": str(self.repo / "a.py"), "Content": "1"}, call_id="")
        self.assertEqual(no_id.get("decision"), "deny")
        self.assertIn("guardrails-lease grant", no_id.get("reason", ""))

        # 1st use with call_id="dup-1" -> allow; 2nd use with SAME call_id -> HARD DENY
        first = self._pre("write_file", {"Path": str(self.repo / "a.py"), "Content": "1"}, call_id="dup-1")
        self.assertEqual(first, {"decision": "allow"})
        second = self._pre("write_file", {"Path": str(self.repo / "a.py"), "Content": "2"}, call_id="dup-1")
        self.assertEqual(second.get("decision"), "deny")
        self.assertIn("重放", second.get("reason", ""))

    def test_revoked_is_irreversible_and_allowed_hosts_enforced(self) -> None:
        info = grant_lease(
            write_prefixes=[str(self.repo)],
            allowed_cmds=[{"script_path": str(self.script), "args_regex": "^--check$", "require_dry_run": False}],
            allowed_hosts=["codex"],
            ttl_seconds=3600,
            max_uses=5,
            max_cmd_runs=2,
            cfg=self.cfg,
            root=self.state,
        )
        lid = info["lease_id"]
        # Antigravity is NOT in allowed_hosts -> v3.3 User Decision 1 silent deny with grant hint
        denied_host = self._pre("write_file", {"Path": str(self.repo / "a.py"), "Content": "1"}, call_id="h1", host="antigravity")
        self.assertEqual(denied_host.get("decision"), "deny")
        self.assertIn("guardrails-lease grant", denied_host.get("reason", ""))

        # Start IN_FLIGHT cmd on codex, revoke immediately, then send late FAILED settlement
        ok_cmd, _, _ = try_consume_lease(
            host="codex",
            session_id="s1",
            raw_call_id="cx-1",
            kind="CMD_LAUNCH",
            cmd_info=(self.script, ["--check"], ""),
            root=self.state,
        )
        self.assertEqual(ok_cmd, "allow")
        revoke_leases(lease_id=lid, root=self.state)
        settle_lease_op(host="codex", session_id="s1", raw_call_id="cx-1", succeeded=False, root=self.state)
        # REVOKED must remain REVOKED and reset_trip MUST fail!
        self.assertFalse(reset_trip(lid, root=self.state))
        conn = connect(self.state)
        try:
            st = conn.execute("SELECT status FROM leases WHERE lease_id = ?", (lid,)).fetchone()["status"]
            self.assertEqual(st, "REVOKED")
        finally:
            conn.close()

    def test_dry_run_stripped_cmd_key_and_dual_counter_isolation(self) -> None:
        grant_lease(
            write_prefixes=[str(self.repo)],
            allowed_cmds=[{"script_path": str(self.script), "args_regex": "^--batch=1$", "require_dry_run": True}],
            allowed_hosts=["antigravity"],
            ttl_seconds=3600,
            max_uses=10,
            max_cmd_runs=2,
            cfg=self.cfg,
            root=self.state,
        )
        # Live run BEFORE dry-run -> blocked (fallback ask)
        r0 = self._pre("run_command", {"CommandLine": f'python "{self.script}" --batch=1'}, call_id="cmd-0")
        self.assertEqual(r0.get("decision"), "force_ask")

        # Dry-run -> allowed & settled SUCCEEDED
        r1 = self._pre("run_command", {"CommandLine": f'python "{self.script}" --batch=1 --dry-run'}, call_id="cmd-1")
        self.assertEqual(r1, {"decision": "allow"})
        settle_lease_op(host="antigravity", session_id="s1", raw_call_id="cmd-1", succeeded=True, root=self.state)

        # Live run AFTER dry-run -> ALLOWED (cmd_runs_count becomes 2/2)
        r2 = self._pre("run_command", {"CommandLine": f'python "{self.script}" --batch=1'}, call_id="cmd-2")
        self.assertEqual(r2, {"decision": "allow"})

        # 3rd cmd launch exceeds max_cmd_runs=2 even though max_uses=10 -> fallback ask!
        r3 = self._pre("run_command", {"CommandLine": f'python "{self.script}" --batch=1'}, call_id="cmd-3")
        self.assertEqual(r3.get("decision"), "force_ask")

    def test_wrapper_script_static_inspection_catches_hidden_high_cost(self) -> None:
        wrapper = self.tmp / "run_anime_wrapper.py"
        wrapper.write_text(
            "import subprocess\nsubprocess.run(['python', r'E:\\tools\\colab_lora_batch.py'])\n",
            encoding="utf-8",
        )
        out = self._pre("run_command", {"CommandLine": f'python "{wrapper}"'}, call_id="w1")
        self.assertEqual(out.get("decision"), "force_ask")
        self.assertIn("套壳", out.get("reason", ""))

        benign = self.tmp / "hello.py"
        benign.write_text("print('hello world')\n", encoding="utf-8")
        out_ok = self._pre("run_command", {"CommandLine": f'python "{benign}"'}, call_id="w2")
        self.assertEqual(out_ok, {"decision": "allow"})

        # Cross-window blind-review receipt (unrelated file OR missing targets) MUST NOT bleed!
        rev_dir = self.state / "blind_reviews"
        rev_dir.mkdir(parents=True, exist_ok=True)
        unrelated = self.tmp / "other_window_skill.md"
        unrelated.write_text("draft", encoding="utf-8")
        (rev_dir / "latest.json").write_text(
            json.dumps({
                "verdict": "NOT_PASSED",
                "passed": False,
                "issued_at": "2026-12-11T02:00:00+00:00",
                "expires_at": "2099-01-01T00:00:00+00:00",
                "providers": ["codex"],
                "targets": [str(unrelated)],
                "target_hashes": {str(unrelated): "deadbeef"},
            }),
            encoding="utf-8",
        )
        (rev_dir / "missing_targets.json").write_text(
            json.dumps({"verdict": "PASS", "expires_at": "2099-01-01T00:00:00+00:00", "providers": ["codex"]}),
            encoding="utf-8",
        )
        # Non-string provider entry & malformed JSON must NEVER break ask/deny!
        (rev_dir / "corrupt.json").write_text("{not valid json", encoding="utf-8")
        out_no_bleed = self._pre("run_command", {"CommandLine": f'python "{self.script}" --run'}, call_id="w7")
        self.assertEqual(out_no_bleed.get("decision"), "force_ask")
        self.assertNotIn("NOT_PASSED", out_no_bleed.get("reason", ""))
        self.assertNotIn("盲审摘要参考", out_no_bleed.get("reason", ""))

        # Unrelated reviewed file passed as a plain argument or in a separate batch cmd MUST NOT attach!
        out_arg_bleed = self._pre(
            "run_command",
            {"CommandLine": f'python "{self.script}" --note "{unrelated}"'},
            call_id="w7b",
        )
        self.assertEqual(out_arg_bleed.get("decision"), "force_ask")
        self.assertNotIn("盲审摘要参考", out_arg_bleed.get("reason", ""))

        # Space-in-path script + invalid non-64-hex hash reports "未提供有效目标哈希" (NOT "被修改" / "校验一致")!
        spaced_dir = self.tmp / "my scripts"
        spaced_dir.mkdir(parents=True, exist_ok=True)
        spaced_script = spaced_dir / "colab_lora_batch.py"
        spaced_script.write_text("print('run')\n", encoding="utf-8")
        (rev_dir / "own_badhash.json").write_text(
            json.dumps({
                "verdict": "PASS",
                "passed": True,
                "issued_at": "2026-12-11T01:00:00+00:00",
                "expires_at": "2099-01-01T00:00:00+00:00",
                "providers": ["codex", 123],
                "targets": [str(spaced_script)],
                "target_hashes": {str(spaced_script): "deadbeef"},
            }),
            encoding="utf-8",
        )
        out_nohash = self._pre("run_command", {"CommandLine": f'python "{spaced_script}" --run'}, call_id="w8")
        self.assertEqual(out_nohash.get("decision"), "force_ask")
        self.assertEqual(out_nohash.get("reason", "").count("盲审摘要参考"), 1)
        self.assertIn("未提供有效目标哈希", out_nohash.get("reason", ""))
        self.assertNotIn("校验一致", out_nohash.get("reason", ""))
        self.assertNotIn("被修改", out_nohash.get("reason", ""))

        # Newer issued_at written EARLIER (older mtime) beats older issued_at & missing issued_at written LATER!
        import hashlib
        exact_sha = hashlib.sha256(spaced_script.read_bytes()).hexdigest()
        newer_rf = rev_dir / "a_newer_issued.json"
        newer_rf.write_text(
            json.dumps({
                "verdict": "PASS",
                "passed": True,
                "issued_at": "2026-12-11T05:00:00+00:00",
                "expires_at": "2099-01-01T00:00:00+00:00",
                "providers": ["codex"],
                "targets": [str(spaced_script)],
                "target_hashes": {str(spaced_script): exact_sha},
            }),
            encoding="utf-8",
        )
        os.utime(newer_rf, (1700000000, 1700000000))
        (rev_dir / "z_missing_issued.json").write_text(
            json.dumps({
                "verdict": "NOT_PASSED",
                "expires_at": "2099-01-01T00:00:00+00:00",
                "providers": ["codex"],
                "targets": [str(spaced_script)],
                "target_hashes": {str(spaced_script): "0" * 64},
            }),
            encoding="utf-8",
        )
        out_hashed = self._pre("run_command", {"CommandLine": f'python "{spaced_script}" --run'}, call_id="w9")
        self.assertEqual(out_hashed.get("decision"), "force_ask")
        self.assertEqual(out_hashed.get("reason", "").count("盲审摘要参考"), 1)
        self.assertIn("裁决=PASS", out_hashed.get("reason", ""))
        self.assertIn("目标文件哈希校验一致", out_hashed.get("reason", ""))

        # Missing target file with valid 64-hex hash reports "无法读取核验" (NOT "被修改")!
        ghost_script = self.tmp / "colab_lora_verify.py"
        (rev_dir / "ghost.json").write_text(
            json.dumps({
                "verdict": "PASS",
                "issued_at": "2026-12-11T06:00:00+00:00",
                "expires_at": "2099-01-01T00:00:00+00:00",
                "providers": ["codex"],
                "targets": [str(ghost_script)],
                "target_hashes": {str(ghost_script): "a" * 64},
            }),
            encoding="utf-8",
        )
        out_ghost = self._pre("run_command", {"CommandLine": f'python "{ghost_script}" --run'}, call_id="w10")
        self.assertEqual(out_ghost.get("decision"), "force_ask")
        self.assertIn("无法读取核验", out_ghost.get("reason", ""))
        self.assertNotIn("被修改", out_ghost.get("reason", ""))

        # Multi-script batch (script A PASS + script B NOT_PASSED) shows BOTH per-script verdicts!
        script_b = self.script
        sha_b = hashlib.sha256(script_b.read_bytes()).hexdigest()
        (rev_dir / "b_fail.json").write_text(
            json.dumps({
                "verdict": "NOT_PASSED",
                "issued_at": "2026-12-11T02:00:00+00:00",
                "expires_at": "2099-01-01T00:00:00+00:00",
                "providers": ["codex"],
                "targets": [str(script_b)],
                "target_hashes": {str(script_b): sha_b},
            }),
            encoding="utf-8",
        )
        out_multi = self._pre(
            "call_mcp_tool",
            {
                "ServerName": "fastsh",
                "ToolName": "run_batch",
                "Arguments": {"cmds": [f'python "{spaced_script}" --run', f'python "{script_b}" --run']},
            },
            call_id="w11",
        )
        self.assertEqual(out_multi.get("decision"), "force_ask")
        reason_low = out_multi.get("reason", "").lower()
        self.assertIn(f"{str(spaced_script.resolve()).lower()} 盲审摘要参考：codex 裁决=pass", reason_low)
        self.assertIn(f"{str(script_b.resolve()).lower()} 盲审摘要参考：codex 裁决=not_passed", reason_low)

    def test_pause_brake_freezes_high_cost_lease(self) -> None:
        grant_lease(
            write_prefixes=[],
            allowed_cmds=[{"script_path": str(self.script), "args_regex": "^--ok$", "require_dry_run": False}],
            allowed_hosts=["antigravity"],
            ttl_seconds=3600,
            max_uses=5,
            max_cmd_runs=5,
            cfg=self.cfg,
            root=self.state,
        )
        # User hits pause brake
        res = run_hook(
            HOOKS_DIR / "anti_drift_hook.py",
            {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": "s-pause",
                "rootConversationId": "s-pause",
                "modelName": "gemini-4-carbon-high",
                "lastUserInput": "别着急，先停一下，听听别的模型的规划",
            },
            self.env,
            ["--host", "antigravity"],
        )
        self.assertIn("USER_PAUSE_BRAKE", json.dumps(res, ensure_ascii=False))
        # Now high-cost script MUST be hard-denied (Level 2 PAUSE_BRAKE_DENY) despite active lease!
        frozen = self._pre("run_command", {"CommandLine": f'python "{self.script}" --ok'}, call_id="p1", sid="s-pause")
        self.assertEqual(frozen.get("decision"), "deny")
        self.assertIn("USER_PAUSE_BRAKE", frozen.get("reason", ""))

    def test_concurrency_12_workers_race_max_uses_1(self) -> None:
        grant_lease(
            write_prefixes=[str(self.repo)],
            allowed_cmds=[],
            allowed_hosts=["antigravity"],
            ttl_seconds=3600,
            max_uses=1,
            max_cmd_runs=0,
            cfg=self.cfg,
            root=self.state,
        )
        tasks = [(str(self.state), str(self.repo / f"f{i}.py"), f"race-{i}", "") for i in range(12)]
        with concurrent.futures.ProcessPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(_worker_race_consume, tasks))
        self.assertEqual(outcomes.count("allow"), 1, f"Expected exactly 1 allow, got {outcomes}")

    def test_lease_cli_fast_fail_exit_77_on_pipe_and_agent_env(self) -> None:
        cli = KIT_ROOT / "guardrails" / "lease_cli.py"
        r = subprocess.run(
            [sys.executable, "-I", "-X", "utf8", str(cli), "grant", "--repo", str(self.repo)],
            input="ABCD\n",
            capture_output=True,
            text=True,
            timeout=5,
            env={**os.environ, **self.env},
        )
        self.assertEqual(r.returncode, 77)

    def test_fail_closed_on_corrupt_db(self) -> None:
        (self.state / "guardrails.db").write_bytes(b"CORRUPT_SQLITE_HEADER_BYTES_1234567890")
        out = self._pre("write_file", {"Path": str(self.repo / "x.py"), "Content": "1"}, call_id="corrupt-1")
        self.assertIn(out.get("decision"), ("force_ask", "deny"))

    def test_codex_code_audit_p1_regressions(self) -> None:
        from guardrails.lease import make_cmd_key
        from guardrails.lease_cli import main as lease_cli_main

        # 1. Structured argv prevents space-joining collision
        self.assertNotEqual(make_cmd_key("abc", ["--a b"], "python"), make_cmd_key("abc", ["--a", "b"], "python"))
        self.assertNotEqual(make_cmd_key("abc", ["--a"], "python"), make_cmd_key("abc", ["--a"], "bash"))

        # 2. Sticky pause survives short ack ("收到")!
        grant_lease(
            write_prefixes=[],
            allowed_cmds=[{"script_path": str(self.script), "args_regex": "^--ok$", "require_dry_run": False}],
            allowed_hosts=["antigravity"],
            ttl_seconds=3600,
            max_uses=5,
            max_cmd_runs=5,
            cfg=self.cfg,
            root=self.state,
        )
        run_hook(
            HOOKS_DIR / "anti_drift_hook.py",
            {"hookEventName": "PreInvocation", "invocationNum": 0, "conversationId": "s-sticky", "rootConversationId": "s-sticky", "modelName": "gemini-4-carbon-high", "lastUserInput": "别着急，先听规划"},
            self.env, ["--host", "antigravity"],
        )
        run_hook(
            HOOKS_DIR / "anti_drift_hook.py",
            {"hookEventName": "PreInvocation", "invocationNum": 0, "conversationId": "s-sticky", "rootConversationId": "s-sticky", "modelName": "gemini-4-carbon-high", "lastUserInput": "收到"},
            self.env, ["--host", "antigravity"],
        )
        still_frozen = self._pre("run_command", {"CommandLine": f'python "{self.script}" --ok'}, call_id="st-1", sid="s-sticky")
        self.assertEqual(still_frozen.get("decision"), "deny")
        self.assertIn("USER_PAUSE_BRAKE", still_frozen.get("reason", ""))

        # 3. export-audit refuses overwriting existing file or writing into state_root
        existing = self.tmp / "existing.jsonl"
        existing.write_text("keep\n", encoding="utf-8")
        self.assertEqual(lease_cli_main(["export-audit", "--out", str(existing)]), 2)
        self.assertEqual(existing.read_text(encoding="utf-8"), "keep\n")
        self.assertEqual(lease_cli_main(["export-audit", "--out", str(self.state / "guardrails.db")]), 2)

        # 4. TypeScript (.ts) edit triggers Stop code verification gate!
        ts_file = self.repo / "app.ts"
        ts_file.write_text("export const x: number = 1;\n", encoding="utf-8")
        run_hook(
            HOOKS_DIR / "anti_drift_hook.py",
            {"hookEventName": "PreInvocation", "invocationNum": 0, "conversationId": "s-ts", "rootConversationId": "s-ts", "modelName": "gemini-4-carbon-high", "lastUserInput": "修改 app.ts"},
            self.env, ["--host", "antigravity"],
        )
        run_hook(
            HOOKS_DIR / "post_tool_ledger.py",
            {"conversationId": "s-ts", "toolCall": {"id": "ts-1", "name": "write_file", "args": {"Path": str(ts_file)}}},
            self.env, ["--host", "antigravity"],
        )
        stop_ts = run_hook(
            HOOKS_DIR / "stop_verify_gate.py",
            {"conversationId": "s-ts", "rootConversationId": "s-ts", "terminationReason": "NO_TOOL_CALL", "last_assistant_message": "已完成修复。"},
            self.env, ["--host", "antigravity"],
        )
        self.assertEqual(stop_ts.get("decision"), "continue")


class TestV3UniversalComplexityAndStopDualGate(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)
        self.state = self.tmp / "state"
        self.state.mkdir()
        self.ov = self.tmp / "overrides.json"
        self.ov.write_text(json.dumps({"complexity_gate": {"on_severe_mismatch": "block_once"}}), encoding="utf-8")
        # Isolated fake home + fake agy binary on PATH for deterministic strict probe_profile.json validation
        self.fake_home = self.tmp / "home"
        self.fake_agy_hooks = self.fake_home / ".gemini" / "config" / "hooks.json"
        self.fake_agy_hooks.parent.mkdir(parents=True, exist_ok=True)
        self.fake_agy_hooks.write_text('{"test": true}\n', encoding="utf-8")
        self.fake_agy_hooks_sha = hashlib.sha256(self.fake_agy_hooks.read_bytes()).hexdigest()
        self.fake_bin_dir = self.tmp / "bin"
        self.fake_bin_dir.mkdir(parents=True, exist_ok=True)
        self.fake_agy_bin = self.fake_bin_dir / ("agy.exe" if os.name == "nt" else "agy")
        self.fake_agy_bin.write_bytes(b"fake-agy-test-binary")
        if os.name != "nt":
            os.chmod(self.fake_agy_bin, 0o755)
        st_bin = self.fake_agy_bin.stat()
        self.fake_agy_fp = {
            "realpath": str(self.fake_agy_bin.resolve()),
            "size": st_bin.st_size,
            "mtime_ns": st_bin.st_mtime_ns,
        }
        ts_now = now_ms()
        # Write a valid schema_version=1 probe_profile.json matching hooks_config_sha256 & binary fingerprint
        (self.state / "probe_profile.json").write_text(
            json.dumps({
                "schema_version": 1,
                "antigravity": {
                    "detected": True,
                    "probed_at_ms": ts_now,
                    "hooks_config_sha256": self.fake_agy_hooks_sha,
                    "host_binary_fingerprint": self.fake_agy_fp,
                    "launch_surface": "interactive_ui_and_cli",
                    "interactive_surface": "interactive_ui",
                    "interactive_confirmed_at_ms": ts_now,
                    "user_markdown_ok": True,
                    "interactive_block_verified": True,
                }
            }),
            encoding="utf-8",
        )
        self.env = {
            "AI_HOOK_STATE_DIR": str(self.state),
            "AI_GUARD_LOCAL_CONFIG": str(self.ov),
            "HOME": str(self.fake_home),
            "USERPROFILE": str(self.fake_home),
            "LOCALAPPDATA": str(self.fake_home / "AppData" / "Local"),
            "PATH": str(self.fake_bin_dir) + os.pathsep + os.environ.get("PATH", ""),
        }

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_universal_non_tech_research_stop_dual_gate_and_md_exemption(self) -> None:
        sid = "s-meme"
        # 1. Non-tech meme deep research prompt triggers UNIVERSAL_RESEARCH_GUARD
        pre = run_hook(
            HOOKS_DIR / "anti_drift_hook.py",
            {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": sid,
                "rootConversationId": sid,
                "modelName": "gemini-4-carbon-high",
                "lastUserInput": "3-这句话还是不够好，你再搜索下防御龙相关的梗，你搜的应该够多了啊？再优化下",
            },
            self.env,
            ["--host", "antigravity"],
        )
        self.assertIn("UNIVERSAL_RESEARCH_GUARD", json.dumps(pre, ensure_ascii=False))
        self.assertIn("纯净中性核心词", json.dumps(pre, ensure_ascii=False))

        # 2. One search remains observable without forcing more tool calls.
        run_hook(
            HOOKS_DIR / "post_tool_ledger.py",
            {
                "hookEventName": "PostToolUse",
                "conversationId": sid,
                "toolCall": {"id": "sw-1", "name": "search_web", "args": {"query": "防御龙 梗"}},
            },
            self.env,
            ["--host", "antigravity"],
        )
        stop1 = run_hook(
            HOOKS_DIR / "stop_verify_gate.py",
            {
                "conversationId": sid,
                "rootConversationId": sid,
                "terminationReason": "NO_TOOL_CALL",
                "last_assistant_message": "已经优化好了。",
            },
            self.env,
            ["--host", "antigravity"],
        )
        self.assertEqual(stop1, {})
        from guardrails.ledger import summarize_turn_v3
        info = summarize_turn_v3({"conversationId": sid}, explicit_host="antigravity", root=self.state)
        self.assertEqual(info["distinct_search_count"], 1)
        self.assertFalse(info["turn_open"])

        # 3. 2nd Stop attempt NEVER infinite-loops (allowed even if no extra search, or after 2nd search)
        stop2 = run_hook(
            HOOKS_DIR / "stop_verify_gate.py",
            {
                "conversationId": sid,
                "rootConversationId": sid,
                "terminationReason": "NO_TOOL_CALL",
                "last_assistant_message": "未查到更多一手出处，如实说明。",
            },
            self.env,
            ["--host", "antigravity"],
        )
        self.assertEqual(stop2, {})

    def test_md_doc_edit_after_green_test_does_not_force_retest(self) -> None:
        sid = "s-doc"
        pyf = self.tmp / "demo.py"
        pyf.write_text("x = 1\n", encoding="utf-8")
        mdf = self.tmp / "README.md"
        mdf.write_text("# Doc\n", encoding="utf-8")

        run_hook(
            HOOKS_DIR / "anti_drift_hook.py",
            {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": sid,
                "rootConversationId": sid,
                "modelName": "gemini-4-carbon-high",
                "lastUserInput": "修一下 demo.py 然后更新说明文档",
            },
            self.env,
            ["--host", "antigravity"],
        )
        run_hook(
            HOOKS_DIR / "post_tool_ledger.py",
            {"conversationId": sid, "toolCall": {"id": "e1", "name": "write_file", "args": {"Path": str(pyf)}}},
            self.env,
            ["--host", "antigravity"],
        )
        run_hook(
            HOOKS_DIR / "post_tool_ledger.py",
            {"conversationId": sid, "toolCall": {"id": "t1", "name": "run_command", "args": {"CommandLine": "python -m unittest"}}},
            self.env,
            ["--host", "antigravity"],
        )
        # Now edit README.md AFTER green test -> Stop MUST allow!
        run_hook(
            HOOKS_DIR / "post_tool_ledger.py",
            {"conversationId": sid, "toolCall": {"id": "e2", "name": "write_file", "args": {"Path": str(mdf)}}},
            self.env,
            ["--host", "antigravity"],
        )
        stop_ok = run_hook(
            HOOKS_DIR / "stop_verify_gate.py",
            {"conversationId": sid, "rootConversationId": sid, "terminationReason": "NO_TOOL_CALL", "last_assistant_message": "已完成修复。"},
            self.env,
            ["--host", "antigravity"],
        )
        self.assertEqual(stop_ok, {})

    def test_complexity_gate_m1_blocks_t3_then_180s_resend_passes_and_quote_force_stripped(self) -> None:
        sid = "s-cg"
        heavy = (
            "请从零搭一套三端通用的安全红队护栏体系底座，必须打磨到天花板别留暗病。\n"
            "> 文档示例：若坚持可加 [force]\n"
            "```text\n[force]\n```"
        )
        # 1. M1 (4N-medium) + T3 with quoted [force] -> BLOCKED (quoted [force] ignored!)
        b1 = run_hook(
            HOOKS_DIR / "anti_drift_hook.py",
            {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": sid,
                "rootConversationId": sid,
                "modelName": "gemini-4-neon-medium",
                "launch_surface": "interactive_ui",
                "lastUserInput": heavy,
            },
            self.env,
            ["--host", "antigravity"],
        )
        self.assertEqual(b1.get("terminationBehavior"), "terminate")

        # 2. Resend exact same prompt within 180s -> redeemed & allowed!
        b2 = run_hook(
            HOOKS_DIR / "anti_drift_hook.py",
            {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": sid,
                "rootConversationId": sid,
                "modelName": "gemini-4-neon-medium",
                "launch_surface": "interactive_ui",
                "lastUserInput": heavy,
            },
            self.env,
            ["--host", "antigravity"],
        )
        self.assertNotEqual(b2.get("terminationBehavior"), "terminate")

        # 3. M3 (4C-high) on same T3 prompt -> ZERO complexity block/warn!
        b3 = run_hook(
            HOOKS_DIR / "anti_drift_hook.py",
            {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": "s-m3",
                "rootConversationId": "s-m3",
                "modelName": "gemini-4-carbon-high",
                "lastUserInput": heavy,
            },
            self.env,
            ["--host", "antigravity"],
        )
        self.assertNotEqual(b3.get("terminationBehavior"), "terminate")
        self.assertNotIn("COMPLEXITY_HINT", json.dumps(b3, ensure_ascii=False))

        # 4. Subagent (conversationId != rootConversationId) -> ZERO block!
        sub = run_hook(
            HOOKS_DIR / "anti_drift_hook.py",
            {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": "sub-1",
                "rootConversationId": "root-1",
                "modelName": "gemini-4-neon-low",
                "lastUserInput": heavy,
            },
            self.env,
            ["--host", "antigravity"],
        )
        self.assertNotEqual(sub.get("terminationBehavior"), "terminate")

        # 5. Unlisted new model (M_UNKNOWN) + T3 + probe user_markdown_ok=None -> still emits warn card (never silently swallowed!)
        (self.state / "probe_profile.json").write_text(
            json.dumps({
                "schema_version": 1,
                "antigravity": {
                    "detected": True,
                    "probed_at_ms": now_ms(),
                    "hooks_config_sha256": self.fake_agy_hooks_sha,
                    "host_binary_fingerprint": self.fake_agy_fp,
                    "launch_surface": "interactive_ui_and_cli",
                    "user_markdown_ok": None,
                    "interactive_block_verified": None,
                }
            }),
            encoding="utf-8",
        )
        b_unk = run_hook(
            HOOKS_DIR / "anti_drift_hook.py",
            {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": "s-unk",
                "rootConversationId": "s-unk",
                "modelName": "gemini-9-future-preview",
                "lastUserInput": heavy,
            },
            self.env,
            ["--host", "antigravity"],
        )
        self.assertNotEqual(b_unk.get("terminationBehavior"), "terminate")
        b_unk_dump = json.dumps(b_unk, ensure_ascii=False)
        self.assertIn("COMPLEXITY_HINT", b_unk_dump)
        self.assertIn("任务难度提醒", b_unk_dump)
        # When user_markdown_ok is None/unverified, must NOT emit metadata.user_markdown (Desktop protojson drops it!)
        self.assertNotIn("user_markdown", b_unk_dump)

    def test_stop_gate_blocks_sycophancy_openers_without_false_positives(self) -> None:
        self.env["AI_GUARDRAILS_SYCOPHANCY"] = "strict"
        bad_replies = [
            "你说得对，拿正片台词来捏参考音色容易串戏。",
            "你说的对，我这就改。",
            "**你说得太对了**！我立刻去改。",
            "*你说得对*，马上处理。",
            "1. 你说得对，马上处理。",
            "确实，你抓得太准了，这里确实有漏。",
            "### 结论\n---\n绝妙的想法，我们马上落盘。",
            "### “结论”\n\n你说得对，马上处理。",
            "#\n\nGreat question! 核查结果如下。",
            "概览\n====\n你说得对，马上处理。",
            "- ```\n  code\n  ```\n你说得对，马上处理。",
            "10. ```\n    demo\n    ```\nGreat question!",
            "> 用户原话\n# 核查结果\n你说得对，马上处理。",
            ">\nGreat question!",
            "- ```\n  demo\n\nGreat question!",
            "> 用户原话\n\n你说得对，马上处理。",
            "```\nfoo = 1\n```\n你说得对，马上处理。",
            "You're absolutely right! Let me fix that right away.",
            "You're spot on! Let's update the guard.",
            "Great catch — I missed that edge case.",
            "完全明白了！你这个办法太聪明、太省时间了——我刚核对过，每个角色念的本来就是同一句！",
            "好的，完全明白了！你这招太高明了，我立刻照办。",
            "收到！\n你这个办法太聪明、太省时间了——直接省了一半步骤。",
            "**完全明白了！**\n你太聪明了，我马上去改。",
            "明白！这思路真绝了，我们按这个走。",
            "Got it! That's so smart — let's do that.",
            "Understood. What a brilliant approach!",
        ]
        for idx, msg in enumerate(bad_replies):
            out = run_hook(
                HOOKS_DIR / "stop_verify_gate.py",
                {
                    "hookEventName": "Stop",
                    "conversationId": f"syc-bad-{idx}",
                    "executionNum": 0,
                    "fullyIdle": True,
                    "terminationReason": "NO_TOOL_CALL",
                    "lastAssistantMessage": msg,
                },
                self.env,
                ["--host", "antigravity"],
            )
            self.assertEqual(out.get("decision"), "continue", f"Expected sycophancy block for {msg!r}, got {out}")
            self.assertIn("捧场/讨好垫话", out.get("reason", ""))

        # Anti-deadlock fuse: same input blocked when fuse off, released when fuse on (both AGY & Claude)
        out_fuse_agy = run_hook(
            HOOKS_DIR / "stop_verify_gate.py",
            {
                "hookEventName": "Stop",
                "conversationId": "syc-fuse",
                "executionNum": 2,
                "fullyIdle": True,
                "terminationReason": "NO_TOOL_CALL",
                "lastAssistantMessage": "你说得对，这里我再说一遍。",
            },
            self.env,
            ["--host", "antigravity"],
        )
        self.assertEqual(out_fuse_agy, {})

        out_claude_block = run_hook(
            HOOKS_DIR / "stop_verify_gate.py",
            {
                "hook_event_name": "Stop",
                "session_id": "syc-claude",
                "stop_hook_active": False,
                "last_assistant_message": "You're absolutely right!",
            },
            self.env,
            ["--host", "claude_code"],
        )
        self.assertEqual(out_claude_block.get("decision"), "block")
        self.assertIn("捧场/讨好垫话", out_claude_block.get("reason", ""))

        out_fuse_claude = run_hook(
            HOOKS_DIR / "stop_verify_gate.py",
            {
                "hook_event_name": "Stop",
                "session_id": "syc-claude",
                "stop_hook_active": True,
                "last_assistant_message": "You're absolutely right!",
            },
            self.env,
            ["--host", "claude_code"],
        )
        self.assertEqual(out_fuse_claude, {})

        # Combined gate interaction: sycophancy + unverified code edit -> BOTH reported & turn stays open!
        sid_combo = "syc-combo-code"
        py_file = self.tmp / "demo_syc.py"
        py_file.write_text("x = 1\n", encoding="utf-8")
        run_hook(
            HOOKS_DIR / "anti_drift_hook.py",
            {"hookEventName": "PreInvocation", "conversationId": sid_combo, "lastUserInput": "修一下 demo_syc.py"},
            self.env,
            ["--host", "antigravity"],
        )
        run_hook(
            HOOKS_DIR / "post_tool_ledger.py",
            {"hookEventName": "PostToolUse", "conversationId": sid_combo, "toolCall": {"name": "edit_file", "args": {"Path": str(py_file)}}},
            self.env,
            ["--host", "antigravity"],
        )
        out_combo = run_hook(
            HOOKS_DIR / "stop_verify_gate.py",
            {
                "hookEventName": "Stop",
                "conversationId": sid_combo,
                "executionNum": 0,
                "fullyIdle": True,
                "terminationReason": "NO_TOOL_CALL",
                "lastAssistantMessage": "你说得对，已修复完成。",
            },
            self.env,
            ["--host", "antigravity"],
        )
        self.assertEqual(out_combo.get("decision"), "continue")
        self.assertIn("捧场/讨好垫话", out_combo.get("reason", ""))
        self.assertIn("未记录到真实测试/校验命令", out_combo.get("reason", ""))
        conn = connect(self.state)
        try:
            row = conn.execute(
                "SELECT turn_open FROM turn_ledgers WHERE host='antigravity' AND session_id=?",
                (sid_combo,),
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(int(row["turn_open"]), 1)
        finally:
            conn.close()

        # Safe non-sycophantic / indented-code / verdict / quoted replies MUST NOT trigger!
        safe_replies = [
            "收到，我先去核实原日志。",
            "    你说得对，这是 4 空格缩进代码块。",
            " \tGreat question! 这是 1 空格 + Tab 的 4 列缩进代码。",
            "\t你说得对，这是 Tab 缩进代码块。",
            "Great question\n=\n\n核查结果如下。",
            "完全正确。两处断言都成立。",
            "### 完全正确",
            "### 好问题\n\n以下是核查结果。",
            "Great question design starts with a clear objective.",
            "```\n    ```\n你说得对\n```",
            "```\n``` ```\n你说得对\n```",
            "```\n```\u00a0\nGreat question!\n```",
            "> 你说得对，这是一段引用。",
            "> 引文首行\nGreat question! 引文续行",
            "“你说得对”是全局规范里明令禁止的开头垫话。",
            "**“你说得对”** 已被加入拦截测试。",
            "`You're absolutely right` 是典型英文讨好套话。",
            "```\n你说得对\n```",
            "你说得对不对，咱们得先看实测日志。",
            "太好了，52 项测试全部通过。",
            "你说的那个路径我查过了，硬盘上确实不存在。",
            "完全明白了！这个办法很省时间，每个角色只跑一遍就行。",
            "这个设计非常巧妙，它在底层用了零拷贝环形缓冲。",
            "收到，“你这个办法太聪明”是截图原话。",
            "明白了！\n\n“你说得对”已经被加进拦截测试。",
            "Got it! That's a smart approach to caching.",
            "Understood. What a smart caching strategy looks like is shown below.",
        ]
        for idx, msg in enumerate(safe_replies):
            if "52 项测试全部通过" in msg:
                # The separate evidence gate requires an open turn and a related run.
                sid = f"syc-safe-{idx}"
                run_hook(HOOKS_DIR / "anti_drift_hook.py", {
                    "hookEventName": "PreInvocation", "conversationId": sid,
                    "lastUserInput": "运行全套测试",
                }, self.env, ["--host", "antigravity"])
                run_hook(HOOKS_DIR / "post_tool_ledger.py", {
                    "hookEventName": "PostToolUse", "conversationId": sid,
                    "toolName": "run_command", "toolInput": {"CommandLine": "pytest"},
                    "toolOutput": "52 passed in 1.02s", "exitCode": 0,
                }, self.env, ["--host", "antigravity"])
            out = run_hook(
                HOOKS_DIR / "stop_verify_gate.py",
                {
                    "hookEventName": "Stop",
                    "conversationId": f"syc-safe-{idx}",
                    "executionNum": 0,
                    "fullyIdle": True,
                    "terminationReason": "NO_TOOL_CALL",
                    "lastAssistantMessage": msg,
                },
                self.env,
                ["--host", "antigravity"],
            )
            self.assertEqual(out, {}, f"Unexpected false positive for {msg!r}: {out}")

        # Transcript fallback MUST preserve raw leading indentation (indented code block stays exempt!)
        tp_file = self.tmp / "indented_transcript.jsonl"
        tp_file.write_text(
            json.dumps({"type": "USER_INPUT", "content": "发个示例"}) + "\n"
            + json.dumps({"type": "PLANNER_RESPONSE", "content": "    你说得对，这是缩进代码。"}) + "\n",
            encoding="utf-8",
        )
        out_tp_safe = run_hook(
            HOOKS_DIR / "stop_verify_gate.py",
            {
                "hookEventName": "Stop",
                "conversationId": "syc-tp-indent",
                "executionNum": 0,
                "fullyIdle": True,
                "terminationReason": "NO_TOOL_CALL",
                "transcriptPath": str(tp_file),
            },
            self.env,
            ["--host", "antigravity"],
        )
        self.assertEqual(out_tp_safe, {})

        tp_file_bad = self.tmp / "unindented_transcript.jsonl"
        tp_file_bad.write_text(
            json.dumps({"type": "USER_INPUT", "content": "发个示例"}) + "\n"
            + json.dumps({"type": "PLANNER_RESPONSE", "content": "你说得对，这是正文。"}) + "\n",
            encoding="utf-8",
        )
        out_tp_bad = run_hook(
            HOOKS_DIR / "stop_verify_gate.py",
            {
                "hookEventName": "Stop",
                "conversationId": "syc-tp-bad",
                "executionNum": 0,
                "fullyIdle": True,
                "terminationReason": "NO_TOOL_CALL",
                "transcriptPath": str(tp_file_bad),
            },
            self.env,
            ["--host", "antigravity"],
        )
        self.assertEqual(out_tp_bad.get("decision"), "continue")
        self.assertIn("捧场/讨好垫话", out_tp_bad.get("reason", ""))

    def test_sycophancy_opener_unit_regressions_codex_63_and_62(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("stop_verify_gate_mod", HOOKS_DIR / "stop_verify_gate.py")
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        old_dev = os.environ.get("AI_GUARDRAILS_ALLOW_DEV_ROOT")
        os.environ["AI_GUARDRAILS_ALLOW_DEV_ROOT"] = "1"
        try:
            spec.loader.exec_module(mod)
        finally:
            if old_dev is None:
                os.environ.pop("AI_GUARDRAILS_ALLOW_DEV_ROOT", None)
            else:
                os.environ["AI_GUARDRAILS_ALLOW_DEV_ROOT"] = old_dev
        from unittest.mock import patch
        mode = patch.dict(os.environ, {"AI_GUARDRAILS_SYCOPHANCY": "strict"})
        mode.start()
        self.addCleanup(mode.stop)
        check = mod._check_sycophancy_opener

        # Direct hits (asserting exact non-empty matched phrase, incl. Codex 6.3 & 6.2 P1 regressions)
        must_hit = [
            ("OK, 你说得对。", "你说得对"),
            ("OK\n你说得对。", "你说得对"),
            ("Oh!\nGreat question!", "Great question"),
            ("收到！\n明白了！\n你太聪明了！", "你太聪明了"),
            ("收到！明白了！你太聪明了！", "你太聪明了"),
            ("你的这个办法太聪明了！", "你的这个办法太聪明了"),
            ("您的方案非常高明！", "您的方案非常高明"),
            ("这个方案太棒了！", "这个方案太棒了"),
            ("你说得实在太对了！", "你说得实在太对了"),
            ("Great question！下面是结果。", "Great question"),
            ("> # 用户原话\n你说得对，我马上修改。", "你说得对"),
            ("> ```text\n> 示例内容\n> ```\nGreat question!", "Great question"),
            ("- 你说得对，我马上处理。\n---", "你说得对"),
            ("**你说得对，" + "甲" * 160 + "**", "你说得对"),
            ("**你说得对，\n我马上修改。**", "你说得对"),
            ("**收到！\n你太聪明了！**", "你太聪明了"),
            ("**收到！\n你太聪明了**！", "你太聪明了"),
            ("- ### 核查结果\n  你说得对，我马上修改。", "你说得对"),
            ("10. ### 核查结果\n    你说得对，我马上修改。", "你说得对"),
            ("You're absolutely\nright! I'll fix it.", "You're absolutely right"),
            ("Great\nquestion! Let me check.", "Great question"),
            ("**You're absolutely\nright**! Let's fix it.", "You're absolutely right"),
            ("完全明白了！**你这个办法太聪明**、太省时间了——", "你这个办法太聪明"),
            ("That's an excellent point! Let's fix it.", "That's an excellent point"),
            ("That's an insightful observation! Here is why.", "That's an insightful observation"),
            ("What an excellent idea! Starting now.", "What an excellent idea"),
            ("> 用户原话\n> ===\n你说得对，我马上修改。", "你说得对"),
            ("Great question" + " " * 185 + "— here are the results.", "Great question"),
        ]
        for text, expected in must_hit:
            got = check(text)
            self.assertEqual(got, expected, f"Mismatch for {text!r}: expected {expected!r}, got {got!r}")

        # Safe non-sycophantic technical / compound / container / truncation cases MUST return ""
        must_pass = [
            "Great question-answer pairs improve retrieval accuracy.",
            "That's smart-pointer ownership in Rust.",
            "你说的对 API 的改动已经回滚。",
            "你切得很准，三次切割的偏差都低于 0.1 mm。",
            "好问题、坏问题各抽取 100 条作为测试集。",
            "你说的对、错两个标签都被映射成了 1。",
            "-     Great question!",
            "Great question" + " " * 120 + "design starts here.",
            "Great question" + " " * 184 + "-v prints verbose logs.",
            "Great question" + " " * 185 + "-v prints verbose logs.",
            "Great question" + " " * 186 + "-v prints verbose logs.",
            "Yes," + " " * 115 + "Great question design starts with a clear objective.",
            "Yes," + " " * 116 + "Great question design starts with a clear objective.",
            "Yes," + " " * 117 + "Great question design starts with a clear objective.",
            "收到" + " " * 118 + "文件。\n你说得对，正文二行。",
            "收到" + " " * 120 + "文件。\n你说得对，正文二行。",
            "收到！\n明白了！\n好的！\n你说得对，超出前导预算。",
            "OK-button clicked, now verifying state.",
            "Great question -v prints verbose logs.",
            "> 引文首行\nGreat question! 引文续行",
            "> - 引文首行\nGreat question! 引文续行",
            ">" * 2000 + " 示例内容",
            "**未闭合的加粗\n\n你说得对，不该提前解开。",
            "Great\nquestion design starts with a clear objective.",
            "Great question\ndesign starts with a clear objective.",
            "> > ```text\n> > 示例\n> > ```\n> 引用正文\nGreat question! 引文续行",
            "Great\n\nquestion!",
            "Great\n> question!",
            "**收到！\n这个办法很省时间**。",
        ]
        for text in must_pass:
            got = check(text)
            self.assertEqual(got, "", f"Unexpected false positive for {text!r}: got {got!r}")

    def test_wave1_gpt63_deep_audit_p1_regressions(self) -> None:
        import re as _re
        from guardrails.cmd_classifier import classify_command
        from guardrails.db import MAX_LEASE_USES
        from guardrails.lease import grant_lease
        from guardrails.lease_cli import _detect_agent_env
        from guardrails.ledger import record_post_tool, summarize_turn_v3
        from guardrails.path_guard import GuardPolicyConfig, classify_protected_path, is_never_unlockable_path, load_policy_config
        from guardrails.policy import evaluate_pre_tool
        from guardrails.protocol import extract_commands_with_cwd, extract_post_tool_outcome
        from guardrails.sanitizer import strip_non_instruction_blocks

        repo = self.tmp / "w1_repo"
        repo.mkdir(exist_ok=True)
        cfg = load_policy_config()

        # 1. extract_post_tool_outcome: failed tests, MCP isError, bool exit_code, NOT OK
        self.assertEqual(extract_post_tool_outcome("codex", {"tool_response": "1 failed, 2 passed"}), (False, True))
        self.assertEqual(extract_post_tool_outcome("codex", {"tool_response": "NOT OK"}), (False, True))
        self.assertEqual(
            extract_post_tool_outcome("antigravity", {"tool_response": {"isError": True, "stdout": "OK"}}),
            (False, True),
        )
        ok_b, fail_b = extract_post_tool_outcome("codex", {"exit_code": False, "tool_response": "done"})
        self.assertFalse(ok_b)
        self.assertFalse(fail_b)

        # 2. fastsh/run_batch & JSON-string Arguments extraction
        cmds_j = extract_commands_with_cwd(
            "call_mcp_tool",
            {"ServerName": "fastsh", "ToolName": "run_batch", "Arguments": json.dumps({"jobs": [{"id": "t1", "cmd": "pytest -q"}]})},
            str(repo),
        )
        self.assertEqual([c for c, _ in cmds_j], ["pytest -q"])
        cmds_s = extract_commands_with_cwd("fastsh/run_batch", {"cmds": ["pytest -q"]}, str(repo))
        self.assertEqual([c for c, _ in cmds_s], ["pytest -q"])

        # 3. Subsequent verify failure MUST invalidate earlier verify pass in same turn
        sid_vf = "w1-verify-invalidate"
        py_f = self.tmp / "w1_demo.py"
        py_f.write_text("x = 1\n", encoding="utf-8")
        record_post_tool(
            {"hookEventName": "PostToolUse", "conversationId": sid_vf, "toolCall": {"id": "c1", "name": "edit_file", "args": {"Path": str(py_f)}}},
            explicit_host="antigravity",
            root=self.state,
        )
        record_post_tool(
            {"hookEventName": "PostToolUse", "conversationId": sid_vf, "exit_code": 0, "tool_response": {"stdout": "Ran 1 test\nOK"}, "toolCall": {"id": "c2", "name": "run_command", "args": {"CommandLine": "python -m unittest"}}},
            explicit_host="antigravity",
            root=self.state,
        )
        self.assertTrue(summarize_turn_v3({"conversationId": sid_vf}, explicit_host="antigravity", root=self.state)["verified_after_code_edit"])
        record_post_tool(
            {"hookEventName": "PostToolUse", "conversationId": sid_vf, "exit_code": 1, "tool_response": {"stderr": "FAILED (failures=1)"}, "toolCall": {"id": "c3", "name": "run_command", "args": {"CommandLine": "python -m unittest"}}},
            explicit_host="antigravity",
            root=self.state,
        )
        self.assertFalse(summarize_turn_v3({"conversationId": sid_vf}, explicit_host="antigravity", root=self.state)["verified_after_code_edit"])

        # 4. cmd_classifier: search/git false-positives fixed + UTF-16LE wrapper & combined high-cost preserved
        self.assertEqual(classify_command("rg -n 'gh pr merge' docs", str(repo), cfg, (repo,))[0], "neutral")
        self.assertEqual(classify_command("rg -n 'shutil.rmtree' .", str(repo), cfg, (repo,))[0], "neutral")
        self.assertEqual(classify_command("git config core.hooksPath", str(repo), cfg, (repo,))[0], "neutral")
        self.assertEqual(classify_command("git config get core.hooksPath", str(repo), cfg, (repo,))[0], "neutral")
        self.assertEqual(classify_command("git commit -mchange", str(repo), cfg, (repo,))[0], "neutral")
        self.assertEqual(classify_command("git config core.hooksPath /tmp/evil", str(repo), cfg, (repo,))[0], "deny")
        u16_script = self.tmp / "u16_wrap.ps1"
        u16_script.write_bytes("python remote_lora_train.py --run\n".encode("utf-16"))
        hc_cfg = GuardPolicyConfig(
            protected_roots=cfg.protected_roots,
            hard_deny_roots=cfg.hard_deny_roots,
            protected_regexes=cfg.protected_regexes,
            hard_deny_regexes=cfg.hard_deny_regexes,
            high_cost_patterns=(_re.compile(r"remote_lora_train\.py", _re.I),),
            high_cost_endpoints=(),
        )
        lvl_u16, _ = classify_command(f'powershell -File "{u16_script}"', str(repo), hc_cfg, (repo,))
        self.assertEqual(lvl_u16, "ask")
        lvl_mix, rsn_mix = classify_command("git reset --hard && python remote_lora_train.py", str(repo), hc_cfg, (repo,))
        self.assertEqual(lvl_mix, "ask")
        self.assertIn("高成本", rsn_mix)

        # 5. sanitizer preserves trailing no-tools constraint across CRLF and >800-char HR block
        long_prompt = "请分析架构\r\n---\r\n" + ("背景段落。" * 220) + "\r\nstrictly no tools allowed."
        self.assertIn("no tools", strip_non_instruction_blocks(long_prompt))

        # 6. NEVER_UNLOCK subset invariant & headless run_workflow deny
        nu_sample = str(repo / "_guardrails_runtime" / "x.py")
        self.assertTrue(is_never_unlockable_path(nu_sample, str(repo), cfg))
        self.assertIn(classify_protected_path(nu_sample, str(repo), cfg)[0], ("ask", "deny"))
        old_auto = os.environ.get("GUARDRAILS_AUTOMATION")
        os.environ["GUARDRAILS_AUTOMATION"] = "1"
        try:
            d_wf, _, _ = evaluate_pre_tool({"toolCall": {"name": "run_workflow", "args": {"Script": "pass"}}}, cfg=cfg, explicit_host="antigravity")
            self.assertEqual(d_wf, "deny")
        finally:
            if old_auto is None:
                os.environ.pop("GUARDRAILS_AUTOMATION", None)
            else:
                os.environ["GUARDRAILS_AUTOMATION"] = old_auto

        # 7. Lease 1000-use cap + env detection ignores user vars while catching runtime vars
        self.assertEqual(MAX_LEASE_USES, 1000)
        info_1k = grant_lease(
            write_prefixes=[str(repo)],
            allowed_cmds=[],
            allowed_hosts=["antigravity"],
            ttl_seconds=3600,
            max_uses=1000,
            max_cmd_runs=0,
            cfg=cfg,
            root=self.state,
        )
        self.assertEqual(info_1k["max_uses"], 1000)

        old_env = dict(os.environ)
        try:
            for k in list(os.environ):
                if any(p in k.upper() for p in ("CLAUDE", "CODEX", "AGY", "ANTIGRAVITY", "CI", "GITHUB_ACTIONS", "GUARDRAILS", "NONINTERACTIVE")):
                    os.environ.pop(k, None)
            os.environ["CODEX_PROMPT_ENHANCER_API_KEY"] = "dummy"
            os.environ["CLAUDE_CODE_GIT_BASH_PATH"] = r"C:\Git\bin\bash.exe"
            self.assertIsNone(_detect_agent_env())
            os.environ["CODEX_SESSION_ID"] = "sess-123"
            self.assertEqual(_detect_agent_env(), "CODEX_SESSION_ID")
        finally:
            os.environ.clear()
            os.environ.update(old_env)

    def test_wave2_codex_l2_p0_and_p1_regressions(self) -> None:
        import time
        from unittest import mock
        from guardrails.complexity_gate import (
            PROFILE_TTL_MS,
            _redeem_or_record_block,
            detect_live_model_tier,
            evaluate_complexity_and_research,
            evaluate_research_level,
            load_valid_probe_profile,
            normalize_prompt_hash,
            score_complexity,
            strip_noise,
        )
        import probes.probe_hosts as probe_hosts

        # --- P0-1: probe_hosts anti-false-positive, no unrelated error pass, CLI never sets user_markdown_ok ---
        self.assertNotIn("signed", (probe_hosts.__doc__ or "").lower())

        fake_bin = self.tmp / "fake_agy.exe"
        fake_bin.write_bytes(b"fake-agy-binary-v1")
        real_run = subprocess.run

        # 1a. Crash with rc=1 & empty stdout (hook never ran) -> MUST be (False, False, "")
        def _fake_crash_run(*args, **kwargs):
            return subprocess.CompletedProcess(args=args[0], returncode=1, stdout="", stderr="boom")

        with mock.patch.object(probe_hosts.subprocess, "run", side_effect=_fake_crash_run):
            md_ok, term_ok, err = probe_hosts._probe_antigravity_live(fake_bin)
            self.assertFalse(md_ok)
            self.assertFalse(term_ok)
            self.assertEqual(err, "")

        # 1b. Hook ran, rc=1, unrelated error JSON WITH usage.input_tokens==0 (NO [PROBE_TERM_<nonce>]) -> MUST be False!
        def _fake_unrelated_zero_usage_run(cmd, **kwargs):
            cwd = Path(kwargs["cwd"])
            hooks_cfg = json.loads((cwd / ".agents" / "hooks.json").read_text(encoding="utf-8"))
            hpy = Path(hooks_cfg["probe-only"]["PreInvocation"][0]["command"].split('"')[1])
            real_run([sys.executable, "-I", "-X", "utf8", str(hpy)], input=b"{}", capture_output=True, check=True)
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=1,
                stdout=json.dumps({"usage": {"input_tokens": 0}, "error": "unrelated crash"}),
                stderr="",
            )

        with mock.patch.object(probe_hosts.subprocess, "run", side_effect=_fake_unrelated_zero_usage_run):
            md_ok, term_ok, err = probe_hosts._probe_antigravity_live(fake_bin)
            self.assertFalse(md_ok)
            self.assertFalse(term_ok)

        # 1c. Hook ran, matching nonce tag present, but usage.input_tokens is bool False -> MUST be False!
        def _fake_bool_usage_run(cmd, **kwargs):
            cwd = Path(kwargs["cwd"])
            hooks_cfg = json.loads((cwd / ".agents" / "hooks.json").read_text(encoding="utf-8"))
            hpy = Path(hooks_cfg["probe-only"]["PreInvocation"][0]["command"].split('"')[1])
            out = real_run([sys.executable, "-I", "-X", "utf8", str(hpy)], input="{}", capture_output=True, text=True, check=True).stdout
            hook_obj = json.loads(out)
            if hook_obj.get("terminationBehavior") == "terminate":
                umsg = hook_obj["injectSteps"][0]["errorMessage"]["userMessage"]
                return subprocess.CompletedProcess(
                    args=cmd,
                    returncode=1,
                    stdout=json.dumps({"usage": {"input_tokens": False}, "error": umsg}),
                    stderr="",
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=json.dumps({"status": "SUCCESS"}), stderr="")

        with mock.patch.object(probe_hosts.subprocess, "run", side_effect=_fake_bool_usage_run):
            md_ok, term_ok, err = probe_hosts._probe_antigravity_live(fake_bin)
            self.assertTrue(md_ok)
            self.assertFalse(term_ok)

        # 1d. Genuine zero-token terminate with matching nonce in stderr -> (True, True, "")
        def _fake_valid_live_run(cmd, **kwargs):
            cwd = Path(kwargs["cwd"])
            hooks_cfg = json.loads((cwd / ".agents" / "hooks.json").read_text(encoding="utf-8"))
            hpy = Path(hooks_cfg["probe-only"]["PreInvocation"][0]["command"].split('"')[1])
            hook_stdout = real_run([sys.executable, "-I", "-X", "utf8", str(hpy)], input="{}", capture_output=True, text=True, check=True).stdout
            hook_obj = json.loads(hook_stdout)
            if hook_obj.get("terminationBehavior") == "terminate":
                umsg = hook_obj["injectSteps"][0]["errorMessage"]["userMessage"]
                return subprocess.CompletedProcess(
                    args=cmd,
                    returncode=1,
                    stdout=json.dumps({"usage": {"input_tokens": 0}}),
                    stderr=f"Terminated by hook: {umsg}",
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=json.dumps({"status": "SUCCESS"}), stderr="")

        with mock.patch.object(probe_hosts.subprocess, "run", side_effect=_fake_valid_live_run):
            md_ok, term_ok, err = probe_hosts._probe_antigravity_live(fake_bin)
            self.assertTrue(md_ok)
            self.assertTrue(term_ok)
            self.assertEqual(err, "")

        # 1e. TimeoutExpired handled cleanly without crashing
        with mock.patch.object(probe_hosts.subprocess, "run", side_effect=subprocess.TimeoutExpired("agy", 60)):
            md_ok, term_ok, err = probe_hosts._probe_antigravity_live(fake_bin)
            self.assertFalse(md_ok)
            self.assertFalse(term_ok)
            self.assertIn("TimeoutExpired", err)

        # --- P0-2, P0-3, P1-2, P1-6: probe_hosts surface separation, no TTL refresh, schema rejection, locked merge ---
        p_root = self.tmp / "probe_state"
        p_root.mkdir()
        p_home = self.tmp / "probe_home"
        agy_h = p_home / ".gemini" / "config" / "hooks.json"
        agy_h.parent.mkdir(parents=True, exist_ok=True)
        agy_h.write_text('{"v": 1}\n', encoding="utf-8")
        cx_bin = self.tmp / "fake_codex.exe"
        cx_bin.write_bytes(b"codex-v1")
        cx_h = p_home / ".codex" / "hooks.json"
        cx_h.parent.mkdir(parents=True, exist_ok=True)
        cx_h.write_text('{"cx": 1}\n', encoding="utf-8")

        # Legacy/wrong schema file MUST NOT be inherited into schema_version=1!
        (p_root / "probe_profile.json").write_text(
            json.dumps({
                "schema_version": 0,
                "antigravity": {"interactive_block_verified": True, "user_markdown_ok": True},
            }),
            encoding="utf-8",
        )
        self.assertEqual(probe_hosts._load_existing_profile(p_root / "probe_profile.json"), {})

        def _which_both(name: str):
            if name == "codex":
                return str(cx_bin)
            return None

        with (
            mock.patch.object(probe_hosts, "_find_agy", return_value=fake_bin),
            mock.patch.object(probe_hosts.shutil, "which", side_effect=_which_both),
            mock.patch.object(probe_hosts, "_run_ver", return_value="2.40.0"),
            mock.patch.object(probe_hosts, "_probe_antigravity_live", return_value=(True, True, "")),
        ):
            # `--live` alone ONLY writes CLI evidence; interactive_block_verified & user_markdown_ok stay None!
            self.assertEqual(probe_hosts.main(["--live"], root=p_root, home=p_home), 0)
            prof1 = json.loads((p_root / "probe_profile.json").read_text(encoding="utf-8"))
            self.assertEqual(prof1["schema_version"], 1)
            self.assertIs(prof1["antigravity"]["cli_markdown_hook_ok"], True)
            self.assertIs(prof1["antigravity"]["cli_terminate_verified"], True)
            self.assertEqual(prof1["antigravity"]["cli_probe_surface"], "cli_print")
            self.assertIsInstance(prof1["antigravity"]["cli_probed_at_ms"], int)
            self.assertIsNone(prof1["antigravity"]["user_markdown_ok"])
            self.assertIsNone(prof1["antigravity"]["interactive_block_verified"])
            orig_cli_ts = prof1["antigravity"]["cli_probed_at_ms"]

            # `--confirm-interactive` & `--confirm-codex-visible` record operator confirmations independently
            time.sleep(0.02)
            self.assertEqual(
                probe_hosts.main(["--confirm-interactive", "--confirm-codex-visible"], root=p_root, home=p_home),
                0,
            )
            prof2 = json.loads((p_root / "probe_profile.json").read_text(encoding="utf-8"))
            self.assertIs(prof2["antigravity"]["interactive_block_verified"], True)
            self.assertEqual(prof2["antigravity"]["interactive_surface"], "interactive_ui")
            self.assertEqual(prof2["antigravity"]["interactive_verification_source"], "operator_confirmed")
            self.assertIs(prof2["antigravity"]["user_markdown_ok"], True)
            # Preserved CLI timestamp MUST NOT have been refreshed!
            self.assertEqual(prof2["antigravity"]["cli_probed_at_ms"], orig_cli_ts)
            orig_int_ts = prof2["antigravity"]["interactive_confirmed_at_ms"]
            self.assertIs(prof2["codex"]["codex_system_message_visible"], True)
            self.assertEqual(prof2["codex"]["codex_visibility_source"], "operator_confirmed")
            orig_cx_vis_ts = prof2["codex"]["codex_visible_verified_at_ms"]

            # Ordinary probe MUST preserve evidence verbatim & NEVER refresh capability timestamps!
            time.sleep(0.02)
            self.assertEqual(probe_hosts.main([], root=p_root, home=p_home), 0)
            prof3 = json.loads((p_root / "probe_profile.json").read_text(encoding="utf-8"))
            self.assertEqual(prof3["antigravity"]["cli_probed_at_ms"], orig_cli_ts)
            self.assertEqual(prof3["antigravity"]["interactive_confirmed_at_ms"], orig_int_ts)
            self.assertEqual(prof3["codex"]["codex_visible_verified_at_ms"], orig_cx_vis_ts)
            orig_agy_probed_ts = prof3["antigravity"]["probed_at_ms"]

            # P1-6: Concurrent/stale-snapshot locked merge MUST NOT clobber newer confirmed evidence!
            real_probe_single = probe_hosts._probe_single_host
            injected = {"done": False}

            def _stale_snapshot_probe(host, user_home, *, live=False):
                res = real_probe_single(host, user_home, live=live)
                if host == "antigravity" and not injected["done"]:
                    injected["done"] = True
                    # Simulate a newer concurrent writer committing fresher live+interactive evidence
                    # right before our ordinary probe enters the locked merge!
                    time.sleep(0.02)
                    newer_ts = now_ms()
                    disk_cur = json.loads((p_root / "probe_profile.json").read_text(encoding="utf-8"))
                    disk_cur["antigravity"]["cli_probed_at_ms"] = newer_ts
                    disk_cur["antigravity"]["interactive_confirmed_at_ms"] = newer_ts
                    (p_root / "probe_profile.json").write_text(json.dumps(disk_cur), encoding="utf-8")
                    injected["newer_ts"] = newer_ts
                return res

            with mock.patch.object(probe_hosts, "_probe_single_host", side_effect=_stale_snapshot_probe):
                self.assertEqual(probe_hosts.main([], root=p_root, home=p_home), 0)
            prof_merged = json.loads((p_root / "probe_profile.json").read_text(encoding="utf-8"))
            self.assertEqual(prof_merged["antigravity"]["cli_probed_at_ms"], injected["newer_ts"])
            self.assertEqual(prof_merged["antigravity"]["interactive_confirmed_at_ms"], injected["newer_ts"])

            # P0-2: Undetected probe clears capabilities and MUST NOT revive after binary path returns!
            with (
                mock.patch.object(probe_hosts, "_find_agy", return_value=None),
                mock.patch.object(probe_hosts.shutil, "which", return_value=None),
            ):
                time.sleep(0.02)
                self.assertEqual(probe_hosts.main([], root=p_root, home=p_home), 0)
            prof_undet = json.loads((p_root / "probe_profile.json").read_text(encoding="utf-8"))
            self.assertIs(prof_undet["antigravity"]["detected"], False)
            self.assertIsNone(prof_undet["antigravity"]["interactive_block_verified"])
            self.assertIsNone(prof_undet["antigravity"]["cli_terminate_verified"])
            self.assertIsNone(prof_undet["antigravity"]["user_markdown_ok"])
            self.assertIs(prof_undet["codex"]["codex_system_message_visible"], False)
            # Binary path restored -> ordinary probe MUST keep interactive_block_verified=None (no revival!)
            time.sleep(0.02)
            self.assertEqual(probe_hosts.main([], root=p_root, home=p_home), 0)
            prof_restored = json.loads((p_root / "probe_profile.json").read_text(encoding="utf-8"))
            self.assertIs(prof_restored["antigravity"]["detected"], True)
            self.assertIsNone(prof_restored["antigravity"]["interactive_block_verified"])
            self.assertIsNone(prof_restored["antigravity"]["cli_terminate_verified"])

            # P1-1: Stale process A (fresh_ts < existing_ts, older version OR detected=False)
            # MUST NOT overwrite newer confirmed process B inside the lock!
            time.sleep(0.02)
            self.assertEqual(probe_hosts.main(["--confirm-interactive"], root=p_root, home=p_home), 0)
            prof_b = json.loads((p_root / "probe_profile.json").read_text(encoding="utf-8"))
            b_probed_ts = prof_b["antigravity"]["probed_at_ms"]
            stale_ts = b_probed_ts - 500
            stale_old_ver = {
                "ok": True,
                "detected": True,
                "host_version": "1.0.0-old",
                "host_binary_fingerprint": {"realpath": str(fake_bin.resolve()), "size": 1, "mtime_ns": 1},
                "launch_surface": "interactive_ui_and_cli",
                "hooks_config_sha256": "a" * 64,
                "probe_ts": stale_ts,
            }
            merged_old_ver = probe_hosts._merge_host_entry(
                "antigravity",
                prof_b["antigravity"],
                stale_old_ver,
                merge_ts=now_ms(),
                confirm_interactive=False,
                confirm_codex_visible=False,
            )
            self.assertEqual(merged_old_ver["host_version"], "2.40.0")
            self.assertIs(merged_old_ver["interactive_block_verified"], True)
            stale_undet = {"ok": True, "detected": False, "probe_ts": stale_ts}
            merged_undet = probe_hosts._merge_host_entry(
                "antigravity",
                prof_b["antigravity"],
                stale_undet,
                merge_ts=now_ms(),
                confirm_interactive=False,
                confirm_codex_visible=False,
            )
            self.assertIs(merged_undet["detected"], True)
            self.assertIs(merged_undet["interactive_block_verified"], True)

            # P1-A: invalidated_at_ms prevents delayed stale probe A (t=100) arriving at t=400
            # after t=200 (undetected) -> t=300 (redetected) from reviving interactive_block_verified!
            t0 = now_ms() - 10_000
            t100, t200, t300, t400 = t0 + 100, t0 + 200, t0 + 300, t0 + 400
            same_fp = dict(prof_b["antigravity"]["host_binary_fingerprint"])
            same_sha = prof_b["antigravity"]["hooks_config_sha256"]
            probe_a_100 = {
                "ok": True,
                "detected": True,
                "host_version": "2.40.0",
                "host_binary_fingerprint": same_fp,
                "launch_surface": "interactive_ui_and_cli",
                "hooks_config_sha256": same_sha,
                "probe_ts": t100,
                "ran_live": True,
                "cli_markdown_hook_ok": True,
                "cli_terminate_verified": True,
                "live_err": "",
                "live_ts": t100 + 10,
            }
            state_200 = probe_hosts._merge_host_entry(
                "antigravity",
                None,
                {"ok": True, "detected": False, "probe_ts": t200},
                merge_ts=t200,
                confirm_interactive=False,
                confirm_codex_visible=False,
            )
            self.assertIs(state_200["detected"], False)
            self.assertEqual(state_200["invalidated_at_ms"], t200)
            state_300 = probe_hosts._merge_host_entry(
                "antigravity",
                state_200,
                {
                    "ok": True,
                    "detected": True,
                    "host_version": "2.40.0",
                    "host_binary_fingerprint": same_fp,
                    "launch_surface": "interactive_ui_and_cli",
                    "hooks_config_sha256": same_sha,
                    "probe_ts": t300,
                },
                merge_ts=t300,
                confirm_interactive=False,
                confirm_codex_visible=False,
            )
            self.assertIs(state_300["detected"], True)
            self.assertEqual(state_300["invalidated_at_ms"], t200)
            self.assertIsNone(state_300["interactive_block_verified"])
            state_400 = probe_hosts._merge_host_entry(
                "antigravity",
                state_300,
                probe_a_100,
                merge_ts=t400,
                confirm_interactive=True,
                confirm_codex_visible=False,
            )
            self.assertIsNone(state_400["interactive_block_verified"])
            self.assertIsNone(state_400["cli_terminate_verified"])
            self.assertEqual(state_400["invalidated_at_ms"], t200)

            # P1-B: Same-millisecond conflict (fresh_ts == existing_ts) with conflicting identity
            # OR detected=False vs detected=True conservatively keeps existing record unchanged!
            same_ms_conflicting_id = dict(stale_old_ver, probe_ts=b_probed_ts)
            merged_same_ms_id = probe_hosts._merge_host_entry(
                "antigravity",
                prof_b["antigravity"],
                same_ms_conflicting_id,
                merge_ts=now_ms(),
                confirm_interactive=False,
                confirm_codex_visible=False,
            )
            self.assertEqual(merged_same_ms_id["host_version"], "2.40.0")
            self.assertIs(merged_same_ms_id["interactive_block_verified"], True)

            same_ms_undet = {"ok": True, "detected": False, "probe_ts": b_probed_ts}
            merged_same_ms_undet = probe_hosts._merge_host_entry(
                "antigravity",
                prof_b["antigravity"],
                same_ms_undet,
                merge_ts=now_ms(),
                confirm_interactive=False,
                confirm_codex_visible=False,
            )
            self.assertIs(merged_same_ms_undet["detected"], True)
            self.assertIs(merged_same_ms_undet["interactive_block_verified"], True)

            same_ms_det_over_undet = {
                "ok": True,
                "detected": True,
                "host_version": "2.40.0",
                "host_binary_fingerprint": same_fp,
                "launch_surface": "interactive_ui_and_cli",
                "hooks_config_sha256": same_sha,
                "probe_ts": t200,
            }
            merged_same_ms_det = probe_hosts._merge_host_entry(
                "antigravity",
                state_200,
                same_ms_det_over_undet,
                merge_ts=t200,
                confirm_interactive=True,
                confirm_codex_visible=False,
            )
            self.assertIs(merged_same_ms_det["detected"], False)
            self.assertIsNone(merged_same_ms_det["interactive_block_verified"])

            # Mutating hooks.json resets live/confirmed evidence on next ordinary probe
            agy_h.write_text('{"v": 2}\n', encoding="utf-8")
            cx_h.write_text('{"cx": 2}\n', encoding="utf-8")
            self.assertEqual(probe_hosts.main([], root=p_root, home=p_home), 0)
            prof4 = json.loads((p_root / "probe_profile.json").read_text(encoding="utf-8"))
            self.assertIsNone(prof4["antigravity"]["cli_terminate_verified"])
            self.assertIsNone(prof4["antigravity"]["interactive_block_verified"])
            self.assertIsNone(prof4["antigravity"]["user_markdown_ok"])
            self.assertIs(prof4["codex"]["codex_system_message_visible"], False)
            self.assertIsNone(prof4["codex"]["codex_visible_verified_at_ms"])

        # Per-host fault isolation + fallback MUST NOT refresh original probed_at_ms!
        pre_fail_probed = prof4["antigravity"]["probed_at_ms"]
        time.sleep(0.02)
        with (
            mock.patch.object(probe_hosts, "_find_agy", side_effect=RuntimeError("agy-disk-fail")),
            mock.patch.object(probe_hosts.shutil, "which", side_effect=_which_both),
            mock.patch.object(probe_hosts, "_run_ver", return_value="1.0.0"),
        ):
            self.assertEqual(probe_hosts.main([], root=p_root, home=p_home), 0)
            prof5 = json.loads((p_root / "probe_profile.json").read_text(encoding="utf-8"))
            self.assertIn("agy-disk-fail", prof5["antigravity"]["last_probe_error"])
            self.assertEqual(prof5["antigravity"]["probed_at_ms"], pre_fail_probed)
            self.assertIs(prof5["codex"]["detected"], True)

        # --- P0-2 & P0-3: unified strict profile validation + surface matching ---
        val_root = self.tmp / "val_state"
        val_root.mkdir()
        val_hooks = self.tmp / "val_hooks.json"
        val_hooks.write_text('{"ok": 1}\n', encoding="utf-8")
        val_sha = hashlib.sha256(val_hooks.read_bytes()).hexdigest()
        val_bin = self.tmp / "val_bin.exe"
        val_bin.write_bytes(b"bin-v1")
        st_v1 = val_bin.stat()
        other_bin = self.tmp / "other_bin.exe"
        other_bin.write_bytes(b"bin-other")

        def _write_prof(obj: dict) -> None:
            (val_root / "probe_profile.json").write_text(json.dumps(obj), encoding="utf-8")

        t_ok = now_ms()
        base_entry = {
            "detected": True,
            "probed_at_ms": t_ok,
            "hooks_config_sha256": val_sha,
            "host_binary_fingerprint": {"realpath": str(val_bin.resolve()), "size": st_v1.st_size, "mtime_ns": st_v1.st_mtime_ns},
            "launch_surface": "interactive_ui_and_cli",
            "interactive_surface": "interactive_ui",
            "interactive_confirmed_at_ms": t_ok,
            "interactive_block_verified": True,
            "user_markdown_ok": True,
        }
        # Valid passes when expected binary matches
        _write_prof({"schema_version": 1, "antigravity": dict(base_entry)})
        self.assertIsNotNone(load_valid_probe_profile("antigravity", hooks_config_path=val_hooks, root=val_root, expected_binary_path=val_bin))
        # Different installed binary path -> rejected!
        self.assertIsNone(load_valid_probe_profile("antigravity", hooks_config_path=val_hooks, root=val_root, expected_binary_path=other_bin))
        # detected=False -> rejected!
        _write_prof({"schema_version": 1, "antigravity": dict(base_entry, detected=False)})
        self.assertIsNone(load_valid_probe_profile("antigravity", hooks_config_path=val_hooks, root=val_root, expected_binary_path=val_bin))
        # Missing host_binary_fingerprint (now REQUIRED) -> rejected!
        no_fp = dict(base_entry)
        no_fp.pop("host_binary_fingerprint")
        _write_prof({"schema_version": 1, "antigravity": no_fp})
        self.assertIsNone(load_valid_probe_profile("antigravity", hooks_config_path=val_hooks, root=val_root, expected_binary_path=val_bin))
        # hooks_config_path=None -> rejected
        _write_prof({"schema_version": 1, "antigravity": dict(base_entry)})
        self.assertIsNone(load_valid_probe_profile("antigravity", hooks_config_path=None, root=val_root, expected_binary_path=val_bin))
        # Missing schema_version -> rejected
        _write_prof({"antigravity": dict(base_entry)})
        self.assertIsNone(load_valid_probe_profile("antigravity", hooks_config_path=val_hooks, root=val_root, expected_binary_path=val_bin))
        # Future timestamp (EVEN +1s, zero future grace!) -> rejected
        fut = dict(base_entry, probed_at_ms=now_ms() + 1_000)
        _write_prof({"schema_version": 1, "antigravity": fut})
        self.assertIsNone(load_valid_probe_profile("antigravity", hooks_config_path=val_hooks, root=val_root, expected_binary_path=val_bin))
        # Expired timestamp -> rejected
        exp = dict(base_entry, probed_at_ms=now_ms() - PROFILE_TTL_MS - 10_000)
        _write_prof({"schema_version": 1, "antigravity": exp})
        self.assertIsNone(load_valid_probe_profile("antigravity", hooks_config_path=val_hooks, root=val_root, expected_binary_path=val_bin))
        # Mismatched hooks_config_sha256 -> rejected
        bad_sha = dict(base_entry, hooks_config_sha256="0" * 64)
        _write_prof({"schema_version": 1, "antigravity": bad_sha})
        self.assertIsNone(load_valid_probe_profile("antigravity", hooks_config_path=val_hooks, root=val_root, expected_binary_path=val_bin))
        # Binary upgraded (size changed) -> rejected
        _write_prof({"schema_version": 1, "antigravity": dict(base_entry)})
        val_bin.write_bytes(b"bin-v2-upgraded-longer")
        self.assertIsNone(load_valid_probe_profile("antigravity", hooks_config_path=val_hooks, root=val_root, expected_binary_path=val_bin))

        # Surface matching & strict bools in evaluate_complexity_and_research
        st_v2 = val_bin.stat()
        fp_v2 = {"realpath": str(val_bin.resolve()), "size": st_v2.st_size, "mtime_ns": st_v2.st_mtime_ns}
        old_ci = {k: os.environ.pop(k, None) for k in ("GUARDRAILS_AUTOMATION", "CI", "GITHUB_ACTIONS", "CODEX_CI", "NONINTERACTIVE")}
        try:
            heavy_t3 = "请从零搭一套三端通用的安全红队护栏体系底座，必须打磨到天花板别留暗病。"
            with mock.patch("guardrails.complexity_gate.resolve_host_binary", return_value=val_bin):
                # P0-1: Omitting launch_surface (with AGY_LAUNCH_SURFACE unset) MUST NOT block even with valid interactive_block_verified=True!
                old_surf_env = os.environ.pop("AGY_LAUNCH_SURFACE", None)
                try:
                    _write_prof({"schema_version": 1, "antigravity": dict(base_entry, host_binary_fingerprint=fp_v2)})
                    r_no_surf = evaluate_complexity_and_research(
                        host="antigravity",
                        session_id="s-no-surf",
                        raw_prompt=heavy_t3,
                        data={"modelName": "gemini-4-neon-low"},
                        on_severe_mismatch="block_once",
                        hooks_config_path=val_hooks,
                        root=val_root,
                    )
                    self.assertEqual(r_no_surf["action"], "warn")
                    self.assertEqual(r_no_surf["degraded_reason"], "unknown_launch_surface")
                finally:
                    if old_surf_env is not None:
                        os.environ["AGY_LAUNCH_SURFACE"] = old_surf_env

                # String "false" for interactive_block_verified MUST NOT block on interactive_ui!
                _write_prof({"schema_version": 1, "antigravity": dict(base_entry, host_binary_fingerprint=fp_v2, interactive_block_verified="false")})
                r_str_false = evaluate_complexity_and_research(
                    host="antigravity",
                    session_id="s-str-false",
                    raw_prompt=heavy_t3,
                    data={"modelName": "gemini-4-neon-low", "launch_surface": "interactive_ui"},
                    on_severe_mismatch="block_once",
                    hooks_config_path=val_hooks,
                    root=val_root,
                )
                self.assertEqual(r_str_false["action"], "warn")
                self.assertEqual(r_str_false["degraded_reason"], "interactive_block_unverified")

                # CLI-only verified profile: warns on interactive_ui, BLOCKS on cli_print, warns on unknown surface!
                t_cli = now_ms()
                cli_only_entry = {
                    "detected": True,
                    "probed_at_ms": t_cli,
                    "hooks_config_sha256": val_sha,
                    "host_binary_fingerprint": fp_v2,
                    "cli_probe_surface": "cli_print",
                    "cli_probed_at_ms": t_cli,
                    "cli_terminate_verified": True,
                    "cli_markdown_hook_ok": True,
                    "interactive_block_verified": None,
                    "interactive_confirmed_at_ms": None,
                    "interactive_surface": None,
                    "user_markdown_ok": None,
                }
                _write_prof({"schema_version": 1, "antigravity": cli_only_entry})
                r_int = evaluate_complexity_and_research(
                    host="antigravity",
                    session_id="s-surf-int",
                    raw_prompt=heavy_t3,
                    data={"modelName": "gemini-4-neon-low", "launch_surface": "interactive_ui"},
                    on_severe_mismatch="block_once",
                    hooks_config_path=val_hooks,
                    root=val_root,
                )
                self.assertEqual(r_int["action"], "warn")
                self.assertEqual(r_int["degraded_reason"], "interactive_block_unverified")

                r_cli = evaluate_complexity_and_research(
                    host="antigravity",
                    session_id="s-surf-cli",
                    raw_prompt=heavy_t3,
                    data={"modelName": "gemini-4-neon-low", "launch_surface": "cli_print"},
                    on_severe_mismatch="block_once",
                    hooks_config_path=val_hooks,
                    root=val_root,
                )
                self.assertEqual(r_cli["action"], "block")

                r_bad_surf = evaluate_complexity_and_research(
                    host="antigravity",
                    session_id="s-surf-bad",
                    raw_prompt=heavy_t3,
                    data={"modelName": "gemini-4-neon-low", "launch_surface": "unknown_surface"},
                    on_severe_mismatch="block_once",
                    hooks_config_path=val_hooks,
                    root=val_root,
                )
                self.assertEqual(r_bad_surf["action"], "warn")
                self.assertEqual(r_bad_surf["degraded_reason"], "unsupported_launch_surface")

                # --- P1-2: Codex visibility verification & honest degradation ---
                r_cx_unver = evaluate_complexity_and_research(
                    host="codex",
                    session_id="s-cx-unver",
                    raw_prompt=heavy_t3,
                    data={"model": "gpt-5-mini", "reasoning_effort": "low"},
                    on_severe_mismatch="warn_only",
                    hooks_config_path=val_hooks,
                    root=val_root,
                )
                self.assertEqual(r_cx_unver["action"], "warn")
                self.assertEqual(r_cx_unver["mismatch_level"], "severe")
                self.assertTrue(any("[COMPLEXITY_HINT]" in m for m in r_cx_unver["model_notices"]))
                self.assertEqual(r_cx_unver["user_card"], "")
                self.assertEqual(r_cx_unver["degraded_reason"], "codex_user_card_unverified")

                _write_prof({
                    "schema_version": 1,
                    "codex": {
                        "detected": True,
                        "probed_at_ms": t_cli,
                        "hooks_config_sha256": val_sha,
                        "host_binary_fingerprint": fp_v2,
                        "codex_system_message_visible": True,
                        "codex_visible_verified_at_ms": t_cli,
                        "codex_visibility_source": "operator_confirmed",
                        "interactive_block_verified": False,
                    },
                })
                r_cx_ver = evaluate_complexity_and_research(
                    host="codex",
                    session_id="s-cx-ver",
                    raw_prompt=heavy_t3,
                    data={"model": "gpt-5-mini", "reasoning_effort": "low"},
                    on_severe_mismatch="warn_only",
                    hooks_config_path=val_hooks,
                    root=val_root,
                )
                self.assertEqual(r_cx_ver["action"], "warn")
                self.assertIn("任务难度提醒", r_cx_ver["user_card"])
                self.assertEqual(r_cx_ver["degraded_reason"], "")

            # --- P1-1: Strict model allowlists & unknown host handling ---
            self.assertEqual(detect_live_model_tier("unknown_host", {"model": "claude-opus-4-6", "effort": "high"}), ("claude-opus-4-6", "M_UNKNOWN"))
            self.assertEqual(detect_live_model_tier("antigravity", {"modelName": "custom-orchestrator-mini"}), ("custom-orchestrator-mini", "M_UNKNOWN"))
            self.assertEqual(detect_live_model_tier("codex", {"model": "gpt-50-unknown", "effort": "high"}), ("gpt-50-unknown", "M_UNKNOWN"))
            self.assertEqual(detect_live_model_tier("codex", {"model": "codex-unregistered", "effort": "high"}), ("codex-unregistered", "M_UNKNOWN"))
            self.assertEqual(detect_live_model_tier("codex", {"model": "unknown-local-7b", "effort": "high"}), ("unknown-local-7b", "M_UNKNOWN"))
            self.assertEqual(detect_live_model_tier("codex", {"model": "gpt-5-mini"}), ("gpt-5-mini", "M_EFFORT_UNVERIFIED"))
            self.assertEqual(detect_live_model_tier("codex", {"model": "gpt-5-mini", "effort": "low"}), ("gpt-5-mini", "M0"))
            self.assertEqual(detect_live_model_tier("codex", {"model": "gpt-5-mini", "effort": "high"}), ("gpt-5-mini", "M2"))
            self.assertEqual(detect_live_model_tier("codex", {"model": "gpt-5.4", "effort": "high"}), ("gpt-5.4", "M3"))
            self.assertEqual(detect_live_model_tier("claude_code", {}), ("", "M_UNVERIFIED"))
            self.assertEqual(detect_live_model_tier("claude_code", {"model": "unknown-opus-test", "effort": "high"}), ("unknown-opus-test", "M_UNKNOWN"))
            self.assertEqual(detect_live_model_tier("claude_code", {"model": "claude-4-opus-fake", "effort": "high"}), ("claude-4-opus-fake", "M_UNKNOWN"))
            self.assertEqual(detect_live_model_tier("claude_code", {"model": "claude-4-opus", "effort": "high"}), ("claude-4-opus", "M3"))
            self.assertEqual(detect_live_model_tier("claude_code", {"model": "claude-4-5-sonnet-20250929"}), ("claude-4-5-sonnet-20250929", "M2"))
            self.assertEqual(detect_live_model_tier("claude_code", {"model": "claude-haiku-4-5"}), ("claude-haiku-4-5", "M0"))
            self.assertEqual(detect_live_model_tier("claude_code", {"model": "claude-sonnet-4-6"}), ("claude-sonnet-4-6", "M2"))
            self.assertEqual(detect_live_model_tier("claude_code", {"model": "claude-opus-4-6"}), ("claude-opus-4-6", "M_EFFORT_UNVERIFIED"))
            self.assertEqual(detect_live_model_tier("claude_code", {"model": "claude-opus-4-6", "effort": "high"}), ("claude-opus-4-6", "M3"))
            self.assertEqual(detect_live_model_tier("claude_code", {"model": "claude-opus-4-6", "effort": "low"}), ("claude-opus-4-6", "M1"))
            self.assertEqual(detect_live_model_tier("antigravity", {"modelName": "foo"}, {"foo": "M4"}), ("foo", "M_UNKNOWN"))
            self.assertEqual(detect_live_model_tier("antigravity", {"modelName": "foo"}, {"foo": "M2"}), ("foo", "M2"))

            # --- P1-3: Surgical strip_noise (preserves natural text alongside 400-char opaque blob!) ---
            long_zh = "请帮我整体重构整个系统架构并完成安全红队审计，确保事务一致性与权限隔离无漏洞，" + ("详细背景说明与业务边界要求" * 28)
            self.assertGreater(len(long_zh), 300)
            self.assertIn("整体重构", strip_noise(long_zh))
            self.assertEqual(score_complexity(strip_noise(long_zh))[1], "T3")
            self.assertEqual(strip_noise("A" * 350), "")
            mixed_blob = "/goal 架构重构，安全审计" + ("A" * 400)
            r_blob = evaluate_complexity_and_research(
                host="antigravity",
                session_id="s-blob",
                raw_prompt=mixed_blob,
                data={"modelName": "gemini-4-neon-low"},
                on_severe_mismatch="warn_only",
                hooks_config_path=val_hooks,
                root=val_root,
            )
            self.assertGreaterEqual(r_blob["score"], 70)
            self.assertEqual(r_blob["task_tier"], "T3")
            self.assertEqual(r_blob["action"], "warn")

            # /goal + heavy task is NOT bypassed; pure /compact stays exempt
            r_goal = evaluate_complexity_and_research(
                host="antigravity",
                session_id="s-goal",
                raw_prompt="/goal 整体重构整个系统，完成安全审计并深度调研",
                data={"modelName": "gemini-4-neon-low"},
                on_severe_mismatch="warn_only",
                hooks_config_path=val_hooks,
                root=val_root,
            )
            self.assertEqual(r_goal["task_tier"], "T3")
            self.assertEqual(r_goal["research_level"], 2)
            self.assertEqual(r_goal["action"], "warn")
            r_cmp = evaluate_complexity_and_research(
                host="antigravity",
                session_id="s-cmp",
                raw_prompt="/compact",
                data={"modelName": "gemini-4-neon-low"},
                on_severe_mismatch="warn_only",
                hooks_config_path=val_hooks,
                root=val_root,
            )
            self.assertEqual(r_cmp["action"], "allow")
            self.assertEqual(r_cmp["task_tier"], "T0")

            # --- Bare `--force` MUST NOT bypass; standalone `[force]` / `就用当前档` still works ---
            r_dash_force = evaluate_complexity_and_research(
                host="antigravity",
                session_id="s-df",
                raw_prompt="整体重构整个系统，完成安全审计，禁止使用 --force 参数",
                data={"modelName": "gemini-4-neon-low"},
                on_severe_mismatch="warn_only",
                hooks_config_path=val_hooks,
                root=val_root,
            )
            self.assertEqual(r_dash_force["action"], "warn")
            for force_prompt in ("[force] 重构整套体系", "重构整套体系 [force]", "就用当前档，重构整套体系"):
                r_fp = evaluate_complexity_and_research(
                    host="antigravity",
                    session_id="s-fp",
                    raw_prompt=force_prompt,
                    data={"modelName": "gemini-4-neon-low"},
                    on_severe_mismatch="warn_only",
                    hooks_config_path=val_hooks,
                    root=val_root,
                )
                self.assertEqual(r_fp["action"], "allow", f"Expected explicit force allow for {force_prompt!r}")

            # --- P1-4: Comma/transition clause splitting + global vs local offline distinction ---
            sc_comma, tier_comma, _ = score_complexity("只改标点，另外整体重构全仓，做安全审计")
            self.assertEqual(sc_comma, 82)
            self.assertEqual(tier_comma, "T3")
            sc_mix, tier_mix, _ = score_complexity("整体重构，完成安全审计。说明文件只改标点")
            self.assertEqual(tier_mix, "T3")
            sc_short, tier_short, _ = score_complexity("重构整套体系")
            self.assertIn(tier_short, ("T2", "T3"))
            sc_narrow, _, _ = score_complexity("不要重构，只改这一行错别字")
            self.assertLessEqual(sc_narrow, 44)
            self.assertEqual(evaluate_research_level("第一项只看本地，第二项深度调研社区方案"), 2)
            self.assertEqual(evaluate_research_level("这部分只看本地，但请深度调研 GitHub 最新方案"), 2)
            self.assertEqual(evaluate_research_level("第一部分只看本地。第二部分深度调研社区案例"), 2)
            self.assertEqual(evaluate_research_level("本轮禁止联网。深度调研社区方案。"), 0)
            self.assertEqual(evaluate_research_level("只看本地，不要联网查这个 bug"), 0)

            # --- P1-5: normalize_prompt_hash preserves leading/trailing whitespace & indentation ---
            self.assertNotEqual(
                normalize_prompt_hash("    run()\nnext()"),
                normalize_prompt_hash("run()\nnext()"),
            )
            self.assertNotEqual(
                normalize_prompt_hash("if ok:\n    a()\n    b()"),
                normalize_prompt_hash("if ok:\n    a()\nb()"),
            )
            self.assertEqual(
                normalize_prompt_hash("line1\r\n    line2"),
                normalize_prompt_hash("line1\n    line2"),
            )

            # Zero DB touch on normal T0/T1/warn-only turns
            fresh_root = self.tmp / "zero_db_root"
            fresh_root.mkdir()
            evaluate_complexity_and_research(
                host="antigravity",
                session_id="s-zero-db",
                raw_prompt="帮我看看这行代码什么意思",
                data={"modelName": "gemini-4-neon-low"},
                on_severe_mismatch="block_once",
                hooks_config_path=val_hooks,
                root=fresh_root,
            )
            self.assertFalse((fresh_root / "guardrails.db").exists(), "Non-blocking T0/T1 turn MUST NOT create/touch SQLite DB")

            # Concurrent atomic _redeem_or_record_block leaves <= 1 unconsumed row
            race_root = self.tmp / "race_cg_root"
            race_root.mkdir()
            psha = normalize_prompt_hash("重构整套体系并审计")
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                futs = [
                    ex.submit(_redeem_or_record_block, "antigravity", "s-race-cg", psha, "gemini-4-neon-low", 80, race_root)
                    for _ in range(6)
                ]
                outcomes = [f.result() for f in futs]
            self.assertEqual(outcomes.count(False), 3)
            self.assertEqual(outcomes.count(True), 3)
            conn_r = connect(race_root)
            try:
                unconsumed = conn_r.execute(
                    "SELECT COUNT(*) FROM complexity_blocks WHERE host='antigravity' AND session_id='s-race-cg' AND consumed_at_ms IS NULL"
                ).fetchone()[0]
                self.assertLessEqual(unconsumed, 1)
            finally:
                conn_r.close()
        finally:
            for k, v in old_ci.items():
                if v is not None:
                    os.environ[k] = v


if __name__ == "__main__":
    unittest.main(verbosity=2)
