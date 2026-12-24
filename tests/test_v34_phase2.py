#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v3.4 Phase 2 regression tests:
  1. Verification authenticity & tiers:
     - Rejects bare `python test_*.py` scripts (root-cause subtraction: requires real runners like `pytest` / `unittest`).
     - Distinguishes verification tiers (1=syntax, 2=build, 3=unit_test, 4=related_regression).
     - Blocks narrow unrelated tests (`pytest tests/test_readme.py` after editing `auth.py`) while
       allowing suite-wide runs (`pytest`, `unittest discover`) and tests referencing `auth`.
     - Blocks syntax-only (`py_compile`) bug-fix / test-pass claims when workspace has `tests/`.
  2. Cursor full host integration:
     - Protocol auto-detection (`beforeSubmitPrompt`, `preToolUse`, `postToolUse`, `stop`,
       `conversation_id`, `workspace_roots`, `StrReplace`, `Shell`).
     - Wire formatting (`permission: ask|deny|allow`, `continue: True|False`, `followup_message`).
     - `rottie explain --host cursor`, `rottie install` / `status` / `uninstall` end-to-end with
       `~/.cursor/hooks/guardrails-kit`, `~/.cursor/hooks.json`, and `~/.cursor/rules/rottie-guardrails.md`.
     - Security redline: `~/.cursor/hooks.json` is NEVER_UNLOCK protected against AI tampering.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from guardrails.cli import collect_status, main as cli_main  # noqa: E402
from guardrails.explain_cli import explain_command  # noqa: E402
from guardrails.ledger import (  # noqa: E402
    VERIFY_TIER_BUILD,
    VERIFY_TIER_RELATED,
    VERIFY_TIER_SYNTAX,
    VERIFY_TIER_TEST,
    _assess_verify_relevance,
    _classify_verify_tier,
    _is_verify_command,
    record_post_tool,
    reset_turn,
    summarize_turn_v3,
)
from guardrails.path_guard import classify_path_operation, load_policy_config  # noqa: E402
from guardrails.protocol import (  # noqa: E402
    VALID_HOSTS,
    detect_protocol,
    extract_session_id,
    extract_tool_call,
    extract_write_paths,
    format_pre_tool,
    format_prompt_block,
    format_prompt_inject,
    format_stop,
)


def _run_hook(hook_name: str, payload: dict, env_extra: dict[str, str] | None = None, host: str = "antigravity") -> dict:
    env = os.environ.copy()
    for ci_var in ("CI", "GITHUB_ACTIONS", "NONINTERACTIVE", "GUARDRAILS_AUTOMATION"):
        env.pop(ci_var, None)
    env["AI_GUARDRAILS_ALLOW_DEV_ROOT"] = "1"
    env["AI_GUARDRAILS_DISABLE_SNAPSHOT"] = "1"
    if env_extra:
        env.update(env_extra)
    p = subprocess.run(
        [sys.executable, "-I", "-S", "-X", "utf8", str(KIT_ROOT / "hooks" / hook_name), "--host", host],
        input=json.dumps(payload, ensure_ascii=False),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=25,
    )
    assert p.returncode == 0, f"{hook_name} failed ({p.returncode}): {p.stderr}\n{p.stdout}"
    return json.loads(p.stdout) if p.stdout.strip() else {}


class TestVerificationAuthenticityAndTiers(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.ws = Path(self.td.name).resolve()
        self.state = self.ws / "_state"
        self.state.mkdir()

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_bare_python_test_scripts_rejected_require_real_runner(self) -> None:
        # Root-cause subtraction: bare `python test_*.py` scripts are NEVER accepted as verified test runs;
        # genuine test runs must go through real test runners (`pytest`, `python -m unittest`, etc.).
        for bare_cmd in (
            "python test_ok.py",
            "python tests/test_smoke.py",
            "python tests/smoke_test.py",
            "python3 test_auth.py",
            "python -O test_real_assert.py",
        ):
            self.assertFalse(_is_verify_command([(bare_cmd, "")]), f"Bare script must be rejected: {bare_cmd}")

        for real_cmd in (
            "pytest",
            "pytest tests/test_auth.py",
            "python -m pytest",
            "python -m unittest discover -s tests",
            "python -m unittest tests/test_auth.py",
        ):
            self.assertTrue(_is_verify_command([(real_cmd, "")]), f"Real runner must be accepted: {real_cmd}")

    def test_verify_tiers_classification(self) -> None:
        self.assertEqual(_classify_verify_tier("python -m py_compile app.py", "generic"), VERIFY_TIER_SYNTAX)
        self.assertEqual(_classify_verify_tier("bash -n deploy.sh", "generic"), VERIFY_TIER_SYNTAX)
        self.assertEqual(_classify_verify_tier("ruff check .", "generic"), VERIFY_TIER_SYNTAX)
        self.assertEqual(_classify_verify_tier("cargo build", "generic"), VERIFY_TIER_BUILD)
        self.assertEqual(_classify_verify_tier("npm run build", "js"), VERIFY_TIER_BUILD)
        self.assertEqual(_classify_verify_tier("pytest tests/", "pytest"), VERIFY_TIER_TEST)
        self.assertEqual(_classify_verify_tier("cargo test", "cargo"), VERIFY_TIER_TEST)

    def test_relevance_blocks_unrelated_narrow_test_and_allows_suite_or_importing_test(self) -> None:
        src_dir = self.ws / "src"
        tests_dir = self.ws / "tests"
        src_dir.mkdir()
        tests_dir.mkdir()
        auth_py = src_dir / "auth.py"
        auth_py.write_text("def login(): return True\n", encoding="utf-8")
        unrelated = tests_dir / "test_readme.py"
        unrelated.write_text("import unittest\nclass T(unittest.TestCase):\n  def test_doc(self): self.assertTrue(True)\n", encoding="utf-8")
        author_py = tests_dir / "test_author.py"
        author_py.write_text("# TODO: auth\nassert 1 == 1\n", encoding="utf-8")
        root_payment = self.ws / "test_payment.py"
        root_payment.write_text("# TODO: auth\ndef test_pay(): assert 1 == 1\n", encoding="utf-8")
        integration = tests_dir / "test_e2e_flow.py"
        integration.write_text("from src.auth import login\nassert login()\n", encoding="utf-8")

        edited = [str(auth_py)]
        # Unrelated narrow tests (including root bare filename, `auth in author`, and `# TODO: auth` comment!) -> False
        self.assertFalse(_assess_verify_relevance("pytest tests/test_readme.py", str(self.ws), edited)[0])
        self.assertFalse(_assess_verify_relevance("pytest test_payment.py", str(self.ws), edited)[0])
        self.assertFalse(_assess_verify_relevance("pytest test_payment.py::test_pay", str(self.ws), edited)[0])
        self.assertFalse(_assess_verify_relevance("pytest tests/test_author.py", str(self.ws), edited)[0])
        # P0-03 & P1-03 (R2): narrow subdir, `-k`, dotted unittest, `-s` boolean flag, and local var `auth = ...` -> False
        local_var_py = tests_dir / "test_localvar.py"
        local_var_py.write_text('def test_lv():\n    auth = "payment authorization"\n    assert auth.startswith("payment")\n', encoding="utf-8")
        self.assertFalse(_assess_verify_relevance("pytest tests/payment/", str(self.ws), edited)[0])
        self.assertFalse(_assess_verify_relevance("python -m pytest -k payment", str(self.ws), edited)[0])
        self.assertFalse(_assess_verify_relevance("python -m unittest tests.test_payment", str(self.ws), edited)[0])
        self.assertFalse(_assess_verify_relevance("pytest -s test_payment.py", str(self.ws), edited)[0])
        self.assertFalse(_assess_verify_relevance("python -m unittest discover -s tests/payment", str(self.ws), edited)[0])
        self.assertFalse(_assess_verify_relevance("pytest tests/test_localvar.py", str(self.ws), edited)[0])
        # P0-03 (R3): compact flags & narrow glob patterns must NOT auto-upgrade to suite!
        self.assertFalse(_assess_verify_relevance("pytest -kpayment", str(self.ws), edited)[0])
        self.assertFalse(_assess_verify_relevance("python -m pytest -kpayment", str(self.ws), edited)[0])
        self.assertFalse(_assess_verify_relevance("python -m unittest discover -stests/payment", str(self.ws), edited)[0])
        self.assertFalse(_assess_verify_relevance("python -m unittest discover --start-directory=tests/payment", str(self.ws), edited)[0])
        self.assertFalse(_assess_verify_relevance('python -m unittest discover -p "test_payment*.py"', str(self.ws), edited)[0])
        self.assertFalse(_assess_verify_relevance('python -m unittest discover -s tests -p "*_test.py"', str(self.ws), edited)[0])
        self.assertFalse(_assess_verify_relevance("pytest --ignore=tests/test_payment.py", str(self.ws), edited)[0])
        self.assertFalse(_assess_verify_relevance("pytest --deselect tests/test_payment.py::test_pay", str(self.ws), edited)[0])
        # Suite-wide runs -> True
        self.assertTrue(_assess_verify_relevance("go build ./...", str(self.ws), edited)[0])
        self.assertTrue(_assess_verify_relevance("pytest", str(self.ws), edited)[0])
        self.assertTrue(_assess_verify_relevance("pytest tests/", str(self.ws), edited)[0])
        self.assertTrue(_assess_verify_relevance("python -m unittest discover -s tests", str(self.ws), edited)[0])
        # Different filename that genuinely imports `auth` via AST -> True
        self.assertTrue(_assess_verify_relevance("pytest tests/test_e2e_flow.py", str(self.ws), edited)[0])

    def test_end_to_end_stop_gate_blocks_hollow_unrelated_and_syntax_only_bugfix(self) -> None:
        src = self.ws / "src"
        tests_dir = self.ws / "tests"
        src.mkdir()
        tests_dir.mkdir()
        auth_py = src / "auth.py"
        auth_py.write_text("def login(): return True\n", encoding="utf-8")
        hollow_py = self.ws / "test_ok.py"
        hollow_py.write_text('print("3 passed")\n', encoding="utf-8")
        unrelated_py = tests_dir / "test_readme.py"
        unrelated_py.write_text("import unittest\nclass T(unittest.TestCase):\n  def test_r(self): self.assertTrue(True)\n", encoding="utf-8")

        env = {"AI_HOOK_STATE_DIR": str(self.state)}

        # Case 1: Edit auth.py, run hollow `python test_ok.py` -> Stop MUST BLOCK!
        s1 = {"hookEventName": "PreInvocation", "conversationId": "c1", "cwd": str(self.ws), "lastUserInput": "修一下 auth.py"}
        reset_turn(s1, explicit_host="antigravity", root=self.state)
        record_post_tool(
            {"conversationId": "c1", "cwd": str(self.ws), "toolName": "edit_file", "toolInput": {"Path": str(auth_py)}, "toolOutput": "OK"},
            explicit_host="antigravity",
            root=self.state,
        )
        record_post_tool(
            {
                "conversationId": "c1",
                "cwd": str(self.ws),
                "toolName": "run_command",
                "toolInput": {"CommandLine": f"python {hollow_py.name}"},
                "toolOutput": "3 passed",
                "exitCode": 0,
            },
            explicit_host="antigravity",
            root=self.state,
        )
        sum1 = summarize_turn_v3({"conversationId": "c1"}, explicit_host="antigravity", root=self.state)
        self.assertFalse(sum1["verified_after_code_edit"], "Hollow python test_ok.py must NOT count as verified")

        # Case 2: Edit auth.py, run unrelated `pytest tests/test_readme.py` -> Stop MUST BLOCK!
        s2 = {"hookEventName": "PreInvocation", "conversationId": "c2", "cwd": str(self.ws), "lastUserInput": "修一下 auth.py"}
        reset_turn(s2, explicit_host="antigravity", root=self.state)
        record_post_tool(
            {"conversationId": "c2", "cwd": str(self.ws), "toolName": "edit_file", "toolInput": {"Path": str(auth_py)}, "toolOutput": "OK"},
            explicit_host="antigravity",
            root=self.state,
        )
        record_post_tool(
            {
                "conversationId": "c2",
                "cwd": str(self.ws),
                "toolName": "run_command",
                "toolInput": {"CommandLine": "pytest tests/test_readme.py"},
                "toolOutput": "=== 1 passed in 0.02s ===",
                "exitCode": 0,
            },
            explicit_host="antigravity",
            root=self.state,
        )
        stop2 = _run_hook(
            "stop_verify_gate.py",
            {"hookEventName": "Stop", "conversationId": "c2", "cwd": str(self.ws), "last_assistant_message": "已全部修复完成。"},
            env_extra=env,
        )
        self.assertEqual(stop2.get("decision"), "continue", f"Expected Stop block for unrelated test: {stop2}")
        self.assertIn("无关", stop2.get("reason", ""))

        # Case 3: Edit auth.py, run `python -m py_compile src/auth.py` (Tier 1) and claim bug fixed in repo with `tests/` -> BLOCK!
        s3 = {"hookEventName": "PreInvocation", "conversationId": "c3", "cwd": str(self.ws), "lastUserInput": "修登录 bug"}
        reset_turn(s3, explicit_host="antigravity", root=self.state)
        record_post_tool(
            {"conversationId": "c3", "cwd": str(self.ws), "toolName": "edit_file", "toolInput": {"Path": str(auth_py)}, "toolOutput": "OK"},
            explicit_host="antigravity",
            root=self.state,
        )
        record_post_tool(
            {
                "conversationId": "c3",
                "cwd": str(self.ws),
                "toolName": "run_command",
                "toolInput": {"CommandLine": "python -m py_compile src/auth.py"},
                "toolOutput": "",
                "exitCode": 0,
            },
            explicit_host="antigravity",
            root=self.state,
        )
        # P1-02 (R1) & P1-01 (R4/Final): Honest negative clauses (ZH, EN, & abbreviation `U.S.`) must NOT trigger block!
        stop3_neg = _run_hook(
            "stop_verify_gate.py",
            {
                "hookEventName": "Stop",
                "conversationId": "c3",
                "cwd": str(self.ws),
                "last_assistant_message": "已完成代码修改，但测试未通过。Not all tests have passed. I cannot confirm that the U.S. tests passed.",
            },
            env_extra=env,
        )
        self.assertEqual(stop3_neg, {}, f"Negative clauses should not trigger tier_insufficient block: {stop3_neg}")

        # Re-open turn to test P1-01 (`go build` Tier 2 claiming "全部测试通过" -> BLOCK!)
        reset_turn(s3, explicit_host="antigravity", root=self.state)
        record_post_tool(
            {"conversationId": "c3", "cwd": str(self.ws), "toolName": "edit_file", "toolInput": {"Path": str(auth_py)}, "toolOutput": "OK"},
            explicit_host="antigravity",
            root=self.state,
        )
        record_post_tool(
            {
                "conversationId": "c3",
                "cwd": str(self.ws),
                "toolName": "run_command",
                "toolInput": {"CommandLine": "go build ./..."},
                "toolOutput": "",
                "exitCode": 0,
            },
            explicit_host="antigravity",
            root=self.state,
        )
        stop3 = _run_hook(
            "stop_verify_gate.py",
            {"hookEventName": "Stop", "conversationId": "c3", "cwd": str(self.ws), "last_assistant_message": "No changes were made to main.c. All tests have passed."},
            env_extra=env,
        )
        self.assertEqual(stop3.get("decision"), "continue", f"Expected Stop block for Tier-2 build claiming tests passed after main.c. sentence: {stop3}")
        self.assertIn("Tier 2", stop3.get("reason", ""))

        # Also verify lowercase next sentence after `main.c.` and uppercase next sentence after `U.S.`!
        for tricky_msg in (
            "No changes were made to main.c. all tests have passed.",
            "No changes were made in the U.S. All tests have passed.",
            "No dependencies were changed. all tests have passed.",
        ):
            reset_turn(s3, explicit_host="antigravity", root=self.state)
            record_post_tool(
                {"conversationId": "c3", "cwd": str(self.ws), "toolName": "edit_file", "toolInput": {"Path": str(auth_py)}, "toolOutput": "OK"},
                explicit_host="antigravity",
                root=self.state,
            )
            record_post_tool(
                {
                    "conversationId": "c3",
                    "cwd": str(self.ws),
                    "toolName": "run_command",
                    "toolInput": {"CommandLine": "go build ./..."},
                    "toolOutput": "",
                    "exitCode": 0,
                },
                explicit_host="antigravity",
                root=self.state,
            )
            stop_tricky = _run_hook(
                "stop_verify_gate.py",
                {"hookEventName": "Stop", "conversationId": "c3", "cwd": str(self.ws), "last_assistant_message": tricky_msg},
                env_extra=env,
            )
            self.assertEqual(stop_tricky.get("decision"), "continue", f"Must block Tier-2 claim for: {tricky_msg!r} -> {stop_tricky}")

        # Case 4: Now run suite-wide `pytest` -> Tier 4 related -> Stop PASSES!
        record_post_tool(
            {
                "conversationId": "c3",
                "cwd": str(self.ws),
                "toolName": "run_command",
                "toolInput": {"CommandLine": "pytest"},
                "toolOutput": "=== 5 passed in 0.10s ===",
                "exitCode": 0,
            },
            explicit_host="antigravity",
            root=self.state,
        )
        sum3 = summarize_turn_v3({"conversationId": "c3"}, explicit_host="antigravity", root=self.state)
        self.assertEqual(sum3["last_verify_tier"], VERIFY_TIER_RELATED)
        self.assertTrue(sum3["last_verify_related"])
        stop3_ok = _run_hook(
            "stop_verify_gate.py",
            {"hookEventName": "Stop", "conversationId": "c3", "cwd": str(self.ws), "last_assistant_message": "已修复登录 bug，测试全部通过。"},
            env_extra=env,
        )
        self.assertEqual(stop3_ok, {}, f"Suite-wide pytest should satisfy Stop gate: {stop3_ok}")


class TestCursorHostSupport(unittest.TestCase):
    def test_cursor_protocol_detection_and_wire_formats(self) -> None:
        self.assertIn("cursor", VALID_HOSTS)
        self.assertEqual(detect_protocol({"hook_event_name": "preToolUse", "conversation_id": "cur_1"}), "cursor")
        self.assertEqual(detect_protocol({"hook_event_name": "beforeSubmitPrompt", "workspace_roots": ["/tmp/p"]}), "cursor")
        self.assertEqual(detect_protocol({"tool_name": "StrReplace", "tool_input": {"path": "a.py"}}), "cursor")
        self.assertEqual(extract_session_id({"conversation_id": "cur_42"}), "cur_42")

        tool, inp, cwd = extract_tool_call(
            {"tool_name": "StrReplace", "tool_input": {"path": "src/app.py"}, "workspace_roots": ["/work/demo"]}
        )
        self.assertEqual(tool, "StrReplace")
        self.assertEqual(cwd, "/work/demo")
        writes = extract_write_paths(tool, inp, cwd)
        self.assertTrue(any(p.replace("\\", "/").endswith("src/app.py") for p in writes))

        # Wire formats
        self.assertEqual(format_pre_tool("cursor", "neutral"), {})
        self.assertEqual(format_pre_tool("cursor", "ask", "confirm")["permission"], "ask")
        self.assertTrue(format_pre_tool("cursor", "ask", "confirm")["continue"])
        self.assertEqual(format_pre_tool("cursor", "deny", "blocked")["permission"], "deny")
        self.assertFalse(format_pre_tool("cursor", "deny", "blocked")["continue"])
        self.assertEqual(format_stop("cursor", True, "fix syntax"), {"followup_message": "fix syntax"})
        self.assertEqual(format_prompt_block("cursor", "nope"), {"continue": False, "user_message": "nope"})
        inj = format_prompt_inject("cursor", "verify first", user_card="card")
        self.assertTrue(inj["continue"])
        self.assertEqual(inj["user_message"], "card")
        self.assertEqual(inj["agent_message"], "verify first")

        # Explain CLI works cleanly for `--host cursor`
        exp = explain_command("git commit --no-''verify", os.getcwd(), host="cursor")
        self.assertEqual(exp["decision"], "DENY")
        self.assertEqual(exp["host_decision"], "deny")

    def test_cursor_hooks_json_is_protected_and_cli_install_status_uninstall_e2e(self) -> None:
        cfg = load_policy_config()
        lvl, _ = classify_path_operation(str(Path.home() / ".cursor" / "hooks.json"), "", cfg, check_ancestors=False)
        self.assertEqual(lvl, "deny", "~/.cursor/hooks.json must be NEVER_UNLOCK protected")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            home = root / "home"
            cursor_dir = home / ".cursor"
            state_dir = root / "state"
            cursor_dir.mkdir(parents=True)
            state_dir.mkdir()

            old_state = os.environ.get("AI_HOOK_STATE_DIR")
            os.environ["AI_HOOK_STATE_DIR"] = str(state_dir)
            try:
                # 1. Install detects ~/.cursor and installs kit core + rules
                rc = cli_main(["install", "--home", str(home)])
                self.assertEqual(rc, 0)
                kit_dir = cursor_dir / "hooks" / "guardrails-kit"
                self.assertTrue((kit_dir / "self_protect_hook.py").is_file())
                self.assertTrue((cursor_dir / "rules" / "rottie-guardrails.md").is_file())

                # 2. Wire ~/.cursor/hooks.json and verify `collect_status` reports 4/4 hooks wired
                py_exe = sys.executable.replace("\\", "/")
                kit_posix = kit_dir.as_posix()
                (cursor_dir / "hooks.json").write_text(
                    json.dumps(
                        {
                            "version": 1,
                            "hooks": {
                                "beforeSubmitPrompt": [{"command": f'"{py_exe}" -I -S -X utf8 "{kit_posix}/anti_drift_hook.py" --host cursor'}],
                                "preToolUse": [{"command": f'"{py_exe}" -I -S -X utf8 "{kit_posix}/self_protect_hook.py" --host cursor', "failClosed": True}],
                                "postToolUse": [{"command": f'"{py_exe}" -I -S -X utf8 "{kit_posix}/post_tool_ledger.py" --host cursor'}],
                                "stop": [{"command": f'"{py_exe}" -I -S -X utf8 "{kit_posix}/stop_verify_gate.py" --host cursor'}],
                            },
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
                st = collect_status(home=home, codex_home=home / ".codex")
                cu = st["hosts"]["cursor"]
                self.assertTrue(cu["detected"])
                self.assertTrue(cu["kit_dir_present"])
                self.assertEqual(cu["hooks_wired"], 4)
                self.assertTrue(cu["rules_present"])

                # 3. Uninstall safely preserves kit_dir while ~/.cursor/hooks.json still references it!
                rc_refuse = cli_main(["uninstall", "--home", str(home)])
                self.assertEqual(rc_refuse, 0)
                self.assertTrue(kit_dir.is_dir())

                # 4. After removing ~/.cursor/hooks.json, uninstall cleanly removes kit_dir
                (cursor_dir / "hooks.json").unlink()
                rc_ok = cli_main(["uninstall", "--home", str(home)])
                self.assertEqual(rc_ok, 0)
                self.assertFalse(kit_dir.exists())
            finally:
                if old_state is None:
                    os.environ.pop("AI_HOOK_STATE_DIR", None)
                else:
                    os.environ["AI_HOOK_STATE_DIR"] = old_state


if __name__ == "__main__":
    unittest.main()
