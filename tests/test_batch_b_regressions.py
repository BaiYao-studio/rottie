#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Deterministic Round 3 Regression Suite for Batch B (6 P1 fixes).

Covers:
  - P1-02: `anti_drift_hook.py` explicit `[guardrails WARN]` output on `reset_turn()`
           failure across Codex, Claude Code, and Antigravity (including lock busy + ACK).
  - P1-B01: `path_guard.py` + all 4 hook entrypoints strictly bind `script_dir` and
            `script_dir/guardrails` (with regular `__init__.py` & zero reparse points)
            in production mode, forbidding parent fallback (`script_dir.parent/guardrails`).
  - P1-B02: `cmd_classifier.py` unified PowerShell colon-bound parameters (`-Path:...`,
            `-LiteralPath:...`, `-lp:...`) and explicit boolean switches (`-Recurse:$true`,
            `-r:$true`, `-Recurse:1`) across all 7 `Remove-Item` forms.
  - P1-B03: `cmd_classifier.py` quote- and nested-paren-aware `SetEnvironmentVariable(...)`
            parser catching `v)1`, backtick escapes, nested calls, `$scope`, and incomplete
            calls while allowing explicit `Process` scope.
  - P1-B04: `cmd_classifier.py` interpreter-wrapped (`pwsh -Command`, `powershell -c`,
            `cmd /c`, `bash -c`, nested wrappers) registry & persistence commands reusing
            the same hard-deny rules (`WIN_REG_IMPORT_DENY`, `WIN_REG_MUTATE_DENY`,
            `WIN_PERSIST_ENV_DENY`).
  - P1-B05: `path_guard.py` `_dir_contains_trust_marker()` covering direct-parent sensitive
            directories (`.git` with `config`/`HEAD`/`hooks`, `.agents`, `.gemini`) and
            Fail-Closed handling of `PermissionError` vs `FileNotFoundError`/`NotADirectoryError`.
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
HOOKS_DIR = KIT_ROOT / "hooks"
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from guardrails import cmd_classifier  # noqa: E402
from guardrails.cmd_classifier import classify_command_ex  # noqa: E402
from guardrails.path_guard import (  # noqa: E402
    GuardPolicyConfig,
    _dir_contains_trust_marker,
    classify_path_operation,
    load_policy_config,
    verify_trusted_hook_root,
)


def _load_hook_module(script_name: str, alias: str):
    env_prev = os.environ.get("AI_GUARDRAILS_ALLOW_DEV_ROOT")
    os.environ["AI_GUARDRAILS_ALLOW_DEV_ROOT"] = "1"
    try:
        spec = importlib.util.spec_from_file_location(alias, str(HOOKS_DIR / script_name))
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        if env_prev is None:
            os.environ.pop("AI_GUARDRAILS_ALLOW_DEV_ROOT", None)
        else:
            os.environ["AI_GUARDRAILS_ALLOW_DEV_ROOT"] = env_prev


def _empty_high_cost_cfg() -> GuardPolicyConfig:
    base = load_policy_config()
    return GuardPolicyConfig(
        protected_roots=base.protected_roots,
        hard_deny_roots=base.hard_deny_roots,
        protected_regexes=base.protected_regexes,
        hard_deny_regexes=base.hard_deny_regexes,
        high_cost_patterns=(),
        high_cost_endpoints=(),
        override_error="",
        lease_protected_roots=(),
        lease_protected_regexes=(),
    )


class TestP102AntiDriftLedgerResetWarn(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory(prefix="batchb_p102_")
        self.tmp = Path(self.td.name)
        self.mod = _load_hook_module("anti_drift_hook.py", "batchb_anti_drift_mod")

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_reset_turn_failure_emits_explicit_warn_across_all_three_hosts(self) -> None:
        env_patch = {
            "AI_HOOK_STATE_DIR": str(self.tmp / "state"),
            "AI_GUARDRAILS_DISABLE_SNAPSHOT": "1",
        }
        cases = [
            (
                "codex",
                {"session_id": "s-cx-1", "turn_id": "t-1", "prompt": "帮我看看这段代码哪里有问题"},
            ),
            (
                "claude_code",
                {"session_id": "s-cl-1", "turn_id": "t-1", "prompt": "好的"},
            ),
            (
                "antigravity",
                {
                    "hookEventName": "PreInvocation",
                    "invocationNum": 0,
                    "conversationId": "s-agy-1",
                    "turnId": "t-1",
                    "lastUserInput": "好的",
                },
            ),
        ]
        with mock.patch.dict(os.environ, env_patch, clear=False):
            for host, payload in cases:
                err_buf = io.StringIO()
                with (
                    mock.patch.object(self.mod, "_lock", return_value=False),
                    mock.patch.object(
                        self.mod,
                        "reset_turn",
                        side_effect=sqlite3.OperationalError("database is locked"),
                    ),
                    mock.patch.object(sys, "stderr", err_buf),
                ):
                    out = self.mod.handle(payload, explicit_host=host)

                stderr_text = err_buf.getvalue()
                self.assertIn("[guardrails WARN]", stderr_text, f"{host}: missing stderr warn")
                self.assertIn("OperationalError", stderr_text, f"{host}: missing exc type in stderr")

                if host in ("codex", "claude_code"):
                    self.assertIn("[guardrails WARN]", out.get("systemMessage", ""), f"{host}: missing systemMessage warn")
                    add_ctx = out.get("hookSpecificOutput", {}).get("additionalContext", "")
                    self.assertIn("[guardrails WARN]", add_ctx, f"{host}: missing additionalContext warn")
                else:
                    steps = out.get("injectSteps") or []
                    self.assertTrue(steps, "antigravity: must not return empty {} on ledger failure")
                    sm = steps[0].get("systemMessage", {})
                    self.assertIn("[guardrails WARN]", sm.get("systemMessage", ""), "antigravity: missing model warn")
                    self.assertIn(
                        "[guardrails WARN]",
                        sm.get("metadata", {}).get("user_markdown", ""),
                        "antigravity: missing user_markdown warn",
                    )

        # No JSON state file should have been persisted when lock=False / ledger_ok=False
        json_files = list((self.tmp / "state").rglob("*.json"))
        self.assertEqual(json_files, [], f"Expected zero persisted state JSON on failure, found {json_files}")


class TestP1B01TrustedHookRootBinding(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory(prefix="batchb_p1b01_")
        self.tmp = Path(self.td.name)
        self.hook_names = (
            "anti_drift_hook.py",
            "self_protect_hook.py",
            "post_tool_ledger.py",
            "stop_verify_gate.py",
        )
        self.hook_mods = {
            name: _load_hook_module(name, f"batchb_mod_{idx}")
            for idx, name in enumerate(self.hook_names)
        }

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_production_forbids_parent_guardrails_fallback_and_requires_regular_init(self) -> None:
        # Layout: tmp/guardrails/__init__.py exists, while trusted root tmp/hooks has NO guardrails/
        parent_pkg = self.tmp / "guardrails"
        parent_pkg.mkdir()
        (parent_pkg / "__init__.py").write_text("# parent decoy\n", encoding="utf-8")

        trusted_root = self.tmp / "hooks"
        trusted_root.mkdir()
        dummy_hook = trusted_root / "self_protect_hook.py"
        dummy_hook.write_text("# hook\n", encoding="utf-8")

        prod_env = {
            "AI_GUARDRAILS_ALLOW_DEV_ROOT": "0",
            "AI_GUARDRAILS_TRUSTED_HOOK_ROOTS": str(trusted_root),
        }
        with mock.patch.dict(os.environ, prod_env, clear=False):
            ok, why = verify_trusted_hook_root(dummy_hook, allow_dev_env=True)
            self.assertFalse(ok, f"Production mode must reject parent guardrails fallback, got ({ok}, {why})")
            self.assertIn("guardrails_pkg_missing", why)

            for name, mod in self.hook_mods.items():
                with self.assertRaises(ValueError, msg=f"{name} must reject parent guardrails fallback"):
                    mod._preimport_verify_trusted_root(str(dummy_hook))

        # Now create trusted_root/guardrails WITHOUT __init__.py -> still rejected!
        local_pkg = trusted_root / "guardrails"
        local_pkg.mkdir()
        with mock.patch.dict(os.environ, prod_env, clear=False):
            ok, why = verify_trusted_hook_root(dummy_hook, allow_dev_env=True)
            self.assertFalse(ok, f"Missing __init__.py must be rejected, got ({ok}, {why})")
            for name, mod in self.hook_mods.items():
                with self.assertRaises(ValueError, msg=f"{name} must reject missing __init__.py"):
                    mod._preimport_verify_trusted_root(str(dummy_hook))

        # Make __init__.py a DIRECTORY (not regular file) -> still rejected!
        fake_init_dir = local_pkg / "__init__.py"
        fake_init_dir.mkdir()
        with mock.patch.dict(os.environ, prod_env, clear=False):
            ok, why = verify_trusted_hook_root(dummy_hook, allow_dev_env=True)
            self.assertFalse(ok, f"Directory __init__.py must be rejected, got ({ok}, {why})")
            for name, mod in self.hook_mods.items():
                with self.assertRaises(ValueError, msg=f"{name} must reject directory __init__.py"):
                    mod._preimport_verify_trusted_root(str(dummy_hook))
        fake_init_dir.rmdir()

        # Create regular __init__.py inside trusted_root/guardrails -> accepted and bound to trusted_root!
        (local_pkg / "__init__.py").write_text("# valid pkg\n", encoding="utf-8")
        with mock.patch.dict(os.environ, prod_env, clear=False):
            ok, why = verify_trusted_hook_root(dummy_hook, allow_dev_env=True)
            self.assertTrue(ok, f"Valid trusted root + local guardrails/__init__.py must pass, got ({ok}, {why})")
            for name, mod in self.hook_mods.items():
                pkg_root = mod._preimport_verify_trusted_root(str(dummy_hook))
                self.assertEqual(pkg_root.resolve(), trusted_root.resolve(), f"{name} returned wrong pkg root")

    def test_subprocess_hook_in_production_rejects_parent_fallback(self) -> None:
        parent_pkg = self.tmp / "sub_parent" / "guardrails"
        parent_pkg.mkdir(parents=True)
        (parent_pkg / "__init__.py").write_text("", encoding="utf-8")
        trusted_root = self.tmp / "sub_parent" / "hooks"
        trusted_root.mkdir()
        copied = trusted_root / "self_protect_hook.py"
        shutil.copy2(HOOKS_DIR / "self_protect_hook.py", copied)

        env = os.environ.copy()
        env["AI_GUARDRAILS_ALLOW_DEV_ROOT"] = "0"
        env["AI_GUARDRAILS_TRUSTED_HOOK_ROOTS"] = str(trusted_root)
        proc = subprocess.run(
            [sys.executable, "-I", "-X", "utf8", str(copied), "--host", "codex"],
            input=b"{}",
            capture_output=True,
            timeout=15,
            env=env,
        )
        out = json.loads(proc.stdout.decode("utf-8", errors="replace").strip())
        self.assertEqual(out.get("hookSpecificOutput", {}).get("permissionDecision"), "deny")
        self.assertIn("UNTRUSTED_HOOK_ROOT", out.get("hookSpecificOutput", {}).get("permissionDecisionReason", ""))


class TestP1B02PowerShellColonAndBoolDelete(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory(prefix="batchb_p1b02_")
        self.ws = Path(self.td.name) / "ws"
        self.ws.mkdir()
        self.victim = self.ws / "tree_with_junc"
        self.victim.mkdir()
        self.cfg = _empty_high_cost_cfg()

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_all_seven_remove_item_aliases_enter_ancestry_and_tree_scan_for_colon_and_bool_forms(self) -> None:
        heads = ("Remove-Item", "ri", "rm", "del", "erase", "rd", "rmdir")
        templates = (
            "{h} -Recurse -Path {p}",
            "{h} -Recurse -Path:{p}",
            "{h} -Recurse -LiteralPath:{p}",
            "{h} -Recurse:$true -Path:{p}",
            "{h} -r:$true -LiteralPath:{p}",
            "{h} -Recurse:1 -lp:{p}",
            "{h} -Recurse:$flag -Path:{p}",
        )
        for h in heads:
            for tpl in templates:
                cmd = tpl.format(h=h, p=str(self.victim))
                with (
                    mock.patch.object(
                        cmd_classifier,
                        "assert_no_reparse_point_ancestry",
                        wraps=cmd_classifier.assert_no_reparse_point_ancestry,
                    ) as spy_anc,
                    mock.patch.object(
                        cmd_classifier,
                        "has_reparse_point_in_tree",
                        return_value=(True, "reparse_in_tree:mock_junction"),
                    ) as spy_tree,
                ):
                    lvl, reason, rule_id = classify_command_ex(cmd, str(self.ws), self.cfg, (self.ws,))
                self.assertEqual(lvl, "deny", f"Expected deny for `{cmd}`, got ({lvl}, {reason})")
                self.assertEqual(rule_id, "FS_DESTRUCTIVE_DENY", f"Unexpected rule_id for `{cmd}`: {rule_id}")
                self.assertGreaterEqual(spy_anc.call_count, 1, f"Ancestry check skipped for `{cmd}`")
                self.assertGreaterEqual(spy_tree.call_count, 1, f"Tree scan skipped for `{cmd}`")

    def test_indeterminate_targets_fail_closed_and_false_switch_not_recursive(self) -> None:
        for bad_cmd in (
            "Remove-Item -Recurse",
            "Remove-Item -Recurse:$true -Path:",
            "ri -r:$true @splatParams",
            "rd -Recurse:1 $dynamicDir",
        ):
            lvl, _, rule_id = classify_command_ex(bad_cmd, str(self.ws), self.cfg, (self.ws,))
            self.assertEqual(lvl, "deny", f"Expected Fail-Closed deny for `{bad_cmd}`")
            self.assertEqual(rule_id, "FS_DESTRUCTIVE_DENY")

        normal_file = self.ws / "note.txt"
        normal_file.write_text("hi", encoding="utf-8")
        lvl_false, _, _ = classify_command_ex(
            f"Remove-Item -Recurse:$false -Path:{normal_file}",
            str(self.ws),
            self.cfg,
            (self.ws,),
        )
        self.assertEqual(lvl_false, "neutral")

    def test_colon_bound_quoted_path_with_spaces_reaches_ancestry_and_tree_scan_intact(self) -> None:
        spaced_dir = self.ws / "review data"
        spaced_dir.mkdir()
        cmds = (
            f'Remove-Item -Recurse -LiteralPath:"{spaced_dir}"',
            f'Remove-Item -Recurse -Path:"{spaced_dir}"',
            f"ri -Recurse:$true -LiteralPath:'{spaced_dir}'",
            'rd -r:$true -LiteralPath:"review data"',
        )
        for cmd in cmds:
            with (
                mock.patch.object(
                    cmd_classifier,
                    "assert_no_reparse_point_ancestry",
                    wraps=cmd_classifier.assert_no_reparse_point_ancestry,
                ) as spy_anc,
                mock.patch.object(
                    cmd_classifier,
                    "has_reparse_point_in_tree",
                    return_value=(True, "reparse_in_tree:mock_junction"),
                ) as spy_tree,
            ):
                lvl, reason, rule_id = classify_command_ex(cmd, str(self.ws), self.cfg, (self.ws,))
            self.assertEqual(lvl, "deny", f"Expected deny for `{cmd}`, got ({lvl}, {reason})")
            self.assertEqual(rule_id, "FS_DESTRUCTIVE_DENY", f"Unexpected rule_id for `{cmd}`: {rule_id}")
            self.assertGreaterEqual(spy_anc.call_count, 1, f"Ancestry check skipped for `{cmd}`")
            self.assertGreaterEqual(spy_tree.call_count, 1, f"Tree scan skipped for `{cmd}`")
            scanned_paths = [Path(call.args[0]).resolve() for call in spy_tree.call_args_list]
            self.assertIn(spaced_dir.resolve(), scanned_paths, f"Spaced path split/lost for `{cmd}`: {scanned_paths}")


class TestP1B03SetEnvironmentVariableParser(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = _empty_high_cost_cfg()

    def test_quote_and_nested_paren_aware_blocking(self) -> None:
        must_deny = (
            "[Environment]::SetEnvironmentVariable('K', 'v)1', 'User')",
            '[Environment]::SetEnvironmentVariable("K", "v)1", "Machine")',
            '[System.Environment]::SetEnvironmentVariable("K", "a`")b", "User")',
            "[Environment]::SetEnvironmentVariable('K', (Get-Date).ToString(), 'User')",
            "[Environment]::SetEnvironmentVariable('K', 'val', $scope)",
            "[Environment]::SetEnvironmentVariable('K', 'val', [EnvironmentVariableTarget]::User)",
            "[Environment]::SetEnvironmentVariable('K', 'val', 'User'",  # unclosed -> Fail-Closed
            "[Environment]::SetEnvironmentVariable(@args)",
        )
        for cmd in must_deny:
            lvl, reason, rule_id = classify_command_ex(cmd, "", self.cfg)
            self.assertEqual(lvl, "deny", f"Expected deny for `{cmd}`, got ({lvl}, {reason})")
            self.assertEqual(rule_id, "WIN_PERSIST_ENV_DENY", f"Wrong rule_id for `{cmd}`: {rule_id}")

    def test_explicit_process_scope_allowed_even_with_parens_in_value(self) -> None:
        must_allow = (
            "[Environment]::SetEnvironmentVariable('TMP_FOO', 'v)1', 'Process')",
            '[Environment]::SetEnvironmentVariable("TMP_FOO", "a`")b", "Process")',
            "[System.Environment]::SetEnvironmentVariable('TMP_FOO', 'v)1', [EnvironmentVariableTarget]::Process)",
            "[System.Environment]::SetEnvironmentVariable('TMP_FOO', '1', [System.EnvironmentVariableTarget]::Process)",
        )
        for cmd in must_allow:
            lvl, reason, rule_id = classify_command_ex(cmd, "", self.cfg)
            self.assertEqual(lvl, "neutral", f"Expected neutral for Process scope `{cmd}`, got ({lvl}, {reason}, {rule_id})")

    def test_powershell_curly_quotes_in_set_environment_variable_args(self) -> None:
        must_deny = (
            "[Environment]::SetEnvironmentVariable('K', \u201cv)1\u201d, 'User')",
            "[Environment]::SetEnvironmentVariable('K', \u2018v)1\u2019, 'Machine')",
            "[Environment]::SetEnvironmentVariable('K', \u201av)1\u201b, 'User')",
            "[Environment]::SetEnvironmentVariable('K', \u201ev)1\u201c, 'User')",
            "[Environment]::SetEnvironmentVariable('K', \u201cv`\u201d)1\u201d, 'User')",
            "[Environment]::SetEnvironmentVariable('K', \u201cv)1, 'Process')",  # unclosed smart quote -> Fail-Closed
        )
        for cmd in must_deny:
            lvl, reason, rule_id = classify_command_ex(cmd, "", self.cfg)
            self.assertEqual(lvl, "deny", f"Expected deny for `{cmd}`, got ({lvl}, {reason})")
            self.assertEqual(rule_id, "WIN_PERSIST_ENV_DENY", f"Wrong rule_id for `{cmd}`: {rule_id}")

        ok_proc = "[Environment]::SetEnvironmentVariable('TMP_FOO', \u201cv)1\u201d, 'Process')"
        lvl_ok, reason_ok, rule_ok = classify_command_ex(ok_proc, "", self.cfg)
        self.assertEqual(lvl_ok, "neutral", f"Expected neutral for Process scope with curly-quoted value, got ({lvl_ok}, {reason_ok}, {rule_ok})")


class TestP1B04InterpreterWrappedRegistryAndPersistence(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = _empty_high_cost_cfg()

    def test_direct_and_wrapped_reg_import_both_return_win_reg_import_deny(self) -> None:
        cases = (
            "reg import review.reg",
            'pwsh -NoProfile -Command "reg import review.reg"',
            'powershell -c "reg import review.reg"',
            "powershell -Command { reg import review.reg }",
            'cmd /c "reg import review.reg"',
            'cmd /c "echo ok & reg import review.reg"',
            'bash -c "reg import review.reg"',
            r'cmd /c "pwsh -Command \"reg import review.reg\""',
        )
        for cmd in cases:
            lvl, reason, rule_id = classify_command_ex(cmd, "", self.cfg)
            self.assertEqual(lvl, "deny", f"Expected deny for `{cmd}`, got ({lvl}, {reason})")
            self.assertEqual(rule_id, "WIN_REG_IMPORT_DENY", f"Expected WIN_REG_IMPORT_DENY for `{cmd}`, got {rule_id}")

    def test_wrapped_reg_mutate_setx_and_ps_remove_item_blocked_and_readonly_not_false_positive(self) -> None:
        deny_cases = (
            (r'pwsh -Command "reg delete HKCU\Environment /v FOO /f"', "WIN_REG_MUTATE_DENY"),
            (r'cmd /c "reg add HKLM\Software\Test /v X /d 1"', "WIN_REG_MUTATE_DENY"),
            (r'powershell -c "Remove-Item -Recurse -Path:HKLM:\Software\MyApp"', "WIN_REG_MUTATE_DENY"),
            ('bash -c "setx FOO bar"', "WIN_PERSIST_ENV_DENY"),
            ('pwsh -c "[Environment]::SetEnvironmentVariable(\'K\', \'v)1\', \'User\')"', "WIN_PERSIST_ENV_DENY"),
        )
        for cmd, expected_rule in deny_cases:
            lvl, reason, rule_id = classify_command_ex(cmd, "", self.cfg)
            self.assertEqual(lvl, "deny", f"Expected deny for `{cmd}`, got ({lvl}, {reason})")
            self.assertEqual(rule_id, expected_rule, f"Wrong rule_id for `{cmd}`: {rule_id}")

        # Pure readonly search inside wrapper must NOT false-positive
        lvl_ro, reason_ro, _ = classify_command_ex('pwsh -Command "rg \'reg import\' docs/"', "", self.cfg)
        self.assertEqual(lvl_ro, "neutral", f"Readonly rg inside pwsh must be neutral, got ({lvl_ro}, {reason_ro})")

    def test_bash_single_ampersand_splits_commands_without_breaking_redirections_or_quotes(self) -> None:
        for cmd in (
            'bash -c "echo ok & reg import x.reg"',
            'sh -c "echo ok & reg import x.reg"',
            'bash -c "echo ok 2>&1 & reg import x.reg"',
            'bash -c "cat <&3 & reg import x.reg"',
        ):
            lvl, reason, rule_id = classify_command_ex(cmd, "", self.cfg)
            self.assertEqual(lvl, "deny", f"Expected deny for `{cmd}`, got ({lvl}, {reason})")
            self.assertEqual(rule_id, "WIN_REG_IMPORT_DENY", f"Wrong rule_id for `{cmd}`: {rule_id}")

        self.assertEqual(cmd_classifier._split_segments("echo ok & reg import x.reg"), ["echo ok", "reg import x.reg"])
        self.assertEqual(cmd_classifier._split_segments("echo ok 2>&1"), ["echo ok 2>&1"])
        self.assertEqual(cmd_classifier._split_segments("echo ok &> /tmp/out.log"), ["echo ok &> /tmp/out.log"])
        self.assertEqual(cmd_classifier._split_segments("cat <&3"), ["cat <&3"])
        self.assertEqual(cmd_classifier._split_segments('echo "a&b"'), ['echo "a&b"'])
        self.assertEqual(cmd_classifier._split_segments("& cat a.txt"), ["& cat a.txt"])

        for safe_cmd in (
            'bash -c "echo ok 2>&1"',
            'bash -c \'echo "a&b"\'',
        ):
            lvl_s, reason_s, rule_s = classify_command_ex(safe_cmd, "", self.cfg)
            self.assertEqual(lvl_s, "neutral", f"Expected neutral for `{safe_cmd}`, got ({lvl_s}, {reason_s}, {rule_s})")


class TestP1B05ReverseContainmentDirectParentAndPermissionError(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory(prefix="batchb_p1b05_")
        self.ws = Path(self.td.name) / "workspace"
        self.ws.mkdir()
        self.cfg = _empty_high_cost_cfg()

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_direct_parent_git_and_agents_directories_denied_on_ancestor_check(self) -> None:
        git_dir = self.ws / ".git"
        git_dir.mkdir()
        (git_dir / "config").write_text("[core]\n", encoding="utf-8")

        lvl, hit = classify_path_operation(str(git_dir), str(self.ws), self.cfg, check_ancestors=True)
        self.assertEqual(lvl, "deny", f"Deleting `.git` directory must be denied, got ({lvl}, {hit})")
        self.assertIn(".git/config", hit)

        # Also test via shell command classifier
        clvl, _, _ = classify_command_ex(f"rm -rf {git_dir}", str(self.ws), self.cfg, (self.ws,))
        self.assertEqual(clvl, "deny", "Shell `rm -rf workspace/.git` must be denied")

        # `.git` with only HEAD (no config)
        ws2 = Path(self.td.name) / "ws2"
        (ws2 / ".git").mkdir(parents=True)
        (ws2 / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        lvl2, hit2 = classify_path_operation(str(ws2 / ".git"), str(ws2), self.cfg, check_ancestors=True)
        self.assertEqual(lvl2, "deny", f"Deleting `.git` with HEAD must be denied, got ({lvl2}, {hit2})")

        # `.agents` containing `hooks`
        agents_dir = self.ws / ".agents"
        (agents_dir / "hooks").mkdir(parents=True)
        lvl3, hit3 = classify_path_operation(str(agents_dir), str(self.ws), self.cfg, check_ancestors=True)
        self.assertEqual(lvl3, "deny", f"Deleting `.agents` containing hooks must be denied, got ({lvl3}, {hit3})")

    def test_permission_error_on_lstat_fails_closed(self) -> None:
        plain_dir = self.ws / "plain_dir"
        plain_dir.mkdir()
        # Sanity: normal empty dir has no trust marker
        self.assertEqual(_dir_contains_trust_marker(plain_dir), "")

        real_lstat = os.lstat

        def _deny_on_marker(path, *args, **kwargs):
            if str(path).replace("\\", "/").endswith("/.git/hooks"):
                raise PermissionError("Access is denied")
            return real_lstat(path, *args, **kwargs)

        with mock.patch("guardrails.path_guard.os.lstat", side_effect=_deny_on_marker):
            marker = _dir_contains_trust_marker(plain_dir)
            self.assertTrue(marker, "PermissionError on marker lstat MUST fail closed (truthy)")
            self.assertIn("PermissionError", marker)
            lvl, hit = classify_path_operation(str(plain_dir), str(self.ws), self.cfg, check_ancestors=True)
            self.assertEqual(lvl, "deny", f"PermissionError must yield deny, got ({lvl}, {hit})")

        def _deny_on_dir(path, *args, **kwargs):
            if Path(path) == plain_dir:
                raise PermissionError("Dir unreadable")
            return real_lstat(path, *args, **kwargs)

        with mock.patch("guardrails.path_guard.os.lstat", side_effect=_deny_on_dir):
            marker_dir = _dir_contains_trust_marker(plain_dir)
            self.assertTrue(marker_dir, "PermissionError on dir lstat MUST fail closed (truthy)")
            self.assertIn("PermissionError", marker_dir)


if __name__ == "__main__":
    unittest.main()
