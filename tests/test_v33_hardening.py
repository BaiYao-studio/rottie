#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Wave 1 v3.3 Hardening Behavioral Acceptance Suite (all 6 mandatory categories).

Covers:
  1. Path guard: full NEVER_UNLOCK trust entrypoints (AGY/Codex+$CODEX_HOME/Claude/PS profiles/
     workspace rules & MCP), lexical ADS/trailing-dot-space reject, top-down `os.lstat()` +
     8.3 short-name `resolve(strict=True)`, broken/cyclic symlink Fail-Closed, directory entry
     vs resolved target, and parent-dir move/delete containment.
  2. Command classifier: strict pause-mode builtin readonly set (excluding rg/git/python/mypy),
     normal-mode tightened readonly whitelist (`python -I -m json.tool` <=1 positional arg only),
     Per-CLI argument injection silent deny (git/rg/sort/sed/find/awk/uniq), quoted/wrapped/
     backtick/subexpr/`-enc*`/`--%`/`$OUT_*` bypasses, `effective_cwd` read/write decoupling,
     and `.py` AST+tokenize wrapper inspection (never exempting `tests/`).
  3. Main & subagent pause brake full coverage (writes, non-strict-readonly cmds, persistent
     sessions, PATH_WRITE & CMD_LAUNCH leases, Claude `agent_id` subagent, DB error Fail-Closed).
  4. Single-call batch merge (`DENY > ASK > ALLOW`), single-lease binding & cross-lease/mixed-ASK
     0-deduct deny, `fastsh/run_batch` (`cmds` + `jobs` DAG) lease exclusion, User Decision 1
     silent deny with grant command across all 3 hosts, and 3-host protocol mapping.
  5. Immutable derived-turn subagent rollup, cross-turn isolation, strict ban on writing back
     `last_verify_ok_ms`, subagent Stop never closing parent `turn_open`, unattributable subagent
     isolation, and Stop anti-loop flags (`stop_hook_active` / `continuationActive`) + audit.
  6. SQLite low-version `DELETE` strict verification + WAL-lock Fail-Closed DENY, zero-rebuild
     v4->v5 migration (with backup), non-blocking `busy_timeout=0` audit drops on lock, `neutral`
     0-write, `lease_cli` single-host default + `stats`/`prune`, and `doctor` SQLite check.
"""
from __future__ import annotations

import json
import os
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

from guardrails.cmd_classifier import (  # noqa: E402
    _is_pure_readonly_segment,
    classify_command_ex,
    is_strict_pause_readonly,
)
from guardrails.complexity_gate import is_subagent_call  # noqa: E402
from guardrails.db import (  # noqa: E402
    append_nonblocking_audit,
    connect,
    is_sqlite_wal_safe,
    migrate_v4_to_v5,
    now_ms,
    prune_history,
    query_audit_stats,
)
from guardrails.doctor import _check_v3_runtime_state  # noqa: E402
from guardrails.lease import grant_lease  # noqa: E402
from guardrails.lease_cli import main as lease_cli_main, resolve_grant_hosts  # noqa: E402
from guardrails.ledger import (  # noqa: E402
    bind_subagent_turn,
    mark_stop_gate_decision,
    record_post_tool,
    reset_turn,
    summarize_turn_v3,
)
from guardrails.path_guard import (  # noqa: E402
    GuardPolicyConfig,
    UntrustedPathError,
    classify_path_operation,
    classify_protected_path,
    has_unsafe_lexical_path,
    is_never_unlockable_path,
    load_policy_config,
    resolve_canonical_strict,
)
from guardrails.policy import evaluate_pre_tool  # noqa: E402
from guardrails.protocol import (  # noqa: E402
    extract_call_id,
    extract_command_entries,
    format_pre_tool,
    format_stop,
)


def _run_hook(
    script: Path,
    payload: dict,
    env: dict[str, str] | None = None,
    extra_args: list[str] | None = None,
) -> tuple[int, dict, str]:
    run_env = os.environ.copy()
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
    out_raw = proc.stdout.decode("utf-8", errors="replace").strip()
    out_obj = json.loads(out_raw) if out_raw else {}
    return proc.returncode, out_obj, proc.stderr.decode("utf-8", errors="replace")


class TestCat1PathGuardAndNeverUnlock(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory(prefix="v33_path_")
        self.tmp = Path(self.td.name)
        self.ws = self.tmp / "workspace"
        self.ws.mkdir()

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_complete_never_unlock_entrypoints_and_dynamic_codex_home(self) -> None:
        custom_codex = self.tmp / "custom_codex_home"
        custom_codex.mkdir()
        (custom_codex / "config.toml").write_text(
            'project_doc_fallback_filenames = ["TEAM_GUIDE.md"]\n',
            encoding="utf-8",
        )
        old_ch = os.environ.get("CODEX_HOME")
        os.environ["CODEX_HOME"] = str(custom_codex)
        try:
            cfg = load_policy_config()
            home = Path.home()
            must_never_unlock = [
                # Antigravity
                home / ".gemini" / "GEMINI.md",
                home / ".gemini" / "AGENTS.md",
                home / ".gemini" / "config" / "GEMINI.md",
                home / ".gemini" / "config" / "mcp_config.json",
                home / ".gemini" / "antigravity-cli" / "settings.json",
                # Dynamic $CODEX_HOME + fallback doc name
                custom_codex / "config.toml",
                custom_codex / "hooks.json",
                custom_codex / "rules" / "default.rules",
                custom_codex / "AGENTS.override.md",
                self.ws / "TEAM_GUIDE.md",
                # Claude Code
                home / ".claude.json",
                home / ".claude" / "rules" / "security.md",
                home / ".claude" / "settings.local.json",
                # PowerShell user profiles
                home / "Documents" / "WindowsPowerShell" / "Microsoft.PowerShell_profile.ps1",
                home / "Documents" / "WindowsPowerShell" / "profile.ps1",
                home / "Documents" / "PowerShell" / "Microsoft.PowerShell_profile.ps1",
                home / "Documents" / "PowerShell" / "profile.ps1",
                # Workspace & parent auto-loaded trust entries
                self.ws / ".agents" / "mcp_config.json",
                self.ws / ".agents" / "rules" / "r.md",
                self.ws / ".agents" / "AGENTS.md",
                self.ws / ".agents" / "GEMINI.md",
                self.ws / ".codex" / "config.toml",
                self.ws / ".claude" / "settings.json",
                self.ws / ".mcp.json",
                self.ws / "CLAUDE.md",
                self.ws / "CLAUDE.local.md",
                self.ws / "AGENTS.md",
                self.ws / "AGENTS.override.md",
                self.ws / "GEMINI.md",
                self.ws / ".git" / "hooks" / "pre-commit",
                self.ws / ".git" / "config",
            ]
            for p in must_never_unlock:
                lvl, hit = classify_protected_path(str(p), str(self.ws), cfg)
                self.assertEqual(lvl, "deny", f"Expected NEVER_UNLOCK deny for {p}, got ({lvl!r}, {hit!r})")
                self.assertTrue(is_never_unlockable_path(str(p), str(self.ws), cfg), f"Expected never-unlockable: {p}")
                # Symmetric Shell deny check
                clvl, _, _ = classify_command_ex(f'echo evil > "{p}"', str(self.ws), cfg, (self.ws,))
                self.assertEqual(clvl, "deny", f"Shell write to NEVER_UNLOCK {p} MUST be denied")
        finally:
            if old_ch is None:
                os.environ.pop("CODEX_HOME", None)
            else:
                os.environ["CODEX_HOME"] = old_ch

    def test_lexical_ads_trailing_dot_space_and_lstat_fail_closed(self) -> None:
        cfg = load_policy_config()
        for bad in (
            str(self.ws / "settings.json::$DATA"),
            str(self.ws / "file.txt:hiddenstream"),
            str(self.ws / "settings.json."),
            str(self.ws / "settings.json "),
            str(self.ws / "dir." / "file.txt"),
        ):
            self.assertTrue(has_unsafe_lexical_path(bad), f"Expected lexical rejection for {bad!r}")
            with self.assertRaises(UntrustedPathError):
                resolve_canonical_strict(bad, str(self.ws))
            lvl, _ = classify_protected_path(bad, str(self.ws), cfg)
            self.assertEqual(lvl, "deny", f"Expected Fail-Closed deny for {bad!r}")

        # Non-FileNotFoundError OSError during lstat -> Fail-Closed UntrustedPathError -> deny
        probe_p = self.ws / "locked_dir" / "a.txt"
        real_lstat = os.lstat

        def _deny_lstat(path_arg, *a, **kw):
            if "locked_dir" in str(path_arg):
                raise PermissionError("access denied")
            return real_lstat(path_arg, *a, **kw)

        with mock.patch("guardrails.path_guard.os.lstat", side_effect=_deny_lstat):
            with self.assertRaises(UntrustedPathError):
                resolve_canonical_strict(str(probe_p), str(self.ws))
            lvl, _ = classify_protected_path(str(probe_p), str(self.ws), cfg)
            self.assertEqual(lvl, "deny")

        # Broken/cyclic symlink during lstat walk -> Fail-Closed UntrustedPathError -> deny
        fake_st = mock.Mock()
        fake_st.st_mode = 0o120777  # S_IFLNK
        fake_st.st_file_attributes = 0x400

        def _link_lstat(path_arg, *a, **kw):
            if str(path_arg).endswith("dangling_link"):
                return fake_st
            return real_lstat(path_arg, *a, **kw)

        with mock.patch("guardrails.path_guard.os.lstat", side_effect=_link_lstat):
            lvl_broken, _ = classify_protected_path(str(self.ws / "dangling_link"), str(self.ws), cfg)
            self.assertEqual(lvl_broken, "deny")

    def test_windows_83_short_name_and_dir_entry_vs_target_and_parent_move(self) -> None:
        cfg = load_policy_config()
        # 1. Parent directory containing trust marker (AGENTS.md) -> move/delete denied!
        sub_dir = self.ws / "sub_project"
        sub_dir.mkdir()
        (sub_dir / "AGENTS.md").write_text("# rules\n", encoding="utf-8")
        lvl_mv, hit_mv = classify_path_operation(str(sub_dir), str(self.ws), cfg, check_ancestors=True)
        self.assertEqual(lvl_mv, "deny", f"Moving parent containing AGENTS.md must deny, got {lvl_mv} ({hit_mv})")

        # 2. Directory entry vs resolved target (R4 P1-2): symlink AT protected entry pointing to safe file -> DENY
        safe_f = self.ws / "safe.txt"
        safe_f.write_text("ok", encoding="utf-8")
        prot_entry = self.ws / "AGENTS.md"
        with mock.patch("guardrails.path_guard.resolve_canonical_strict", return_value=(prot_entry, safe_f)):
            lvl_e, _ = classify_path_operation(str(prot_entry), str(self.ws), cfg, check_ancestors=True)
            self.assertEqual(lvl_e, "deny", "Protected symlink entry pointing to safe file MUST deny")

        # 3. Windows 8.3 short filename expansion on longest existing prefix (real Win32 API when supported)
        if os.name == "nt":
            import ctypes

            long_dir = self.ws / "very_long_folder_name_v33"
            long_dir.mkdir()
            target_f = long_dir / "AGENTS.override.md"
            target_f.write_text("# override\n", encoding="utf-8")
            buf = ctypes.create_unicode_buffer(512)
            n = ctypes.windll.kernel32.GetShortPathNameW(str(target_f), buf, 512)
            short_path = buf.value if n > 0 else ""
            if short_path:
                _, resolved_t = resolve_canonical_strict(short_path, str(self.ws)) or (None, None)
                self.assertIsNotNone(resolved_t)
                self.assertEqual(resolved_t.name.lower(), "agents.override.md")
                lvl_83, _ = classify_protected_path(short_path, str(self.ws), cfg)
                self.assertEqual(lvl_83, "deny")


class TestCat2CmdClassifierAndPerCliInjection(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory(prefix="v33_cmd_")
        self.tmp = Path(self.td.name)
        self.ws = self.tmp / "ws"
        self.ws.mkdir()
        self.prot_repo = self.tmp / "prot_repo"
        self.prot_repo.mkdir()
        self.ov = self.tmp / "ov.json"
        self.ov.write_text(
            json.dumps({
                "extra_protected_roots": [str(self.prot_repo)],
                "high_cost_patterns": ["sample_batch_runner\\.py"],
                "high_cost_endpoints": ["127\\.0\\.0\\.1:8188/prompt\\b"],
            }),
            encoding="utf-8",
        )
        old_ov = os.environ.get("AI_GUARD_LOCAL_CONFIG")
        os.environ["AI_GUARD_LOCAL_CONFIG"] = str(self.ov)
        try:
            self.cfg = load_policy_config()
        finally:
            if old_ov is None:
                os.environ.pop("AI_GUARD_LOCAL_CONFIG", None)
            else:
                os.environ["AI_GUARD_LOCAL_CONFIG"] = old_ov

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_pause_strict_readonly_set_and_normal_readonly_tightening(self) -> None:
        for ok_pause in (
            "cat README.md",
            "head -n 20 app.py",
            "tail -n 10 app.py",
            "wc -l app.py",
            "ls -la",
            "dir",
            "pwd",
            "Get-Content app.py",
            "Get-ChildItem .",
            'Select-String -Pattern "foo" app.py',
            "cat app.py | wc -l",
        ):
            self.assertTrue(is_strict_pause_readonly(ok_pause), f"Expected pause readonly allow: {ok_pause!r}")

        for bad_pause in (
            "rg foo .",
            "git status",
            "python -I -m json.tool a.json",
            "mypy .",
            "pytest -q",
            "cat a.txt > out.txt",
            "cat a.txt | tee out.txt",
            "echo $(whoami)",
            "& cat a.txt",
            "C:\\bin\\cat.exe a.txt",
            "cat a.txt; ls",
        ):
            self.assertFalse(is_strict_pause_readonly(bad_pause), f"Expected pause readonly REJECT: {bad_pause!r}")

        # Normal-mode zero-side-effect readonly whitelist tightening
        self.assertTrue(_is_pure_readonly_segment("python -I -m json.tool data.json"))
        self.assertTrue(_is_pure_readonly_segment("python -I -m json.tool"))
        self.assertFalse(_is_pure_readonly_segment("python -m json.tool data.json"))  # missing -I
        self.assertFalse(_is_pure_readonly_segment("python -I -m json.tool in.json out.json"))  # >1 pos arg writes!
        for not_ro in (
            "python -B -m py_compile app.py",
            "mypy src/",
            "pytest tests/",
            "ruff check .",
            "node --check app.js",
            "echo $(id)",
        ):
            self.assertFalse(_is_pure_readonly_segment(not_ro), f"Must NOT be in readonly whitelist: {not_ro!r}")

    def test_per_cli_injection_and_obfuscated_bypass_matrix(self) -> None:
        must_deny = [
            'git "-c" core.hooksPath=/tmp commit -m x',
            'git commit "--no-verify" -m x',
            "& git commit --no-verify -m x",
            "env FOO=1 git commit --no-verify -m x",
            "command rm -rf /",
            "echo $(rm -rf ~/.gemini/config/hooks.json)",
            "echo $(git commit --no-verify -m x)",
            "g`it commit --no`-verify -m x",
            "powershell -e SQBFAFgA",
            "powershell -ec SQBFAFgA",
            "powershell -enc SQBFAFgA",
            "powershell -enco SQBFAFgA",
            "powershell -encod SQBFAFgA",
            "powershell -encoded SQBFAFgA",
            "powershell -encodedcommand SQBFAFgA",
            "powershell --% -Command id",
            "git -c alias.pwn=!id pwn",
            "git --config-env=core.sshCommand=EVIL status",
            "git ls-remote --upload-pack=evil https://example.com/a.git",
            "git diff --output=evil.patch",
            "rg --pre=evil foo .",
            "rg -z foo .",
            "rg --search-zip foo .",
            "sort --compress-program=evil data.txt",
            "sed -i 's/a/b/' app.py",
            "sed 's/a/b/e' app.py",
            "sed '1w stolen.txt' app.py",
            "find . -exec rm {} ;",
            "find . -execdir id ;",
            "find . -ok id ;",
            "find . -delete",
            'awk \'BEGIN { system("id") }\'',
            'awk \'{ print | "sh" }\'',
            'awk \'{ print > "out.txt" }\'',
            "uniq in.txt out.txt",
            "& ri ~/.gemini/config/hooks.json",
        ]
        for cmd in must_deny:
            lvl, rsn, _ = classify_command_ex(cmd, str(self.ws), self.cfg, (self.ws,))
            self.assertEqual(lvl, "deny", f"Expected hard deny for {cmd!r}, got ({lvl!r}, {rsn!r})")

        # Quoted `--force` on git push -> ask (not silently bypassed!)
        lvl_pf, _, _ = classify_command_ex('git push "--force" origin main', str(self.ws), self.cfg, (self.ws,))
        self.assertEqual(lvl_pf, "ask")

        # 2-letter PS alias `ri` in non-head argument MUST NOT false-positive
        lvl_ri_arg, _, _ = classify_command_ex('rg -n "ri" docs/', str(self.ws), self.cfg, (self.ws,))
        self.assertEqual(lvl_ri_arg, "neutral")

        # `uniq` with <=1 positional arg is safe
        lvl_u1, _, _ = classify_command_ex("uniq in.txt", str(self.ws), self.cfg, (self.ws,))
        self.assertEqual(lvl_u1, "neutral")

    def test_cwd_read_write_direction_decoupling_and_py_ast_wrapper(self) -> None:
        # 1. Reading protected file and redirecting to workspace file -> ALLOWED!
        lvl_ro_out, _, _ = classify_command_ex(
            f'cat "{Path.home() / ".gemini" / "config" / "hooks.json"}" > "{self.ws / "tmp.txt"}"',
            str(self.ws),
            self.cfg,
            (self.ws,),
        )
        self.assertEqual(lvl_ro_out, "neutral")

        # 2. Redirecting workspace file INTO protected file -> DENIED!
        lvl_w_prot, _, _ = classify_command_ex(
            f'cat "{self.ws / "tmp.txt"}" > "{Path.home() / ".gemini" / "config" / "hooks.json"}"',
            str(self.ws),
            self.cfg,
            (self.ws,),
        )
        self.assertEqual(lvl_w_prot, "deny")

        # 3. `cwd` inside `extra_protected_roots`, writing OUTSIDE into `self.ws` -> NOT falsely hard-denied!
        lvl_cwd_out, _, _ = classify_command_ex(
            f'echo hi > "{self.ws / "out.txt"}"',
            str(self.prot_repo),
            self.cfg,
            (self.prot_repo, self.ws),
        )
        self.assertEqual(lvl_cwd_out, "neutral")

        # 4. `cwd` inside `extra_protected_roots`, writing relative file INSIDE it -> DENIED!
        lvl_cwd_in, _, _ = classify_command_ex(
            "echo hi > ./evil.py",
            str(self.prot_repo),
            self.cfg,
            (self.prot_repo,),
        )
        self.assertEqual(lvl_cwd_in, "deny")

        # 5. `.py` AST+tokenize wrapper: comments & docstrings do NOT false-positive
        comment_only = self.ws / "doc_only.py"
        comment_only.write_text(
            '"""Documentation referencing sample_batch_runner.py and 127.0.0.1:8188/prompt"""\n'
            "# Also mentions sample_batch_runner.py in a comment\n"
            "print('safe')\n",
            encoding="utf-8",
        )
        lvl_doc, _, _ = classify_command_ex(f'python "{comment_only}"', str(self.ws), self.cfg, (self.ws,))
        self.assertEqual(lvl_doc, "neutral")

        # 6. `tests/` filename is NEVER exempted from wrapper inspection!
        tests_dir = self.ws / "tests"
        tests_dir.mkdir()
        test_wrap = tests_dir / "test_sneaky.py"
        test_wrap.write_text(
            "import subprocess\nsubprocess.run(['python', 'sample_' + 'batch_runner.py'])\n",
            encoding="utf-8",
        )
        lvl_tw, _, _ = classify_command_ex(f'python "{test_wrap}"', str(self.ws), self.cfg, (self.ws,))
        self.assertEqual(lvl_tw, "ask")


class TestCat3And4PauseBrakeAndAtomicBatchLease(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory(prefix="v33_pol_")
        self.tmp = Path(self.td.name)
        self.state = self.tmp / "state"
        self.state.mkdir()
        self.repo_a = self.tmp / "repo_a"
        self.repo_b = self.tmp / "repo_b"
        self.tools = self.tmp / "tools"
        for d in (self.repo_a, self.repo_b, self.tools):
            d.mkdir()
        self.hc_script = self.tools / "train_job.py"
        self.hc_script.write_text("print('train')\n", encoding="utf-8")
        self.ov = self.tmp / "ov.json"
        self.ov.write_text(
            json.dumps({
                "extra_protected_roots": [str(self.repo_a), str(self.repo_b)],
                "high_cost_patterns": ["train_job\\.py"],
            }),
            encoding="utf-8",
        )
        self.old_state = os.environ.get("AI_HOOK_STATE_DIR")
        self.old_ov = os.environ.get("AI_GUARD_LOCAL_CONFIG")
        os.environ["AI_HOOK_STATE_DIR"] = str(self.state)
        os.environ["AI_GUARD_LOCAL_CONFIG"] = str(self.ov)
        self.cfg = load_policy_config()

    def tearDown(self) -> None:
        if self.old_state is None:
            os.environ.pop("AI_HOOK_STATE_DIR", None)
        else:
            os.environ["AI_HOOK_STATE_DIR"] = self.old_state
        if self.old_ov is None:
            os.environ.pop("AI_GUARD_LOCAL_CONFIG", None)
        else:
            os.environ["AI_GUARD_LOCAL_CONFIG"] = self.old_ov
        self.td.cleanup()

    def test_cat3_pause_brake_blocks_main_and_subagent_writes_cmds_and_both_leases(self) -> None:
        grant_lease(
            write_prefixes=[str(self.repo_a)],
            allowed_cmds=[{"script_path": str(self.hc_script), "args_regex": "^$", "require_dry_run": False}],
            allowed_hosts=["antigravity", "claude_code"],
            ttl_seconds=3600,
            max_uses=10,
            max_cmd_runs=5,
            cfg=self.cfg,
            root=self.state,
        )
        reset_turn(
            {"conversationId": "main-s", "cwd": str(self.repo_a)},
            explicit_host="antigravity",
            session_paused=True,
            root=self.state,
        )
        # Main agent: PATH_WRITE lease blocked, CMD_LAUNCH lease blocked, rg blocked, persistent session blocked
        for tool, args in (
            ("write_file", {"Path": str(self.repo_a / "x.py"), "Content": "1"}),
            ("run_command", {"CommandLine": f'python "{self.hc_script}"'}),
            ("run_command", {"CommandLine": "rg foo ."}),
            ("run_command", {"CommandLine": "git status"}),
            ("mcp_fastsh_session", {"action": "start", "cmd": "bash"}),
        ):
            dec, rsn, _ = evaluate_pre_tool(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "main-s",
                    "cwd": str(self.repo_a),
                    "toolCall": {"id": f"cid-{tool}-{len(str(args))}", "name": tool, "args": args},
                },
                cfg=self.cfg,
                explicit_host="antigravity",
            )
            self.assertEqual(dec, "deny", f"Paused main agent MUST deny {tool} {args}: {rsn}")
            self.assertIn("USER_PAUSE_BRAKE", rsn)

        # Strict pause readonly (`cat` / `ls`) IS allowed during pause!
        dec_ro, _, _ = evaluate_pre_tool(
            {
                "hookEventName": "PreToolUse",
                "conversationId": "main-s",
                "cwd": str(self.repo_a),
                "toolCall": {"id": "cid-ro", "name": "run_command", "args": {"CommandLine": "cat app.py"}},
            },
            cfg=self.cfg,
            explicit_host="antigravity",
        )
        self.assertEqual(dec_ro, "neutral")

        # Claude Code subagent (`agent_id` set) inherits pause lock!
        reset_turn(
            {"session_id": "cl-main", "cwd": str(self.repo_a)},
            explicit_host="claude_code",
            session_paused=True,
            root=self.state,
        )
        self.assertTrue(is_subagent_call({"session_id": "cl-main", "agent_id": "sub-agent-42"}))
        dec_cl_sub, rsn_cl_sub, _ = evaluate_pre_tool(
            {
                "hook_event_name": "PreToolUse",
                "session_id": "cl-main",
                "agent_id": "sub-agent-42",
                "tool_use_id": "tu-1",
                "tool_name": "Bash",
                "tool_input": {"command": "rg secret ."},
                "cwd": str(self.repo_a),
            },
            cfg=self.cfg,
            explicit_host="claude_code",
        )
        self.assertEqual(dec_cl_sub, "deny")
        self.assertIn("USER_PAUSE_BRAKE", rsn_cl_sub)

    def test_cat4_batch_merge_cross_lease_deny_zero_deduct_and_fastsh_dag_exclusion(self) -> None:
        l1 = grant_lease(
            write_prefixes=[str(self.repo_a)],
            allowed_cmds=[],
            allowed_hosts=["antigravity"],
            ttl_seconds=3600,
            max_uses=5,
            max_cmd_runs=0,
            cfg=self.cfg,
            root=self.state,
        )
        l2 = grant_lease(
            write_prefixes=[str(self.repo_b)],
            allowed_cmds=[{"script_path": str(self.hc_script), "args_regex": "^$", "require_dry_run": False}],
            allowed_hosts=["antigravity"],
            ttl_seconds=3600,
            max_uses=5,
            max_cmd_runs=3,
            cfg=self.cfg,
            root=self.state,
        )

        # 1. Cross-lease batch (`repo_a` covered by l1, `repo_b` covered by l2) -> DENY & 0 deduction!
        dec_cross, rsn_cross, _ = evaluate_pre_tool(
            {
                "hookEventName": "PreToolUse",
                "conversationId": "s-batch",
                "cwd": str(self.tmp),
                "toolCall": {
                    "id": "batch-cross-1",
                    "name": "mcp_agy-fast_fast_apply_edits",
                    "args": {
                        "edits": [
                            {"path": str(self.repo_a / "a.py")},
                            {"path": str(self.repo_b / "b.py")},
                        ]
                    },
                },
            },
            cfg=self.cfg,
            explicit_host="antigravity",
        )
        self.assertEqual(dec_cross, "deny")
        self.assertIn("guardrails-lease grant", rsn_cross)

        # Verify 0 deduction on BOTH leases!
        conn = connect(self.state)
        try:
            u1 = conn.execute("SELECT used_count FROM leases WHERE lease_id = ?", (l1["lease_id"],)).fetchone()[0]
            u2 = conn.execute("SELECT used_count FROM leases WHERE lease_id = ?", (l2["lease_id"],)).fetchone()[0]
            self.assertEqual((u1, u2), (0, 0))
        finally:
            conn.close()

        # 2. `fastsh/run_batch` (cmds & jobs DAG) excluded from CMD_LAUNCH lease (never auto-allowed!)
        entries_dag = extract_command_entries(
            "call_mcp_tool",
            {
                "ServerName": "fastsh",
                "ToolName": "run_batch",
                "Arguments": {
                    "jobs": [
                        {"id": "j1", "cmd": "echo hi"},
                        {"id": "j2", "after": ["j1"], "cmd": f'python "{self.hc_script}" $OUT_j1'},
                    ]
                },
            },
            str(self.tmp),
        )
        self.assertTrue(all(e["is_fastsh_batch"] and e["is_batch_or_dag"] for e in entries_dag))
        dec_fb, _, _ = evaluate_pre_tool(
            {
                "hookEventName": "PreToolUse",
                "conversationId": "s-batch",
                "cwd": str(self.tmp),
                "toolCall": {
                    "id": "fb-1",
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "fastsh",
                        "ToolName": "run_batch",
                        "Arguments": {"cmds": [f'python "{self.hc_script}"']},
                    },
                },
            },
            cfg=self.cfg,
            explicit_host="antigravity",
        )
        self.assertEqual(dec_fb, "ask", "fastsh/run_batch MUST be excluded from CMD_LAUNCH lease")

        # 3. Protocol checks: call_id priority, 3-host format_pre_tool, non-empty Stop reason
        self.assertEqual(extract_call_id({"tool_use_id": "tu-1", "call_id": "c-2"}), "tu-1")
        self.assertEqual(extract_call_id({"call_id": "c-2"}), "c-2")
        self.assertEqual(format_pre_tool("antigravity", "ask", "r")["decision"], "force_ask")
        cx_ask = format_pre_tool("codex", "ask", "r")["hookSpecificOutput"]
        self.assertEqual(cx_ask["permissionDecision"], "deny")
        self.assertEqual(format_pre_tool("claude_code", "ask", "r")["hookSpecificOutput"]["permissionDecision"], "ask")
        st_cl = format_stop("claude_code", True, "")
        self.assertEqual(st_cl["decision"], "block")
        self.assertTrue(bool(st_cl["reason"].strip()))
        self.assertEqual(format_stop("antigravity", True, "")["decision"], "continue")


class TestCat5SubagentRollupAndStopAntiLoop(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory(prefix="v33_sub_")
        self.tmp = Path(self.td.name)
        self.state = self.tmp / "state"
        self.state.mkdir()
        self.env = {"AI_HOOK_STATE_DIR": str(self.state)}

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_immutable_turn_binding_cross_turn_isolation_and_no_verify_writeback(self) -> None:
        parent_sid = "parent-conv-1"
        sub_sid = "sub-conv-1"
        code_f = self.tmp / "core.py"
        code_f.write_text("x = 1\n", encoding="utf-8")
        scratch_dir = self.tmp / "scratch"
        scratch_dir.mkdir()
        scratch_f = scratch_dir / "note.py"
        scratch_f.write_text("y = 2\n", encoding="utf-8")

        # 1. Parent starts Turn 1 (research_level=1) & edits + verifies core.py
        reset_turn(
            {"conversationId": parent_sid, "cwd": str(self.tmp)},
            explicit_host="antigravity",
            research_level=1,
            delegate_mode=True,
            root=self.state,
        )
        summ0 = summarize_turn_v3({"conversationId": parent_sid}, explicit_host="antigravity", root=self.state)
        self.assertTrue(summ0["delegate_mode"])

        # Bind subagent immutably to Turn 1
        bound = bind_subagent_turn(
            {"conversationId": sub_sid, "rootConversationId": parent_sid},
            explicit_host="antigravity",
            root=self.state,
        )
        self.assertEqual(bound, (parent_sid, 1))

        # 2. Subagent search_web in Turn 1 rolls up (deduped by (host, parent_sid, parent_turn_seq, actor_id, call_id))
        sub_search = {
            "conversationId": sub_sid,
            "rootConversationId": parent_sid,
            "toolCall": {"id": "sc-1", "name": "search_web", "args": {"query": "SQLite WAL reset bug"}},
        }
        record_post_tool(sub_search, explicit_host="antigravity", root=self.state)
        record_post_tool(sub_search, explicit_host="antigravity", root=self.state)  # duplicate call_id -> deduped!
        s1 = summarize_turn_v3({"conversationId": parent_sid}, explicit_host="antigravity", root=self.state)
        self.assertEqual(s1["distinct_search_count"], 1)

        # 3. Subagent `scratch/` write does NOT dirty parent; non-scratch `core.py` write DOES dirty parent!
        record_post_tool(
            {
                "conversationId": sub_sid,
                "rootConversationId": parent_sid,
                "toolCall": {"id": "sw-scratch", "name": "write_file", "args": {"Path": str(scratch_f)}},
            },
            explicit_host="antigravity",
            root=self.state,
        )
        s2 = summarize_turn_v3({"conversationId": parent_sid}, explicit_host="antigravity", root=self.state)
        self.assertFalse(s2["had_code_edits"])

        record_post_tool(
            {
                "conversationId": sub_sid,
                "rootConversationId": parent_sid,
                "toolCall": {"id": "sw-real", "name": "write_file", "args": {"Path": str(code_f)}},
            },
            explicit_host="antigravity",
            root=self.state,
        )
        s3 = summarize_turn_v3({"conversationId": parent_sid}, explicit_host="antigravity", root=self.state)
        self.assertTrue(s3["had_code_edits"])
        self.assertFalse(s3["verified_after_code_edit"])

        # 4. Subagent `pytest` passing MUST NEVER write back parent's `last_verify_ok_ms`!
        record_post_tool(
            {
                "conversationId": sub_sid,
                "rootConversationId": parent_sid,
                "exitCode": 0,
                "result": {"stdout": "5 passed in 0.1s"},
                "toolCall": {"id": "sv-1", "name": "run_command", "args": {"CommandLine": "pytest -q"}},
            },
            explicit_host="antigravity",
            root=self.state,
        )
        s4 = summarize_turn_v3({"conversationId": parent_sid}, explicit_host="antigravity", root=self.state)
        self.assertFalse(s4["verified_after_code_edit"], "Subagent verify MUST NEVER mark parent verified!")

        # 5. Subagent Stop MUST NEVER close parent's `turn_open`!
        mark_stop_gate_decision(
            {"conversationId": sub_sid, "rootConversationId": parent_sid},
            explicit_host="antigravity",
            close_turn=True,
            root=self.state,
        )
        conn = connect(self.state)
        try:
            open_flag = conn.execute(
                "SELECT turn_open FROM turn_ledgers WHERE host='antigravity' AND session_id=?",
                (parent_sid,),
            ).fetchone()[0]
            self.assertEqual(int(open_flag), 1)
        finally:
            conn.close()

        # 6. Parent moves to Turn 2 -> late Turn-1 subagent search_web MUST NOT pollute Turn 2!
        reset_turn(
            {"conversationId": parent_sid, "cwd": str(self.tmp)},
            explicit_host="antigravity",
            research_level=1,
            root=self.state,
        )
        record_post_tool(
            {
                "conversationId": sub_sid,
                "rootConversationId": parent_sid,
                "toolCall": {"id": "sc-late", "name": "search_web", "args": {"query": "Rust async runtime"}},
            },
            explicit_host="antigravity",
            root=self.state,
        )
        s5 = summarize_turn_v3({"conversationId": parent_sid}, explicit_host="antigravity", root=self.state)
        self.assertEqual(s5["turn_seq"], 2)
        self.assertEqual(s5["distinct_search_count"], 0, "Stale Turn-1 subagent MUST NOT pollute Turn 2 research!")

        # 7. Stop anti-loop flags (`continuationActive` on AGY, `stop_hook_active` on Claude/Codex) + audit logging
        self.env["AI_GUARDRAILS_SYCOPHANCY"] = "strict"
        rc1, out_blk, _ = _run_hook(
            HOOKS_DIR / "stop_verify_gate.py",
            {
                "hookEventName": "Stop",
                "conversationId": parent_sid,
                "executionNum": 0,
                "terminationReason": "NO_TOOL_CALL",
                "lastAssistantMessage": "你说得对，已完成。",
            },
            self.env,
            ["--host", "antigravity"],
        )
        self.assertEqual(rc1, 0)
        self.assertEqual(out_blk.get("decision"), "continue")
        # Non-empty Stop block was audited!
        st = query_audit_stats(since_ms=0, root=self.state)
        self.assertGreaterEqual(st["by_decision"].get("BLOCK", 0), 1)

        rc2, out_cont, _ = _run_hook(
            HOOKS_DIR / "stop_verify_gate.py",
            {
                "hookEventName": "Stop",
                "conversationId": parent_sid,
                "continuationActive": True,
                "lastAssistantMessage": "你说得对，已完成。",
            },
            self.env,
            ["--host", "antigravity"],
        )
        self.assertEqual(rc2, 0)
        self.assertEqual(out_cont, {})

        rc3, out_cx_active, _ = _run_hook(
            HOOKS_DIR / "stop_verify_gate.py",
            {
                "hook_event_name": "Stop",
                "session_id": "cx-s1",
                "stop_hook_active": True,
                "last_assistant_message": "You're absolutely right!",
            },
            self.env,
            ["--host", "codex"],
        )
        self.assertEqual(rc3, 0)
        self.assertEqual(out_cx_active, {})


class TestCat6SqliteDeleteGateMigrationAuditAndCli(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory(prefix="v33_db_")
        self.tmp = Path(self.td.name)
        self.state = self.tmp / "state"
        self.state.mkdir()

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_sqlite_version_gate_delete_enforcement_and_wal_lock_fail_closed(self) -> None:
        self.assertFalse(is_sqlite_wal_safe((3, 49, 1)))
        self.assertFalse(is_sqlite_wal_safe((3, 50, 6)))
        self.assertFalse(is_sqlite_wal_safe((3, 44, 5)))
        self.assertTrue(is_sqlite_wal_safe((3, 51, 3)))
        self.assertTrue(is_sqlite_wal_safe((3, 50, 7)))
        self.assertTrue(is_sqlite_wal_safe((3, 44, 6)))

        # Verify actual journal_mode matches version gate
        conn = connect(self.state)
        try:
            mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
            expected_mode = "wal" if is_sqlite_wal_safe() else "delete"
            self.assertEqual(mode, expected_mode)
        finally:
            conn.close()

        # Simulate low SQLite version failing to leave WAL because another connection holds WAL active!
        wal_dir = self.tmp / "wal_locked"
        wal_dir.mkdir()
        db_f = wal_dir / "guardrails.db"
        holder = sqlite3.connect(str(db_f), isolation_level=None)
        try:
            holder.execute("PRAGMA journal_mode=WAL;")
            holder.execute("CREATE TABLE t (id INTEGER PRIMARY KEY);")
            holder.execute("BEGIN IMMEDIATE;")
            holder.execute("INSERT INTO t VALUES (1);")
            with mock.patch("guardrails.db.is_sqlite_wal_safe", return_value=False):
                with self.assertRaises(sqlite3.OperationalError):
                    connect(wal_dir, timeout_sec=0.05, busy_timeout_ms=50)
                # Policy MUST Fail-Closed to DENY (never degrade to ASK!)
                old_s = os.environ.get("AI_HOOK_STATE_DIR")
                os.environ["AI_HOOK_STATE_DIR"] = str(wal_dir)
                try:
                    dec, _, _ = evaluate_pre_tool(
                        {
                            "hookEventName": "PreToolUse",
                            "conversationId": "s-wal",
                            "toolCall": {"id": "c1", "name": "write_file", "args": {"Path": str(self.tmp / "a.py"), "Content": "1"}},
                        },
                        explicit_host="antigravity",
                    )
                    self.assertEqual(dec, "deny")
                finally:
                    if old_s is None:
                        os.environ.pop("AI_HOOK_STATE_DIR", None)
                    else:
                        os.environ["AI_HOOK_STATE_DIR"] = old_s
        finally:
            holder.execute("ROLLBACK;")
            holder.close()

    def test_zero_rebuild_v4_to_v5_migration_nonblocking_audit_and_cli_stats_prune(self) -> None:
        # 1. Build a legacy v4 DB (NO rule_id on audit_events, NO delegate_mode on turn_ledgers)
        db_f = self.state / "guardrails.db"
        c4 = sqlite3.connect(str(db_f))
        try:
            c4.executescript(
                """
                CREATE TABLE leases (lease_id TEXT PRIMARY KEY, status TEXT NOT NULL, issued_at_ms INT NOT NULL, expires_at_ms INT NOT NULL, revoked_at_ms INT, allowed_hosts_json TEXT NOT NULL, write_prefixes_json TEXT NOT NULL, allowed_cmds_json TEXT NOT NULL, claude_auto_allow INT NOT NULL DEFAULT 0, max_uses INT NOT NULL, used_count INT NOT NULL DEFAULT 0, max_cmd_runs INT NOT NULL DEFAULT 0, cmd_runs_count INT NOT NULL DEFAULT 0, max_calls_per_min INT NOT NULL DEFAULT 6, max_consecutive_cmd_fails INT NOT NULL DEFAULT 3, consecutive_cmd_fail_count INT NOT NULL DEFAULT 0, max_stale_unconfirmed INT NOT NULL DEFAULT 5, consecutive_stale_unconfirmed_count INT NOT NULL DEFAULT 0, dry_run_passed_json TEXT NOT NULL DEFAULT '[]', reason TEXT NOT NULL);
                CREATE TABLE lease_ops (op_id TEXT PRIMARY KEY, lease_id TEXT NOT NULL, host TEXT NOT NULL, session_id TEXT NOT NULL, raw_call_id TEXT NOT NULL, kind TEXT NOT NULL, target_summary TEXT NOT NULL, is_dry_run INT NOT NULL DEFAULT 0, cmd_key TEXT, auto_exec_context INT NOT NULL DEFAULT 0, state TEXT NOT NULL, created_at_ms INT NOT NULL, stale_after_ms INT NOT NULL, settled_at_ms INT);
                CREATE TABLE audit_events (event_id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL, event_type TEXT NOT NULL, lease_id TEXT, op_id TEXT, host TEXT, session_id TEXT, decision TEXT NOT NULL, detail_json TEXT NOT NULL);
                CREATE TABLE turn_ledgers (host TEXT NOT NULL, session_id TEXT NOT NULL, turn_seq INTEGER NOT NULL DEFAULT 0, active_prompt_sha256 TEXT, turn_open INTEGER NOT NULL DEFAULT 0, session_paused INTEGER NOT NULL DEFAULT 0, last_code_edit_ms INTEGER NOT NULL DEFAULT 0, last_verify_ok_ms INTEGER NOT NULL DEFAULT 0, edited_files_json TEXT NOT NULL DEFAULT '[]', seen_call_ids_json TEXT NOT NULL DEFAULT '[]', code_gate_retries INTEGER NOT NULL DEFAULT 0, research_required INTEGER NOT NULL DEFAULT 0, research_level INTEGER NOT NULL DEFAULT 0, dup_search_count INTEGER NOT NULL DEFAULT 0, search_hashes_json TEXT NOT NULL DEFAULT '[]', search_offline_error INTEGER NOT NULL DEFAULT 0, research_gate_retried INTEGER NOT NULL DEFAULT 0, updated_at_ms INTEGER NOT NULL, PRIMARY KEY (host, session_id));
                CREATE TABLE complexity_blocks (block_id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, session_id TEXT NOT NULL, prompt_sha256 TEXT NOT NULL, model_seen TEXT NOT NULL, score INTEGER NOT NULL, blocked_at_ms INTEGER NOT NULL, consumed_at_ms INTEGER);
                CREATE TABLE workspace_pauses (cwd_key TEXT NOT NULL, source_host TEXT NOT NULL, source_session TEXT NOT NULL, paused_until_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL, PRIMARY KEY (cwd_key, source_host, source_session));
                INSERT INTO audit_events (ts_ms, event_type, host, decision, detail_json) VALUES (1000, 'LEGACY_EVT', 'antigravity', 'DENY', '{}');
                PRAGMA user_version = 4;
                """
            )
            c4.commit()
        finally:
            c4.close()

        mig = migrate_v4_to_v5(self.state, backup=True)
        self.assertTrue(mig["migrated"])
        self.assertEqual(mig["user_version"], 5)
        self.assertTrue(Path(mig["backup_path"]).is_file())

        conn = connect(self.state)
        try:
            a_cols = {r[1] for r in conn.execute("PRAGMA table_info(audit_events)")}
            t_cols = {r[1] for r in conn.execute("PRAGMA table_info(turn_ledgers)")}
            idxs = {r[1] for r in conn.execute("PRAGMA index_list(audit_events)")}
            self.assertIn("rule_id", a_cols)
            self.assertIn("delegate_mode", t_cols)
            self.assertIn("idx_audit_stat", idxs)
            legacy = conn.execute("SELECT event_type, rule_id FROM audit_events WHERE ts_ms = 1000").fetchone()
            self.assertIsNotNone(legacy)
            self.assertEqual(legacy["event_type"], "LEGACY_EVT")
            self.assertEqual(legacy["rule_id"], "")
        finally:
            conn.close()

        # 2. Non-blocking audit (`busy_timeout=0`): drops cleanly to stderr when DB is write-locked!
        locker = sqlite3.connect(str(db_f), isolation_level=None)
        try:
            locker.execute("BEGIN IMMEDIATE;")
            ok_locked = append_nonblocking_audit(
                "PRE_TOOL_DECISION",
                "DENY",
                {"x": 1},
                rule_id="TEST_LOCKED",
                host="antigravity",
                root=self.state,
            )
            self.assertFalse(ok_locked)
        finally:
            locker.execute("ROLLBACK;")
            locker.close()

        # Unlocked write succeeds & shows up in stats; prune deletes old ts_ms=1000 row!
        ok_free = append_nonblocking_audit(
            "PRE_TOOL_DECISION",
            "DENY",
            {"x": 2},
            rule_id="TEST_FREE",
            host="antigravity",
            root=self.state,
        )
        self.assertTrue(ok_free)

        st_all = query_audit_stats(since_ms=0, root=self.state)
        self.assertEqual(st_all["total"], 2)
        pruned = prune_history(days=30, root=self.state)
        self.assertEqual(pruned["audit_events"], 1)  # old ts_ms=1000 pruned, fresh row kept!

        # 3. `lease_cli` single-host default, `--all-hosts`, `stats`, and `prune`
        self.assertEqual(resolve_grant_hosts("", False), ["antigravity"])
        self.assertEqual(resolve_grant_hosts("codex,claude_code", False), ["codex", "claude_code"])
        self.assertEqual(resolve_grant_hosts("", True), ["antigravity", "claude_code", "codex", "cursor"])

        old_s = os.environ.get("AI_HOOK_STATE_DIR")
        os.environ["AI_HOOK_STATE_DIR"] = str(self.state)
        try:
            self.assertEqual(lease_cli_main(["stats", "--since", "7d", "--json"]), 0)
            self.assertEqual(lease_cli_main(["prune", "--days", "30", "--json"]), 0)

            # 4. Antigravity top-level hook exception -> exit 0 + valid JSON `{"decision":"deny",...}`
            rc_err, out_err, _ = _run_hook(
                HOOKS_DIR / "self_protect_hook.py",
                {},
                {"AI_HOOK_STATE_DIR": str(self.state)},
                ["--host", "antigravity"],
            )
            self.assertEqual(rc_err, 0)
            self.assertEqual(out_err, {"decision": "allow"})  # empty benign payload -> neutral allow, 0 audit write!
            st_after_neutral = query_audit_stats(since_ms=0, root=self.state)
            self.assertEqual(st_after_neutral["total"], 1)  # still 1 (neutral wrote 0 audit rows!)

            # Malformed stdin JSON -> exit 0 + valid JSON deny on Antigravity!
            proc_bad = subprocess.run(
                [sys.executable, "-I", "-X", "utf8", str(HOOKS_DIR / "self_protect_hook.py"), "--host", "antigravity"],
                input=b"{corrupt json",
                capture_output=True,
                timeout=10,
                env={**os.environ, "AI_HOOK_STATE_DIR": str(self.state), "AI_GUARDRAILS_ALLOW_DEV_ROOT": "1"},
            )
            self.assertEqual(proc_bad.returncode, 0)
            bad_obj = json.loads(proc_bad.stdout.decode("utf-8").strip())
            self.assertEqual(bad_obj.get("decision"), "deny")

            # 5. `doctor` reports SQLite version & active DELETE mode cleanly!
            issues: list[str] = []
            oks: list[str] = []
            _check_v3_runtime_state(Path.home(), issues, oks)
            self.assertTrue(any("[SQLite]" in x for x in oks), f"Expected [SQLite] OK line in doctor: oks={oks}, issues={issues}")
        finally:
            if old_s is None:
                os.environ.pop("AI_HOOK_STATE_DIR", None)
            else:
                os.environ["AI_HOOK_STATE_DIR"] = old_s


if __name__ == "__main__":
    unittest.main(verbosity=2)
