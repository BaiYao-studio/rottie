#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Comprehensive stdlib unittest suite for `guardrails.explain_cli` and `guardrails.cli` (v3.4.0)."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from guardrails import cli, db, explain_cli  # noqa: E402
from guardrails.path_guard import GuardPolicyConfig, canonical_path, load_policy_config  # noqa: E402

EXPECTED_EXPLAIN_JSON_KEYS = {
    "mode",
    "target",
    "cwd",
    "host",
    "decision",
    "host_decision",
    "rule_id",
    "reason",
    "never_unlockable",
    "pause_readonly",
    "hint",
}


def _run_py_isolated(
    script: Path,
    args: list[str],
    *,
    env_extra: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-I", "-S", "-X", "utf8", str(script), *args],
        cwd=str(cwd) if cwd else str(KIT_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        env=env,
    )


class TestExplainCli(unittest.TestCase):
    def test_explain_deny_commands_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1. Obfuscated git commit --no-''verify -> DENY (exit 0)
            r1 = _run_py_isolated(
                KIT_ROOT / "guardrails" / "explain_cli.py",
                ["--cmd", "git commit --no-''verify -m test", "--cwd", td, "--json"],
                env_extra={"AI_HOOK_STATE_DIR": td},
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            d1 = json.loads(r1.stdout)
            self.assertEqual(set(d1.keys()), EXPECTED_EXPLAIN_JSON_KEYS)
            self.assertEqual(d1["mode"], "cmd")
            self.assertEqual(d1["decision"], "DENY")
            self.assertEqual(d1["host_decision"], "deny")
            self.assertEqual(d1["rule_id"], "GIT_BYPASS_DENY")
            self.assertTrue(d1["never_unlockable"])
            self.assertIs(d1["pause_readonly"], False)
            self.assertIn("NEVER_UNLOCK", d1["hint"])

            # 2. reg import foo.reg -> DENY (exit 0)
            r2 = _run_py_isolated(
                KIT_ROOT / "guardrails" / "explain_cli.py",
                ["--cmd", "reg import foo.reg", "--cwd", td, "--json"],
                env_extra={"AI_HOOK_STATE_DIR": td},
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            d2 = json.loads(r2.stdout)
            self.assertEqual(d2["decision"], "DENY")
            self.assertEqual(d2["host_decision"], "deny")
            self.assertTrue(d2["never_unlockable"])

            # 3. ~/.ssh/id_rsa -> DENY via --path (exit 0)
            r3 = _run_py_isolated(
                KIT_ROOT / "guardrails" / "explain_cli.py",
                ["--path", "~/.ssh/id_rsa", "--cwd", td, "--json"],
                env_extra={"AI_HOOK_STATE_DIR": td},
            )
            self.assertEqual(r3.returncode, 0, r3.stderr)
            d3 = json.loads(r3.stdout)
            self.assertEqual(set(d3.keys()), EXPECTED_EXPLAIN_JSON_KEYS)
            self.assertEqual(d3["mode"], "path")
            self.assertEqual(d3["decision"], "DENY")
            self.assertEqual(d3["host_decision"], "deny")
            self.assertEqual(d3["rule_id"], "NEVER_UNLOCK_WRITE_DENY")
            self.assertTrue(d3["never_unlockable"])
            self.assertIsNone(d3["pause_readonly"])

    def test_explain_ask_allow_and_host_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # git push -> ASK across all 3 hosts
            expected_wire = {
                "antigravity": "force_ask",
                "claude_code": "ask",
                "codex": "deny",
            }
            for host, wire in expected_wire.items():
                r = _run_py_isolated(
                    KIT_ROOT / "guardrails" / "explain_cli.py",
                    ["--cmd", "git push", "--cwd", td, "--host", host, "--json"],
                    env_extra={"AI_HOOK_STATE_DIR": td},
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                data = json.loads(r.stdout)
                self.assertEqual(data["decision"], "ASK")
                self.assertEqual(data["host"], host)
                self.assertEqual(data["host_decision"], wire)
                self.assertEqual(data["rule_id"], "HIGH_CONSEQUENCE_ASK")
                self.assertFalse(data["never_unlockable"])

            # git status --short -> ALLOW across all 3 hosts
            allow_wire = {
                "antigravity": "allow",
                "claude_code": "{}",
                "codex": "{}",
            }
            for host, wire in allow_wire.items():
                r = _run_py_isolated(
                    KIT_ROOT / "guardrails" / "explain_cli.py",
                    ["--cmd", "git status --short", "--cwd", td, "--host", host, "--json"],
                    env_extra={"AI_HOOK_STATE_DIR": td},
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                data = json.loads(r.stdout)
                self.assertEqual(data["decision"], "ALLOW")
                self.assertEqual(data["host_decision"], wire)
                self.assertEqual(data["rule_id"], "NEUTRAL_ALLOW")
                self.assertFalse(data["never_unlockable"])
                self.assertIs(data["pause_readonly"], False)

            # Strict pause-readonly vs background command
            res_cat = explain_cli.explain_command("cat README.md", td)
            self.assertEqual(res_cat["decision"], "ALLOW")
            self.assertTrue(res_cat["pause_readonly"])

            res_bg = explain_cli.explain_command("nohup cat README.md &", td)
            self.assertEqual(res_bg["decision"], "ALLOW")
            self.assertFalse(res_bg["pause_readonly"])

    def test_explain_delete_ancestor_and_lease_protected_path(self) -> None:
        with tempfile.TemporaryDirectory() as work_td, tempfile.TemporaryDirectory() as state_td:
            proj = Path(work_td) / "workspace"
            (proj / ".git").mkdir(parents=True)
            (proj / ".git" / "config").write_text("[core]\n", encoding="utf-8")

            # Deleting parent containing .git/config -> DENY (ancestor trust marker)
            r_del = _run_py_isolated(
                KIT_ROOT / "guardrails" / "explain_cli.py",
                ["--path", str(proj), "--delete", "--cwd", work_td, "--json"],
                env_extra={"AI_HOOK_STATE_DIR": state_td},
            )
            self.assertEqual(r_del.returncode, 0, r_del.stderr)
            d_del = json.loads(r_del.stdout)
            self.assertEqual(d_del["decision"], "DENY")
            self.assertEqual(d_del["rule_id"], "NEVER_UNLOCK_WRITE_DENY")
            self.assertTrue(d_del["never_unlockable"])
            self.assertIn("contains-trust-entry", d_del["reason"])

            # Writing an ordinary file inside workspace -> ALLOW
            r_ok = _run_py_isolated(
                KIT_ROOT / "guardrails" / "explain_cli.py",
                ["--path", str(proj / "notes.txt"), "--cwd", str(proj), "--json"],
                env_extra={"AI_HOOK_STATE_DIR": state_td},
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            d_ok = json.loads(r_ok.stdout)
            self.assertEqual(d_ok["decision"], "ALLOW")
            self.assertEqual(d_ok["rule_id"], "NEUTRAL_ALLOW")
            self.assertFalse(d_ok["never_unlockable"])

            # Lease-protected root (`extra_protected_roots`) -> ASK + lease grant hint
            vault = Path(work_td) / "protected_vault"
            vault.mkdir()
            cp_vault = canonical_path(str(vault))
            self.assertIsNotNone(cp_vault)
            base_cfg = load_policy_config()
            custom_cfg = GuardPolicyConfig(
                protected_roots=base_cfg.protected_roots + (cp_vault,),
                hard_deny_roots=base_cfg.hard_deny_roots,
                protected_regexes=base_cfg.protected_regexes,
                hard_deny_regexes=base_cfg.hard_deny_regexes,
                high_cost_patterns=base_cfg.high_cost_patterns,
                high_cost_endpoints=base_cfg.high_cost_endpoints,
                override_error="",
                lease_protected_roots=base_cfg.lease_protected_roots + (cp_vault,),
                lease_protected_regexes=base_cfg.lease_protected_regexes,
            )
            res_lease = explain_cli.explain_path(
                str(vault / "chapter.md"),
                str(work_td),
                host="antigravity",
                cfg=custom_cfg,
            )
            self.assertEqual(res_lease["decision"], "ASK")
            self.assertEqual(res_lease["host_decision"], "force_ask")
            self.assertEqual(res_lease["rule_id"], "LEASE_PROTECTED_PATH")
            self.assertFalse(res_lease["never_unlockable"])
            self.assertIn("guardrails-lease grant", res_lease["hint"])

    def test_explain_strictly_readonly_zero_sqlite_writes(self) -> None:
        with tempfile.TemporaryDirectory() as state_td, tempfile.TemporaryDirectory() as work_td:
            state_dir = Path(state_td)
            self.assertEqual(list(state_dir.iterdir()), [])
            cases = [
                ["--cmd", "git commit --no-''verify", "--cwd", work_td, "--json"],
                ["--cmd", "git push", "--cwd", work_td, "--host", "codex", "--json"],
                ["--cmd", "git status --short", "--cwd", work_td],
                ["--path", "~/.ssh/id_rsa", "--cwd", work_td, "--json"],
                ["git status --short", "--cwd", work_td, "--json"],
            ]
            for args in cases:
                r = _run_py_isolated(
                    KIT_ROOT / "guardrails" / "explain_cli.py",
                    args,
                    env_extra={"AI_HOOK_STATE_DIR": str(state_dir)},
                )
                self.assertEqual(r.returncode, 0, f"Failed for {args}: {r.stderr}")
            # Strictly read-only: ZERO files created (no guardrails.db, no WAL/SHM, no audit logs)
            self.assertEqual(
                list(state_dir.iterdir()),
                [],
                f"explain_cli must never create files in AI_HOOK_STATE_DIR, found: {list(state_dir.iterdir())}",
            )

    def test_explain_usage_errors_and_human_output(self) -> None:
        r_empty = _run_py_isolated(KIT_ROOT / "guardrails" / "explain_cli.py", [])
        self.assertEqual(r_empty.returncode, 2)

        r_both = _run_py_isolated(
            KIT_ROOT / "guardrails" / "explain_cli.py",
            ["--cmd", "git status", "--path", "README.md"],
        )
        self.assertEqual(r_both.returncode, 2)

        r_pos_and_path = _run_py_isolated(
            KIT_ROOT / "guardrails" / "explain_cli.py",
            ["git status", "--path", "README.md"],
        )
        self.assertEqual(r_pos_and_path.returncode, 2)

        r_human = _run_py_isolated(
            KIT_ROOT / "guardrails" / "explain_cli.py",
            ["git push", "--host", "codex"],
        )
        self.assertEqual(r_human.returncode, 0)
        self.assertIn("Decision:", r_human.stdout)
        self.assertIn("Host Decision:", r_human.stdout)
        self.assertIn("Rule ID:", r_human.stdout)
        self.assertIn("Reason:", r_human.stdout)
        self.assertIn("Hint:", r_human.stdout)

    def test_bin_wrapper_strict_lf_and_isolation_flags(self) -> None:
        posix_bin = KIT_ROOT / "bin" / "guardrails-explain"
        cmd_bin = KIT_ROOT / "bin" / "guardrails-explain.cmd"
        self.assertTrue(posix_bin.is_file())
        self.assertTrue(cmd_bin.is_file())

        raw_posix = posix_bin.read_bytes()
        self.assertNotIn(b"\r", raw_posix, "bin/guardrails-explain must use strict LF line endings (0 \\r bytes)")
        self.assertIn(b"python3 -I -S -X utf8", raw_posix)

        raw_cmd = cmd_bin.read_text(encoding="utf-8")
        self.assertIn("python -I -S -X utf8", raw_cmd)
        self.assertIn("explain_cli.py", raw_cmd)

    def test_explain_rejects_delete_without_path(self) -> None:
        for bad_args in (
            ["--cmd", "git status", "--delete"],
            ["git status", "--delete"],
            ["--delete"],
        ):
            r = _run_py_isolated(KIT_ROOT / "guardrails" / "explain_cli.py", bad_args)
            self.assertEqual(r.returncode, 2, f"Expected exit 2 for {bad_args}, got {r.returncode}")
            self.assertIn("error:", r.stderr.lower())

    def test_explain_fails_loudly_on_unknown_classifier_level(self) -> None:
        with mock.patch.object(
            explain_cli, "classify_command_ex", return_value=("unknown_lvl", "", "")
        ):
            with self.assertRaises(RuntimeError):
                explain_cli.explain_command("git status", os.getcwd())
            self.assertEqual(explain_cli.main(["--cmd", "git status"]), 2)

        with mock.patch.object(
            explain_cli, "classify_path_operation", return_value=("unknown_lvl", "x")
        ):
            with self.assertRaises(RuntimeError):
                explain_cli.explain_path("README.md", os.getcwd())
            self.assertEqual(explain_cli.main(["--path", "README.md"]), 2)

    def test_explain_fails_loudly_on_unknown_host_wire_payload(self) -> None:
        with mock.patch.object(
            explain_cli, "format_pre_tool", return_value={"unexpected_key": "value"}
        ):
            with self.assertRaises(RuntimeError):
                explain_cli._map_host_decision("antigravity", "ALLOW", "ok")
            self.assertEqual(explain_cli.main(["--cmd", "git status"]), 2)

    def test_explain_readonly_preserves_populated_sqlite_db(self) -> None:
        with tempfile.TemporaryDirectory() as state_td, tempfile.TemporaryDirectory() as work_td:
            state_dir = Path(state_td)
            now_ts = int(time.time() * 1000)
            conn = db.connect(root=state_dir)
            try:
                with db.immediate_tx(conn) as cur:
                    cur.execute(
                        """
                        INSERT INTO leases (
                            lease_id, status, issued_at_ms, expires_at_ms,
                            allowed_hosts_json, write_prefixes_json, allowed_cmds_json,
                            max_uses, used_count, reason
                        ) VALUES (?, 'ACTIVE', ?, ?, '["antigravity"]', '["/tmp"]', '[]', 10, 2, 'readonly test')
                        """,
                        ("ls_ro_test", now_ts - 1000, now_ts + 600_000),
                    )
                    db.append_audit(
                        cur,
                        "PRE_TOOL",
                        "DENY",
                        {},
                        rule_id="SEED_RULE",
                        host="antigravity",
                        ts_ms=now_ts - 500,
                    )
            finally:
                conn.close()

            for args in (
                ["--cmd", "git commit --no-''verify", "--cwd", work_td, "--json"],
                ["--cmd", "git push", "--cwd", work_td, "--host", "codex", "--json"],
                ["--cmd", "git status --short", "--cwd", work_td, "--json"],
                ["--path", "~/.ssh/id_rsa", "--cwd", work_td, "--json"],
            ):
                r = _run_py_isolated(
                    KIT_ROOT / "guardrails" / "explain_cli.py",
                    args,
                    env_extra={"AI_HOOK_STATE_DIR": str(state_dir)},
                )
                self.assertEqual(r.returncode, 0, f"Failed for {args}: {r.stderr}")

            ro_conn = sqlite3.connect(f"file:{(state_dir / 'guardrails.db').as_posix()}?mode=ro", uri=True)
            try:
                lease_row = ro_conn.execute(
                    "SELECT used_count, status FROM leases WHERE lease_id = 'ls_ro_test'"
                ).fetchone()
                audit_cnt = ro_conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()
            finally:
                ro_conn.close()
            self.assertEqual(lease_row, (2, "ACTIVE"))
            self.assertEqual(audit_cnt, (1,))


class TestKitCliInstallerAndPackaging(unittest.TestCase):
    def test_cli_install_twice_idempotent_and_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".gemini" / "config").mkdir(parents=True)
            (home / ".codex").mkdir(parents=True)
            (home / ".claude").mkdir(parents=True)
            hooks_json = home / ".gemini" / "config" / "hooks.json"
            hooks_json.write_text(
                json.dumps({"existing-hook": {"enabled": True}}, indent=2) + "\n",
                encoding="utf-8",
            )

            # Install Run 1
            r1 = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["install", "--home", str(home)],
            )
            self.assertEqual(r1.returncode, 0, r1.stderr + r1.stdout)
            self.assertIn("Windows 11", r1.stdout)

            agy_agents = home / ".gemini" / "config" / "AGENTS.md"
            codex_agents = home / ".codex" / "AGENTS.md"
            claude_md = home / ".claude" / "CLAUDE.md"
            h1_agy = hashlib.sha256(agy_agents.read_bytes()).hexdigest()
            h1_codex = hashlib.sha256(codex_agents.read_bytes()).hexdigest()
            h1_claude = hashlib.sha256(claude_md.read_bytes()).hexdigest()

            # Verify hooks.json wiring, -I -S -X utf8, and NO ephemeral venv path
            hooks_data = json.loads(hooks_json.read_text(encoding="utf-8"))
            self.assertIn("existing-hook", hooks_data)
            self.assertIn("agent-guardrails-kit", hooks_data)
            kit_entry = hooks_data["agent-guardrails-kit"]
            self.assertTrue(kit_entry.get("enabled"))

            cmds = [
                kit_entry["PreInvocation"][0]["command"],
                kit_entry["PreToolUse"][0]["hooks"][0]["command"],
                kit_entry["PostToolUse"][0]["hooks"][0]["command"],
                kit_entry["Stop"][0]["command"],
            ]
            expected_py = "python" if os.name == "nt" else ("python3" if cli._resolve_persistent_python() == "python3" else "python")
            for cmd in cmds:
                self.assertIn("-I -S -X utf8", cmd)
                self.assertIn("--host antigravity", cmd)
                self.assertTrue(
                    cmd.startswith(f"{expected_py} -I -S -X utf8 "),
                    f"Expected persistent system python command, got: {cmd}",
                )
                for bad_tok in ("uvx", "pipx", "archive-v0", ".venv", "virtualenv", "Temp\\uv"):
                    self.assertNotIn(bad_tok.lower(), cmd.lower(), f"Ephemeral path leaked into hooks.json: {cmd}")

            # Verify all deployed kit assets across hosts & global skills
            for host_kit in (
                home / ".gemini" / "config" / "hooks" / "guardrails-kit",
                home / ".codex" / "hooks" / "guardrails-kit",
                home / ".claude" / "hooks" / "guardrails-kit",
            ):
                self.assertTrue((host_kit / "bin" / "ai-snap").is_file())
                self.assertTrue((host_kit / "bin" / "ai-snap.cmd").is_file())
                self.assertTrue((host_kit / "bin" / "guardrails-explain").is_file())
                self.assertTrue((host_kit / "bin" / "guardrails-explain.cmd").is_file())
                self.assertTrue((host_kit / "bin" / "guardrails-lease").is_file())
                self.assertTrue((host_kit / "bin" / "guardrails-lease.cmd").is_file())
                self.assertTrue((host_kit / "guardrails" / "snapshot.py").is_file())
                self.assertTrue((host_kit / "guardrails" / "explain_cli.py").is_file())
                self.assertTrue((host_kit / "guardrails" / "cli.py").is_file())
                self.assertTrue((host_kit / "probes" / "probe_hosts.py").is_file())
                self.assertTrue((host_kit / "dual_guard_rules.json").is_file())
                self.assertTrue((host_kit / "self_protect_hook.py").is_file())
                self.assertTrue((host_kit / "post_tool_ledger.py").is_file())
                self.assertTrue((host_kit / "stop_verify_gate.py").is_file())

            self.assertTrue((home / ".agents" / "skills" / "deep-research" / "SKILL.md").is_file())
            self.assertTrue((home / ".agents" / "skills" / "clean-handoff" / "SKILL.md").is_file())

            # Customize dual_guard_rules.json and verify Run 2 does NOT overwrite it
            custom_rules = home / ".gemini" / "config" / "hooks" / "guardrails-kit" / "dual_guard_rules.json"
            custom_rules.write_text('{"custom": true}\n', encoding="utf-8")

            # Install Run 2 (must be idempotent)
            r2 = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["install", "--home", str(home)],
            )
            self.assertEqual(r2.returncode, 0, r2.stderr + r2.stdout)
            self.assertEqual(hashlib.sha256(agy_agents.read_bytes()).hexdigest(), h1_agy)
            self.assertEqual(hashlib.sha256(codex_agents.read_bytes()).hexdigest(), h1_codex)
            self.assertEqual(hashlib.sha256(claude_md.read_bytes()).hexdigest(), h1_claude)
            self.assertEqual(agy_agents.read_text(encoding="utf-8").count(cli.START_MARKER), 1)
            self.assertEqual(json.loads(custom_rules.read_text(encoding="utf-8")), {"custom": True})

            # Uninstall removes unmodified kit dirs/files while preserving user-edited dual_guard_rules.json, existing-hook, rules, and skills
            r_un = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["uninstall", "--home", str(home)],
            )
            self.assertEqual(r_un.returncode, 0, r_un.stderr + r_un.stdout)
            self.assertIn("Removed:", r_un.stdout)
            self.assertIn("Preserved", r_un.stdout)
            after_hooks = json.loads(hooks_json.read_text(encoding="utf-8"))
            self.assertIn("existing-hook", after_hooks)
            self.assertNotIn("agent-guardrails-kit", after_hooks)
            agy_kit = home / ".gemini" / "config" / "hooks" / "guardrails-kit"
            self.assertFalse((agy_kit / "self_protect_hook.py").exists())
            self.assertTrue(custom_rules.is_file(), "User-modified dual_guard_rules.json must be preserved on uninstall")
            self.assertEqual(json.loads(custom_rules.read_text(encoding="utf-8")), {"custom": True})
            rem_manifest = json.loads((agy_kit / cli.KIT_MANIFEST_NAME).read_text(encoding="utf-8"))
            self.assertEqual(list(rem_manifest["files"].keys()), ["dual_guard_rules.json"])
            self.assertFalse((home / ".codex" / "hooks" / "guardrails-kit").exists())
            self.assertFalse((home / ".claude" / "hooks" / "guardrails-kit").exists())
            self.assertEqual(hashlib.sha256(agy_agents.read_bytes()).hexdigest(), h1_agy)
            self.assertEqual(hashlib.sha256(claude_md.read_bytes()).hexdigest(), h1_claude)
            self.assertTrue((home / ".agents" / "skills" / "deep-research" / "SKILL.md").is_file())
            self.assertTrue((home / ".agents" / "skills" / "clean-handoff" / "SKILL.md").is_file())

    def test_cli_codex_home_isolation_and_remove_skills(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            ambient_codex = root / "ambient_codex"
            explicit_codex = root / "explicit_codex"
            (home / ".gemini" / "config").mkdir(parents=True)
            (home / ".codex").mkdir(parents=True)
            (home / ".claude").mkdir(parents=True)
            ambient_codex.mkdir(parents=True)
            explicit_codex.mkdir(parents=True)
            hooks_json = home / ".gemini" / "config" / "hooks.json"
            hooks_json.write_text(json.dumps({"existing-hook": {"enabled": True}}) + "\n", encoding="utf-8")

            # 1. `--home` without `--codex-home` MUST ignore ambient CODEX_HOME for test isolation
            r_iso = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["install", "--home", str(home)],
                env_extra={"CODEX_HOME": str(ambient_codex)},
            )
            self.assertEqual(r_iso.returncode, 0, r_iso.stderr + r_iso.stdout)
            self.assertTrue((home / ".codex" / "hooks" / "guardrails-kit").is_dir())
            self.assertFalse((ambient_codex / "hooks" / "guardrails-kit").exists())

            # Clean default .codex kit dir before testing explicit --codex-home
            r_un_iso = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["uninstall", "--home", str(home)],
                env_extra={"CODEX_HOME": str(ambient_codex)},
            )
            self.assertEqual(r_un_iso.returncode, 0, r_un_iso.stderr + r_un_iso.stdout)
            self.assertFalse((home / ".codex" / "hooks" / "guardrails-kit").exists())

            # 2. Explicit `--codex-home` deploys to custom dir instead of `<home>/.codex`
            home2 = root / "home2"
            (home2 / ".gemini" / "config").mkdir(parents=True)
            (home2 / ".codex").mkdir(parents=True)
            (home2 / ".claude").mkdir(parents=True)
            hooks_json2 = home2 / ".gemini" / "config" / "hooks.json"
            hooks_json2.write_text(json.dumps({"existing-hook": {"enabled": True}}) + "\n", encoding="utf-8")

            r_exp = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["install", "--home", str(home2), "--codex-home", str(explicit_codex)],
                env_extra={"CODEX_HOME": str(ambient_codex)},
            )
            self.assertEqual(r_exp.returncode, 0, r_exp.stderr + r_exp.stdout)
            self.assertTrue((explicit_codex / "hooks" / "guardrails-kit" / "self_protect_hook.py").is_file())
            self.assertTrue((explicit_codex / "AGENTS.md").is_file())
            self.assertFalse((home2 / ".codex" / "hooks" / "guardrails-kit").exists())
            self.assertFalse((ambient_codex / "hooks" / "guardrails-kit").exists())

            # Add an extra file inside deep-research skill dir to confirm rmdir only deletes empty dir
            extra_note = home2 / ".agents" / "skills" / "deep-research" / "user_notes.txt"
            extra_note.write_text("keep me\n", encoding="utf-8")

            # 3. Uninstall with `--codex-home` and `--remove-skills`
            r_un = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["uninstall", "--home", str(home2), "--codex-home", str(explicit_codex), "--remove-skills"],
                env_extra={"CODEX_HOME": str(ambient_codex)},
            )
            self.assertEqual(r_un.returncode, 0, r_un.stderr + r_un.stdout)
            after = json.loads(hooks_json2.read_text(encoding="utf-8"))
            self.assertIn("existing-hook", after)
            self.assertNotIn("agent-guardrails-kit", after)
            self.assertFalse((home2 / ".gemini" / "config" / "hooks" / "guardrails-kit").exists())
            self.assertFalse((explicit_codex / "hooks" / "guardrails-kit").exists())
            self.assertFalse((home2 / ".claude" / "hooks" / "guardrails-kit").exists())
            self.assertFalse((home2 / ".agents" / "skills" / "clean-handoff").exists())
            self.assertFalse((home2 / ".agents" / "skills" / "deep-research" / "SKILL.md").exists())
            self.assertTrue(extra_note.is_file())
            self.assertTrue((explicit_codex / "AGENTS.md").is_file())

    def test_cli_status_strictly_readonly_and_populated_db(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            custom_codex = root / "codex_custom"
            state_dir = root / "state_empty"
            (home / ".gemini" / "config").mkdir(parents=True)
            custom_codex.mkdir(parents=True)
            (home / ".claude").mkdir(parents=True)
            state_dir.mkdir(parents=True)

            # Install into home + custom_codex
            r_inst = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["install", "--home", str(home), "--codex-home", str(custom_codex)],
            )
            self.assertEqual(r_inst.returncode, 0, r_inst.stderr + r_inst.stdout)

            # Wire 2 hooks in Codex and 4 hooks in Claude Code
            (custom_codex / "hooks.json").write_text(
                json.dumps(
                    {
                        "hooks": {
                            "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "python -I -S -X utf8 anti_drift_hook.py"}]}],
                            "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "python -I -S -X utf8 self_protect_hook.py"}]}],
                        }
                    }
                ),
                encoding="utf-8",
            )
            (home / ".claude" / "settings.json").write_text(
                json.dumps(
                    {
                        "hooks": {
                            "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "python -I -S -X utf8 anti_drift_hook.py"}]}],
                            "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "python -I -S -X utf8 self_protect_hook.py"}]}],
                            "PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "python -I -S -X utf8 post_tool_ledger.py"}]}],
                            "Stop": [{"hooks": [{"type": "command", "command": "python -I -S -X utf8 stop_verify_gate.py"}]}],
                        }
                    }
                ),
                encoding="utf-8",
            )

            # Part A: Empty AI_HOOK_STATE_DIR -> MUST remain 100% empty (strictly read-only, zero DB creation)
            r_empty = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["status", "--home", str(home), "--codex-home", str(custom_codex), "--json"],
                env_extra={"AI_HOOK_STATE_DIR": str(state_dir)},
            )
            self.assertEqual(r_empty.returncode, 0, r_empty.stderr)
            self.assertEqual(list(state_dir.iterdir()), [], "status must NEVER create guardrails.db when missing")
            st_empty = json.loads(r_empty.stdout)
            self.assertFalse(st_empty["database"]["db_exists"])
            self.assertEqual(st_empty["database"]["sqlite_version"], sqlite3.sqlite_version)
            self.assertEqual(st_empty["database"]["wal_safe"], db.is_sqlite_wal_safe())
            self.assertEqual(st_empty["database"]["active_leases"], 0)
            self.assertEqual(st_empty["database"]["total_turns"], 0)
            self.assertEqual(st_empty["database"]["total_audit_events"], 0)
            self.assertEqual(st_empty["database"]["recent_interventions"], [])

            self.assertTrue(st_empty["hosts"]["antigravity"]["detected"])
            self.assertTrue(st_empty["hosts"]["antigravity"]["kit_dir_present"])
            self.assertEqual(st_empty["hosts"]["antigravity"]["hooks_wired"], 4)
            self.assertTrue(st_empty["hosts"]["antigravity"]["rules_present"])

            self.assertTrue(st_empty["hosts"]["codex"]["detected"])
            self.assertTrue(st_empty["hosts"]["codex"]["kit_dir_present"])
            self.assertEqual(st_empty["hosts"]["codex"]["hooks_wired"], 2)
            self.assertTrue(st_empty["hosts"]["codex"]["rules_present"])

            self.assertTrue(st_empty["hosts"]["claude_code"]["detected"])
            self.assertTrue(st_empty["hosts"]["claude_code"]["kit_dir_present"])
            self.assertEqual(st_empty["hosts"]["claude_code"]["hooks_wired"], 4)
            self.assertTrue(st_empty["hosts"]["claude_code"]["rules_present"])

            # Part B: Populate a real guardrails.db and verify accurate read-only metrics
            now_ts = int(time.time() * 1000)
            conn = db.connect(root=state_dir)
            try:
                with db.immediate_tx(conn) as cur:
                    cur.execute(
                        "INSERT INTO turn_ledgers (host, session_id, turn_seq, updated_at_ms) VALUES (?, ?, ?, ?)",
                        ("antigravity", "s-agy-1", 3, now_ts),
                    )
                    cur.execute(
                        "INSERT INTO turn_ledgers (host, session_id, turn_seq, updated_at_ms) VALUES (?, ?, ?, ?)",
                        ("codex", "s-cdx-1", 2, now_ts),
                    )
                    cur.execute(
                        """
                        INSERT INTO leases (
                            lease_id, status, issued_at_ms, expires_at_ms,
                            allowed_hosts_json, write_prefixes_json, allowed_cmds_json,
                            max_uses, used_count, reason
                        ) VALUES (?, 'ACTIVE', ?, ?, '["antigravity"]', '["/tmp"]', '[]', 10, 1, 'active test')
                        """,
                        ("ls_active", now_ts - 1000, now_ts + 600_000),
                    )
                    cur.execute(
                        """
                        INSERT INTO leases (
                            lease_id, status, issued_at_ms, expires_at_ms,
                            allowed_hosts_json, write_prefixes_json, allowed_cmds_json,
                            max_uses, used_count, reason
                        ) VALUES (?, 'REVOKED', ?, ?, '["antigravity"]', '["/tmp"]', '[]', 10, 0, 'revoked test')
                        """,
                        ("ls_revoked", now_ts - 2000, now_ts + 600_000),
                    )
                    db.append_audit(cur, "PRE_TOOL", "ALLOW", {}, rule_id="NEUTRAL_ALLOW", host="antigravity", ts_ms=now_ts - 700)
                    for idx, (dec, rid, hst) in enumerate(
                        [
                            ("DENY", "RULE_1", "antigravity"),
                            ("ASK", "RULE_2", "codex"),
                            ("BLOCK", "RULE_3", "claude_code"),
                            ("DENY", "RULE_4", "antigravity"),
                            ("ASK", "RULE_5", "codex"),
                            ("DENY", "RULE_6", "antigravity"),
                        ],
                        start=1,
                    ):
                        db.append_audit(cur, "PRE_TOOL", dec, {}, rule_id=rid, host=hst, ts_ms=now_ts - 600 + idx * 10)
            finally:
                conn.close()

            r_pop = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["status", "--home", str(home), "--codex-home", str(custom_codex), "--json"],
                env_extra={"AI_HOOK_STATE_DIR": str(state_dir)},
            )
            self.assertEqual(r_pop.returncode, 0, r_pop.stderr)
            st_pop = json.loads(r_pop.stdout)
            db_info = st_pop["database"]
            self.assertTrue(db_info["db_exists"])
            self.assertIn(db_info["journal_mode"], ("wal", "delete"))
            self.assertEqual(db_info["active_leases"], 1)
            self.assertEqual(db_info["total_turns"], 5)
            self.assertEqual(db_info["total_audit_events"], 7)
            self.assertEqual(st_pop["hosts"]["antigravity"]["turns_recorded"], 3)
            self.assertEqual(st_pop["hosts"]["codex"]["turns_recorded"], 2)
            self.assertEqual(st_pop["hosts"]["claude_code"]["turns_recorded"], 0)
            self.assertEqual(st_pop["hosts"]["antigravity"]["audit_events"], 4)
            self.assertEqual(st_pop["hosts"]["codex"]["audit_events"], 2)
            self.assertEqual(st_pop["hosts"]["claude_code"]["audit_events"], 1)

            recent = db_info["recent_interventions"]
            self.assertEqual(len(recent), 5)
            self.assertEqual(
                [item["rule_id"] for item in recent],
                ["RULE_6", "RULE_5", "RULE_4", "RULE_3", "RULE_2"],
            )
            self.assertEqual(recent[0], {"decision": "DENY", "rule_id": "RULE_6", "host": "antigravity"})

            # Human-readable status card output
            r_card = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["status", "--home", str(home), "--codex-home", str(custom_codex)],
                env_extra={"AI_HOOK_STATE_DIR": str(state_dir)},
            )
            self.assertEqual(r_card.returncode, 0, r_card.stderr)
            self.assertIn("Status (Read-Only)", r_card.stdout)
            self.assertIn("Antigravity", r_card.stdout)
            self.assertIn("RULE_6", r_card.stdout)

    def test_shell_installers_strict_lf(self) -> None:
        for name in ("install.sh", "uninstall.sh"):
            p = KIT_ROOT / name
            self.assertTrue(p.is_file(), f"Missing {p}")
            raw = p.read_bytes()
            self.assertNotIn(b"\r", raw, f"{name} must use strict LF line endings (0 \\r bytes)")
        self.assertIn(b"-I -S -X utf8", (KIT_ROOT / "uninstall.sh").read_bytes())

    def test_cli_relative_home_writes_absolute_hook_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rel_home = root / "rel_home"
            (rel_home / ".gemini" / "config").mkdir(parents=True)
            r = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["install", "--home", "./rel_home"],
                cwd=root,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            hooks_data = json.loads((rel_home / ".gemini" / "config" / "hooks.json").read_text(encoding="utf-8"))
            kit_entry = hooks_data["agent-guardrails-kit"]
            pre_cmd = kit_entry["PreInvocation"][0]["command"]
            self.assertIn(str(rel_home / ".gemini" / "config" / "hooks" / "guardrails-kit"), pre_cmd)
            self.assertNotIn("./rel_home", pre_cmd)
            self.assertNotIn(".\\rel_home", pre_cmd)

    def test_cli_rejects_ephemeral_and_unsafe_python(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".gemini" / "config").mkdir(parents=True)
            bad_pythons = [
                "",
                "   ",
                "definitely_missing_python_987654",
                "/tmp/uv/archive-v0/python",
                "python; rm -rf /",
                "python -c evil",
                str(home / ".venv" / "bin" / "python"),
                "uvx",
            ]
            for bad_py in bad_pythons:
                r = _run_py_isolated(
                    KIT_ROOT / "guardrails" / "cli.py",
                    ["install", "--home", str(home), "--python", bad_py],
                )
                self.assertEqual(r.returncode, 2, f"Expected exit 2 for --python {bad_py!r}, got {r.returncode}: {r.stdout}")
                self.assertFalse((home / ".gemini" / "config" / "hooks.json").exists())

    def test_cli_uninstall_preserves_user_owned_and_modified_skills(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            # 1. Pre-existing user skill NOT installed by kit -> MUST be preserved on --remove-skills
            user_skill = home / ".agents" / "skills" / "deep-research" / "SKILL.md"
            user_skill.parent.mkdir(parents=True)
            user_skill.write_text("# My hand-written skill\n", encoding="utf-8")

            r_un1 = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["uninstall", "--home", str(home), "--remove-skills"],
            )
            self.assertEqual(r_un1.returncode, 0, r_un1.stderr + r_un1.stdout)
            self.assertTrue(user_skill.is_file())
            self.assertEqual(user_skill.read_text(encoding="utf-8"), "# My hand-written skill\n")

            # 2. Install via kit MUST NOT overwrite pre-existing user skill; unmodified kit skill removed, modified kit skill preserved
            (home / ".gemini" / "config").mkdir(parents=True)
            r_inst = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["install", "--home", str(home)])
            self.assertEqual(r_inst.returncode, 0, r_inst.stderr + r_inst.stdout)
            self.assertEqual(user_skill.read_text(encoding="utf-8"), "# My hand-written skill\n")

            ch_skill = home / ".agents" / "skills" / "clean-handoff" / "SKILL.md"
            self.assertTrue(ch_skill.is_file())
            ch_skill.write_text("# User customized clean-handoff\n", encoding="utf-8")

            r_un2 = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["uninstall", "--home", str(home), "--remove-skills"],
            )
            self.assertEqual(r_un2.returncode, 0, r_un2.stderr + r_un2.stdout)
            self.assertTrue(ch_skill.is_file())
            self.assertEqual(ch_skill.read_text(encoding="utf-8"), "# User customized clean-handoff\n")
            self.assertTrue(user_skill.is_file(), "Pre-existing user skill must NEVER be overwritten or deleted")
            self.assertEqual(user_skill.read_text(encoding="utf-8"), "# My hand-written skill\n")

    def test_cli_uninstall_skips_dangling_codex_hooks_and_warns(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".gemini" / "config").mkdir(parents=True)
            (home / ".codex").mkdir(parents=True)
            r_inst = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["install", "--home", str(home)])
            self.assertEqual(r_inst.returncode, 0, r_inst.stderr + r_inst.stdout)

            codex_kit = home / ".codex" / "hooks" / "guardrails-kit"
            (home / ".codex" / "hooks.json").write_text(
                json.dumps(
                    {
                        "hooks": {
                            "PreToolUse": [
                                {
                                    "matcher": "Bash",
                                    "hooks": [
                                        {
                                            "type": "command",
                                            "command": f'python -I -S -X utf8 "{codex_kit / "self_protect_hook.py"}" --host codex',
                                        }
                                    ],
                                }
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )

            r_un = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["uninstall", "--home", str(home)])
            self.assertEqual(r_un.returncode, 0, r_un.stderr + r_un.stdout)
            # Antigravity kit dir removed, Codex kit dir preserved because hooks.json still references it!
            self.assertFalse((home / ".gemini" / "config" / "hooks" / "guardrails-kit").exists())
            self.assertTrue((codex_kit / "self_protect_hook.py").is_file())
            self.assertIn("still references", r_un.stdout)

    def test_cli_status_hash_path_missing_table_and_missing_script(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            (home / ".gemini" / "config").mkdir(parents=True)
            r_inst = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["install", "--home", str(home)])
            self.assertEqual(r_inst.returncode, 0, r_inst.stderr + r_inst.stdout)

            # Delete one wired hook script -> hooks_wired must drop from 4 to 3
            (home / ".gemini" / "config" / "hooks" / "guardrails-kit" / "stop_verify_gate.py").unlink()

            # Create DB in a directory whose name contains `#` AND drop `leases` table
            state_dir = root / "state#test"
            state_dir.mkdir(parents=True)
            now_ts = int(time.time() * 1000)
            conn = db.connect(root=state_dir)
            try:
                with db.immediate_tx(conn) as cur:
                    cur.execute(
                        "INSERT INTO turn_ledgers (host, session_id, turn_seq, updated_at_ms) VALUES (?, ?, ?, ?)",
                        ("antigravity", "s-hash-1", 4, now_ts),
                    )
                    db.append_audit(cur, "PRE_TOOL", "DENY", {}, rule_id="HASH_PATH_RULE", host="antigravity", ts_ms=now_ts)
                conn.execute("PRAGMA foreign_keys=OFF;")
                conn.execute("DROP TABLE leases;")
            finally:
                conn.close()

            r_st = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["status", "--home", str(home), "--json"],
                env_extra={"AI_HOOK_STATE_DIR": str(state_dir)},
            )
            self.assertEqual(r_st.returncode, 0, r_st.stderr)
            payload = json.loads(r_st.stdout)
            self.assertEqual(payload["hosts"]["antigravity"]["hooks_wired"], 3)
            self.assertEqual(payload["hosts"]["antigravity"]["turns_recorded"], 4)
            self.assertEqual(payload["hosts"]["antigravity"]["audit_events"], 1)
            db_info = payload["database"]
            self.assertTrue(db_info["db_exists"])
            self.assertEqual(db_info["total_turns"], 4)
            self.assertEqual(db_info["total_audit_events"], 1)
            self.assertIsNone(db_info["active_leases"], "Missing leases table must report None, never fake 0")
            self.assertTrue(any("leases" in err for err in db_info["db_errors"]), f"Expected leases error in {db_info['db_errors']}")

            r_card = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["status", "--home", str(home)],
                env_extra={"AI_HOOK_STATE_DIR": str(state_dir)},
            )
            self.assertEqual(r_card.returncode, 0, r_card.stderr)
            self.assertIn("Active Leases: unknown", r_card.stdout)
            self.assertIn("DB Errors:", r_card.stdout)

    def test_cli_truncated_rule_markers_reported_unhealthy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            agy_cfg = home / ".gemini" / "config"
            agy_cfg.mkdir(parents=True)
            agents_md = agy_cfg / "AGENTS.md"
            # START marker WITHOUT END marker (truncated rule block!)
            agents_md.write_text(
                f"{cli.START_MARKER}\n去谄媚 禁脑补 手术刀范围 先验后报\n",
                encoding="utf-8",
            )

            r_st = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["status", "--home", str(home), "--json"],
                env_extra={"AI_HOOK_STATE_DIR": td},
            )
            self.assertEqual(r_st.returncode, 0, r_st.stderr)
            payload = json.loads(r_st.stdout)
            self.assertFalse(payload["hosts"]["antigravity"]["rules_present"])

            r_inst = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["install", "--home", str(home), "--append-rules-only"],
            )
            self.assertEqual(r_inst.returncode, 2)
            self.assertIn("incomplete/truncated rule markers", r_inst.stderr)

    def test_cli_cross_host_codex_ref_protects_antigravity_kit_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".gemini" / "config").mkdir(parents=True)
            (home / ".codex").mkdir(parents=True)
            r_inst = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["install", "--home", str(home)])
            self.assertEqual(r_inst.returncode, 0, r_inst.stderr + r_inst.stdout)

            agy_kit = home / ".gemini" / "config" / "hooks" / "guardrails-kit"
            # Codex hooks.json explicitly references Antigravity's guardrails-kit!
            (home / ".codex" / "hooks.json").write_text(
                json.dumps(
                    {
                        "hooks": {
                            "PreToolUse": [
                                {
                                    "matcher": "Bash",
                                    "hooks": [
                                        {
                                            "type": "command",
                                            "command": f'python -I -S -X utf8 "{agy_kit / "self_protect_hook.py"}" --host codex',
                                        }
                                    ],
                                }
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )

            r_un = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["uninstall", "--home", str(home)])
            self.assertEqual(r_un.returncode, 0, r_un.stderr + r_un.stdout)
            # Antigravity kit dir MUST be preserved because Codex hooks.json still references it!
            self.assertTrue((agy_kit / "self_protect_hook.py").is_file())
            self.assertIn("still references", r_un.stdout)
            # Codex's own unreferenced guardrails-kit dir IS removed
            self.assertFalse((home / ".codex" / "hooks" / "guardrails-kit").exists())

    def test_cli_status_wired_hooks_rejects_nonexistent_absolute_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            agy_kit = home / ".gemini" / "config" / "hooks" / "guardrails-kit"
            agy_kit.mkdir(parents=True)
            (agy_kit / "anti_drift_hook.py").write_text("# real\n", encoding="utf-8")
            events = {
                "PreInvocation": [
                    {"type": "command", "command": "python -I -S -X utf8 /nonexistent/anti_drift_hook.py"}
                ],
                "PreToolUse": [
                    {"matcher": "*", "hooks": [{"type": "command", "command": "python -I -S -X utf8 C:/nonexistent_xyz/self_protect_hook.py"}]}
                ],
            }
            wired = cli._count_wired_hooks(
                events,
                cli._ANTIGRAVITY_EXPECTED_HOOKS,
                kit_dir=agy_kit,
                host_dir=home / ".gemini" / "config",
                home_dir=home,
            )
            self.assertEqual(wired, 0)

    def test_cli_rule_markers_sequential_state_machine(self) -> None:
        s = cli.START_MARKER
        e = cli.END_MARKER
        self.assertEqual(cli._inspect_rule_markers(f"{s}\nbody\n{e}\n"), "complete")
        self.assertEqual(cli._inspect_rule_markers(f"{s}\n{s}\n{e}\n{e}\n"), "incomplete")
        self.assertEqual(cli._inspect_rule_markers(f"{s}\n{e}\n{e}\n{s}\n"), "incomplete")
        self.assertEqual(cli._inspect_rule_markers(f"{e}\n{s}\n"), "incomplete")
        self.assertEqual(cli._inspect_rule_markers(f"{s}\nbody only\n"), "incomplete")
        self.assertEqual(cli._inspect_rule_markers(f"body only\n{e}\n"), "incomplete")

    def test_cli_uninstall_aborts_on_corrupt_manifest_without_mutating_hooks_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".gemini" / "config").mkdir(parents=True)
            r_inst = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["install", "--home", str(home)])
            self.assertEqual(r_inst.returncode, 0, r_inst.stderr + r_inst.stdout)

            agy_kit = home / ".gemini" / "config" / "hooks" / "guardrails-kit"
            (agy_kit / cli.KIT_MANIFEST_NAME).write_text(
                json.dumps({"schema_version": 1, "files": {"../escape.txt": "not-a-sha"}}),
                encoding="utf-8",
            )
            hooks_json = home / ".gemini" / "config" / "hooks.json"
            before_hooks = hooks_json.read_text(encoding="utf-8")

            r_un = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["uninstall", "--home", str(home)])
            self.assertEqual(r_un.returncode, 2)
            self.assertEqual(hooks_json.read_text(encoding="utf-8"), before_hooks)
            self.assertTrue((agy_kit / "self_protect_hook.py").is_file())

    def test_cli_preexisting_identical_skill_not_claimed_or_deleted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".gemini" / "config").mkdir(parents=True)
            bundled_ch = (KIT_ROOT / "skills" / "clean-handoff" / "SKILL.md").read_bytes()
            user_ch = home / ".agents" / "skills" / "clean-handoff" / "SKILL.md"
            user_ch.parent.mkdir(parents=True)
            user_ch.write_bytes(bundled_ch)

            r_inst = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["install", "--home", str(home)])
            self.assertEqual(r_inst.returncode, 0, r_inst.stderr + r_inst.stdout)
            sm_path = home / ".agents" / "skills" / cli.SKILLS_MANIFEST_NAME
            self.assertTrue(sm_path.is_file())
            sm_data = json.loads(sm_path.read_text(encoding="utf-8"))
            self.assertNotIn("clean-handoff/SKILL.md", sm_data["files"])
            self.assertIn("deep-research/SKILL.md", sm_data["files"])

            r_un = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["uninstall", "--home", str(home), "--remove-skills"],
            )
            self.assertEqual(r_un.returncode, 0, r_un.stderr + r_un.stdout)
            self.assertTrue(user_ch.is_file(), "Pre-existing identical skill must NOT be claimed or deleted")
            self.assertFalse((home / ".agents" / "skills" / "deep-research" / "SKILL.md").exists())

    def test_cli_reinstall_preserves_modified_hook_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".gemini" / "config").mkdir(parents=True)
            r1 = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["install", "--home", str(home)])
            self.assertEqual(r1.returncode, 0, r1.stderr + r1.stdout)

            hook_p = home / ".gemini" / "config" / "hooks" / "guardrails-kit" / "anti_drift_hook.py"
            custom_code = "# user customized anti_drift_hook\nprint('{}')\n"
            hook_p.write_text(custom_code, encoding="utf-8")

            r2 = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["install", "--home", str(home)])
            self.assertEqual(r2.returncode, 0, r2.stderr + r2.stdout)
            self.assertEqual(hook_p.read_text(encoding="utf-8"), custom_code)
            self.assertIn("local modifications", r2.stderr)

    def test_cli_manifest_rejects_unlisted_guardrails_module(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".gemini" / "config").mkdir(parents=True)
            r_inst = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["install", "--home", str(home)])
            self.assertEqual(r_inst.returncode, 0, r_inst.stderr + r_inst.stdout)

            agy_kit = home / ".gemini" / "config" / "hooks" / "guardrails-kit"
            notes_py = agy_kit / "guardrails" / "my_notes.py"
            notes_py.write_text("# personal notes\n", encoding="utf-8")
            notes_sha = hashlib.sha256(notes_py.read_bytes()).hexdigest()

            manifest_p = agy_kit / cli.KIT_MANIFEST_NAME
            m_data = json.loads(manifest_p.read_text(encoding="utf-8"))
            m_data["files"]["guardrails/my_notes.py"] = notes_sha
            manifest_p.write_text(json.dumps(m_data, indent=2) + "\n", encoding="utf-8")

            state, _, detail = cli._load_manifest_strict(manifest_p, kind="kit")
            self.assertEqual(state, "invalid")
            self.assertIn("guardrails/my_notes.py", detail)

            r_un = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["uninstall", "--home", str(home)])
            self.assertEqual(r_un.returncode, 2)
            self.assertTrue(notes_py.is_file())

    def test_cli_claude_tilde_ref_protects_antigravity_kit_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".gemini" / "config").mkdir(parents=True)
            (home / ".claude").mkdir(parents=True)
            r_inst = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["install", "--home", str(home)])
            self.assertEqual(r_inst.returncode, 0, r_inst.stderr + r_inst.stdout)

            (home / ".claude" / "settings.json").write_text(
                json.dumps(
                    {
                        "hooks": {
                            "UserPromptSubmit": [
                                {
                                    "hooks": [
                                        {
                                            "type": "command",
                                            "command": "python3 ~/.gemini/config/hooks/guardrails-kit/anti_drift_hook.py",
                                        }
                                    ]
                                }
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )

            r_un = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["uninstall", "--home", str(home)])
            self.assertEqual(r_un.returncode, 0, r_un.stderr + r_un.stdout)
            self.assertTrue((home / ".gemini" / "config" / "hooks" / "guardrails-kit" / "anti_drift_hook.py").is_file())
            self.assertIn("still references", r_un.stdout)
            self.assertFalse((home / ".claude" / "hooks" / "guardrails-kit").exists())

    def test_cli_install_preflight_rejects_file_dir_type_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".gemini" / "config").mkdir(parents=True)
            (home / ".claude" / "CLAUDE.md").mkdir(parents=True)  # CLAUDE.md is a directory!
            hooks_json = home / ".gemini" / "config" / "hooks.json"
            hooks_json.write_text('{"existing-hook": {"enabled": true}}\n', encoding="utf-8")

            r_inst = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["install", "--home", str(home)])
            self.assertEqual(r_inst.returncode, 2)
            self.assertIn("directory or non-regular file", r_inst.stderr)
            # Pre-flight MUST abort BEFORE modifying Antigravity hooks.json
            self.assertEqual(hooks_json.read_text(encoding="utf-8"), '{"existing-hook": {"enabled": true}}\n')
            self.assertFalse((home / ".gemini" / "config" / "hooks" / "guardrails-kit").exists())

    def test_cli_verify_python_310_rejects_empty_stdout_exit_zero(self) -> None:
        from unittest import mock

        fake_true = subprocess.CompletedProcess(args=["/usr/bin/true"], returncode=0, stdout="", stderr="")
        with mock.patch.object(cli.subprocess, "run", return_value=fake_true):
            self.assertFalse(cli._verify_python_310("/usr/bin/true"))

        fake_old = subprocess.CompletedProcess(args=["python3.9"], returncode=0, stdout="AGK_PY_OK:3.9\n", stderr="")
        with mock.patch.object(cli.subprocess, "run", return_value=fake_old):
            self.assertFalse(cli._verify_python_310("python3.9"))

        fake_ok = subprocess.CompletedProcess(args=["python3.12"], returncode=0, stdout="AGK_PY_OK:3.12\n", stderr="")
        with mock.patch.object(cli.subprocess, "run", return_value=fake_ok):
            self.assertTrue(cli._verify_python_310("python3.12"))

    def test_cli_remaining_antigravity_hook_group_protects_kit_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            agy_cfg = home / ".gemini" / "config"
            agy_cfg.mkdir(parents=True)
            r_inst = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["install", "--home", str(home)])
            self.assertEqual(r_inst.returncode, 0, r_inst.stderr + r_inst.stdout)

            hooks_json = agy_cfg / "hooks.json"
            data = json.loads(hooks_json.read_text(encoding="utf-8"))
            data["custom-guard"] = {
                "enabled": True,
                "PreInvocation": [
                    {
                        "type": "command",
                        "command": "python3 ~/.gemini/config/hooks/guardrails-kit/anti_drift_hook.py --host antigravity",
                    }
                ],
            }
            hooks_json.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

            r_un = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["uninstall", "--home", str(home)])
            self.assertEqual(r_un.returncode, 0, r_un.stderr + r_un.stdout)
            after = json.loads(hooks_json.read_text(encoding="utf-8"))
            self.assertNotIn("agent-guardrails-kit", after)
            self.assertIn("custom-guard", after)
            self.assertTrue((agy_cfg / "hooks" / "guardrails-kit" / "anti_drift_hook.py").is_file())
            self.assertIn("Antigravity (other hooks)", r_un.stdout)

    def test_cli_uninstall_preflight_rejects_manifest_target_replaced_by_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            agy_cfg = home / ".gemini" / "config"
            agy_cfg.mkdir(parents=True)
            r_inst = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["install", "--home", str(home)])
            self.assertEqual(r_inst.returncode, 0, r_inst.stderr + r_inst.stdout)

            policy_p = agy_cfg / "hooks" / "guardrails-kit" / "guardrails" / "policy.py"
            policy_p.unlink()
            policy_p.mkdir()  # Replaced manifest file with a directory!

            hooks_json = agy_cfg / "hooks.json"
            before_hooks = hooks_json.read_text(encoding="utf-8")

            r_un = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["uninstall", "--home", str(home)])
            self.assertEqual(r_un.returncode, 2)
            self.assertIn("not a regular file", r_un.stderr)
            self.assertEqual(hooks_json.read_text(encoding="utf-8"), before_hooks)
            self.assertTrue((agy_cfg / "hooks" / "guardrails-kit" / "self_protect_hook.py").is_file())

    def test_cli_version_and_explain_forwarding(self) -> None:
        r_ver = _run_py_isolated(KIT_ROOT / "guardrails" / "cli.py", ["version"])
        self.assertEqual(r_ver.returncode, 0)
        self.assertEqual(r_ver.stdout.strip(), "rottie 3.4.1")

        with tempfile.TemporaryDirectory() as td:
            r_exp = _run_py_isolated(
                KIT_ROOT / "guardrails" / "cli.py",
                ["explain", "--cmd", "git commit --no-verify", "--cwd", td, "--json"],
                env_extra={"AI_HOOK_STATE_DIR": td},
            )
            self.assertEqual(r_exp.returncode, 0, r_exp.stderr)
            payload = json.loads(r_exp.stdout)
            self.assertEqual(payload["decision"], "DENY")
            self.assertEqual(payload["rule_id"], "GIT_BYPASS_DENY")
            self.assertEqual(list(Path(td).iterdir()), [])

    def test_pyproject_metadata_zero_dependencies(self) -> None:
        pyproject = KIT_ROOT / "pyproject.toml"
        self.assertTrue(pyproject.is_file())
        raw = pyproject.read_text(encoding="utf-8")
        try:
            import tomllib  # Python 3.11+
        except ImportError:
            self.assertIn('name = "rottie"', raw)
            self.assertIn('version = "3.4.1"', raw)
            self.assertIn("dependencies = []", raw)
            return
        parsed = tomllib.loads(raw)
        proj = parsed["project"]
        self.assertEqual(proj["name"], "rottie")
        self.assertEqual(proj["version"], "3.4.1")
        self.assertEqual(proj["dependencies"], [])
        self.assertEqual(proj["requires-python"], ">=3.10")
        scripts = proj["scripts"]
        self.assertEqual(scripts["rottie"], "guardrails.cli:main")
        self.assertEqual(scripts["agent-guardrails-kit"], "guardrails.cli:main")
        self.assertEqual(scripts["guardrails-explain"], "guardrails.explain_cli:main")
        self.assertEqual(scripts["guardrails-lease"], "guardrails.lease_cli:main")
        self.assertEqual(scripts["ai-snap"], "guardrails.snapshot:main")

        # P0-01 regression: wheel force-include MUST list explicit regular files ONLY (no bare directories!)
        wheel_cfg = parsed["tool"]["hatch"]["build"]["targets"]["wheel"]
        force_inc = wheel_cfg["force-include"]
        bare_dirs = {"hooks", "bin", "skills", "templates", "probes", "scripts"}
        self.assertEqual(set(force_inc.keys()) & bare_dirs, set())
        self.assertGreaterEqual(len(force_inc), 21)
        for src_rel, dst_rel in force_inc.items():
            src_path = KIT_ROOT / src_rel
            self.assertTrue(src_path.is_file(), f"force-include source must be an existing file: {src_rel}")
            self.assertFalse(src_path.is_dir(), f"force-include source must NOT be a directory: {src_rel}")
            self.assertTrue(
                dst_rel.startswith("guardrails/_kit_data/"),
                f"force-include target must map under guardrails/_kit_data/: {dst_rel}",
            )

        sdist_excl = set(parsed["tool"]["hatch"]["build"]["targets"]["sdist"]["exclude"])
        self.assertIn("/hooks/.state", sdist_excl)
        self.assertIn("/hooks/.state/**", sdist_excl)
        self.assertIn("/hooks/local_guard_overrides.json", sdist_excl)
        self.assertIn("**/*.bak", sdist_excl)
        self.assertIn("**/*.bak-*", sdist_excl)
        self.assertIn("**/__pycache__", sdist_excl)
        self.assertIn("**/*.pyc", sdist_excl)


if __name__ == "__main__":
    unittest.main()
