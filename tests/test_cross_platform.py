#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cross-platform test suite for Agent Guardrails Kit v2 (Windows / macOS / Linux).

Zero third-party dependencies (Python 3.10+ stdlib unittest only).
All hook invocations run in isolated `python -I -X utf8` mode.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
HOOKS_DIR = KIT_ROOT / "hooks"
SCRIPTS_DIR = KIT_ROOT / "scripts"
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from guardrails.secrets_scanner import scan_paths  # noqa: E402


def run_hook(script: Path, payload: dict, env: dict[str, str] | None = None) -> tuple[int, str, str]:
    run_env = os.environ.copy()
    run_env.setdefault("AI_GUARDRAILS_ALLOW_DEV_ROOT", "1")
    if env:
        run_env.update(env)
    proc = subprocess.run(
        [sys.executable, "-I", "-X", "utf8", str(script)],
        input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        capture_output=True,
        timeout=15,
        env=run_env,
    )
    return (
        proc.returncode,
        proc.stdout.decode("utf-8", errors="replace").strip(),
        proc.stderr.decode("utf-8", errors="replace").strip(),
    )


class TestStaticAndPrivacy(unittest.TestCase):
    def test_all_python_files_compile(self) -> None:
        py_files = list(KIT_ROOT.rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 12)
        for p in py_files:
            compile(p.read_text(encoding="utf-8-sig"), str(p), "exec")

    def test_all_json_files_valid(self) -> None:
        json_files = list(KIT_ROOT.rglob("*.json"))
        self.assertGreaterEqual(len(json_files), 2)
        for p in json_files:
            json.loads(p.read_text(encoding="utf-8-sig"))

    def test_zero_secrets_or_personal_leaks_in_kit(self) -> None:
        hits = scan_paths([KIT_ROOT], ignore_names={"test_cross_platform.py", "test_redteam_v2.py"})
        self.assertEqual(hits, [], f"Secret hits in OSS kit: {hits}")
        import re as _re
        hardcoded_user = _re.compile(r"(?:C:\\Users\\|/Users/)[A-Za-z0-9_.-]+(?:\\|/)", _re.I)
        for p in KIT_ROOT.rglob("*"):
            if not p.is_file() or "__pycache__" in p.parts or p.name in ("test_cross_platform.py", "test_redteam_v2.py"):
                continue
            if p.suffix.lower() in {".py", ".ps1", ".sh", ".json", ".md", ".yml", ".yaml", ".txt"}:
                txt = p.read_text(encoding="utf-8", errors="replace")
                m = hardcoded_user.search(txt)
                self.assertIsNone(m, f"Hardcoded personal user path {m.group(0) if m else ''} in {p}")


class TestInstallersIdempotentEndToEnd(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows PowerShell installer test")
    def test_windows_install_twice_idempotent_and_uninstall(self) -> None:
        ps = shutil.which("powershell") or shutil.which("pwsh")
        self.assertIsNotNone(ps)
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".gemini" / "config").mkdir(parents=True)
            (home / ".codex").mkdir(parents=True)
            (home / ".claude").mkdir(parents=True)
            (home / ".gemini" / "config" / "hooks.json").write_text(
                json.dumps({"existing-hook": {"enabled": True}}),
                encoding="utf-8",
            )
            env = os.environ.copy()
            env["USERPROFILE"] = str(home)
            env["HOME"] = str(home)
            env.pop("CODEX_HOME", None)

            # Run 1
            r1 = subprocess.run(
                [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(KIT_ROOT / "install.ps1")],
                capture_output=True, timeout=30, env=env,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr.decode("utf-8", errors="replace"))
            agy_agents = home / ".gemini" / "config" / "AGENTS.md"
            claude_md = home / ".claude" / "CLAUDE.md"
            h1_agy = hashlib.sha256(agy_agents.read_bytes()).hexdigest()
            h1_claude = hashlib.sha256(claude_md.read_bytes()).hexdigest()

            # Verify isolated `-I`, PostToolUse, and full 3-host deployment
            hooks_data = json.loads((home / ".gemini" / "config" / "hooks.json").read_text(encoding="utf-8"))
            self.assertIn("existing-hook", hooks_data)
            kit_cfg = hooks_data["agent-guardrails-kit"]
            self.assertIn("PostToolUse", kit_cfg)
            self.assertIn(" -I ", json.dumps(kit_cfg))
            self.assertTrue((home / ".codex" / "hooks" / "guardrails-kit" / "self_protect_hook.py").is_file())
            self.assertTrue((home / ".codex" / "hooks" / "guardrails-kit" / "guardrails" / "policy.py").is_file())
            self.assertTrue((home / ".codex" / "hooks" / "guardrails-kit" / "bin" / "guardrails-lease.cmd").is_file())
            self.assertTrue((home / ".codex" / "hooks" / "guardrails-kit" / "probes" / "probe_hosts.py").is_file())
            self.assertTrue((home / ".codex" / "hooks" / "guardrails-kit" / "dual_guard_rules.json").is_file())
            self.assertTrue((home / ".claude" / "hooks" / "guardrails-kit" / "stop_verify_gate.py").is_file())

            # Run 2: MUST be idempotent (fixes P1-6 duplicate rule append bug!)
            r2 = subprocess.run(
                [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(KIT_ROOT / "install.ps1")],
                capture_output=True, timeout=30, env=env,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr.decode("utf-8", errors="replace"))
            self.assertEqual(hashlib.sha256(agy_agents.read_bytes()).hexdigest(), h1_agy)
            self.assertEqual(hashlib.sha256(claude_md.read_bytes()).hexdigest(), h1_claude)

            # Uninstall removes all 3 guardrails-kit dirs while preserving existing-hook & rules
            ru = subprocess.run(
                [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(KIT_ROOT / "uninstall.ps1")],
                capture_output=True, timeout=30, env=env,
            )
            self.assertEqual(ru.returncode, 0, ru.stderr.decode("utf-8", errors="replace"))
            after = json.loads((home / ".gemini" / "config" / "hooks.json").read_text(encoding="utf-8"))
            self.assertIn("existing-hook", after)
            self.assertNotIn("agent-guardrails-kit", after)
            self.assertFalse((home / ".gemini" / "config" / "hooks" / "guardrails-kit").exists())
            self.assertFalse((home / ".codex" / "hooks" / "guardrails-kit").exists())
            self.assertFalse((home / ".claude" / "hooks" / "guardrails-kit").exists())
            self.assertTrue(agy_agents.is_file())
            self.assertTrue(claude_md.is_file())
            self.assertTrue((home / ".agents" / "skills" / "deep-research" / "SKILL.md").is_file())

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell custom CODEX_HOME test")
    def test_windows_custom_codex_home_install_and_uninstall(self) -> None:
        ps = shutil.which("powershell") or shutil.which("pwsh")
        self.assertIsNotNone(ps)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            custom_codex = root / "custom_codex_home"
            (home / ".gemini" / "config").mkdir(parents=True)
            (home / ".codex").mkdir(parents=True)
            (home / ".claude").mkdir(parents=True)
            custom_codex.mkdir(parents=True)
            (home / ".gemini" / "config" / "hooks.json").write_text(
                json.dumps({"existing-hook": {"enabled": True}}),
                encoding="utf-8",
            )
            env = os.environ.copy()
            env["USERPROFILE"] = str(home)
            env["HOME"] = str(home)
            env["CODEX_HOME"] = str(custom_codex)

            r_inst = subprocess.run(
                [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(KIT_ROOT / "install.ps1")],
                capture_output=True, timeout=30, env=env,
            )
            self.assertEqual(r_inst.returncode, 0, r_inst.stderr.decode("utf-8", errors="replace"))
            self.assertTrue((custom_codex / "hooks" / "guardrails-kit" / "self_protect_hook.py").is_file())
            self.assertTrue((custom_codex / "AGENTS.md").is_file())
            self.assertFalse((home / ".codex" / "hooks" / "guardrails-kit").exists())
            self.assertTrue((home / ".gemini" / "config" / "hooks" / "guardrails-kit").is_dir())
            self.assertTrue((home / ".claude" / "hooks" / "guardrails-kit").is_dir())
            self.assertTrue((home / ".agents" / "skills" / "deep-research" / "SKILL.md").is_file())

            r_un = subprocess.run(
                [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(KIT_ROOT / "uninstall.ps1"), "-RemoveSkills"],
                capture_output=True, timeout=30, env=env,
            )
            self.assertEqual(r_un.returncode, 0, r_un.stderr.decode("utf-8", errors="replace"))
            out_txt = r_un.stdout.decode("utf-8", errors="replace")
            self.assertIn("Removed:", out_txt)
            self.assertIn("Preserved", out_txt)
            after = json.loads((home / ".gemini" / "config" / "hooks.json").read_text(encoding="utf-8"))
            self.assertIn("existing-hook", after)
            self.assertNotIn("agent-guardrails-kit", after)
            self.assertFalse((home / ".gemini" / "config" / "hooks" / "guardrails-kit").exists())
            self.assertFalse((custom_codex / "hooks" / "guardrails-kit").exists())
            self.assertFalse((home / ".claude" / "hooks" / "guardrails-kit").exists())
            self.assertFalse((home / ".agents" / "skills" / "deep-research" / "SKILL.md").exists())
            self.assertFalse((home / ".agents" / "skills" / "clean-handoff" / "SKILL.md").exists())
            self.assertTrue((custom_codex / "AGENTS.md").is_file())

    @unittest.skipUnless(os.name != "nt", "macOS / Linux bash installer test")
    def test_unix_install_twice_idempotent_and_uninstall(self) -> None:
        bash = shutil.which("bash")
        self.assertIsNotNone(bash)
        for sh_script in ("install.sh", "uninstall.sh"):
            r_chk = subprocess.run([bash, "-n", str(KIT_ROOT / sh_script)], capture_output=True, timeout=10)
            self.assertEqual(r_chk.returncode, 0, r_chk.stderr.decode("utf-8", errors="replace"))

        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".gemini" / "config").mkdir(parents=True)
            (home / ".codex").mkdir(parents=True)
            (home / ".claude").mkdir(parents=True)
            (home / ".gemini" / "config" / "hooks.json").write_text(
                json.dumps({"existing-hook": {"enabled": True}}),
                encoding="utf-8",
            )
            env = os.environ.copy()
            env["HOME"] = str(home)
            env.pop("CODEX_HOME", None)
            r1 = subprocess.run([bash, str(KIT_ROOT / "install.sh")], capture_output=True, timeout=30, env=env)
            self.assertEqual(r1.returncode, 0, r1.stderr.decode("utf-8", errors="replace"))
            agy_agents = home / ".gemini" / "config" / "AGENTS.md"
            h1 = hashlib.sha256(agy_agents.read_bytes()).hexdigest()
            r2 = subprocess.run([bash, str(KIT_ROOT / "install.sh")], capture_output=True, timeout=30, env=env)
            self.assertEqual(r2.returncode, 0, r2.stderr.decode("utf-8", errors="replace"))
            self.assertEqual(hashlib.sha256(agy_agents.read_bytes()).hexdigest(), h1)
            ru = subprocess.run([bash, str(KIT_ROOT / "uninstall.sh")], capture_output=True, timeout=30, env=env)
            self.assertEqual(ru.returncode, 0, ru.stderr.decode("utf-8", errors="replace"))
            after = json.loads((home / ".gemini" / "config" / "hooks.json").read_text(encoding="utf-8"))
            self.assertIn("existing-hook", after)
            self.assertNotIn("agent-guardrails-kit", after)
            self.assertFalse((home / ".gemini" / "config" / "hooks" / "guardrails-kit").exists())
            self.assertFalse((home / ".codex" / "hooks" / "guardrails-kit").exists())
            self.assertFalse((home / ".claude" / "hooks" / "guardrails-kit").exists())

    @unittest.skipUnless(os.name != "nt", "macOS / Linux custom CODEX_HOME bash test")
    def test_unix_custom_codex_home_install_and_uninstall(self) -> None:
        bash = shutil.which("bash")
        self.assertIsNotNone(bash)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            custom_codex = root / "custom_codex_home"
            (home / ".gemini" / "config").mkdir(parents=True)
            (home / ".codex").mkdir(parents=True)
            (home / ".claude").mkdir(parents=True)
            custom_codex.mkdir(parents=True)
            (home / ".gemini" / "config" / "hooks.json").write_text(
                json.dumps({"existing-hook": {"enabled": True}}),
                encoding="utf-8",
            )
            env = os.environ.copy()
            env["HOME"] = str(home)
            env["CODEX_HOME"] = str(custom_codex)

            r_inst = subprocess.run([bash, str(KIT_ROOT / "install.sh")], capture_output=True, timeout=30, env=env)
            self.assertEqual(r_inst.returncode, 0, r_inst.stderr.decode("utf-8", errors="replace"))
            self.assertTrue((custom_codex / "hooks" / "guardrails-kit" / "self_protect_hook.py").is_file())
            self.assertTrue((custom_codex / "AGENTS.md").is_file())
            self.assertFalse((home / ".codex" / "hooks" / "guardrails-kit").exists())

            r_un = subprocess.run(
                [bash, str(KIT_ROOT / "uninstall.sh"), "--remove-skills"],
                capture_output=True, timeout=30, env=env,
            )
            self.assertEqual(r_un.returncode, 0, r_un.stderr.decode("utf-8", errors="replace"))
            after = json.loads((home / ".gemini" / "config" / "hooks.json").read_text(encoding="utf-8"))
            self.assertIn("existing-hook", after)
            self.assertNotIn("agent-guardrails-kit", after)
            self.assertFalse((home / ".gemini" / "config" / "hooks" / "guardrails-kit").exists())
            self.assertFalse((custom_codex / "hooks" / "guardrails-kit").exists())
            self.assertFalse((home / ".claude" / "hooks" / "guardrails-kit").exists())
            self.assertFalse((home / ".agents" / "skills" / "deep-research" / "SKILL.md").exists())
            self.assertFalse((home / ".agents" / "skills" / "clean-handoff" / "SKILL.md").exists())


class TestBlindReviewCli(unittest.TestCase):
    def test_rejects_unsafe_model_name(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-I", "-X", "utf8", str(SCRIPTS_DIR / "blind-review.py"), "--text", "hi", "--model", "bad;rm -rf"],
            capture_output=True,
            timeout=10,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Invalid --model value", proc.stderr.decode("utf-8", errors="replace"))

    def test_package_version_matches_cli(self) -> None:
        from guardrails import __version__
        from guardrails.cli import VERSION
        self.assertEqual(__version__, VERSION)

    @unittest.skipUnless(os.name == "nt", "Windows Codex PowerShell command test")
    def test_codex_powershell_absolute_python(self) -> None:
        shell = shutil.which("pwsh") or shutil.which("powershell")
        self.assertIsNotNone(shell)
        with tempfile.TemporaryDirectory(prefix="hook probe ") as td:
            root = Path(td) / ".codex/hooks/guardrails-kit"
            root.mkdir(parents=True)
            for name in ("docs/setup.md", "docs/setup_zh.md"):
                text = (KIT_ROOT / name).read_text(encoding="utf-8-sig")
                token = re.search(r"`(& 'C:/Program Files/Python312/python.exe')`", text)
                self.assertIsNotNone(token)
                python = token.group(1).replace("C:/Program Files/Python312/python.exe",
                                                Path(sys.executable).as_posix().replace("'", "''"))
                hooks = json.loads(re.search(r"```json\s*\n(.*?)\n```", text, re.S).group(1))["hooks"]
                self.assertEqual(set(hooks), {"UserPromptSubmit", "PreCompact", "PostCompact", "PreToolUse", "PostToolUse", "Stop"})
                for event, groups in hooks.items():
                    cmd = groups[0]["hooks"][0]["command"]
                    script = re.search(r"/([a-z_]+\.py)\"", cmd).group(1)
                    (root / script).write_text("import sys; print(sys.flags.isolated, sys.argv[1:])", encoding="utf-8")
                    cmd = cmd.replace("<PYTHON>", python).replace("<HOME>", Path(td).as_posix())
                    run = subprocess.run([shell, "-NoProfile", "-Command", cmd],
                                         capture_output=True, text=True, timeout=15)
                    self.assertEqual(run.returncode, 0, (event, run.stderr))
                    self.assertEqual(run.stdout.strip(), "1 ['--host', 'codex']")

    def test_readme_json_wiring_parity_and_powershell_matcher(self) -> None:
        def _blocks(name: str) -> list[dict]:
            text = (KIT_ROOT / name).read_text(encoding="utf-8-sig")
            return [json.loads(b) for b in re.findall(r"```json\s*\n(.*?)\n```", text, re.S)]

        en = _blocks("docs/setup.md")
        zh = _blocks("docs/setup_zh.md")
        self.assertEqual(len(en), 3)
        self.assertEqual(en, zh)
        claude_pre = en[1]["hooks"]["PreToolUse"][0]
        self.assertEqual(en[2].get("version"), 1)
        self.assertTrue(en[2]["hooks"]["preToolUse"][0].get("failClosed"))
        matcher = re.compile(claude_pre["matcher"])
        for tool in ("Bash", "PowerShell", "Write", "Edit", "MultiEdit", "NotebookEdit", "mcp__fastsh__run"):
            self.assertIsNotNone(matcher.fullmatch(tool), f"Claude PreToolUse matcher missed {tool}")
        self.assertEqual(claude_pre["hooks"][0].get("onFailure"), "block")


if __name__ == "__main__":
    unittest.main()
