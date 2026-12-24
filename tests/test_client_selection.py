"""Public CLI regression tests. No installed clients or network required."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLIENTS = dict(antigravity=".gemini/config", codex=".codex", claude=".claude", cursor=".cursor")
SKILLS = {"clean-handoff", "deep-research", "verify-harness", "blast-radius", "rule-hygiene"}


def tree(root):
    return {p.relative_to(root): (p.read_bytes() if p.is_file() else None, p.stat().st_mtime_ns)
            for p in root.rglob("*")}


class ClientSelection(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve() / "trial home"
        self.home.mkdir()

    def cli(self, *args, code=0):
        env = dict(os.environ, HOME=str(self.home), USERPROFILE=str(self.home),
                   CODEX_HOME=str(self.home / "ignored"), AI_HOOK_STATE_DIR=str(self.home / "state"))
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-X", "utf8", str(ROOT / "guardrails/cli.py"),
             *args, "--home", str(self.home)], env=env, cwd=self.home, capture_output=True,
            encoding="utf-8", timeout=60)
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, code, output)
        return output

    def test_single_clients(self):
        for client, folder in CLIENTS.items():
            with self.subTest(client=client), tempfile.TemporaryDirectory(dir=self.home.parent) as temp:
                self.home = Path(temp)
                target = self.home / folder
                target.mkdir(parents=True)
                self.cli("install")
                before = tree(self.home)
                out = self.cli("doctor")
                self.assertEqual(out.count("未安装/跳过"), 3, out)
                self.assertIn("尚未初始化", out)
                self.assertFalse((self.home / "state").exists())
                self.assertEqual(before, tree(self.home))
                kit = target / "hooks/guardrails-kit"
                self.assertTrue((kit / "self_protect_hook.py").is_file())
                self.cli("uninstall", "--remove-skills")
                self.assertFalse(kit.exists())

    def test_trial_and_shared_skills(self):
        for folder in CLIENTS.values():
            (self.home / folder).mkdir(parents=True)
        other = [self.home / CLIENTS[k] for k in ("antigravity", "codex", "claude")]
        for folder in other:
            (folder / "note").write_bytes(b"keep")
        before = list(map(tree, other))
        self.cli("install", "--client", "cursor")
        self.assertEqual(before, list(map(tree, other)))
        self.cli("doctor")
        skills = self.home / ".agents/skills"
        files = json.loads((skills / ".guardrails_kit_manifest.json").read_bytes())["files"]
        self.assertEqual(set(files), {f"{name}/SKILL.md" for name in SKILLS})
        for name, sha in files.items():
            data = (skills / name).read_bytes()
            self.assertEqual(data, (ROOT / "skills" / name).read_bytes())
            self.assertEqual(hashlib.sha256(data).hexdigest(), sha)
        self.cli("uninstall", "--client", "cursor", "--remove-skills")
        self.assertFalse((self.home / ".cursor/hooks/guardrails-kit").exists())
        self.assertEqual(before, list(map(tree, other)))
        self.assertFalse(list(skills.glob("*/SKILL.md")))

    def test_multiple_and_cross_host_ref(self):
        for folder in CLIENTS.values():
            (self.home / folder).mkdir(parents=True)
        selection = ("--client", "codex", "--client", "cursor")
        self.cli("install", *selection)
        kits = [self.home / folder / "hooks/guardrails-kit" for folder in CLIENTS.values()]
        self.assertEqual([p.is_dir() for p in kits], [False, True, False, True])
        config = self.home / ".claude/settings.json"
        config.write_text(json.dumps({"hooks": {"Stop": [{"hooks": [
            {"command": f'python -I "{kits[1] / "stop_verify_gate.py"}"'}]}]}}), encoding="utf-8")
        before = tree(self.home / ".claude")
        self.assertIn("still references", self.cli("uninstall", "--client", "codex"))
        self.assertEqual(before, tree(self.home / ".claude"))
        self.assertTrue((kits[1] / "stop_verify_gate.py").exists())
        config.unlink()
        self.cli("uninstall", "--client", "codex")
        self.assertFalse(kits[1].exists())
        self.assertTrue(kits[3].exists())

    def test_no_fallback(self):
        (self.home / ".codex").mkdir()
        for name in ("cursor", "typo"):
            self.cli("install", "--client", name, code=2)
            self.assertEqual(list(self.home.rglob("*")), [self.home / ".codex"])

    def test_local_edits_and_broken_state(self):
        folder = self.home / ".cursor"
        folder.mkdir()
        self.cli("install")
        state = self.home / "state"
        state.mkdir()
        (state / "guardrails.db").write_bytes(b"broken database")
        self.assertIn("guardrails.db", self.cli("doctor", code=1))
        (state / "guardrails.db").unlink()
        config = folder / "hooks.json"
        config.write_bytes(b"{")
        self.cli("doctor", code=1)
        config.unlink()
        hook = folder / "hooks/guardrails-kit/self_protect_hook.py"
        skill = self.home / ".agents/skills/blast-radius/SKILL.md"
        for path in (hook, skill):
            path.write_bytes(b"my edits")
        self.cli("install")
        self.assertIn("self_protect_hook.py", self.cli("doctor", code=1))
        self.cli("uninstall", "--remove-skills")
        for path in (hook, skill):
            self.assertEqual(path.read_bytes(), b"my edits")

    def test_explicit_codex_home_and_partial_wiring(self):
        custom = self.home / "custom"
        custom.mkdir()
        args = ("--codex-home", str(custom))
        self.cli("install", "--client", "codex", *args)
        self.assertIn("Codex", self.cli("doctor", *args))
        self.assertFalse((self.home / ".codex").exists())
        config = custom / "hooks.json"
        hook = custom / "hooks/guardrails-kit/stop_verify_gate.py"
        config.write_text(json.dumps({"hooks": {"Stop": [{"command": f'python -I "{hook}"'}]}}),
                          encoding="utf-8")
        self.assertIn("PreToolUse", self.cli("doctor", *args, code=1))
        config.write_bytes(b'{"hooks":[]}')
        self.cli("uninstall", "--client", "codex", *args, code=2)
        self.assertTrue(hook.is_file())
