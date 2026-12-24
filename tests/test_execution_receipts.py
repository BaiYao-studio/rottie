"""End-to-end ledger evidence and shell syntax regression checks."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from guardrails.ledger import record_post_tool, summarize_turn_v3, VERIFY_TIER_RELATED

with patch.dict(os.environ, AI_GUARDRAILS_ALLOW_DEV_ROOT="1"):
    import importlib.util
    spec = importlib.util.spec_from_file_location("stop_shell", ROOT / "hooks/stop_verify_gate.py")
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)


class CommandReceipts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.session = {"session_id": "sample", "cwd": str(self.root)}
        code = self.root / "checks.py"
        code.write_text("value = 1\n", encoding="utf8")
        (self.root / "test_checks.py").write_text(
            "import unittest\nclass Check(unittest.TestCase):\n def test_ok(self): self.assertEqual(1,1)\n",
            encoding="utf8")
        self.post("Write", {"file_path": str(code)}, {"exit_code": 0})
        self.assertTrue(self.summary()["had_code_edits"])
        time.sleep(.02)

    def post(self, name, inp, result):
        record_post_tool(dict(self.session, tool_name=name, tool_input=inp, tool_response=result),
                         explicit_host="codex", root=self.root)

    def summary(self):
        return summarize_turn_v3(self.session, explicit_host="codex", root=self.root)

    def run_real(self, args, name="mcp__crossnode__commands_exec"):
        proc = subprocess.run([sys.executable, *args], cwd=self.root, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = {"data": {"status": "succeeded", "result": {
            "exit_code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}}}
        self.post(name, dict(executable=sys.executable, args=args, cwd=str(self.root)),
                  {"content": [{"type": "text", "text": json.dumps(result)}]})
        self.assertEqual(self.summary()["last_verify_tier"], VERIFY_TIER_RELATED)
        self.assertIn("unittest", self.summary()["last_verify_cmd"])

    def test_direct_and_nested_failure(self):
        args = ["-I", "-B", "-X", "utf8", "-m", "unittest", "discover"]
        self.run_real(args)
        self.post("commands_exec", dict(executable="python", args=args),
                  {"exit_code": 0, "result": {"exit_code": 1, "stderr": "Ran 1 test\nOK"}})
        self.assertFalse(self.summary()["verified_after_code_edit"])

    def test_python_propagates_status(self):
        self.run_real(["-I", "-c", "import sys, subprocess\n"
                       "cmd=[sys.executable,'-m','unittest','discover']\n"
                       "result=subprocess.run(cmd, capture_output=True, text=True)\n"
                       "print(result.stderr)\nraise SystemExit(result.returncode)"], "crossnode_commands_exec")

    def test_checked_call(self):
        self.run_real(["-c", "import subprocess,sys; subprocess.run("
                       "[sys.executable,'-m','unittest','discover'], check=True)"], "commands_exec")

    def test_plain_shell_wrapper(self):
        cmd = "python -c \"import sys,subprocess;sys.exit(subprocess.call(['python','-m','unittest']))\""
        self.post("Bash", {"command": cmd}, {"exit_code": 0, "stderr": "Ran 1 test in 0.01s\nOK"})
        self.assertTrue(self.summary()["verified_after_code_edit"])

    def test_pytest_narrow_target(self):
        args = {"executable": "pytest", "args": ["tests/test_unrelated.py"]}
        self.post("commands_exec", args, {"exit_code": 0, "stdout": "1 passed in 0.1s"})
        self.assertTrue(self.summary()["verified_after_code_edit"])
        self.assertFalse(self.summary()["last_verify_related"])

    def test_split_receipt(self):
        op = "op_12345678-aaaa-bbbb-cccc-123456789abc"
        summary = "Ran 1 test in 0.01s\nOK"
        args = {"executable": "python", "args": ["-m", "unittest", "discover"]}
        result = {"exit_code": 0, "output": {"stdout_end_offset": 0, "stderr_end_offset": len(summary)}}
        self.post("commands_exec", args, {"data": {"id": op, "status": "succeeded", "result": result}})
        self.assertFalse(self.summary()["verified_after_code_edit"])

        def collect(key, text, **extra):
            self.post("commands_output", {"operation_id": key, "stdout_offset": 0, "stderr_offset": 0},
                      {"data": dict(operation_id=key, status="succeeded", stdout="", stderr=text, **extra)})

        collect(op + "a", summary)
        collect(op, "Ran 1 test\nOK")
        collect(op, summary, truncated=True)
        self.assertFalse(self.summary()["verified_after_code_edit"])
        collect(op, summary)
        self.assertEqual(self.summary()["last_verify_tier"], VERIFY_TIER_RELATED)
        self.post("Write", {"file_path": str(self.root / "checks.py")}, {"exit_code": 0})
        time.sleep(.02)
        collect(op, summary)
        self.assertFalse(self.summary()["verified_after_code_edit"])

    def test_async_status(self):
        op = "op_22222222-aaaa-bbbb-cccc-123456789abc"
        cmd = dict(executable="pytest", args=[])
        self.post("commands_exec", cmd, {"data": {"id": op, "status": "running"}})
        text = "1 passed in 0.1s"
        out = {"data": dict(operation_id=op, status="succeeded", stdout=text, stderr="")}
        self.post("commands_output", {"operation_id": op}, out)
        self.assertFalse(self.summary()["verified_after_code_edit"])
        result = {"exit_code": 0, "output": {"stdout_end_offset": len(text), "stderr_end_offset": 0}}
        self.post("commands_status", {"operation_id": op},
                  {"data": {"id": op, "status": "succeeded", "result": result}})
        self.post("commands_output", {"operation_id": op}, out)
        self.assertTrue(self.summary()["verified_after_code_edit"])

    def test_no_evidence(self):
        for result in [
            {"exit_code": 0}, {"status": "running", "exit_code": 0, "stdout": "Ran 1 test\nOK"},
            {"exit_code": 0, "stderr": "Ran 0 tests\nOK"},
            {"exit_code": 0, "stderr": "Ran 2 tests\nOK (skipped=2)"},
            {"exit_code": 0, "stderr": "Ran 1 test\nFAILED (failures=1)"},
            {"exit_code": 0, "stdout": "OK"}, {"stdout": "Ran 1 test\nOK"},
            {"exit_code": 0, "timed_out": True, "stdout": "Ran 1 test\nOK"},
        ]:
            with self.subTest(result=result):
                self.post("commands_exec", dict(executable="python", args=["-m", "unittest"]), result)
                self.assertFalse(self.summary()["verified_after_code_edit"])

    def test_no_masking_or_fake_wrappers(self):
        call = "subprocess.run(['python','-m','pytest']"
        for args in [
            ["-m","pytest","--collect-only"], ["-m","pytest --collect-only"],
            ["-c", "print('pytest')"], ["test_ok.py"], ["-m","pytest","--help"],
            *[["-c", "import sys,subprocess\n" + code] for code in [
                call + ")", call + ");sys.exit(0)", "r="+call+");sys.exit(r.returncode or 0)",
                "if False: "+call+",check=True)", call+",check=True,shell=True)",
                "try:\n "+call+",check=True)\nexcept: pass",
                call+",check=True);print('1 passed')", "raise SystemExit(0)\n"+call+",check=True)",
                "subprocess.run(['pytest','--collect-only'],check=True)",
                "subprocess.run(['echo','pytest'],check=True)",
            ]],
        ]:
            with self.subTest(args=args):
                self.post("commands_exec", dict(executable="python", args=args),
                          {"exit_code": 0, "stdout": "1 passed in 0.1s"})
                self.assertFalse(self.summary()["verified_after_code_edit"])


class ShellSyntax(unittest.TestCase):
    def check(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "shell sample.sh"
            p.write_bytes(body)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                problems = gate._check_syntax({p}, time.monotonic() + 6)
            return problems, err.getvalue()

    def test_live_bash(self):
        problems, err = self.check(b"echo ok\n")
        self.assertFalse(problems)
        if err:
            self.assertIn("未检查", err)
            self.assertEqual(self.check(b"if then\n")[0], [])
        else:
            self.assertIn("Shell 语法错误", str(self.check(b"if then\n")[0]))

    def test_unusable_launcher(self):
        stub = subprocess.CompletedProcess([], 1, "no distro".encode("utf-16le"), b"")
        with patch.object(gate.subprocess, "run", return_value=stub):
            problems, warning = self.check(b"echo ok\n")
        self.assertFalse(problems)
        self.assertIn("未检查", warning)

    def test_false_success_is_not_a_shell(self):
        with patch.object(gate.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"", b"")):
            problems, warning = self.check(b"if then\n")
        self.assertFalse(problems)
        self.assertIn("未检查", warning)
