#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Comprehensive tests for v3.3 cross-ecosystem verify whitelist & extra_verify_commands."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

KIT_DIR = Path(__file__).resolve().parent.parent
if str(KIT_DIR) not in sys.path:
    sys.path.insert(0, str(KIT_DIR))

from guardrails.db import connect  # noqa: E402
from guardrails.ledger import (  # noqa: E402
    HOLLOW_VERIFY_OUT_RE,
    _is_hollow_verify_output,
    _is_verify_command,
    _segment_is_verify,
    record_post_tool,
    reset_turn,
)


class TestVerifyWhitelist(unittest.TestCase):
    def test_cross_ecosystem_positive_commands(self) -> None:
        valid_cmds = [
            # Python runner wrappers
            "uv run pytest",
            "uv run --frozen pytest tests/ -v",
            "uv run --with pytest -- pytest -q",
            "uv run -m pytest tests/",
            "uv run -m guardrails.doctor",
            "poetry run pytest",
            "poetry run -- pytest tests/",
            "pdm run pytest",
            "pipenv run pytest",
            "hatch run pytest",
            # JS/TS runner wrappers & runtimes
            "npx vitest run",
            "npx -y vitest run",
            "npx jest",
            "pnpx vitest",
            "bunx vitest",
            "bun test",
            "bun run test",
            "bun run test:unit",
            "deno test",
            "deno test --allow-read",
            "deno check main.ts",
            "deno lint",
            "npm test",
            "npm run test",
            "npm run test:unit",
            "npm run check:types",
            "npm run lint:ci",
            "npm run typecheck",
            "npm run verify",
            "npm run build",
            "pnpm --filter web test",
            "pnpm test:unit",
            "yarn lint",
            "yarn run test",
            # Direct verify heads & Windows extensions
            "pytest tests/ -v",
            "pytest.exe -q",
            "mypy src/",
            "ruff check .",
            "flake8 src/",
            "pylint src/",
            "pyright",
            "eslint.cmd src/",
            "tsc --noEmit",
            "vitest run",
            "jest --ci",
            "mocha",
            "biome check .",
            "oxlint",
            "ctest",
            "ctest --output-on-failure",
            "ctest -V",
            "rspec",
            "bundle exec rspec",
            "bundle exec -- rspec spec/",
            "phpunit",
            "golangci-lint run",
            "go-test ./...",
            # Build & test ecosystems
            "make test",
            "make -j test",
            "make -j 4 test",
            "make -C sub check",
            "make ENV=ci verify",
            "gmake lint",
            "just test",
            "just --justfile Justfile ci",
            "dotnet test",
            "dotnet build",
            "mvn test",
            "mvn -B clean verify",
            r".\mvnw.cmd test",
            "./gradlew test",
            r".\gradlew.bat test",
            "./gradlew :app:check",
            "gradle test",
            "cargo test -v",
            "cargo +nightly clippy",
            "go test -v ./...",
            "go vet ./...",
            "mix test",
            "swift test",
            "swift build",
            "zig test src/main.zig",
            "zig build test",
            # Python -m & direct test/verifier scripts
            "python -I -S -X utf8 -m guardrails.doctor",
            "python -I -S -X utf8 -m guardrails.secrets_scanner .",
            'python -I -S -X utf8 -m unittest discover -s tests -p "test_verify_whitelist.py" -v',
            "python -m pytest -c pyproject.toml",
            "python -m py_compile app.py",
            "python -m compileall src/",
            "python -m mypy src/",
            "python -m ruff check .",
            "python3.12 -m pytest",
            "py -3 -m pytest",
            "pytest -H tests/",
            "python -I -S -X utf8 guardrails/secrets_scanner.py .",
            "python -W ignore scripts/doctor.py",
            "python scripts/probe_hosts.py",
            "python scripts/blind-review.py",
            "python guardrails/doctor.py",
            # Shell syntax check & PowerShell drift check
            "bash -n scripts/deploy.sh",
            "bash -C -n scripts/deploy.sh",
            "sh -n scripts/deploy.sh",
            "powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify-guardrails.ps1",
        ]
        for cmd in valid_cmds:
            with self.subTest(cmd=cmd):
                self.assertTrue(
                    _is_verify_command([(cmd, "")]),
                    f"Expected valid verify command to be ACCEPTED: {cmd!r}",
                )

    def test_negative_and_anti_laundering_cases(self) -> None:
        invalid_cmds = [
            # Non-verify make/just/package/build targets
            "make deploy",
            "make clean",
            "make test deploy",
            "make -n test",
            "just deploy",
            "just --list",
            "just -l",
            "npm run deploy",
            "npm install",
            "npm -v",
            "bun run deploy",
            "deno run test.ts",
            "cargo run test",
            "go run test_helper.go",
            "dotnet run",
            "zig build",
            "zig build run",
            "zig run main.zig",
            "./gradlew clean",
            "./gradlew assemble -x test",
            "mvn deploy",
            "mix phx.server",
            "swift run",
            # Tightened Python script matching & dynamic eval rejection
            "python foo.py --tag test_x",
            "python tests/test_dir/helper.py",
            "python test_notes.txt",
            "python tests/test_smoke.py",
            "python tests/smoke_test.py",
            "python test_ok.py",
            "python -c \"print('test_ok.py')\"",
            "python -Ic \"import unittest\"",
            "python -",
            "uv run python -c \"print('test_ok.py')\"",
            # Wrapper abuse / empty / eval / over-nesting
            "uv run",
            "poetry run",
            "npx",
            "npx -c \"vitest run\"",
            "npx --call \"vitest run\"",
            "npx -e \"console.log(1)\"",
            "npx --eval \"console.log(1)\"",
            "uv run -e dev pytest",
            "uv run echo pytest",
            "uv run uv run uv run uv run pytest",
            # Exit-code laundering
            "make test || true",
            "uv run pytest && echo ok",
            "npx vitest run | tail -n 5",
            "dotnet test ; exit 0",
            "mvn test 2>/dev/null",
            "./gradlew test > nul",
            # Hollow flags & version / dry-run / list checks (Codex L2 Round-1 & Round-2)
            "uv run pytest --co",
            "uv run pytest --collect-only",
            "pytest --collectonly",
            "python -m pytest --fixtures-per-test",
            "uv run --help pytest",
            "uv run --unknown-flag pytest",
            "uv run -P pytest",
            "npx vitest --version",
            "npx vitest -v",
            "npx -v vitest",
            "tsc -v",
            "eslint -v",
            "jest -v",
            "rspec -v",
            "pytest -V",
            "mypy -V",
            "python -V",
            "python -VV -m pytest",
            "python -Xdevmode=m pytest",
            'python3.12 -c "print(1)"',
            'pytest "unclosed',
            "ruff version",
            "biome version",
            "go version",
            "cargo --version",
            "cargo test --no-run",
            "mvn test -DskipTests",
            "mvn test -DskipTests=true",
            "mvnw verify -Dmaven.test.skip=true",
            "ctest -N",
            "ctest --show-only",
            "gradle test --dry-run",
            "gradlew -m test",
            "make -sn test",
            "make -nk test",
            "just -n test",
            "go test -run '^$' ./...",
            "go test -run=^$ ./...",
            'go test -run "" ./...',
            "go test -list . ./...",
            "bash ordinary.sh -n",
            "bash -n +n ordinary.sh",
            "bash -n",
            "bash -lc 'echo pytest'",
            "sh -ec 'pytest'",
            "pwsh -File ordinary.ps1 verify-guardrails",
            "pwsh -File unrelated-verify-guardrails-demo.ps1",
            "echo pytest",
        ]
        for cmd in invalid_cmds:
            with self.subTest(cmd=cmd):
                self.assertFalse(
                    _is_verify_command([(cmd, "")]),
                    f"Expected non-verify/laundered/hollow command to be REJECTED: {cmd!r}",
                )

    def test_extra_verify_commands_from_local_config(self) -> None:
        with tempfile.TemporaryDirectory(prefix="verify_extra_") as td:
            cfg_path = Path(td) / "local_guard_overrides.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "extra_verify_commands": [
                            r"\./scripts/test_all\.sh(?:\s+.*)?",
                            r"my_custom_verify(?:\s+.*)?",
                            r"verify-project.*",
                            r"python.*",
                            "[invalid-regex(",  # must be silently skipped
                        ]
                    }
                ),
                encoding="utf-8",
            )
            with patch.dict(os.environ, {"AI_GUARD_LOCAL_CONFIG": str(cfg_path)}):
                self.assertTrue(_is_verify_command([("./scripts/test_all.sh", "")]))
                self.assertTrue(_is_verify_command([("./scripts/test_all.sh --fast", "")]))
                self.assertTrue(_is_verify_command([("my_custom_verify --suite smoke", "")]))
                self.assertTrue(_is_verify_command([("verify-project --fast", "")]))

                # Anti-laundering, non-verify heads, hollow flags, fullmatch, and dynamic eval MUST STILL reject
                for bad in (
                    "my_custom_verify || true",
                    "my_custom_verify | tail -n 5",
                    "my_custom_verify ; echo ok",
                    "my_custom_verify --help",
                    "my_custom_verify --version",
                    "my_custom_verify --collect-only",
                    "my_custom_verify --dry-run",
                    "echo my_custom_verify",
                    "uv run echo my_custom_verify",
                    "python -c \"print('my_custom_verify')\"",
                    'python3.12 -c "print(1)"',
                    "node -e \"console.log('my_custom_verify')\"",
                    "node -p \"'verify-project'\"",
                    "ruby -e'puts(\"verify-project\")'",
                    "perl -E'say \"verify-project\"'",
                    "php -r'echo \"verify-project\";'",
                    "bash -lc 'echo verify-project'",
                    "other-tool verify-project --fast",
                    "./scripts/deploy_all.sh",
                ):
                    with self.subTest(bad=bad):
                        self.assertFalse(
                            _is_verify_command([(bad, "")]),
                            f"extra_verify_commands MUST NOT bypass guardrails: {bad!r}",
                        )

    def test_extra_verify_commands_failsafe_on_corrupt_or_missing_config(self) -> None:
        with tempfile.TemporaryDirectory(prefix="verify_corrupt_") as td:
            bad_json = Path(td) / "corrupt.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            with patch.dict(os.environ, {"AI_GUARD_LOCAL_CONFIG": str(bad_json)}):
                self.assertFalse(_segment_is_verify("my_custom_verify"))
                self.assertTrue(_segment_is_verify("pytest tests/"))

            missing = Path(td) / "does_not_exist.json"
            with patch.dict(os.environ, {"AI_GUARD_LOCAL_CONFIG": str(missing)}):
                self.assertFalse(_segment_is_verify("my_custom_verify"))
                self.assertTrue(_segment_is_verify("uv run pytest"))

    def test_example_override_json_has_extra_verify_commands(self) -> None:
        example_path = KIT_DIR / "hooks" / "local_guard_overrides.example.json"
        data = json.loads(example_path.read_text(encoding="utf-8-sig"))
        self.assertIn("extra_verify_commands", data)
        self.assertIsInstance(data["extra_verify_commands"], list)


class TestHollowVerifyOutput(unittest.TestCase):
    def test_hollow_verify_out_re_remains_exported(self) -> None:
        self.assertIsNotNone(HOLLOW_VERIFY_OUT_RE.search("Ran 0 tests in 0.000s"))

    def test_is_hollow_verify_output_rejects_zero_executed_and_all_skipped(self) -> None:
        hollow_outputs = [
            # Legacy HOLLOW_VERIFY_OUT_RE cases
            "no tests ran in 0.01s",
            "0 passed in 0.01s",
            "collected 0 items",
            "Ran 0 tests in 0.000s\n\nOK",
            "0 tests ran",
            "0 test ran",
            # Python unittest all-skipped
            "Ran 1 test in 0.001s\n\nOK (skipped=1)",
            "Ran 3 tests in 0.002s\n\nOK (skipped=3)",
            "Ran 3 tests\n\nOK (skipped=3)",
            "OK (skipped=2)",
            "Ran 2 tests in 0.001s\n\nOK (expected failures=0, skipped=2)",
            # Pytest all-skipped / deselected without any executed tests (log `1 passed` must NOT fool final summary)
            "=== 1 skipped in 0.01s ===",
            "=== 2 skipped in 0.03s ===",
            "2 skipped, 1 deselected",
            "=== 4 deselected in 0.01s ===",
            "1 passed\n=== 5 skipped in 0.02s ===",
            # Mocha / Vitest / Jest zero passing
            "  0 passing (2ms)\n  2 pending",
            "Tests:       0 passed, 0 total",
            "Tests:       2 skipped, 0 passed, 2 total",
            "Tests:       2 skipped, 2 total",
            # Go [no test files], [no tests to run], and verbose --- SKIP: without --- PASS:
            "? pkg [no test files]",
            "?   \tgithub.com/org/pkg\t[no test files]\n",
            "ok example/pkg 0.003s [no tests to run]",
            "=== RUN TestX\n--- SKIP: TestX (0.00s)\nPASS\nok example/pkg 0.003s",
        ]
        for out in hollow_outputs:
            with self.subTest(out=out):
                self.assertTrue(
                    _is_hollow_verify_output(out),
                    f"Expected hollow/all-skipped output to be REJECTED: {out!r}",
                )

    def test_is_hollow_verify_output_accepts_real_executed_runs(self) -> None:
        valid_outputs = [
            "",
            "Ran 107 tests in 120s\n\nOK (skipped=1)",
            "Ran 10 tests in 0.05s\n\nOK",
            "Ran 2 tests in 0.01s\n\nOK (expected failures=1, skipped=1)",
            "=== 5 passed, 1 skipped in 0.10s ===",
            "=== 5 passed, 1 skipped in 0.03s ===",
            "=== 3 xfailed in 0.05s ===",
            "=== 12 passed, 2 deselected, 1 xfailed in 0.25s ===",
            "  5 passing (12ms)\n  1 pending",
            "log: 1 skipped\n  2 passing (10ms)\n  1 pending",
            "Tests:       1 skipped, 4 passed, 5 total",
            "?   \tgithub.com/org/cmd\t[no test files]\nok  \tgithub.com/org/pkg\t0.012s\n",
            "? pkg [no test files]\n=== RUN   TestAdd\n--- PASS: TestAdd (0.00s)\nPASS\n",
            "=== RUN TestX\n--- SKIP: TestX (0.00s)\n=== RUN TestY\n--- PASS: TestY (0.00s)\nPASS\nok example/pkg 0.003s",
        ]
        for out in valid_outputs:
            with self.subTest(out=out):
                self.assertFalse(
                    _is_hollow_verify_output(out),
                    f"Expected valid verify output to be ACCEPTED: {out!r}",
                )

        # Explicit runner-aware strict dispatch checks (Codex L2 Round-2 & Round-3)
        self.assertTrue(_is_hollow_verify_output("1 passed\n=== 5 skipped in 0.02s ===", runner_kind="pytest"))
        self.assertTrue(_is_hollow_verify_output("1 passing\n===== 3 skipped in 0.01s =====", runner_kind="pytest"))
        self.assertFalse(_is_hollow_verify_output("log: 1 skipped\n  2 passing\n  1 pending", runner_kind="mocha"))
        self.assertTrue(_is_hollow_verify_output("1 passing\nTests: 3 skipped, 3 total", runner_kind="js"))
        self.assertTrue(_is_hollow_verify_output("  0 passing (1ms)\n", runner_kind="js"))
        self.assertFalse(_is_hollow_verify_output("Tests: 1 skipped, 4 passed, 5 total", runner_kind="js"))
        self.assertTrue(_is_hollow_verify_output("ok example/pkg 0.003s [no tests to run]", runner_kind="go"))
        self.assertTrue(
            _is_hollow_verify_output(
                "=== RUN TestX\n--- SKIP: TestX (0.00s)\nPASS\nok example/pkg 0.003s",
                runner_kind="go",
            )
        )
        self.assertTrue(
            _is_hollow_verify_output(
                '{"Action":"skip","Package":"example","Test":"TestA"}\n{"Action":"pass","Package":"example"}',
                runner_kind="go",
            )
        )
        self.assertFalse(
            _is_hollow_verify_output(
                '{"Action":"pass","Package":"example","Test":"TestA"}\n{"Action":"pass","Package":"example"}',
                runner_kind="go",
            )
        )
        self.assertTrue(
            _is_hollow_verify_output(
                "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored",
                runner_kind="cargo",
            )
        )
        self.assertFalse(
            _is_hollow_verify_output(
                "test result: ok. 4 passed; 0 failed\ntest result: ok. 0 passed; 0 failed",
                runner_kind="cargo",
            )
        )

    def test_record_post_tool_end_to_end_hollow_vs_valid(self) -> None:
        cases = [
            # (label, cmd, stdout, should_update_verify)
            ("unittest_1_of_1_skipped", "python -I -S -X utf8 -m unittest -v", "Ran 1 test in 0.001s\n\nOK (skipped=1)", False),
            ("unittest_3_of_3_skipped", "python -I -S -X utf8 -m unittest -v", "Ran 3 tests\n\nOK (skipped=3)", False),
            ("unittest_1_of_107_skipped", "python -I -S -X utf8 -m unittest -v", "Ran 107 tests in 120s\n\nOK (skipped=1)", True),
            ("pytest_2_skipped_hollow", "pytest tests/ -v", "=== 2 skipped in 0.03s ===", False),
            ("pytest_log_spoof_all_skipped_hollow", "pytest tests/ -v", "1 passed\n=== 5 skipped in 0.02s ===", False),
            ("pytest_5_passed_1_skipped_valid", "pytest tests/ -v", "=== 5 passed, 1 skipped in 0.03s ===", True),
            ("pytest_3_xfailed_valid", "pytest tests/ -v", "=== 3 xfailed in 0.05s ===", True),
            ("mocha_passing_with_skipped_log_valid", "mocha", "log: 1 skipped\n  2 passing (10ms)\n  1 pending", True),
            ("npm_test_mocha_zero_passing_hollow", "npm test", "  0 passing (1ms)\n", False),
            ("npm_test_jest_skipped_with_passing_log_hollow", "npm test", "1 passing\nTests: 3 skipped, 3 total\n", False),
            ("go_no_test_files_hollow", "go test ./...", "? pkg [no test files]\n", False),
            ("go_no_tests_to_run_hollow", "go test ./...", "ok example/pkg 0.003s [no tests to run]\n", False),
            ("go_verbose_all_skip_hollow", "go test -v ./...", "=== RUN TestX\n--- SKIP: TestX (0.00s)\nPASS\nok example/pkg 0.003s\n", False),
            ("go_mixed_with_ok_valid", "go test ./...", "? pkg [no test files]\nok  \tgithub.com/org/sub\t0.012s\n", True),
        ]
        with tempfile.TemporaryDirectory(prefix="hollow_e2e_") as td:
            root = Path(td) / "state"
            root.mkdir()
            code_file = Path(td) / "app.py"
            code_file.write_text("x = 1\n", encoding="utf-8")

            for idx, (label, cmd, stdout, expect_verified) in enumerate(cases):
                with self.subTest(case=label):
                    sid = f"sess-{idx}-{label}"
                    base_ts = 1_700_000_000_000 + idx * 100
                    with patch("guardrails.ledger.now_ms", return_value=base_ts):
                        reset_turn({"conversationId": sid}, explicit_host="antigravity", root=root)
                    # Simulate a code edit first so last_code_edit_ms > 0 and last_verify_ok_ms == 0
                    with patch("guardrails.ledger.now_ms", return_value=base_ts + 10):
                        record_post_tool(
                            {
                                "conversationId": sid,
                                "toolCall": {
                                    "id": f"edit-{idx}",
                                    "name": "write_file",
                                    "args": {"Path": str(code_file), "Content": "x = 2\n"},
                                },
                                "exitCode": 0,
                            },
                            explicit_host="antigravity",
                            root=root,
                        )
                    # Now run the verify command at a strictly later timestamp
                    with patch("guardrails.ledger.now_ms", return_value=base_ts + 20):
                        record_post_tool(
                            {
                                "conversationId": sid,
                                "toolCall": {
                                    "id": f"verify-{idx}",
                                    "name": "run_command",
                                    "args": {"CommandLine": cmd},
                                },
                                "exitCode": 0,
                                "tool_response": {"stdout": stdout, "exitCode": 0},
                            },
                            explicit_host="antigravity",
                            root=root,
                        )
                    conn = connect(root)
                    try:
                        row = conn.execute(
                            "SELECT last_code_edit_ms, last_verify_ok_ms FROM turn_ledgers WHERE host = ? AND session_id = ?",
                            ("antigravity", sid),
                        ).fetchone()
                    finally:
                        conn.close()
                    self.assertIsNotNone(row)
                    last_code = int(row["last_code_edit_ms"])
                    last_ok = int(row["last_verify_ok_ms"])
                    self.assertGreater(last_code, 0)
                    if expect_verified:
                        self.assertGreater(
                            last_ok,
                            last_code,
                            f"{label}: expected last_verify_ok_ms > last_code_edit_ms, got {last_ok} <= {last_code}",
                        )
                    else:
                        self.assertEqual(
                            last_ok,
                            0,
                            f"{label}: hollow output MUST NOT update last_verify_ok_ms, got {last_ok}",
                        )

    def test_strict_timestamp_ordering_and_large_go_json_streaming(self) -> None:
        with tempfile.TemporaryDirectory(prefix="strict_ts_go_") as td:
            root = Path(td) / "state"
            root.mkdir()
            code_file = Path(td) / "app.py"
            code_file.write_text("x = 1\n", encoding="utf-8")

            # 1. P1-1: Same-ms edit + verify (ts == last_code_edit) MUST NOT advance last_verify_ok_ms;
            #    strictly later verify (ts > last_code_edit) MUST advance it!
            sid = "sess-strict-ts"
            with patch("guardrails.ledger.now_ms", return_value=2_000_000):
                reset_turn({"conversationId": sid}, explicit_host="antigravity", root=root)
                record_post_tool(
                    {
                        "conversationId": sid,
                        "toolCall": {"id": "e1", "name": "write_file", "args": {"Path": str(code_file)}},
                        "exitCode": 0,
                    },
                    explicit_host="antigravity",
                    root=root,
                )
                record_post_tool(
                    {
                        "conversationId": sid,
                        "toolCall": {"id": "v-same-ms", "name": "run_command", "args": {"CommandLine": "pytest tests/"}},
                        "exitCode": 0,
                        "tool_response": {"stdout": "=== 5 passed in 0.01s ===", "exitCode": 0},
                    },
                    explicit_host="antigravity",
                    root=root,
                )
            conn = connect(root)
            try:
                row = conn.execute(
                    "SELECT last_code_edit_ms, last_verify_ok_ms FROM turn_ledgers WHERE host = ? AND session_id = ?",
                    ("antigravity", sid),
                ).fetchone()
            finally:
                conn.close()
            self.assertEqual(int(row["last_code_edit_ms"]), 2_000_000)
            self.assertEqual(int(row["last_verify_ok_ms"]), 0, "Same-ms verify MUST NOT advance last_verify_ok_ms")

            with patch("guardrails.ledger.now_ms", return_value=2_000_005):
                record_post_tool(
                    {
                        "conversationId": sid,
                        "toolCall": {"id": "v-later-ms", "name": "run_command", "args": {"CommandLine": "pytest tests/"}},
                        "exitCode": 0,
                        "tool_response": {"stdout": "=== 5 passed in 0.01s ===", "exitCode": 0},
                    },
                    explicit_host="antigravity",
                    root=root,
                )
            conn = connect(root)
            try:
                row = conn.execute(
                    "SELECT last_code_edit_ms, last_verify_ok_ms FROM turn_ledgers WHERE host = ? AND session_id = ?",
                    ("antigravity", sid),
                ).fetchone()
            finally:
                conn.close()
            self.assertEqual(int(row["last_verify_ok_ms"]), 2_000_005)

            # 2. P1-3: >12 KB Go -json output with TestMiddle pass event in the truncated middle zone -> VALID!
            sid_go = "sess-go-big-json"
            head_pad = "\n".join(
                json.dumps({"Action": "output", "Package": "example", "Output": f"head-line-{i}-" + ("A" * 80)})
                for i in range(40)
            )
            mid_pass = json.dumps({"Action": "pass", "Package": "example", "Test": "TestMiddle"})
            tail_pad = "\n".join(
                json.dumps({"Action": "output", "Package": "example", "Output": f"tail-line-{i}-" + ("B" * 80)})
                for i in range(80)
            )
            big_go_json = f"{head_pad}\n{mid_pass}\n{tail_pad}\n" + json.dumps({"Action": "pass", "Package": "example"})
            self.assertGreater(len(big_go_json), 12288)

            with patch("guardrails.ledger.now_ms", return_value=3_000_000):
                reset_turn({"conversationId": sid_go}, explicit_host="antigravity", root=root)
                record_post_tool(
                    {
                        "conversationId": sid_go,
                        "toolCall": {"id": "e-go", "name": "write_file", "args": {"Path": str(code_file)}},
                        "exitCode": 0,
                    },
                    explicit_host="antigravity",
                    root=root,
                )
            with patch("guardrails.ledger.now_ms", return_value=3_000_010):
                record_post_tool(
                    {
                        "conversationId": sid_go,
                        "toolCall": {"id": "v-go-big", "name": "run_command", "args": {"CommandLine": "go test -json ./..."}},
                        "exitCode": 0,
                        "tool_response": {"stdout": big_go_json, "exitCode": 0},
                    },
                    explicit_host="antigravity",
                    root=root,
                )
            conn = connect(root)
            try:
                row = conn.execute(
                    "SELECT last_code_edit_ms, last_verify_ok_ms FROM turn_ledgers WHERE host = ? AND session_id = ?",
                    ("antigravity", sid_go),
                ).fetchone()
            finally:
                conn.close()
            self.assertEqual(int(row["last_verify_ok_ms"]), 3_000_010)


if __name__ == "__main__":
    unittest.main()
