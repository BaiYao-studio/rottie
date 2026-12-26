#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SQLite-backed per-session PostToolUse & Turn Ledger (v3.3).

Hardening in v3.3:
  - Unified pause checker `is_session_or_workspace_paused` covering BOTH main agent
    (`turn_ledgers.session_paused`) and subagents (`workspace_pauses` + parent session),
    failing closed on DB/journal_mode errors.
  - Immutable derived-turn subagent rollup (`bind_subagent_turn` + `subagent_bindings`):
    - Rolls up ONLY `search_web`/research queries and non-`scratch/` code edits when
      parent's `(parent_sid, parent_turn_seq)` matches the immutable spawn-time binding.
    - Deduplication key includes `(host, parent_sid, parent_turn_seq, actor_id, call_id)`.
    - STRICTLY FORBIDS subagents from writing back `last_verify_ok_ms`.
    - Subagent `Stop` NEVER closes parent's `turn_open`.
    - Unattributable or stale-turn subagent calls NEVER add research/verify evidence;
      non-`scratch/` code edits conservatively invalidate parent's `last_verify_ok_ms`.
  - Records `delegate_mode` column on `turn_ledgers` (zero history pruning in `reset_turn`).
"""
from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import re
import shlex
import sqlite3
import urllib.parse
from pathlib import Path, PureWindowsPath
from typing import Any

from .complexity_gate import is_subagent_call
from .db import append_audit, connect, db_path, immediate_tx, now_ms
from .lease import settle_lease_op
from .path_guard import ReparsePointError, assert_no_reparse_point_ancestry, find_override_file
from .real_e2e_gate import expand_package_script_command, is_ui_or_integration_path
from .skill_regression_gate import evaluate_skill_regression_gate, is_disallowed_skill_ab_cmd, is_skill_or_rule_path
from .protocol import (
    detect_protocol,
    extract_call_id,
    extract_commands_with_cwd,
    extract_post_tool_outcome,
    extract_research_queries,
    extract_session_id,
    extract_tool_call,
    extract_write_paths,
)

PURE_DOC_EXTS = {".md", ".mdx", ".txt", ".rst"}
BEHAVIOR_DOCS = {"skill.md", "agents.md"}
TTL_MS = 6 * 3600 * 1000
MAX_EDITED_FILES = 300
MAX_SEEN_CALL_IDS = 300
WORKSPACE_PAUSE_TTL_MS = 10 * 60 * 1000

VERIFY_EXEC_HEADS = {
    "pytest", "mypy", "ruff", "flake8", "pylint", "pyright",
    "eslint", "tsc", "vitest", "jest", "mocha", "biome", "oxlint",
    "ctest", "rspec", "phpunit", "golangci-lint", "go-test",
}
NON_VERIFY_HEADS = {
    "echo", "printf", "write-output", "write-host", "cat", "type", "rg", "grep", "ls", "dir", "git",
}
VERIFY_DISALLOWED_SYNTAX_RE = re.compile(
    r"(?:[|;&\r\n`]|"
    r"\$\(|"
    r"\bcmd(?:\.exe)?\s+/[ck]\b|"
    r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*(?:\s-(?:c|command|e|ec|encodedcommand|enc[a-z]*)\b)|\btry\s*\{|\bcatch\s*\{|"
    r"ErrorActionPreference|SilentlyContinue|"
    r"(?:2?>|>>)\s*(?:/dev/null|nul\b)|"
    r"\b(?:bash|sh|zsh|dash)(?:\.exe)?\s+-(?-i:[a-zA-Z]*c)(?:\b|['\"]))",
    re.I,
)
HOLLOW_VERIFY_FLAGS = {
    "--co", "--collect-only", "--collectonly", "--setup-only", "--fixtures",
    "--fixtures-per-test", "--markers", "--help", "-h", "--version",
    "--list-tests", "--list", "--dry-run", "--show-only",
}
_VERSION_SHORT_V_HEADS = {
    "eslint", "tsc", "vitest", "jest", "mocha", "biome", "oxlint",
    "rspec", "phpunit", "npx", "pnpx", "bunx",
}
_TWO_WORD_WRAPPERS: dict[tuple[str, str], tuple[set[str], set[str]]] = {
    # (head, subcmd) -> (value_flags, safe_bool_flags)
    ("uv", "run"): (
        {
            "-p", "--python", "--with", "--with-editable", "--with-requirements",
            "--extra", "--group", "--only-group", "--no-group",
            "--directory", "--project", "--env-file", "--cache-dir", "-C",
            "--index", "--default-index", "--python-preference", "--refresh-package",
        },
        {
            "--frozen", "--locked", "--no-sync", "--no-project", "--isolated",
            "--all-extras", "--no-dev", "--no-default-groups", "--all-groups",
            "--offline", "--no-cache", "--refresh", "--quiet", "-q", "--verbose", "-v",
            "--no-config", "--managed-python", "--no-managed-python", "--active",
            "--gui-script", "--script",
        },
    ),
    ("poetry", "run"): (
        {"-C", "--directory", "-P", "--project"},
        {"-q", "--quiet", "-v", "-vv", "-vvv", "--verbose", "--no-interaction", "-n", "--ansi", "--no-ansi", "--no-plugins", "--no-cache"},
    ),
    ("pdm", "run"): (
        {"-p", "--project", "--venv", "-G", "--group"},
        {"-q", "--quiet", "-v", "--verbose", "--site-packages", "--global", "-g"},
    ),
    ("pipenv", "run"): (
        {"--python"},
        {"-q", "--quiet", "-v", "--verbose", "--site-packages"},
    ),
    ("hatch", "run"): (
        set(),
        {"-q", "--quiet", "-v", "--verbose"},
    ),
    ("bundle", "exec"): (
        {"--gemfile"},
        {"--keep-file-descriptors"},
    ),
}
_ONE_WORD_WRAPPERS: dict[str, tuple[set[str], set[str]]] = {
    "npx": (
        {"-p", "--package", "--prefix", "--userconfig", "--cache", "--registry"},
        {"-y", "--yes", "--no", "--no-install", "-q", "--quiet", "--offline", "--prefer-offline", "--prefer-online"},
    ),
    "pnpx": (
        {"-p", "--package", "--prefix", "--userconfig", "--cache", "--registry"},
        {"-y", "--yes", "--no", "--no-install", "-q", "--quiet", "--offline", "--prefer-offline", "--prefer-online"},
    ),
    "bunx": (
        {"-p", "--package"},
        {"-y", "--yes", "--bun", "-b", "--no-install"},
    ),
}
_MAX_WRAPPER_LAYERS = 3
_PYTHON_VERIFY_MODULES = {
    "unittest", "pytest", "py_compile", "compileall", "mypy", "ruff",
    "guardrails.doctor", "guardrails.secrets_scanner",
}
_PYTHON_VERIFY_SCRIPTS = {
    "doctor.py", "secrets_scanner.py", "probe_hosts.py",
    "blind-review.py", "check-system-drift.py",
}
_PYTHON_HEAD_RE = re.compile(r"^(?:python|python3(?:\.\d+)?|py)$")
_PYTHON_SAFE_SHORT_FLAGS = set("bBdEiIOPqsSuv")
_PYTHON_SHORT_VALUE_FLAGS = {"-X", "-W", "-Q"}
_PYTHON_VALUE_FLAGS = {"-X", "-W", "-Q", "--check-hash-based-pycs"}
_PY_LAUNCHER_VER_RE = re.compile(r"^-[23](?:\.\d+)?(?:-(?:32|64))?$")
_PS_VERIFY_SCRIPTS = {"check-system-drift.ps1", "sync-ai-kit.ps1"}
_PS_VALUE_FLAGS = {
    "-executionpolicy", "-ep", "-windowstyle", "-w",
    "-inputformat", "-if", "-outputformat", "-of",
    "-configurationname", "-workingdirectory", "-wd", "-settingsfile",
}
_PS_BOOL_FLAGS = {
    "-noprofile", "-nop", "-nologo", "-nol", "-noninteractive", "-noni",
    "-sta", "-mta", "-noexit", "-noe", "-login", "-l",
}
_NPM_DIRECT_SUBCMDS = {"test", "check", "build", "lint", "typecheck", "verify"}
_NPM_RUN_SCRIPTS = {"test", "tests", "check", "lint", "typecheck", "verify", "build"}
_NPM_RUN_PREFIXES = ("test:", "check:", "lint:")
_NPM_VALUE_FLAGS = {"--prefix", "--filter", "-F", "--dir", "-C", "--cwd", "--workspace", "-w"}
_BUN_DENO_SUBCMDS = {"test", "check", "lint", "build"}
_CARGO_GO_SUBCMDS = {"test", "check", "clippy", "build", "lint", "vet"}
_DOTNET_SUBCMDS = {"test", "build"}
_JVM_TASKS = {"test", "verify", "check", "build", "checkstyle", "spotbugs"}
_JVM_VALUE_FLAGS = {
    "-f", "--file", "-s", "--settings", "-gs", "--global-settings",
    "-p", "-P", "--project-dir", "-b", "--build-file", "-g", "--gradle-user-home",
    "-x", "--exclude-task", "-I", "--init-script",
}
_MAKE_JUST_TARGETS = {"test", "tests", "check", "lint", "verify", "ci", "typecheck"}
_MAKE_VALUE_FLAGS = {
    "-C", "--directory", "-f", "--file", "--makefile",
    "-I", "--include-dir", "-o", "--old-file", "-W", "--what-if",
}
_JUST_VALUE_FLAGS = {"-f", "--justfile", "-d", "--working-directory", "--set"}
_MIX_SWIFT_SUBCMDS = {"test", "build"}
HOLLOW_VERIFY_OUT_RE = re.compile(
    r"(?:\bno tests ran\b|\b0 passed\b|\bcollected 0 items\b|\bRan 0 tests\b|\b0 tests? ran\b)",
    re.I,
)
_UNITTEST_RAN_RE = re.compile(r"\bRan\s+(\d+)\s+tests?\b", re.I)
_UNITTEST_OK_SKIPPED_RE = re.compile(r"\bOK\s*\([^)]*\bskipped\s*=\s*(\d+)[^)]*\)", re.I)
_PYTEST_BORDER_SUMMARY_RE = re.compile(r"^\s*=+\s+(.+?)\s+=+\s*$", re.M)
_PYTEST_SUMMARY_KEYWORD_RE = re.compile(
    r"\b(?:passed|failed|errors?|skipped|deselected|xfailed|xpassed|warnings?|no tests ran)\b",
    re.I,
)
_PYTEST_SKIP_DESELECT_RE = re.compile(r"\b[1-9]\d*\s+(?:skipped|deselected)\b", re.I)
_PYTEST_EXECUTED_RE = re.compile(r"\b[1-9]\d*\s+(?:passed|xfailed|xpassed)\b", re.I)
_PYTEST_ZERO_SUMMARY_RE = re.compile(
    r"(?:\bno tests ran\b|\b0\s+passed\b|\bcollected\s+0\s+items\b|\b0\s+tests?\s+ran\b)",
    re.I,
)
_JS_ZERO_PASSING_RE = re.compile(
    r"(?:\b0\s+passing\b|\bTests:\s*(?:\d+\s+skipped,\s*)?0\s+passed\b)",
    re.I,
)
_MOCHA_PASSING_RE = re.compile(r"\b[1-9]\d*\s+passing\b", re.I)
_JS_TESTS_LINE_RE = re.compile(r"^\s*Tests:\s*(.+)$", re.I | re.M)
_GO_OK_LINE_RE = re.compile(r"^\s*ok\s+\S", re.M)
_GO_PASS_LINE_RE = re.compile(r"^\s*---\s*PASS:", re.M)
_GO_SKIP_LINE_RE = re.compile(r"^\s*---\s*SKIP:", re.M)
_CARGO_RESULT_RE = re.compile(r"\btest result:\s*ok\.\s*(\d+)\s+passed\b", re.I)
_CARGO_RUN_ZERO_RE = re.compile(r"\brunning\s+0\s+tests?\b", re.I)
_CARGO_RUN_POS_RE = re.compile(r"\brunning\s+[1-9]\d*\s+tests?\b", re.I)
OFFLINE_ERR_RE = re.compile(
    r"(?:network\s+(?:unreachable|disabled)|no\s+internet|offline|dns\s+resolution|could\s+not\s+resolve\s+host|sandbox.*network)",
    re.I,
)


def _flag_in_set(raw_t: str, flag_set: set[str]) -> bool:
    """Match short single-dash flags case-sensitively; long `--flags` case-insensitively."""
    if raw_t.startswith("--"):
        return raw_t.lower() in flag_set
    return raw_t in flag_set


def _extract_pytest_summary_line(output_text: str) -> str:
    """Return the final pytest summary line (`=== ... ===` or last non-empty line)."""
    bordered = [m.group(1) for m in _PYTEST_BORDER_SUMMARY_RE.finditer(output_text)]
    for cand in reversed(bordered):
        if _PYTEST_SUMMARY_KEYWORD_RE.search(cand):
            return cand
    for ln in reversed(output_text.splitlines()):
        s = ln.strip()
        if s:
            return s
    return ""


def _parse_go_json_events(output_text: str) -> list[dict[str, Any]]:
    """Parse `go test -json` event lines safely; returns valid Go test event dicts."""
    events: list[dict[str, Any]] = []
    for ln in output_text.splitlines():
        s = ln.strip()
        if not (s.startswith("{") and s.endswith("}")):
            continue
        try:
            obj = json.loads(s)
        except Exception:
            continue
        if (
            isinstance(obj, dict)
            and isinstance(obj.get("Action"), str)
            and ("Package" in obj or "Test" in obj)
        ):
            events.append(obj)
    return events


def _is_go_hollow_output(output_text: str) -> bool:
    """Detect zero-executed / all-skipped Go test outputs (both `-json` and text modes)."""
    go_events = _parse_go_json_events(output_text)
    if go_events:
        test_events = [
            ev for ev in go_events
            if isinstance(ev.get("Test"), str) and ev["Test"].strip()
        ]
        has_test_pass = any(ev.get("Action") == "pass" for ev in test_events)
        return not has_test_pass

    low_out = output_text.lower()
    lines = output_text.splitlines()
    has_go_pass = bool(_GO_PASS_LINE_RE.search(output_text))
    has_go_skip = bool(_GO_SKIP_LINE_RE.search(output_text))
    has_real_go_ok = any(
        _GO_OK_LINE_RE.search(ln)
        and "[no tests to run]" not in ln.lower()
        and "[no test files]" not in ln.lower()
        for ln in lines
    )
    if has_go_skip and not has_go_pass:
        return True
    if "[no test files]" in low_out or "[no tests to run]" in low_out:
        if not has_go_pass and not has_real_go_ok:
            return True
    if "testing: warning: no tests to run" in low_out and not has_go_pass:
        return True
    return False


def _is_unittest_hollow_output(output_text: str) -> bool:
    """Detect Python unittest zero-executed / all-skipped outputs."""
    ran_matches = list(_UNITTEST_RAN_RE.finditer(output_text))
    if ran_matches and int(ran_matches[-1].group(1)) == 0:
        return True
    skipped_matches = list(_UNITTEST_OK_SKIPPED_RE.finditer(output_text))
    if skipped_matches:
        skipped = int(skipped_matches[-1].group(1))
        if skipped > 0:
            if not ran_matches:
                return True
            ran = int(ran_matches[-1].group(1))
            if ran == 0 or skipped >= ran:
                return True
    return False


def _is_pytest_hollow_output(output_text: str) -> bool:
    """Inspect ONLY the pytest final summary line (never fooled by stray stdout logs)."""
    summary_line = _extract_pytest_summary_line(output_text)
    if not summary_line:
        return False
    if _PYTEST_ZERO_SUMMARY_RE.search(summary_line):
        return True
    if _PYTEST_SKIP_DESELECT_RE.search(summary_line) and not _PYTEST_EXECUTED_RE.search(summary_line):
        return True
    if not _PYTEST_EXECUTED_RE.search(summary_line) and HOLLOW_VERIFY_OUT_RE.search(output_text):
        return True
    return False


def _is_mocha_hollow_output(output_text: str) -> bool:
    """Detect Mocha zero-passing outputs (ONLY Mocha `N passing` semantics)."""
    if re.search(r"\b0\s+passing\b", output_text, re.I):
        return True
    if _MOCHA_PASSING_RE.search(output_text):
        return False
    return False


def _is_js_hollow_output(output_text: str) -> bool:
    """Detect Jest / Vitest / npm-wrapped Mocha zero-passing or all-skipped outputs.

    Checks Jest/Vitest `Tests:` summary lines FIRST (so stray `1 passing` never masks
    `Tests: 3 skipped, 3 total`), then falls back to Mocha `0 passing` when no `Tests:`
    summary line is present (covering `npm`/`pnpm`/`yarn`/`bun` `test` running Mocha).
    """
    js_tests_lines = list(_JS_TESTS_LINE_RE.finditer(output_text))
    if js_tests_lines:
        last_tests_line = js_tests_lines[-1].group(1)
        if re.search(r"\b0\s+passed\b", last_tests_line, re.I):
            return True
        if re.search(r"\b[1-9]\d*\s+passed\b", last_tests_line, re.I):
            return False
        if re.search(r"\b[1-9]\d*\s+(?:skipped|todo)\b", last_tests_line, re.I):
            return True
        return False
    if _is_mocha_hollow_output(output_text):
        return True
    if re.search(r"(?:\b0\s+passed\b|\bno tests ran\b|\b0\s+tests?\s+ran\b|\bno test files found\b)", output_text, re.I):
        return True
    return False


def _is_cargo_hollow_output(output_text: str) -> bool:
    """Detect Cargo test runs with 0 passed across all test binaries."""
    res_matches = list(_CARGO_RESULT_RE.finditer(output_text))
    if res_matches:
        return sum(int(m.group(1)) for m in res_matches) == 0
    if _CARGO_RUN_ZERO_RE.search(output_text) and not _CARGO_RUN_POS_RE.search(output_text):
        return True
    return False


def _is_hollow_verify_output(output_text: str, runner_kind: str = "generic") -> bool:
    """Strict runner-dispatched detector for zero-executed / all-skipped test outputs."""
    if not output_text:
        return False

    if runner_kind == "pytest":
        return _is_pytest_hollow_output(output_text)
    if runner_kind == "unittest":
        return _is_unittest_hollow_output(output_text)
    if runner_kind == "go":
        return _is_go_hollow_output(output_text)
    if runner_kind == "mocha":
        return _is_mocha_hollow_output(output_text)
    if runner_kind == "js":
        return _is_js_hollow_output(output_text)
    if runner_kind == "cargo":
        return _is_cargo_hollow_output(output_text)

    # Generic fallback (direct test scripts, extra_verify_commands, or untagged calls)
    if HOLLOW_VERIFY_OUT_RE.search(output_text):
        return True

    low_out = output_text.lower()
    if (
        _parse_go_json_events(output_text)
        or "[no test files]" in low_out
        or "[no tests to run]" in low_out
        or "testing: warning: no tests to run" in low_out
        or bool(_GO_SKIP_LINE_RE.search(output_text))
    ):
        if _is_go_hollow_output(output_text):
            return True

    if _JS_ZERO_PASSING_RE.search(output_text):
        return True
    if _MOCHA_PASSING_RE.search(output_text):
        return False
    js_tests_lines = list(_JS_TESTS_LINE_RE.finditer(output_text))
    if js_tests_lines:
        last_tests_line = js_tests_lines[-1].group(1)
        if re.search(r"\b[1-9]\d*\s+passed\b", last_tests_line, re.I):
            return False
        if re.search(r"\b[1-9]\d*\s+skipped\b", last_tests_line, re.I):
            return True

    if _is_unittest_hollow_output(output_text):
        return True
    if _is_pytest_hollow_output(output_text):
        return True
    if _is_cargo_hollow_output(output_text):
        return True

    return False


def _normalize_cwd_key(raw_cwd: str) -> str:
    s = (raw_cwd or "").strip()
    if not s:
        return ""
    try:
        p = Path(s).expanduser().resolve()
        home = Path.home().resolve()
        if p == home or len(p.parts) <= 1:
            return ""
        return str(p).replace("\\", "/").rstrip("/").lower()
    except Exception:
        return ""


def _extract_cwd_from_data(data: dict[str, Any], explicit_cwd: str = "") -> str:
    if explicit_cwd and explicit_cwd.strip():
        return _normalize_cwd_key(explicit_cwd)
    for k in ("cwd", "workingDirectory", "workspaceRoot"):
        v = data.get(k)
        if isinstance(v, str) and v.strip():
            key = _normalize_cwd_key(v)
            if key:
                return key
    for ws_key in ("workspacePaths", "workspace_roots"):
        ws = data.get(ws_key)
        if isinstance(ws, list):
            for item in ws:
                if isinstance(item, str) and item.strip():
                    key = _normalize_cwd_key(item)
                    if key:
                        return key
    return ""


_MAX_PACKAGE_JSON_BYTES = 65536
_SKILL_AB_CMD_RE = re.compile(
    r"(?:^|[/\\\s])(?:run[-_]?skill[-_]?ab|verify[-_]?skill[-_]?(?:ab|diet|regression|\w+)|skill[-_]?ab(?:[-_]\w+)?|skill[-_]?regression(?:[-_]\w+)?|ab[-_]?skill[-_]\w+)\.(?:py|mjs|js)\b",
    re.I,
)
_SKILL_AB_RECEIPT_RE = re.compile(r"(?m)^[ \t]*SKILL_AB_RECEIPT:\s*(\{[^\r\n]+\})[ \t]*\r?$")
_SKILL_AB_REQUIRED_KEYS = (
    "positive_case_passed",
    "negative_case_passed",
    "guard_reversal_red",
    "no_regression",
)


def _load_trusted_package_scripts(cwd_str: str) -> dict[str, str] | None:
    """Strictly read `package.json` scripts from canonical `cwd`, rejecting symlinks/junctions."""
    if not cwd_str:
        return None
    try:
        pkg = assert_no_reparse_point_ancestry(Path(cwd_str) / "package.json", allow_missing_leaf=False)
        st = os.lstat(pkg)
        import stat as _stat
        if not _stat.S_ISREG(st.st_mode) or st.st_size > _MAX_PACKAGE_JSON_BYTES:
            return None
        obj = json.loads(pkg.read_bytes().decode("utf-8"))
        scripts = obj.get("scripts")
        if not isinstance(scripts, dict):
            return None
        return {
            k: v for k, v in scripts.items()
            if isinstance(k, str) and isinstance(v, str)
        }
    except (ReparsePointError, OSError, UnicodeDecodeError, ValueError, TypeError):
        return None


def _extract_strict_exit_code(data: dict[str, Any], *, definite_ok: bool, definite_fail: bool) -> int | None:
    """Extract an explicit integer process exit code only.

    NEVER synthesize `0` from `definite_ok` alone (Codex P1-1 / Claude P1-9):
    missing exit codes MUST fail closed as `None` (unknown).
    """
    del definite_ok, definite_fail
    for container in (data, data.get("tool_response"), data.get("result")):
        if not isinstance(container, dict):
            continue
        for key in ("exit_code", "exitCode", "returncode"):
            if key in container:
                rc = container[key]
                if isinstance(rc, int) and not isinstance(rc, bool):
                    return rc
                return None
    return None


def _parse_skill_ab_receipt(out_blob: str) -> dict[str, Any] | None:
    matches = list(_SKILL_AB_RECEIPT_RE.finditer(out_blob or ""))
    if not matches:
        return None
    try:
        obj = json.loads(matches[-1].group(1))
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(obj, dict):
        return None
    parsed: dict[str, Any] = {}
    for k in _SKILL_AB_REQUIRED_KEYS:
        v = obj.get(k)
        if type(v) is not bool or v is not True:
            return None
        parsed[k] = True
    raw_cov = obj.get("covered_skills")
    if (
        not isinstance(raw_cov, list)
        or not raw_cov
        or not all(isinstance(x, str) and x.strip() for x in raw_cov)
    ):
        return None
    parsed["covered_skills"] = sorted({x.strip().lower() for x in raw_cov})
    return parsed


def _classify_e2e_from_cmds(
    cmds: list[tuple[str, str]],
    hook_cwd: str,
) -> tuple[bool, bool, str]:
    """Return `(matched_e2e_or_unverified, is_valid_real_e2e, cmd_to_store)`."""
    for c_str, c_cwd in cmds:
        if not isinstance(c_str, str) or not c_str.strip():
            continue
        low = c_str.lower()
        scripts = None
        if any(tok in low for tok in ("npm", "pnpm", "yarn", "bun")):
            scripts = _load_trusted_package_scripts(c_cwd or hook_cwd)
        kind, effective_cmd = expand_package_script_command(c_str, package_scripts=scripts)
        if kind == "real_e2e":
            return True, True, effective_cmd.strip()[:240]
        if kind == "unverified_e2e_script":
            return True, False, c_str.strip()[:240]
    return False, False, ""


def _requires_verification(path: str | Path) -> bool:
    """Core hooks already count as code. Only explicit behavior docs override the doc exemption."""
    p = PureWindowsPath(path)  # Accept either slash style even in cross-platform replays.
    return (p.suffix.lower() not in PURE_DOC_EXTS
            or p.name.lower() in BEHAVIOR_DOCS
            or (p.name.lower() == "global.md" and p.parent.name.lower() == "rules")
            or is_skill_or_rule_path(path))


def _is_scratch_path(raw_path: str) -> bool:
    parts = [p.lower() for p in Path(str(raw_path)).parts]
    return "scratch" in parts


def _bound_output_text(text: str) -> str:
    if len(text) <= 8192:
        return text
    return text[:2048] + "\n" + text[-6144:]


def _iter_raw_tool_output_chunks(data: dict[str, Any]) -> list[str]:
    """Return raw unbounded output strings from PostToolUse payload (before truncation)."""
    chunks: list[str] = []
    for k in ("tool_response", "result", "toolOutput", "tool_output", "output", "stdout", "stderr"):
        v = data.get(k)
        if isinstance(v, str) and v:
            chunks.append(v)
        elif isinstance(v, dict):
            for sk in ("stdout", "stderr", "output", "content"):
                sv = v.get(sk)
                if isinstance(sv, str) and sv:
                    chunks.append(sv)
                elif sk == "content" and isinstance(sv, list):
                    for item in sv:
                        if isinstance(item, dict) and isinstance(item.get("text"), str) and item["text"]:
                            chunks.append(item["text"])
                        elif isinstance(item, str) and item:
                            chunks.append(item)
    return chunks


def _scan_go_json_summary(data: dict[str, Any]) -> bool | None:
    """Stream-scan raw unbounded tool output for `go test -json` events BEFORE truncation.

    Returns:
      - `False` (valid) if Go JSON events exist and >=1 test-level `Action == "pass"` event exists;
      - `True` (hollow) if Go JSON events exist and 0 test-level `Action == "pass"` events exist;
      - `None` if output is not `go test -json` (fall back to text Go checks).
    """
    saw_go_json = False
    for chunk in _iter_raw_tool_output_chunks(data):
        for raw_ln in io.StringIO(chunk):
            s = raw_ln.strip()
            if not (s.startswith("{") and s.endswith("}")):
                continue
            try:
                obj = json.loads(s)
            except Exception:
                continue
            if (
                isinstance(obj, dict)
                and isinstance(obj.get("Action"), str)
                and ("Package" in obj or "Test" in obj)
            ):
                saw_go_json = True
                test_name = obj.get("Test")
                if obj.get("Action") == "pass" and isinstance(test_name, str) and test_name.strip():
                    return False
    return True if saw_go_json else None


def _extract_tool_output_text(data: dict[str, Any]) -> str:
    return "\n".join(_bound_output_text(c) for c in _iter_raw_tool_output_chunks(data))


def _normalize_cmd_head(raw_token: str) -> str:
    cleaned = raw_token.strip("\"'").replace("\\", "/")
    head = cleaned.rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat"):
        if head.endswith(ext):
            head = head[: -len(ext)]
            break
    return head


def _is_wrapper_eval_flag(raw_t: str) -> bool:
    low_t = raw_t.lower()
    if raw_t in ("-c", "-e") or low_t in ("--eval", "--call"):
        return True
    if low_t.startswith(("--eval=", "--call=")):
        return True
    if len(raw_t) > 2 and raw_t.startswith("-") and not raw_t.startswith("--"):
        if "c" in raw_t[1:] or "e" in raw_t[1:]:
            return True
    return False


def _is_runner_wrapper(toks: list[str]) -> bool:
    if not toks:
        return False
    head = _normalize_cmd_head(toks[0])
    if head in _ONE_WORD_WRAPPERS:
        return True
    if len(toks) >= 2 and (head, toks[1].strip("\"'").lower()) in _TWO_WORD_WRAPPERS:
        return True
    return False


def _unwrap_runner_wrappers(toks: list[str]) -> tuple[list[str], bool]:
    """Safely unwrap up to _MAX_WRAPPER_LAYERS runner wrappers (fail-closed on unknown wrapper flags)."""
    cur = list(toks)
    for _ in range(_MAX_WRAPPER_LAYERS):
        if not cur:
            return [], False
        head = _normalize_cmd_head(cur[0])
        sub = cur[1].strip("\"'").lower() if len(cur) >= 2 else ""
        if len(cur) >= 2 and (head, sub) in _TWO_WORD_WRAPPERS:
            value_flags, bool_flags = _TWO_WORD_WRAPPERS[(head, sub)]
            idx = 2
            is_node_x = False
        elif head in _ONE_WORD_WRAPPERS:
            value_flags, bool_flags = _ONE_WORD_WRAPPERS[head]
            idx = 1
            is_node_x = True
        else:
            break

        rewrote_uv_module = False
        while idx < len(cur):
            raw_t = cur[idx].strip("\"'")
            low_t = raw_t.lower()
            if raw_t == "--":
                idx += 1
                break
            if not raw_t.startswith("-") or raw_t == "-":
                break
            if (head, sub) == ("uv", "run") and (raw_t == "-m" or low_t == "--module"):
                if idx + 1 >= len(cur):
                    return [], False
                cur = ["python", "-m", *cur[idx + 1 :]]
                rewrote_uv_module = True
                break
            if _is_wrapper_eval_flag(raw_t):
                return [], False
            if raw_t == "-V" or (is_node_x and raw_t == "-v"):
                return [], False
            if raw_t.startswith("--") and "=" in raw_t:
                flag_name = low_t.split("=", 1)[0]
                if flag_name in value_flags:
                    idx += 1
                    continue
                return [], False
            if _flag_in_set(raw_t, value_flags):
                if idx + 1 >= len(cur):
                    return [], False
                idx += 2
                continue
            if _flag_in_set(raw_t, bool_flags):
                idx += 1
                continue
            # Fail-closed on unrecognized wrapper flag before inner executable
            return [], False

        if rewrote_uv_module:
            break
        if idx >= len(cur):
            return [], False
        cur = cur[idx:]

    if not cur or _is_runner_wrapper(cur):
        return [], False
    return cur, True


def _has_hollow_flag(head: str, raw_args: list[str]) -> bool:
    for raw_t in raw_args:
        t = raw_t.strip("\"'")
        tl = t.lower()
        if _flag_in_set(t, HOLLOW_VERIFY_FLAGS) or tl.startswith("--show-only="):
            return True
        if head == "ctest":
            if t == "-N" or (t.startswith("-") and not t.startswith("--") and "N" in t[1:]):
                return True
        else:
            if t == "-V" or (t.startswith("-") and not t.startswith("--") and len(t) > 1 and all(ch == "V" for ch in t[1:])):
                return True
        if t == "-v" and head in _VERSION_SHORT_V_HEADS:
            return True
    return False


def _first_non_flag(
    args: list[str],
    value_flags: set[str] | None = None,
    *,
    skip_plus: bool = False,
) -> tuple[str, int]:
    vf = value_flags or set()
    i = 0
    while i < len(args):
        raw_t = args[i].strip("\"'")
        low_t = raw_t.lower()
        if raw_t == "--":
            i += 1
            if i < len(args):
                return args[i].strip("\"'").lower(), i
            return "", -1
        if skip_plus and raw_t.startswith("+"):
            i += 1
            continue
        if raw_t.startswith("-") and raw_t != "-":
            if _flag_in_set(raw_t, vf):
                i += 2
            else:
                i += 1
            continue
        return low_t, i
    return "", -1


def _has_hollow_go_test_args(test_args: list[str]) -> bool:
    """Reject `go test` with `-list` or empty-matching `-run` (`-run ^$`, `-run=^$`, `-run ""`)."""
    i = 0
    while i < len(test_args):
        raw_t = test_args[i].strip("\"'")
        low_t = raw_t.lower()
        if raw_t == "--":
            break
        if low_t in ("-list", "--list") or low_t.startswith(("-list=", "--list=")):
            return True
        if low_t in ("-run", "--run"):
            if i + 1 >= len(test_args):
                return True
            pat_val = test_args[i + 1].strip("\"'").strip()
            if pat_val in ("", "^$"):
                return True
            i += 2
            continue
        if low_t.startswith(("-run=", "--run=")):
            pat_val = raw_t.split("=", 1)[1].strip("\"'").strip()
            if pat_val in ("", "^$"):
                return True
        i += 1
    return False


def _is_interpreter_inline_eval(head: str, args: list[str]) -> bool:
    """Block dynamic inline-eval invocations across all scripting/shell interpreters."""
    if _PYTHON_HEAD_RE.match(head):
        for raw_t in args:
            t = raw_t.strip("\"'")
            if t == "--":
                break
            if not t.startswith("-") or t == "-":
                break
            if t == "-c" or t.startswith("-c"):
                return True
            if not t.startswith("--") and t[1] not in ("X", "W", "Q") and "c" in t[1:]:
                return True
        return False

    if head == "node":
        for raw_t in args:
            t = raw_t.strip("\"'")
            tl = t.lower()
            if t == "--":
                break
            if not t.startswith("-") or t == "-":
                continue
            if tl in ("-e", "-p", "--eval", "--print") or tl.startswith(("--eval=", "--print=", "-e", "-p")):
                return True
            if not t.startswith("--") and any(ch in ("e", "p") for ch in t[1:]):
                return True
        return False

    if head == "ruby":
        for raw_t in args:
            t = raw_t.strip("\"'")
            tl = t.lower()
            if t == "--":
                break
            if not t.startswith("-") or t == "-":
                continue
            if tl in ("-e", "--eval") or tl.startswith(("--eval=", "-e")):
                return True
            if not t.startswith("--") and "e" in t[1:]:
                return True
        return False

    if head == "perl":
        for raw_t in args:
            t = raw_t.strip("\"'")
            if t == "--":
                break
            if not t.startswith("-") or t == "-":
                continue
            if t in ("-e", "-E") or t.startswith(("-e", "-E")):
                return True
            if not t.startswith("--") and any(ch in ("e", "E") for ch in t[1:]):
                return True
        return False

    if head == "php":
        for raw_t in args:
            t = raw_t.strip("\"'")
            if t == "--":
                break
            if not t.startswith("-") or t == "-":
                continue
            if t == "-r" or t.startswith("-r") or (not t.startswith("--") and "r" in t[1:]):
                return True
        return False

    if head in ("bash", "sh", "zsh", "dash"):
        for raw_t in args:
            t = raw_t.strip("\"'")
            tl = t.lower()
            if t == "--" or not t.startswith("-") or t == "-":
                break
            if t == "-c" or tl == "--command" or t.startswith("-c") or (not t.startswith("--") and "c" in t[1:]):
                return True
        return False

    if head == "cmd":
        for raw_t in args:
            tl = raw_t.strip("\"'").lower()
            if tl in ("/c", "/k") or tl.startswith(("/c", "/k")):
                return True
        return False

    if head in ("powershell", "pwsh"):
        for raw_t in args:
            tl = raw_t.strip("\"'").lower()
            if tl in ("-c", "-command", "-e", "-ec", "-enc", "-encodedcommand") or tl.startswith(("-command", "-enc", "-encodedcommand")):
                return True
        return False

    return False


def _match_python_verify(args: list[str]) -> tuple[bool, bool, str]:
    """Strictly parse Python options left-to-right before script/module.

    Returns (matched, hard_reject, runner_kind).
    """
    i = 0
    while i < len(args):
        raw_t = args[i].strip("\"'")
        low_t = raw_t.lower()
        if raw_t == "-":
            return False, True, "generic"
        if raw_t.startswith("-"):
            # Disallow version/help/inline-eval before script or module
            if raw_t in ("-V", "-VV", "--version", "-h", "-?", "--help", "--help-env", "--help-xoptions", "--help-all"):
                return False, True, "generic"
            if raw_t == "-c" or raw_t.startswith("-c"):
                return False, True, "generic"
            # Value-taking short flags: `-X utf8` or attached `-Xdevmode=m`, `-W ignore`, `-Wignore`, `-Q ...`
            if raw_t in _PYTHON_SHORT_VALUE_FLAGS:
                if i + 1 >= len(args):
                    return False, True, "generic"
                i += 2
                continue
            if len(raw_t) > 2 and not raw_t.startswith("--") and raw_t[1] in ("X", "W", "Q"):
                i += 1
                continue
            if low_t == "--check-hash-based-pycs":
                if i + 1 >= len(args):
                    return False, True, "generic"
                i += 2
                continue
            if low_t.startswith("--check-hash-based-pycs="):
                i += 1
                continue
            if _PY_LAUNCHER_VER_RE.match(raw_t):
                i += 1
                continue
            # Module mode: exact `-m`, attached `-m<mod>`, or safe single-char flags + trailing `m` (e.g. `-Im`)
            if raw_t == "-m" or (
                not raw_t.startswith("--")
                and len(raw_t) >= 2
                and raw_t.endswith("m")
                and all(ch in _PYTHON_SAFE_SHORT_FLAGS for ch in raw_t[1:-1])
            ):
                if i + 1 >= len(args):
                    return False, True, "generic"
                mod = args[i + 1].strip("\"'").lower()
                mod_args = args[i + 2 :]
                if mod not in _PYTHON_VERIFY_MODULES:
                    return False, False, "generic"
                sub_mod, _ = _first_non_flag(mod_args)
                if sub_mod in ("version", "help"):
                    return False, True, "generic"
                if mod == "unittest":
                    return True, False, "unittest"
                if mod == "pytest":
                    return True, False, "pytest"
                return True, False, "generic"
            if raw_t.startswith("-m") and len(raw_t) > 2:
                mod = raw_t[2:].lower()
                mod_args = args[i + 1 :]
                if mod not in _PYTHON_VERIFY_MODULES:
                    return False, False, "generic"
                sub_mod, _ = _first_non_flag(mod_args)
                if sub_mod in ("version", "help"):
                    return False, True, "generic"
                if mod == "unittest":
                    return True, False, "unittest"
                if mod == "pytest":
                    return True, False, "pytest"
                return True, False, "generic"
            # Combined short flags before script/module
            if not raw_t.startswith("--") and len(raw_t) >= 2:
                if any(ch in ("c", "V", "h", "?") for ch in raw_t[1:]):
                    return False, True, "generic"
                if all(ch in _PYTHON_SAFE_SHORT_FLAGS for ch in raw_t[1:]):
                    i += 1
                    continue
            # Unrecognized flag before script/module -> fail-closed
            return False, True, "generic"

        script_name = raw_t.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if script_name in _PYTHON_VERIFY_SCRIPTS:
            return True, False, "generic"
        return False, False, "generic"
    return False, False, "generic"


def _load_extra_verify_patterns() -> list[re.Pattern[str]]:
    """Load optional extra_verify_commands regex list from local_guard_overrides.json (fail-safe).

    Entries are matched with `re.Pattern.fullmatch()` against the full single command string
    (never substring `search`), so an entry like `verify-project.*` cannot match arbitrary
    arguments inside unrelated commands.
    """
    try:
        ov_path = find_override_file()
        if ov_path is None:
            return []
        raw = json.loads(ov_path.read_text(encoding="utf-8-sig"))
        if not isinstance(raw, dict):
            return []
        entries = raw.get("extra_verify_commands")
        if not isinstance(entries, list):
            return []
        patterns: list[re.Pattern[str]] = []
        for item in entries:
            if not isinstance(item, str) or not item.strip():
                continue
            try:
                patterns.append(re.compile(item.strip(), re.I))
            except re.error:
                continue
        return patterns
    except Exception:
        return []


def _classify_verify_segment(seg: str) -> tuple[bool, str]:
    """Classify a single command segment; returns `(is_verify, runner_kind)`."""
    s = seg.strip()
    if not s:
        return False, "generic"
    if VERIFY_DISALLOWED_SYNTAX_RE.search(s):
        return False, "generic"
    try:
        use_posix = (os.name != "nt") and not bool(re.match(r'^["\']?(?:[A-Za-z]:\\|\.\.?\\)', s))
        toks = shlex.split(s, posix=use_posix)
    except ValueError:
        # Fail-closed on unclosed quotes / malformed shell quoting
        return False, "generic"
    if not toks:
        return False, "generic"

    raw_head = _normalize_cmd_head(toks[0])
    if raw_head in NON_VERIFY_HEADS:
        return False, "generic"
    if any(_flag_in_set(t.strip("\"'"), HOLLOW_VERIFY_FLAGS) for t in toks[1:]):
        return False, "generic"

    unwrapped, ok = _unwrap_runner_wrappers(toks)
    if not ok or not unwrapped:
        return False, "generic"

    head = _normalize_cmd_head(unwrapped[0])
    if head in NON_VERIFY_HEADS:
        return False, "generic"
    args = unwrapped[1:]
    if _has_hollow_flag(head, args):
        return False, "generic"

    if head in VERIFY_EXEC_HEADS:
        sub, _ = _first_non_flag(args)
        if sub in ("version", "help"):
            return False, "generic"
        if head == "pytest":
            return True, "pytest"
        if head == "mocha":
            return True, "mocha"
        if head in ("vitest", "jest"):
            return True, "js"
        if head == "go-test":
            if _has_hollow_go_test_args(args):
                return False, "generic"
            return True, "go"
        return True, "generic"

    if _PYTHON_HEAD_RE.match(head):
        matched, hard_reject, runner_kind = _match_python_verify(args)
        if matched:
            return True, runner_kind
        if hard_reject:
            return False, "generic"

    if head in ("npm", "pnpm", "yarn"):
        sub, idx = _first_non_flag(args, _NPM_VALUE_FLAGS)
        if sub in _NPM_DIRECT_SUBCMDS:
            return True, "js"
        if head in ("pnpm", "yarn") and sub.startswith(_NPM_RUN_PREFIXES):
            return True, "js"
        if sub == "run" and idx >= 0:
            script, _ = _first_non_flag(args[idx + 1 :], _NPM_VALUE_FLAGS)
            if script in _NPM_RUN_SCRIPTS or script.startswith(_NPM_RUN_PREFIXES):
                return True, "js"

    if head in ("bun", "deno"):
        sub, idx = _first_non_flag(args)
        if sub in _BUN_DENO_SUBCMDS:
            return True, "js"
        if head == "bun" and sub == "run" and idx >= 0:
            script, _ = _first_non_flag(args[idx + 1 :])
            if script in _NPM_RUN_SCRIPTS or script.startswith(_NPM_RUN_PREFIXES):
                return True, "js"

    if head in ("cargo", "go"):
        sub, idx = _first_non_flag(args, skip_plus=(head == "cargo"))
        if sub in _CARGO_GO_SUBCMDS:
            if head == "go" and sub == "test":
                if _has_hollow_go_test_args(args[idx + 1 :]):
                    return False, "generic"
                return True, "go"
            if head == "cargo" and sub == "test":
                if any(t.strip("\"'").lower() == "--no-run" for t in args[idx + 1 :]):
                    return False, "generic"
                return True, "cargo"
            return True, "generic"

    if head == "dotnet":
        sub, _ = _first_non_flag(args)
        if sub in _DOTNET_SUBCMDS:
            return True, "generic"

    if head in ("mvn", "mvnw", "gradle", "gradlew"):
        is_gradle = head in ("gradle", "gradlew")
        is_mvn = head in ("mvn", "mvnw")
        i = 0
        matched_jvm = False
        while i < len(args):
            raw_t = args[i].strip("\"'")
            low_t = raw_t.lower()
            if raw_t.startswith("-") and raw_t != "-":
                if is_mvn:
                    if low_t in ("-dskiptests", "-dskiptests=true", "-dmaven.test.skip", "-dmaven.test.skip=true"):
                        return False, "generic"
                    if raw_t == "-D" and i + 1 < len(args):
                        nxt = args[i + 1].strip("\"'").lower()
                        if nxt in ("skiptests", "skiptests=true", "maven.test.skip", "maven.test.skip=true"):
                            return False, "generic"
                        i += 2
                        continue
                if is_gradle and (
                    raw_t == "-m"
                    or low_t == "--dry-run"
                    or (not raw_t.startswith("--") and len(raw_t) > 1 and raw_t[1] not in ("p", "P", "b", "g", "x", "I") and "m" in raw_t[1:])
                ):
                    return False, "generic"
                if _flag_in_set(raw_t, _JVM_VALUE_FLAGS):
                    i += 2
                else:
                    i += 1
                continue
            if (
                low_t in _JVM_TASKS
                or (":" in low_t and low_t.rsplit(":", 1)[-1] in _JVM_TASKS)
                or (":" in low_t and low_t.split(":", 1)[0] in ("checkstyle", "spotbugs"))
            ):
                matched_jvm = True
            i += 1
        if matched_jvm:
            return True, "generic"

    if head in ("make", "gmake", "just"):
        vf = _JUST_VALUE_FLAGS if head == "just" else _MAKE_VALUE_FLAGS
        targets: list[str] = []
        i = 0
        while i < len(args):
            raw_t = args[i].strip("\"'")
            low_t = raw_t.lower()
            if raw_t == "--":
                i += 1
                continue
            if raw_t.startswith("-") and raw_t != "-":
                if raw_t == "-n" or low_t in ("--dry-run", "--just-print", "--recon", "--question"):
                    return False, "generic"
                if head == "just" and (raw_t == "-l" or low_t in ("--list", "--summary", "--evaluate", "--dump")):
                    return False, "generic"
                if head in ("make", "gmake") and (raw_t == "-j" or low_t == "--jobs"):
                    if i + 1 < len(args) and args[i + 1].strip("\"'").isdigit():
                        i += 2
                    else:
                        i += 1
                    continue
                if _flag_in_set(raw_t, vf):
                    i += 2
                    continue
                if not raw_t.startswith("--") and len(raw_t) > 1:
                    if head in ("make", "gmake"):
                        if raw_t[1] not in ("C", "f", "I", "o", "W", "j") and any(ch in ("n", "q") for ch in raw_t[1:]):
                            return False, "generic"
                    else:
                        if raw_t[1] not in ("f", "d") and any(ch in ("n", "l") for ch in raw_t[1:]):
                            return False, "generic"
                i += 1
                continue
            if "=" in raw_t:
                i += 1
                continue
            targets.append(low_t)
            i += 1
        if targets and all(t in _MAKE_JUST_TARGETS for t in targets):
            return True, "generic"

    if head in ("mix", "swift"):
        sub, _ = _first_non_flag(args)
        if sub in _MIX_SWIFT_SUBCMDS:
            return True, "generic"

    if head == "zig":
        sub, idx = _first_non_flag(args)
        if sub == "test":
            return True, "generic"
        if sub == "build" and idx >= 0:
            sub2, _ = _first_non_flag(args[idx + 1 :])
            if sub2 == "test":
                return True, "generic"

    # Positional parsing for `bash`/`sh -n <script>`: track `-n`/`+n`/`-o noexec`/`+o noexec` strictly BEFORE script path
    if head in ("bash", "sh"):
        saw_noexec = False
        i = 0
        while i < len(args):
            raw_t = args[i].strip("\"'")
            low_t = raw_t.lower()
            if raw_t == "--":
                i += 1
                break
            if raw_t == "-o":
                if i + 1 >= len(args):
                    return False, "generic"
                if args[i + 1].strip("\"'").lower() == "noexec":
                    saw_noexec = True
                i += 2
                continue
            if raw_t == "+o":
                if i + 1 >= len(args):
                    return False, "generic"
                if args[i + 1].strip("\"'").lower() == "noexec":
                    saw_noexec = False
                i += 2
                continue
            if raw_t.startswith("-") and raw_t != "-":
                if raw_t == "-c" or low_t == "--command" or raw_t.startswith("-c") or (not raw_t.startswith("--") and "c" in raw_t[1:]):
                    return False, "generic"
                if raw_t == "-n" or low_t in ("--noexec", "-noexec") or (not raw_t.startswith("--") and "n" in raw_t[1:]):
                    saw_noexec = True
                i += 1
                continue
            if raw_t.startswith("+") and raw_t != "+":
                if raw_t == "+n" or (not raw_t.startswith("++") and "n" in raw_t[1:]):
                    saw_noexec = False
                i += 1
                continue
            break
        if saw_noexec and i < len(args) and args[i].strip("\"'"):
            return True, "generic"
        return False, "generic"

    # Positional parsing for `powershell`/`pwsh -File <script>`: exact basename allowlist ONLY on token immediately after `-File`/`-f`
    if head in ("powershell", "pwsh"):
        i = 0
        while i < len(args):
            raw_t = args[i].strip("\"'")
            low_t = raw_t.lower()
            if not raw_t.startswith("-") or raw_t == "-":
                return False, "generic"
            if low_t in ("-c", "-command", "-e", "-ec", "-enc", "-encodedcommand") or low_t.startswith(("-command", "-enc", "-encodedcommand")):
                return False, "generic"
            if low_t in ("-file", "-f"):
                if i + 1 >= len(args):
                    return False, "generic"
                script_tok = args[i + 1].strip("\"'")
                script_name = script_tok.replace("\\", "/").rsplit("/", 1)[-1].lower()
                if script_name in _PS_VERIFY_SCRIPTS:
                    return True, "generic"
                return False, "generic"
            if low_t in _PS_VALUE_FLAGS:
                if i + 1 >= len(args):
                    return False, "generic"
                i += 2
                continue
            if low_t in _PS_BOOL_FLAGS:
                i += 1
                continue
            return False, "generic"
        return False, "generic"

    # Block ALL interpreter inline-eval invocations before checking user extra_verify_commands
    if _is_interpreter_inline_eval(head, args):
        return False, "generic"

    unwrapped_str = " ".join(unwrapped)
    for pat in _load_extra_verify_patterns():
        if pat.fullmatch(s) or pat.fullmatch(unwrapped_str):
            return True, "generic"

    return False, "generic"


VERIFY_TIER_NONE = 0
VERIFY_TIER_SYNTAX = 1
VERIFY_TIER_BUILD = 2
VERIFY_TIER_TEST = 3
VERIFY_TIER_RELATED = 4

_SYNTAX_ONLY_HEADS = frozenset({"mypy", "ruff", "flake8", "pyright", "eslint", "tsc", "biome", "pylint"})
_SYNTAX_ONLY_PY_MODS = frozenset({"py_compile", "compileall", "mypy", "ruff", "flake8", "pyright", "pylint"})
_NARROW_TEST_BASENAME_RE = re.compile(
    r"^(?:test_[^/\\]+\.py|[^/\\]+_test\.py|[^/\\]+\.(?:test|spec)\.[jt]sx?|[^/\\]+_test\.go|[^/\\]+_spec\.rb)$",
    re.I,
)
_SUITE_BROAD_DIRS = frozenset({".", "./", ".\\", "tests", "test", "__tests__", "spec", "specs", "src"})


def _classify_verify_tier(cmd: str, runner_kind: str) -> int:
    """Classify verified command into tier: 1=syntax/lint, 2=build, 3=unit_test."""
    s = (cmd or "").strip()
    if not s:
        return VERIFY_TIER_NONE
    try:
        use_posix = (os.name != "nt") and not bool(re.match(r'^["\']?(?:[A-Za-z]:\\|\.\.?\\)', s))
        toks = shlex.split(s, posix=use_posix)
    except ValueError:
        return VERIFY_TIER_TEST
    unwrapped, ok = _unwrap_runner_wrappers(toks)
    if not ok or not unwrapped:
        return VERIFY_TIER_TEST
    head = _normalize_cmd_head(unwrapped[0])
    args = unwrapped[1:]

    if head in _SYNTAX_ONLY_HEADS or head in ("bash", "sh"):
        return VERIFY_TIER_SYNTAX
    if _PYTHON_HEAD_RE.match(head):
        for i, tok in enumerate(args):
            t = tok.strip("\"'")
            if t == "-m" and i + 1 < len(args):
                mod = args[i + 1].strip("\"'").lower()
                if mod in _SYNTAX_ONLY_PY_MODS:
                    return VERIFY_TIER_SYNTAX
                break
            if t.startswith("-m") and len(t) > 2:
                if t[2:].lower() in _SYNTAX_ONLY_PY_MODS:
                    return VERIFY_TIER_SYNTAX
                break
    if head == "node" and any(t.strip("\"'") in ("--check", "-c") for t in args):
        return VERIFY_TIER_SYNTAX
    if head in ("go", "cargo"):
        sub, _ = _first_non_flag(args, skip_plus=(head == "cargo"))
        if sub in ("vet", "clippy", "check"):
            return VERIFY_TIER_SYNTAX
        if sub == "build":
            return VERIFY_TIER_BUILD
    if head in ("npm", "pnpm", "yarn", "bun", "deno"):
        sub, idx = _first_non_flag(args, _NPM_VALUE_FLAGS if head in ("npm", "pnpm", "yarn") else frozenset())
        script = sub
        if sub == "run" and idx >= 0:
            script, _ = _first_non_flag(args[idx + 1 :], _NPM_VALUE_FLAGS if head in ("npm", "pnpm", "yarn") else frozenset())
        if script in ("lint", "typecheck", "type-check", "check"):
            return VERIFY_TIER_SYNTAX
        if script == "build":
            return VERIFY_TIER_BUILD
    if head in ("dotnet", "swift"):
        sub, _ = _first_non_flag(args)
        if sub == "build":
            return VERIFY_TIER_BUILD
    if head in ("mvn", "mvnw", "gradle", "gradlew"):
        lower_args = [a.strip("\"'").lower().rsplit(":", 1)[-1] for a in args if not a.strip("\"'").startswith("-")]
        if lower_args and all(a in ("compile", "test-compile", "compilejava", "compilekotlin") for a in lower_args):
            return VERIFY_TIER_BUILD
        if lower_args and all(a in ("checkstyle", "spotbugs") for a in lower_args):
            return VERIFY_TIER_SYNTAX
    return VERIFY_TIER_TEST


def _normalize_module_stem(path_str: str) -> str:
    stem = Path(path_str).stem.lower()
    for suf in (".test", ".spec", "_test", "_spec"):
        if stem.endswith(suf):
            stem = stem[: -len(suf)]
    if stem.startswith("test_"):
        stem = stem[5:]
    return stem


def _stem_tokens(stem: str) -> set[str]:
    return {tok for tok in re.split(r"[_.-]+", stem.lower()) if len(tok) >= 2}


def _strip_pytest_node_selector(raw_tok: str) -> str:
    """Strip trailing `::Class::test_fn` while preserving Windows drive prefixes like `C:\\`."""
    prefix = ""
    rest = raw_tok
    if len(rest) >= 2 and rest[0].isalpha() and rest[1] == ":":
        prefix = rest[:2]
        rest = rest[2:]
    if "::" in rest:
        rest = rest.split("::", 1)[0]
    return prefix + rest


def _is_broad_suite_dir(raw_arg: str) -> bool:
    norm = raw_arg.strip("\"'").replace("\\", "/").rstrip("/").lower()
    if norm.startswith("./"):
        norm = norm[2:]
    return norm in ("", ".", "...", "tests", "test", "__tests__", "spec", "specs", "src")


def _extract_test_target_scope(cmd: str) -> tuple[str, list[str]]:
    """Runner-aware verify target scope classifier returning `('suite' | 'narrow' | 'unknown', target_files)`.

    NEVER blindly upgrades unrecognized subdirectories (`pytest tests/payment/`), keyword filters
    (`python -m pytest -k payment`), dotted unittest targets (`python -m unittest tests.test_payment`),
    or narrow `discover -s tests/payment` to `suite`.
    """
    try:
        use_posix = (os.name != "nt") and not bool(re.match(r'^["\']?(?:[A-Za-z]:\\|\.\.?\\)', cmd))
        toks = shlex.split(cmd, posix=use_posix)
    except ValueError:
        return "unknown", []
    unwrapped, ok = _unwrap_runner_wrappers(toks)
    if not ok or not unwrapped:
        return "unknown", []
    head = _normalize_cmd_head(unwrapped[0])
    args = unwrapped[1:]

    # Identify inner runner (`pytest` / `unittest`) when invoked via `python -m <mod> ...`
    runner = head
    runner_args = args
    if _PYTHON_HEAD_RE.match(head):
        j = 0
        while j < len(args):
            t = args[j].strip("\"'")
            if t in ("-X", "-W", "-Q", "--check-hash-based-pycs"):
                j += 2
                continue
            if t == "-m" and j + 1 < len(args):
                runner = args[j + 1].strip("\"'").lower()
                runner_args = args[j + 2 :]
                break
            if t.startswith("-m") and len(t) > 2:
                runner = t[2:].lower()
                runner_args = args[j + 1 :]
                break
            if t.startswith("-"):
                j += 1
                continue
            runner = "py_script"
            runner_args = args[j:]
            break

    narrow: list[str] = []
    has_narrow_filter = False
    is_unittest_discover = runner == "unittest" and bool(runner_args) and runner_args[0].strip("\"'").lower() == "discover"
    i = 1 if is_unittest_discover else 0

    # Strictly default full-suite unittest discover patterns ONLY (never `*_test.py` or `test_*.py` which exclude each other!)
    _BROAD_UNITTEST_PATTERNS = frozenset({"*", "*.py", "test*.py"})
    is_syntax_or_build_runner = runner in _SYNTAX_ONLY_HEADS or runner in _SYNTAX_ONLY_PY_MODS or runner in ("bash", "sh")

    while i < len(runner_args):
        raw_t = runner_args[i].strip("\"'")
        low_t = raw_t.lower()

        if runner == "unittest":
            if is_unittest_discover:
                if raw_t in ("-s", "--start-directory") and i + 1 < len(runner_args):
                    s_dir = runner_args[i + 1].strip("\"'")
                    if not _is_broad_suite_dir(s_dir):
                        has_narrow_filter = True
                    i += 2
                    continue
                if raw_t.startswith("-s") and len(raw_t) > 2:
                    if not _is_broad_suite_dir(raw_t[2:].lstrip("=")):
                        has_narrow_filter = True
                    i += 1
                    continue
                if low_t.startswith("--start-directory="):
                    if not _is_broad_suite_dir(raw_t.split("=", 1)[1]):
                        has_narrow_filter = True
                    i += 1
                    continue
                if raw_t in ("-p", "--pattern") and i + 1 < len(runner_args):
                    pat = runner_args[i + 1].strip("\"'")
                    if pat.lower() not in _BROAD_UNITTEST_PATTERNS:
                        if "*" not in pat and "?" not in pat and _NARROW_TEST_BASENAME_RE.match(Path(_strip_pytest_node_selector(pat)).name):
                            narrow.append(_strip_pytest_node_selector(pat))
                        else:
                            has_narrow_filter = True
                    i += 2
                    continue
                if (raw_t.startswith("-p") and len(raw_t) > 2) or low_t.startswith("--pattern="):
                    pat = raw_t.split("=", 1)[1] if "=" in raw_t else raw_t[2:]
                    pat = pat.strip("\"'")
                    if pat.lower() not in _BROAD_UNITTEST_PATTERNS:
                        if "*" not in pat and "?" not in pat and _NARROW_TEST_BASENAME_RE.match(Path(_strip_pytest_node_selector(pat)).name):
                            narrow.append(_strip_pytest_node_selector(pat))
                        else:
                            has_narrow_filter = True
                    i += 1
                    continue
            if raw_t in ("-t", "--top-level-directory", "-k") and i + 1 < len(runner_args):
                if raw_t == "-k":
                    has_narrow_filter = True
                i += 2
                continue
            if raw_t.startswith("-k") and len(raw_t) > 2:
                has_narrow_filter = True
                i += 1
                continue
            if raw_t.startswith("-"):
                i += 1
                continue
            # Dotted unittest target e.g. `tests.test_payment` or file path `tests/test_payment.py`
            clean_p = _strip_pytest_node_selector(raw_t)
            base = Path(clean_p).name
            if _NARROW_TEST_BASENAME_RE.match(base):
                narrow.append(clean_p)
            elif "." in raw_t and not raw_t.endswith(".py") and "/" not in raw_t and "\\" not in raw_t:
                mod_as_path = raw_t.replace(".", "/") + ".py"
                narrow.append(mod_as_path)
            elif not _is_broad_suite_dir(raw_t):
                has_narrow_filter = True
            i += 1
            continue

        if runner in ("pytest", "py.test"):
            if raw_t in ("-k", "-m", "--ignore", "--ignore-glob", "--deselect") and i + 1 < len(runner_args):
                has_narrow_filter = True
                i += 2
                continue
            if (
                (raw_t.startswith(("-k", "-m")) and len(raw_t) > 2)
                or low_t.startswith(("-k=", "-m=", "--ignore=", "--ignore-glob=", "--deselect="))
            ):
                has_narrow_filter = True
                i += 1
                continue
            if raw_t in ("-c", "-o", "--rootdir", "--junitxml", "--maxfail", "--tb") and i + 1 < len(runner_args):
                i += 2
                continue
            # Note: pytest `-s` (`--capture=no`) is a BOOLEAN flag, NEVER consumes next arg!
            if raw_t.startswith("-"):
                i += 1
                continue
            clean_p = _strip_pytest_node_selector(raw_t)
            base = Path(clean_p).name
            if _NARROW_TEST_BASENAME_RE.match(base):
                narrow.append(clean_p)
            elif not _is_broad_suite_dir(clean_p):
                has_narrow_filter = True
            i += 1
            continue

        # Syntax/lint checkers (e.g. `python -m py_compile src/auth.py`, `bash -n deploy.sh`):
        # positional code file targets are checked directly against edited code files!
        if is_syntax_or_build_runner:
            if raw_t.startswith("-"):
                i += 1
                continue
            clean_p = _strip_pytest_node_selector(raw_t)
            if not _is_broad_suite_dir(clean_p):
                narrow.append(clean_p)
            i += 1
            continue

        # Other test runners (py_script, vitest, jest, go, cargo, etc.)
        if raw_t in ("-k", "-t", "--filter", "-run", "--test") and i + 1 < len(runner_args):
            has_narrow_filter = True
            i += 2
            continue
        if raw_t.startswith(("-k", "-t")) and len(raw_t) > 2 and runner not in ("go", "cargo"):
            has_narrow_filter = True
            i += 1
            continue
        if raw_t.startswith("-"):
            i += 1
            continue
        clean_p = _strip_pytest_node_selector(raw_t)
        base = Path(clean_p).name
        if _NARROW_TEST_BASENAME_RE.match(base):
            narrow.append(clean_p)
        elif runner == "go" and low_t in ("test", "build", "vet", "./...", "..."):
            pass
        elif runner in ("cargo", "npm", "pnpm", "yarn", "bun", "deno", "dotnet", "make", "just", "mvn", "mvnw", "gradle", "gradlew", "mix", "swift", "zig") and low_t in ("test", "run", "build", "check", "verify", "clippy", "lint", "typecheck", "compile", "test-compile"):
            pass
        elif not _is_broad_suite_dir(clean_p):
            has_narrow_filter = True
        i += 1

    if narrow:
        return "narrow", narrow
    if has_narrow_filter:
        return "unknown", []
    return "suite", []


def _py_ast_references_stems(path: Path, edited_stems: set[str]) -> bool:
    """Inspect a Python test file strictly via AST imports (`import` / `from ... import`, NEVER local vars or comments!)."""
    try:
        if not path.is_file() or path.is_symlink():
            return False
        with path.open("rb") as f:
            raw = f.read(128 * 1024 + 1)
        if not raw or len(raw) > 128 * 1024:
            return False
        tree = ast.parse(raw.decode("utf-8", errors="replace"), filename=str(path))
    except (OSError, SyntaxError, ValueError):
        return False

    imported_syms: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                for part in alias.name.split("."):
                    imported_syms.add(part.lower())
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                for part in node.module.split("."):
                    imported_syms.add(part.lower())
            for alias in node.names:
                imported_syms.add(alias.name.lower())

    return any(es in imported_syms for es in edited_stems)


def _assess_verify_relevance(cmd: str, cmd_cwd: str, edited_code_paths: list[str]) -> tuple[bool, str]:
    """Return `(is_related, scope)` where scope in `{'suite', 'narrow', 'unknown'}`."""
    if not edited_code_paths:
        return True, "suite"
    scope, narrow_targets = _extract_test_target_scope(cmd)
    if scope == "suite":
        return True, "suite"
    if scope == "unknown":
        return False, "unknown"

    edited_names = {Path(p).name.lower() for p in edited_code_paths}
    edited_stems = {s for p in edited_code_paths if len(s := _normalize_module_stem(p)) >= 2}
    edited_token_sets = [_stem_tokens(s) for s in edited_stems]

    for raw_t in narrow_targets:
        t_name = Path(raw_t).name.lower()
        t_stem = _normalize_module_stem(raw_t)
        t_toks = _stem_tokens(t_stem)
        # 1. Edited the test file itself
        if t_name in edited_names:
            return True, "narrow"
        # 2. Exact stem or explicit underscore-token match (NEVER `auth in author`!)
        if t_stem in edited_stems:
            return True, "narrow"
        for es in edited_stems:
            if es in t_toks:
                return True, "narrow"
        for etoks in edited_token_sets:
            if etoks and etoks.issubset(t_toks):
                return True, "narrow"
        # 3. For Python test files, check REAL AST imports & identifier references (NEVER comments!)
        if t_name.endswith(".py"):
            cand_paths: list[Path] = []
            p_obj = Path(raw_t)
            if p_obj.is_absolute():
                cand_paths.append(p_obj)
            else:
                if cmd_cwd:
                    cand_paths.append(Path(cmd_cwd) / p_obj)
                    cand_paths.append(Path(cmd_cwd) / "tests" / p_obj)
                for ep in edited_code_paths[:4]:
                    ep_p = Path(ep)
                    if ep_p.is_absolute():
                        cand_paths.append(ep_p.parent / p_obj)
                        cand_paths.append(ep_p.parent.parent / "tests" / p_obj)
            for cand in cand_paths:
                if cand.is_file() and not cand.is_symlink():
                    if _py_ast_references_stems(cand, edited_stems):
                        return True, "narrow"
                    break
    return False, "narrow"


def _segment_is_verify(seg: str) -> bool:
    matched, _ = _classify_verify_segment(seg)
    return matched


def _classify_verify_command_with_cwd(cmds: list[tuple[str, str]]) -> tuple[bool, str, str, str]:
    """Strictly require pure single-command verify invocation; returns `(matched, runner_kind, cmd, cwd)`."""
    for cmd, cmd_cwd in cmds:
        s = (cmd or "").strip()
        if not s or VERIFY_DISALLOWED_SYNTAX_RE.search(s):
            continue
        matched, runner_kind = _classify_verify_segment(s)
        if matched:
            return True, runner_kind, s, (cmd_cwd or "")
    return False, "generic", "", ""


def _classify_verify_command(cmds: list[tuple[str, str]]) -> tuple[bool, str]:
    """Strictly require pure single-command verify invocation; returns `(matched, runner_kind)`."""
    matched, runner_kind, _, _ = _classify_verify_command_with_cwd(cmds)
    return matched, runner_kind


def _is_verify_command(cmds: list[tuple[str, str]]) -> bool:
    """Strictly require pure single-command verify invocation (no pipes, chains, or exit-code masking)."""
    matched, _ = _classify_verify_command(cmds)
    return matched


def is_workspace_paused(
    cwd: str,
    *,
    host: str = "",
    source_session: str = "",
    root: Path | None = None,
) -> tuple[bool, str]:
    """Check if workspace has an active TTL pause lock scoped to (cwd, host, parent session)."""
    cwd_key = _normalize_cwd_key(cwd)
    if not cwd_key:
        return False, ""
    ts = now_ms()
    conn = None
    try:
        conn = connect(root)
        if host and source_session:
            row = conn.execute(
                """
                SELECT source_session FROM workspace_pauses
                WHERE cwd_key = ? AND source_host = ? AND source_session = ? AND paused_until_ms > ?
                LIMIT 1
                """,
                (cwd_key, host, source_session, ts),
            ).fetchone()
        elif host:
            row = conn.execute(
                """
                SELECT source_session FROM workspace_pauses
                WHERE cwd_key = ? AND source_host = ? AND paused_until_ms > ?
                ORDER BY updated_at_ms DESC LIMIT 1
                """,
                (cwd_key, host, ts),
            ).fetchone()
        else:
            row = conn.execute(
                """
                SELECT source_session FROM workspace_pauses
                WHERE cwd_key = ? AND paused_until_ms > ?
                ORDER BY updated_at_ms DESC LIMIT 1
                """,
                (cwd_key, ts),
            ).fetchone()
        if row is not None:
            return True, str(row["source_session"] or "")
        return False, ""
    finally:
        if conn is not None:
            conn.close()


def is_session_or_workspace_paused(
    *,
    host: str,
    session_id: str,
    root_session_id: str = "",
    cwd: str = "",
    is_subagent: bool = False,
    root: Path | None = None,
) -> tuple[bool, str]:
    """Unified pause-brake check covering BOTH main agent and subagents.

    Raises on DB corruption / journal_mode enforcement failure so callers Fail-Closed to DENY.
    """
    p = db_path(root)
    if not p.is_file():
        return False, ""
    ts = now_ms()
    cwd_key = _normalize_cwd_key(cwd)
    conn = connect(root)
    try:
        # 1. Own session pause flag in turn_ledgers
        if host and session_id:
            row = conn.execute(
                "SELECT session_paused FROM turn_ledgers WHERE host = ? AND session_id = ?",
                (host, session_id),
            ).fetchone()
            if row is not None and int(row["session_paused"]) == 1:
                return True, session_id

        # 2. Parent session pause flag (for subagents)
        eff_parent = root_session_id.strip() if root_session_id else ""
        if is_subagent and not eff_parent and host and session_id:
            brow = conn.execute(
                "SELECT parent_session_id FROM subagent_bindings WHERE host = ? AND actor_id = ?",
                (host, session_id),
            ).fetchone()
            if brow is not None:
                eff_parent = str(brow["parent_session_id"] or "")

        if is_subagent and host and eff_parent:
            prow = conn.execute(
                "SELECT session_paused FROM turn_ledgers WHERE host = ? AND session_id = ?",
                (host, eff_parent),
            ).fetchone()
            if prow is not None and int(prow["session_paused"]) == 1:
                return True, eff_parent

        # 3. Workspace TTL pause lock
        if cwd_key:
            if is_subagent:
                src_filter = eff_parent or (session_id if session_id else "")
                if host and src_filter:
                    wrow = conn.execute(
                        """
                        SELECT source_session FROM workspace_pauses
                        WHERE cwd_key = ? AND source_host = ? AND source_session = ? AND paused_until_ms > ?
                        LIMIT 1
                        """,
                        (cwd_key, host, src_filter, ts),
                    ).fetchone()
                elif host:
                    wrow = conn.execute(
                        """
                        SELECT source_session FROM workspace_pauses
                        WHERE cwd_key = ? AND source_host = ? AND paused_until_ms > ?
                        ORDER BY updated_at_ms DESC LIMIT 1
                        """,
                        (cwd_key, host, ts),
                    ).fetchone()
                else:
                    wrow = None
                if wrow is not None:
                    return True, str(wrow["source_session"] or "")
            elif host and session_id:
                # Top-level window only honors its OWN workspace pause lock (never blocks independent windows)
                wrow = conn.execute(
                    """
                    SELECT source_session FROM workspace_pauses
                    WHERE cwd_key = ? AND source_host = ? AND source_session = ? AND paused_until_ms > ?
                    LIMIT 1
                    """,
                    (cwd_key, host, session_id, ts),
                ).fetchone()
                if wrow is not None:
                    return True, str(wrow["source_session"] or "")
        return False, ""
    finally:
        conn.close()


QUERY_JACCARD_DUP_THRESHOLD = 0.70
QUERY_KNOWN_PREFIXES = ("q:", "u:", "b:", "gh:")
QUERY_STOPWORDS = {
    "the", "and", "for", "with", "from", "into", "about", "that", "this", "are", "was", "were",
    "how", "what", "why", "when", "where", "which", "who", "in", "on", "of", "to", "a", "an", "is",
    "info", "information", "detail", "details", "overview", "general", "latest", "2024", "2025", "2026",
    "http", "https", "www", "com", "org", "io", "net", "cn", "site", "inurl", "intitle", "filetype",
    "的", "了", "吗", "呢", "啊", "吧", "和", "与", "在", "是", "有", "个", "一", "下", "相关", "一下", "什么", "怎么",
}
EMPTY_SEARCH_OUT_RE = re.compile(
    r"(?:\bno\s+results?\s+found\b|(?<!\d)0\s+results?\b|\breturned\s+no\s+results?\b|未找到(?:相关)?结果|搜索结果为空)",
    re.I,
)


def _split_known_query_prefix(raw_q: str) -> tuple[str, str]:
    s = (raw_q or "").strip()
    low = s.lower()
    for pfx in QUERY_KNOWN_PREFIXES:
        if low.startswith(pfx):
            return pfx[:-1], s[len(pfx) :].strip()
    return "q", s


def _extract_query_tokens(raw_q: str) -> list[str]:
    """Hybrid CJK (unigrams + space-collapsed bigrams) + normalized ASCII token extractor (<0.1ms)."""
    kind, body = _split_known_query_prefix(raw_q)
    text = body.lower()
    if not text:
        return []
    if kind == "u":
        try:
            sp = urllib.parse.urlsplit(text)
            host_part = sp.hostname or sp.netloc
            norm_url = f"{sp.scheme}://{host_part}{sp.path}" if sp.scheme and host_part else text
        except Exception:
            norm_url = text
        h = hashlib.sha256(norm_url.encode("utf-8")).hexdigest()[:16]
        return [f"u:{h}"]

    text = re.sub(r"(?:^|\s)(?:site|inurl|intitle|filetype):[^\s]+", " ", text)
    text = re.sub(r"https?://|www\.", " ", text)
    text_norm = re.sub(r"[-_/\\]+", " ", text)
    tokens: set[str] = set()

    for tok in re.findall(r"[a-z0-9]+(?:\.[a-z0-9]+)*", text_norm):
        cleaned = tok.strip(".")
        if cleaned and cleaned not in QUERY_STOPWORDS:
            tokens.add(f"a:{cleaned}")

    cjk_collapsed = re.sub(r"(?<=[\u4e00-\u9fff])\s+(?=[\u4e00-\u9fff])", "", text_norm)
    for run in re.findall(r"[\u4e00-\u9fff]+", cjk_collapsed):
        chars = [ch for ch in run if ch not in QUERY_STOPWORDS]
        for ch in chars:
            tokens.add(f"c:{ch}")
        for i in range(len(chars) - 1):
            tokens.add(f"b:{chars[i]}{chars[i + 1]}")

    return sorted(tokens)[:128]


def _jaccard_similarity(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    union = len(a | b)
    return (inter / union) if union else 0.0


def _is_near_duplicate_query(new_toks: list[str], existing_entries: list[Any]) -> bool:
    if not new_toks:
        return True
    new_set = set(new_toks)
    new_legacy_hash = hashlib.sha256(" ".join(new_toks).encode("utf-8")).hexdigest()[:16]
    for item in existing_entries:
        if isinstance(item, list):
            old_set = {str(x) for x in item}
            if new_set == old_set:
                return True
            if len(new_set) <= 3 and len(old_set) <= 3 and (new_set <= old_set or old_set <= new_set):
                return True
            if _jaccard_similarity(new_set, old_set) >= QUERY_JACCARD_DUP_THRESHOLD:
                return True
        elif isinstance(item, str) and item == new_legacy_hash:
            return True
    return False


def _normalize_query_hash(raw_q: str) -> str:
    toks = _extract_query_tokens(raw_q)
    canon = " ".join(toks) if toks else raw_q.strip().lower()
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]


def _resolve_host_session(data: dict[str, Any], explicit_host: str = "") -> tuple[str, str]:
    host = detect_protocol(data, explicit_host)
    sid = extract_session_id(data) or "default"
    return host, sid


def _extract_subagent_identity(data: dict[str, Any], host: str) -> tuple[bool, str, str, int | None]:
    """Return `(is_sub, actor_id, parent_sid, explicit_parent_turn_seq)`."""
    if not is_subagent_call(data):
        return False, "", "", None
    raw_agent_id = data.get("agent_id")
    agent_id = str(raw_agent_id).strip() if (raw_agent_id is not None and not isinstance(raw_agent_id, bool)) else ""
    cid = extract_session_id(data)
    root_sid = str(data.get("rootConversationId") or data.get("parent_session_id") or "").strip()

    if agent_id:
        actor_id = agent_id
        parent_sid = root_sid or (cid if cid and cid != agent_id else "")
    else:
        actor_id = cid
        parent_sid = root_sid if (root_sid and root_sid != cid) else ""

    raw_seq = data.get("parent_turn_seq")
    explicit_seq = raw_seq if type(raw_seq) is int and raw_seq > 0 else None
    return True, actor_id, parent_sid, explicit_seq


def bind_subagent_turn(
    data: dict[str, Any],
    *,
    explicit_host: str = "",
    parent_turn_seq: int | None = None,
    root: Path | None = None,
) -> tuple[str, int] | None:
    """Immutably bind a subagent actor `(host, actor_id)` to `(parent_sid, parent_turn_seq)` ONCE.

    Returns the immutable `(parent_sid, bound_turn_seq)` or `None` if attribution cannot be confirmed.
    """
    host = detect_protocol(data, explicit_host)
    is_sub, actor_id, parent_sid, explicit_seq = _extract_subagent_identity(data, host)
    if not is_sub or not actor_id:
        return None
    req_seq = parent_turn_seq if (type(parent_turn_seq) is int and parent_turn_seq > 0) else explicit_seq

    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            existing = cur.execute(
                "SELECT parent_session_id, parent_turn_seq FROM subagent_bindings WHERE host = ? AND actor_id = ?",
                (host, actor_id),
            ).fetchone()
            if existing is not None:
                return str(existing["parent_session_id"]), int(existing["parent_turn_seq"])

            if not parent_sid:
                return None

            prow = cur.execute(
                "SELECT turn_seq, turn_open FROM turn_ledgers WHERE host = ? AND session_id = ?",
                (host, parent_sid),
            ).fetchone()
            if req_seq is not None:
                eff_seq = req_seq
            elif prow is not None and int(prow["turn_open"] or 0) == 1 and int(prow["turn_seq"] or 0) > 0:
                eff_seq = int(prow["turn_seq"])
            else:
                return None

            cur.execute(
                """
                INSERT OR IGNORE INTO subagent_bindings (host, actor_id, parent_session_id, parent_turn_seq, bound_at_ms)
                VALUES (?, ?, ?, ?, ?)
                """,
                (host, actor_id, parent_sid, eff_seq, now_ms()),
            )
            bound = cur.execute(
                "SELECT parent_session_id, parent_turn_seq FROM subagent_bindings WHERE host = ? AND actor_id = ?",
                (host, actor_id),
            ).fetchone()
            if bound is None:
                return None
            return str(bound["parent_session_id"]), int(bound["parent_turn_seq"])
    finally:
        conn.close()


def template_key(path: str | Path) -> str:
    normalized = str(PureWindowsPath(path)).casefold()
    return hashlib.sha256(normalized.encode("utf-8", "surrogatepass")).hexdigest()


def _template_agreements(data: dict[str, Any]) -> list[str]:
    """Only a named, affirmative user instruction grants a zero-byte exception."""
    prompt = data.get("prompt") or data.get("lastUserInput") or data.get("user_prompt")
    if not isinstance(prompt, str) or "模板" not in prompt:
        return []
    cwd = str(data.get("cwd") or "")
    keys = []
    for clause in re.split(r"[。；;\n]", re.sub(r"(?:~~~|```)[\s\S]*?(?:~~~|```)", "", prompt)):
        if (not re.search(r"空(?:白)?模板|0\s*字节模板", clause)
                or not re.search(r"约定|允许|要求|请|提交|生成|交付|创建|作为", clause)
                or re.search(r"不|未|没|禁止|不要|示例|比如|例如|[?？>]", clause)):
            continue
        # Ambiguous lists cannot make every attachment optional.
        names = re.findall(r'["“`《]([^"”`》\r\n]{1,260}\.[a-zA-Z0-9]{1,12})["”`》]|'
                           r'(?:^|[\s:：，,])((?:[a-zA-Z]:)?[\w./\\-]{1,260}\.[a-zA-Z0-9]{1,12})', clause)
        if len(names) == 1:
            keys.append(template_key(PureWindowsPath(cwd) / (names[0][0] or names[0][1])))
    return keys[:16]


def quality_state(host: str, sid: str, root: Path | None = None) -> dict:
    """Read bounded facts only. Never infer success from a missing ledger."""
    conn = connect(root)
    try:
        row = conn.execute("SELECT quality_json FROM turn_ledgers WHERE host=? AND session_id=?",
                           (host, sid)).fetchone()
        return json.loads(row[0]) if row else {}
    finally:
        conn.close()


def _attempt(facts, target, failed, passed, category):
    # Only terminal results for the identical verification target are comparable.
    digest = hashlib.sha256(target.encode()).hexdigest()[:24]
    if failed:
        same = facts.get("target") == digest and facts.get("category") == category
        facts.update(target=digest, category=category, progress=False,
                     count=min(3, facts.get("count", 0) + 1) if same else 1)
    elif passed and facts.get("target") == digest:
        facts.update(count=0, progress=True)


def reset_turn(
    data: dict[str, Any],
    *,
    explicit_host: str = "",
    prompt_sha256: str = "",
    research_required: bool = False,
    research_level: int = 0,
    session_paused: bool = False,
    preserve_pause_on_ack: bool = False,
    delegate_mode: bool = False,
    feedback: dict | None = None,
    root: Path | None = None,
) -> None:
    """Atomically initialize/reset a new user turn in SQLite `turn_ledgers` (never prunes history)."""
    host, sid = _resolve_host_session(data, explicit_host)
    template_keys = _template_agreements(data)
    eff_level = int(research_level) if int(research_level) in (0, 1, 2) else (1 if research_required else 0)
    if eff_level == 0 and research_required:
        eff_level = 1
    ts = now_ms()
    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            row = cur.execute(
                "SELECT turn_seq, session_paused, quality_json FROM turn_ledgers WHERE host = ? AND session_id = ?",
                (host, sid),
            ).fetchone()
            new_seq = (int(row["turn_seq"]) + 1) if row is not None else 1
            prev_paused = bool(row["session_paused"]) if row is not None else False
            effective_paused = True if session_paused else (prev_paused if preserve_pause_on_ack else False)
            cur.execute(
                """
                INSERT INTO turn_ledgers (
                    host, session_id, turn_seq, active_prompt_sha256, turn_open,
                    session_paused, delegate_mode, last_code_edit_ms, last_verify_ok_ms,
                    last_verify_tier, last_verify_cmd, last_verify_related,
                    last_e2e_verify_ok_ms, last_e2e_exit_code, last_e2e_verify_cmd, e2e_verified_after_edit,
                    last_skill_ab_ok_ms, last_skill_ab_exit_code, last_skill_ab_cmd, skill_ab_verified_after_edit, skill_ab_evidence_json,
                    edited_files_json, seen_call_ids_json, code_gate_retries,
                    research_required, research_level, dup_search_count,
                    search_hashes_json, search_offline_error,
                    research_gate_retried, updated_at_ms
                ) VALUES (?, ?, ?, ?, 1, ?, ?, 0, 0, 0, '', 1, 0, NULL, '', 0, 0, NULL, '', 0, '{}', '[]', '[]', 0, ?, ?, 0, '[]', 0, 0, ?)
                ON CONFLICT(host, session_id) DO UPDATE SET
                    turn_seq = excluded.turn_seq,
                    active_prompt_sha256 = excluded.active_prompt_sha256,
                    turn_open = 1,
                    session_paused = excluded.session_paused,
                    delegate_mode = excluded.delegate_mode,
                    last_code_edit_ms = 0,
                    last_verify_ok_ms = 0,
                    last_verify_tier = 0,
                    last_verify_cmd = '',
                    last_verify_related = 1,
                    last_e2e_verify_ok_ms = 0,
                    last_e2e_exit_code = NULL,
                    last_e2e_verify_cmd = '',
                    e2e_verified_after_edit = 0,
                    last_skill_ab_ok_ms = 0,
                    last_skill_ab_exit_code = NULL,
                    last_skill_ab_cmd = '',
                    skill_ab_verified_after_edit = 0,
                    skill_ab_evidence_json = '{}',
                    edited_files_json = '[]',
                    seen_call_ids_json = '[]',
                    code_gate_retries = 0,
                    research_required = excluded.research_required,
                    research_level = excluded.research_level,
                    dup_search_count = 0,
                    search_hashes_json = '[]',
                    search_offline_error = 0,
                    research_gate_retried = 0,
                    updated_at_ms = excluded.updated_at_ms
                """,
                (
                    host,
                    sid,
                    new_seq,
                    prompt_sha256,
                    1 if effective_paused else 0,
                    1 if delegate_mode else 0,
                    1 if eff_level > 0 else 0,
                    eff_level,
                    ts,
                ),
            )
            facts = json.loads(row["quality_json"]) if row else {}
            old_topic = facts.get("feedback", {}).get("topic")
            if feedback and old_topic and old_topic != feedback.get("topic"):
                facts = {}
            for key in ("blocks", "failed_test", "scope", "progress", "observed_stop"):
                facts.pop(key, None)
            if feedback is not None:
                facts["feedback"] = feedback
            else:
                facts.pop("feedback", None)
            cur.execute("UPDATE turn_ledgers SET quality_json=? WHERE host=? AND session_id=?",
                        (json.dumps(facts), host, sid))
            if template_keys:
                # Bind the exception to this host/session/turn. Never store the user prompt.
                append_audit(cur, "EMPTY_TEMPLATE", "INFO", {"keys": template_keys}, host=host,
                             session_id=sid, op_id=str(new_seq), ts_ms=ts)
            cwd_key = _extract_cwd_from_data(data)
            if cwd_key:
                if effective_paused:
                    cur.execute(
                        """
                        INSERT INTO workspace_pauses (cwd_key, source_host, source_session, paused_until_ms, updated_at_ms)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(cwd_key, source_host, source_session) DO UPDATE SET
                            paused_until_ms = excluded.paused_until_ms,
                            updated_at_ms = excluded.updated_at_ms
                        """,
                        (cwd_key, host, sid, ts + WORKSPACE_PAUSE_TTL_MS, ts),
                    )
                else:
                    cur.execute(
                        "DELETE FROM workspace_pauses WHERE cwd_key = ? AND source_host = ? AND source_session = ?",
                        (cwd_key, host, sid),
                    )
    finally:
        conn.close()


def _record_subagent_rollup(
    *,
    host: str,
    actor_id: str,
    parent_sid_hint: str,
    explicit_parent_seq: int | None,
    call_id: str,
    written: list[str],
    research_qs: list[str],
    definite_ok: bool,
    definite_fail: bool,
    is_offline_err: bool,
    data: dict[str, Any],
    root: Path | None,
) -> None:
    """Immutable derived-turn rollup for subagent PostToolUse events.

    - Rolls up ONLY `search_web` / research queries (when bound turn matches parent's live turn)
      and non-`scratch/` code edits.
    - Dedup key: `(host, parent_sid, parent_turn_seq, actor_id, call_id)`.
    - STRICTLY NEVER writes back `last_verify_ok_ms`.
    - Unattributable subagents never add research/verify evidence; non-`scratch/` code edits
      conservatively invalidate parent's `last_verify_ok_ms`.
    """
    non_scratch_code_writes = [
        wp for wp in written
        if (not definite_fail)
        and _requires_verification(wp)
        and not _is_scratch_path(wp)
    ]
    if not non_scratch_code_writes and not research_qs:
        # Subagent verify commands NEVER write back `last_verify_ok_ms` -> nothing to roll up!
        return

    # Precompute research output checks & query tokens OUTSIDE immediate_tx
    has_explicit_resp = any(k in data for k in ("tool_response", "result", "output", "stdout"))
    out_blob = _extract_tool_output_text(data) if research_qs else ""
    is_empty_search = bool(
        research_qs
        and (
            (out_blob and EMPTY_SEARCH_OUT_RE.search(out_blob))
            or (has_explicit_resp and not out_blob.strip() and not definite_ok)
        )
    )
    research_token_sets = (
        [toks for rq in research_qs if (toks := _extract_query_tokens(rq))]
        if (research_qs and not is_offline_err and not definite_fail and not is_empty_search)
        else []
    )

    ts = now_ms()
    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            bound_row = cur.execute(
                "SELECT parent_session_id, parent_turn_seq FROM subagent_bindings WHERE host = ? AND actor_id = ?",
                (host, actor_id),
            ).fetchone() if actor_id else None

            if bound_row is not None:
                target_parent = str(bound_row["parent_session_id"])
                bound_seq = int(bound_row["parent_turn_seq"])
            else:
                target_parent = parent_sid_hint
                bound_seq = 0
                if target_parent and actor_id:
                    prow_init = cur.execute(
                        "SELECT turn_seq, turn_open FROM turn_ledgers WHERE host = ? AND session_id = ?",
                        (host, target_parent),
                    ).fetchone()
                    if explicit_parent_seq is not None:
                        bound_seq = explicit_parent_seq
                    elif prow_init is not None and int(prow_init["turn_open"] or 0) == 1 and int(prow_init["turn_seq"] or 0) > 0:
                        bound_seq = int(prow_init["turn_seq"])
                    if bound_seq > 0:
                        cur.execute(
                            """
                            INSERT OR IGNORE INTO subagent_bindings (host, actor_id, parent_session_id, parent_turn_seq, bound_at_ms)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (host, actor_id, target_parent, bound_seq, ts),
                        )

            if not target_parent:
                # Attribution unconfirmed -> never credit research or verify!
                return

            prow = cur.execute(
                "SELECT * FROM turn_ledgers WHERE host = ? AND session_id = ?",
                (host, target_parent),
            ).fetchone()
            if prow is None:
                return

            parent_open = int(prow["turn_open"] or 0) == 1
            parent_seq = int(prow["turn_seq"] or 0)
            confirmed_same_turn = bool(parent_open and bound_seq > 0 and parent_seq == bound_seq)

            seen_ids: list[str] = json.loads(prow["seen_call_ids_json"] or "[]")
            dedup_key = f"sub:{host}:{target_parent}:{bound_seq}:{actor_id}:{call_id}" if call_id else ""
            if dedup_key and dedup_key in seen_ids:
                return

            edited_files: list[str] = json.loads(prow["edited_files_json"] or "[]")
            last_code_edit = int(prow["last_code_edit_ms"])
            last_verify_ok = int(prow["last_verify_ok_ms"])
            search_entries: list[Any] = json.loads(prow["search_hashes_json"] or "[]")
            dup_count = int(prow["dup_search_count"] or 0)
            offline_flag = int(prow["search_offline_error"])
            changed = False

            # 1. Non-scratch code edits: roll up on confirmed same turn, OR conservatively invalidate verify if parent open!
            invalidate_e2e = False
            invalidate_skill_ab = False
            if non_scratch_code_writes and parent_open:
                invalidate_e2e = True
                for wp in non_scratch_code_writes:
                    if wp not in edited_files:
                        edited_files.append(wp)
                    if is_skill_or_rule_path(wp):
                        invalidate_skill_ab = True
                last_code_edit = max(ts, last_code_edit + 1)
                last_verify_ok = 0
                changed = True

            # 2. Research rollup: STRICTLY ONLY when immutable spawn-time turn matches parent's live turn!
            if research_qs and confirmed_same_turn:
                if is_offline_err:
                    offline_flag = 1
                    changed = True
                elif research_token_sets:
                    for toks in research_token_sets:
                        if _is_near_duplicate_query(toks, search_entries):
                            dup_count += 1
                        else:
                            search_entries.append(toks)
                        changed = True

            if not changed:
                return

            if dedup_key:
                seen_ids.append(dedup_key)
                seen_ids = seen_ids[-MAX_SEEN_CALL_IDS:]

            # NEVER increase last_verify_ok_ms from a subagent! (Only keep unchanged or zeroed to 0.)
            cur.execute(
                """
                UPDATE turn_ledgers
                SET edited_files_json = ?,
                    seen_call_ids_json = ?,
                    last_code_edit_ms = ?,
                    last_verify_ok_ms = ?,
                    last_verify_tier = CASE WHEN ? = 0 THEN 0 ELSE last_verify_tier END,
                    last_verify_cmd = CASE WHEN ? = 0 THEN '' ELSE last_verify_cmd END,
                    last_verify_related = CASE WHEN ? = 0 THEN 1 ELSE last_verify_related END,
                    last_e2e_verify_ok_ms = CASE WHEN ? = 1 THEN 0 ELSE last_e2e_verify_ok_ms END,
                    last_e2e_exit_code = CASE WHEN ? = 1 THEN NULL ELSE last_e2e_exit_code END,
                    last_e2e_verify_cmd = CASE WHEN ? = 1 THEN '' ELSE last_e2e_verify_cmd END,
                    e2e_verified_after_edit = CASE WHEN ? = 1 THEN 0 ELSE e2e_verified_after_edit END,
                    last_skill_ab_ok_ms = CASE WHEN ? = 1 THEN 0 ELSE last_skill_ab_ok_ms END,
                    last_skill_ab_exit_code = CASE WHEN ? = 1 THEN NULL ELSE last_skill_ab_exit_code END,
                    last_skill_ab_cmd = CASE WHEN ? = 1 THEN '' ELSE last_skill_ab_cmd END,
                    skill_ab_verified_after_edit = CASE WHEN ? = 1 THEN 0 ELSE skill_ab_verified_after_edit END,
                    skill_ab_evidence_json = CASE WHEN ? = 1 THEN '{}' ELSE skill_ab_evidence_json END,
                    search_hashes_json = ?,
                    dup_search_count = ?,
                    search_offline_error = ?,
                    updated_at_ms = ?
                WHERE host = ? AND session_id = ?
                """,
                (
                    json.dumps(edited_files[-MAX_EDITED_FILES:], ensure_ascii=False),
                    json.dumps(seen_ids),
                    last_code_edit,
                    last_verify_ok,
                    last_verify_ok,
                    last_verify_ok,
                    last_verify_ok,
                    1 if invalidate_e2e else 0,
                    1 if invalidate_e2e else 0,
                    1 if invalidate_e2e else 0,
                    1 if invalidate_e2e else 0,
                    1 if invalidate_skill_ab else 0,
                    1 if invalidate_skill_ab else 0,
                    1 if invalidate_skill_ab else 0,
                    1 if invalidate_skill_ab else 0,
                    1 if invalidate_skill_ab else 0,
                    json.dumps(search_entries[-64:], ensure_ascii=False),
                    dup_count,
                    offline_flag,
                    ts,
                    host,
                    target_parent,
                ),
            )
    finally:
        conn.close()


def _python_child(source: str) -> tuple[list[str], str] | None:
    """Recognize one unconditional test process with checked or forwarded status.

    Never evaluate the program, infer a runner from a filename, or scan arbitrary
    source for a test-looking string. Reject unknown statements and rebinding.
    """
    if len(source) > 16384:
        return None
    try:
        body = ast.parse(source).body
    except (SyntaxError, ValueError, RecursionError):
        return None
    imports: set[str] = set()
    if len(body) > 16:
        return None
    while body and isinstance(body[0], ast.Import):
        for alias in body.pop(0).names:
            if alias.asname or alias.name not in {"sys", "subprocess", "unittest"}:
                return None
            imports.add(alias.name)
    if not body:
        return None

    def dotted(node):
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            return node.value.id + "." + node.attr
        return ""

    def assigned(stmt):
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            if name not in {"sys", "subprocess", "SystemExit", "print", "unittest"}:
                return name
        return ""

    def exit_value(stmt):
        if isinstance(stmt, ast.Raise) and stmt.cause is None:
            call = stmt.exc
        elif isinstance(stmt, ast.Expr):
            call = stmt.value
        else:
            return None
        if isinstance(call, ast.Call) and len(call.args) == 1 and not call.keywords:
            func = dotted(call.func)
            if (func == "SystemExit" and isinstance(stmt, ast.Raise)) or (func == "sys.exit" and "sys" in imports):
                return call.args[0]
        return None

    binding = ""
    if assigned(body[0]) and isinstance(body[0].value, (ast.List, ast.Tuple)):
        binding = assigned(body[0])
        vector = body.pop(0).value
    if not body:
        return None
    first = body.pop(0)
    result = assigned(first)
    forwarded = exit_value(first)
    call = forwarded if forwarded is not None else getattr(first, "value", None)
    return_attr = isinstance(forwarded, ast.Attribute) and forwarded.attr == "returncode"
    if return_attr:
        call = forwarded.value
    if not isinstance(call, ast.Call) or not (result or forwarded is not None or isinstance(first, ast.Expr)):
        return None
    func = dotted(call.func)
    if (func == "unittest.main" and "unittest" in imports and not body and not call.args
            and not call.keywords and isinstance(first, ast.Expr)):
        return ["python", "-m", "unittest"], ""
    if ("subprocess" not in imports or func not in {"subprocess.run", "subprocess.call", "subprocess.check_call"}
            or len(call.args) != 1):
        return None
    opts = {kw.arg: kw.value for kw in call.keywords}
    if len(opts) != len(call.keywords) or set(opts) - {"check", "cwd", "text", "capture_output", "timeout", "encoding", "errors"}:
        return None
    if not all(isinstance(v, ast.Constant) for v in opts.values()):
        return None
    cwd = opts["cwd"].value if "cwd" in opts else ""
    if not isinstance(cwd, str):
        return None
    checked = func == "subprocess.check_call" or (
        func == "subprocess.run" and "check" in opts and opts["check"].value is True)
    if result:
        while body and isinstance(body[0], ast.Expr):
            output = body[0].value
            if not isinstance(output, ast.Call) or dotted(output.func) != "print":
                break
            if output.keywords or not output.args or any(
                    dotted(a) not in {result + ".stdout", result + ".stderr"} for a in output.args):
                return None
            body.pop(0)
        if body:
            status = exit_value(body.pop(0))
            if dotted(status) != (result if func == "subprocess.call" else result + ".returncode"):
                return None
        elif not checked:
            return None
    elif not checked and not (forwarded is not None and (
            (func == "subprocess.call" and not return_attr) or (func == "subprocess.run" and return_attr))):
        return None
    if body:
        return None
    arg = call.args[0]
    if binding and isinstance(arg, ast.Name) and arg.id == binding:
        arg = vector
    if not isinstance(arg, (ast.Tuple, ast.List)) or not arg.elts:
        return None
    argv = []
    for elem in arg.elts:
        if isinstance(elem, ast.Constant) and isinstance(elem.value, str):
            argv.append(elem.value)
        elif not argv and dotted(elem) == "sys.executable" and "sys" in imports:
            argv.append("python")
        else:
            return None
    return argv, cwd


def _receipt_command(argv: list[str], cwd: str) -> tuple[str, str] | None:
    if not argv or not all(isinstance(v, str) and v.strip() for v in argv):
        return None
    if _PYTHON_HEAD_RE.fullmatch(_normalize_cmd_head(argv[0])) and "-c" in argv:
        # Only allow inert interpreter switches before the inline program.
        if len(argv) < 3 or argv[-2] != "-c" or not re.fullmatch(
            r"(?:(?:-[IBESu]+|-X ?utf8) )*", "".join(x + " " for x in argv[1:-2])
        ):
            return None
        child = _python_child(argv[-1])
        if not child:
            return None
        argv, inner = child
        if inner:
            cwd = os.path.join(cwd, inner)
    # Keep the argv boundaries through the existing runner, tier and scope parsers.
    if any(not x.strip() or '"' in x or "'" in x or "\0" in x or VERIFY_DISALLOWED_SYNTAX_RE.search(x)
           or (x.startswith("-") and any(c.isspace() for c in x)) for x in argv):
        return None
    cmd = " ".join(f'"{x}"' if any(c.isspace() for c in x) else x for x in argv)
    return cmd, cwd


def _crossnode_result(data: dict[str, Any], meta: dict | None = None) -> tuple[bool, bool, str]:
    """Read native, JSON and MCP receipts. A transport success isn't a process exit."""
    codes: list[int] = []
    chunks: list[str] = []
    failed = pending = False

    def visit(obj, depth=0):
        nonlocal failed, pending
        if depth > 8:
            pending = True
            return
        if isinstance(obj, str):
            if obj.lstrip().startswith("{"):
                try:
                    visit(json.loads(obj), depth + 1)
                    return
                except (ValueError, RecursionError):
                    pending = True
            else:
                chunks.append(obj)
            return
        if not isinstance(obj, dict):
            return
        if meta is not None and ("operation_id" in obj or "id" in obj) and "status" in obj:
            meta.update(obj)
            if isinstance(obj.get("result"), dict):
                meta.update(obj["result"])
        for key in ("exit_code", "exitCode", "returncode"):
            if key in obj:
                if type(obj[key]) is int:
                    codes.append(obj[key])
                else:
                    pending = True
        failed |= any(obj.get(k) for k in ("error", "tool_error", "isError", "is_error", "cancelled", "timed_out", "signal"))
        if "status" in obj and obj["status"] not in ("succeeded", "completed", "success"):
            pending = True
            failed |= obj["status"] in ("failed", "cancelled", "timed_out")
        for key in ("stdout", "stderr"):
            if isinstance(obj.get(key), str):
                chunks.append(obj[key])
        for key in ("tool_response", "toolOutput", "tool_output", "result", "output", "data", "structuredContent", "text"):
            if key in obj:
                visit(obj[key], depth + 1)
        content = obj.get("content")
        if isinstance(content, list):
            for item in content:
                visit(item, depth + 1)
        elif isinstance(content, str):
            visit(content, depth + 1)

    visit(data)
    failed |= any(codes)
    return bool(codes) and not failed and not pending, failed, "\n".join(map(_bound_output_text, chunks))


def _test_summary_present(text: str, runner: str) -> bool:
    if runner == "unittest":
        return bool(re.search(r"(?m)^Ran [1-9]\d* tests?\b", text)
                    and re.search(r"(?m)^OK(?: \([^\n]*\))?\s*$", text)
                    and not re.search(r"(?m)^FAILED\b", text))
    if runner == "pytest":
        summary = _extract_pytest_summary_line(text)
        return bool(_PYTEST_EXECUTED_RE.search(summary) and not re.search(r"\b[1-9]\d* (?:failed|errors?)\b", summary))
    return False


def _split_receipt(cur, action, meta, inp, host, sid, row, edited, runner, command, cwd, ok, failed):
    """Join compact process and output receipts inside the existing ledger transaction.

    Store no program text, environment, or output. Bind to one operation, session,
    turn and edit generation. A successful transport alone is never evidence.
    """
    op = meta.get("operation_id" if action == "commands_output" else "id")
    if not isinstance(op, str) or not re.fullmatch(r"op_[a-zA-Z0-9_-]{8,80}", op):
        return None
    if action != "commands_exec" and op != inp.get("operation_id"):
        return None
    prior = cur.execute(
        "SELECT detail_json FROM audit_events WHERE event_type='TEST_PROCESS' "
        "AND host=? AND session_id=? AND op_id=? ORDER BY event_id DESC LIMIT 1",
        (host, sid, op),
    ).fetchone()
    generation = [row["turn_seq"], row["last_code_edit_ms"]]
    if action == "commands_exec":
        if prior or runner not in ("unittest", "pytest") or failed:
            return None
        related, _ = _assess_verify_relevance(command, cwd, [p for p in edited if _requires_verification(p)])
        state = dict(generation=generation, runner=runner, related=related, status="running")
    else:
        if not prior:
            return None
        state = json.loads(prior[0])
        if state["generation"] != generation or state["status"] in ("consumed", "failed"):
            return None

    match = None
    if action == "commands_output":
        if failed or state["status"] != "ready" or meta.get("status") != "succeeded" or meta.get("truncated"):
            return None
        parts = []
        for key in ("stdout", "stderr"):
            text = meta.get(key, "")
            if (inp.get(key + "_offset", 0) != 0 or not isinstance(text, str)
                    or len(text.encode("utf-16-le", "surrogatepass")) != state[key] * 2):
                return None
            parts.append(text)
        match = (state["runner"], state["related"], "\n".join(parts))
        state["status"] = "consumed"
    elif failed:
        state["status"] = "failed"
        match = (state["runner"], state["related"], "")
    elif ok and meta.get("status") == "succeeded":
        sizes = meta.get("output")
        if not isinstance(sizes, dict) or sizes.get("truncated") or meta.get("truncated"):
            return None
        for key in ("stdout", "stderr"):
            size = sizes.get(key + "_end_offset")
            if type(size) is not int or size < 0:
                return None
            state[key] = size
        state["status"] = "ready"
    elif action != "commands_exec" or meta.get("status") != "running":
        return None
    append_audit(cur, "TEST_PROCESS", state["status"], state, host=host, session_id=sid, op_id=op)
    return match


def record_post_tool(
    data: dict[str, Any],
    *,
    explicit_host: str = "",
    root: Path | None = None,
) -> None:
    ts = now_ms()
    host, sid = _resolve_host_session(data, explicit_host)
    call_id = extract_call_id(data)
    definite_ok, definite_fail = extract_post_tool_outcome(host, data)

    # 1. Settle any IN_FLIGHT Lease op first (only when definite success or failure!)
    if call_id and (definite_ok or definite_fail):
        try:
            settle_lease_op(
                host=host,
                session_id=sid,
                raw_call_id=call_id,
                succeeded=definite_ok and not definite_fail,
                root=root,
            )
        except Exception:
            pass

    tool, inp, hook_cwd = extract_tool_call(data)
    if not tool:
        return
    written = extract_write_paths(tool, inp, hook_cwd)
    cmds = extract_commands_with_cwd(tool, inp, hook_cwd)
    action = ""
    for prefix in ("", "crossnode_", "mcp__crossnode__", "mcp_crossnode_", "crossnode/", "crossnode."):
        candidate = tool.lower().removeprefix(prefix)
        if candidate in {"commands_exec", "commands_status", "commands_output"}:
            action = candidate
            break
    if tool == "call_mcp_tool" and str(inp.get("ServerName", "")).lower() == "crossnode":
        action = inp.get("ToolName")
        if action not in ("commands_exec", "commands_status", "commands_output"):
            return
        args = inp.get("Arguments")
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except (ValueError, RecursionError):
                return
        if not isinstance(args, dict):
            return
        inp = args
    receipt_text = None
    meta = {}
    if action:
        definite_ok, failed, receipt_text = _crossnode_result(data, meta)
        definite_fail |= failed
    if action == "commands_exec":
        args = inp.get("args")
        cwd = inp.get("cwd", hook_cwd)
        if not isinstance(args, list) or not isinstance(cwd, str):
            return
        command = _receipt_command([inp.get("executable"), *args], cwd)
        if not command:
            return
        cmds = [command]
    elif action:
        cmds = []
    elif len(cmds) == 1:
        # Only a whole quoted python -c invocation, never a shell chain or expansion.
        raw, cwd = cmds[0]
        wrapper = re.fullmatch(
            r"""(?i:(python(?:3(?:\.\d+)?)?|py)(?:\.exe)?)\s+((?:(?:-[IBESu]+|-X ?utf8)\s+)*)-c\s+(['"])(.*)\3""",
            raw.strip(), re.S)
        if wrapper and wrapper[3] not in wrapper[4] and not re.search(r"[$\x60%\\!]", wrapper[4]):
            command = _receipt_command([wrapper[1], *wrapper[2].split(), "-c", wrapper[4]], cwd)
            if command:
                cmds = [command]
                definite_ok, failed, receipt_text = _crossnode_result(data)
                definite_fail |= failed
    research_qs = extract_research_queries(tool, inp)
    if not action and not written and not cmds and not research_qs:
        return

    err_blob = str(data.get("error") or data.get("tool_error") or "")
    is_offline_err = bool(definite_fail and OFFLINE_ERR_RE.search(err_blob))

    # 2. Subagent calls route STRICTLY through immutable derived-turn rollup (NEVER touch verify or own parent reset)
    is_sub, actor_id, parent_sid, explicit_parent_seq = _extract_subagent_identity(data, host)
    if is_sub:
        _record_subagent_rollup(
            host=host,
            actor_id=actor_id,
            parent_sid_hint=parent_sid,
            explicit_parent_seq=explicit_parent_seq,
            call_id=call_id,
            written=written,
            research_qs=research_qs,
            definite_ok=definite_ok,
            definite_fail=definite_fail,
            is_offline_err=is_offline_err,
            data=data,
            root=root,
        )
        return

    # Precompute verify classification, streaming Go -json scan, hollow-output checks, and research tokens OUTSIDE immediate_tx
    verify_matched, verify_runner, verify_cmd_str, verify_cmd_cwd = (
        _classify_verify_command_with_cwd(cmds) if cmds else (False, "generic", "", "")
    )
    e2e_matched, e2e_is_valid, e2e_cmd_str = _classify_e2e_from_cmds(cmds, hook_cwd) if cmds else (False, False, "")
    skill_ab_cmd_str = ""
    skill_ab_matched = False
    if cmds:
        for c_str, _ in cmds:
            if (
                isinstance(c_str, str)
                and _SKILL_AB_CMD_RE.search(c_str)
                and not is_disallowed_skill_ab_cmd(c_str)
            ):
                skill_ab_matched = True
                skill_ab_cmd_str = c_str.strip()[:240]
                break
    cmd_exit_rc = _extract_strict_exit_code(data, definite_ok=definite_ok, definite_fail=definite_fail) if (e2e_matched or skill_ab_matched) else None
    out_blob = _extract_tool_output_text(data) if (verify_matched or research_qs or skill_ab_matched) else ""
    process_ok = definite_ok
    if receipt_text is not None:
        out_blob = receipt_text
        if not _test_summary_present(out_blob, verify_runner):
            definite_ok = False
    verify_base_tier = _classify_verify_tier(verify_cmd_str, verify_runner) if verify_matched else VERIFY_TIER_NONE
    if verify_matched and definite_ok and not definite_fail:
        go_json_hollow = _scan_go_json_summary(data) if verify_runner == "go" else None
        verify_is_hollow = (
            go_json_hollow
            if go_json_hollow is not None
            else _is_hollow_verify_output(out_blob, verify_runner)
        )
    else:
        verify_is_hollow = False
    has_explicit_resp = any(k in data for k in ("tool_response", "result", "output", "stdout"))
    is_empty_search = bool(
        research_qs
        and (
            (out_blob and EMPTY_SEARCH_OUT_RE.search(out_blob))
            or (has_explicit_resp and not out_blob.strip() and not definite_ok)
        )
    )
    research_token_sets = (
        [toks for rq in research_qs if (toks := _extract_query_tokens(rq))]
        if (research_qs and not is_offline_err and not definite_fail and not is_empty_search)
        else []
    )

    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            row = cur.execute(
                "SELECT * FROM turn_ledgers WHERE host = ? AND session_id = ?",
                (host, sid),
            ).fetchone()
            if row is None:
                cur.execute(
                    """
                    INSERT INTO turn_ledgers (
                        host, session_id, turn_seq, turn_open, updated_at_ms
                    ) VALUES (?, ?, 1, 1, ?)
                    """,
                    (host, sid, ts),
                )
                row = cur.execute(
                    "SELECT * FROM turn_ledgers WHERE host = ? AND session_id = ?",
                    (host, sid),
                ).fetchone()

            seen_ids: list[str] = json.loads(row["seen_call_ids_json"] or "[]")
            if call_id and call_id in seen_ids:
                return
            if call_id:
                seen_ids.append(call_id)
                seen_ids = seen_ids[-MAX_SEEN_CALL_IDS:]

            edited_files: list[str] = json.loads(row["edited_files_json"] or "[]")
            last_code_edit = int(row["last_code_edit_ms"])
            last_verify_ok = int(row["last_verify_ok_ms"])
            row_keys = set(row.keys())
            last_verify_tier = int(row["last_verify_tier"] or 0) if "last_verify_tier" in row_keys else 0
            last_verify_cmd = str(row["last_verify_cmd"] or "") if "last_verify_cmd" in row_keys else ""
            last_verify_related = int(row["last_verify_related"]) if "last_verify_related" in row_keys else 1
            last_e2e_ok = int(row["last_e2e_verify_ok_ms"] or 0) if "last_e2e_verify_ok_ms" in row_keys else 0
            last_e2e_exit = row["last_e2e_exit_code"] if "last_e2e_exit_code" in row_keys else None
            last_e2e_cmd = str(row["last_e2e_verify_cmd"] or "") if "last_e2e_verify_cmd" in row_keys else ""
            e2e_verified = int(row["e2e_verified_after_edit"] or 0) if "e2e_verified_after_edit" in row_keys else 0
            last_ab_ok = int(row["last_skill_ab_ok_ms"] or 0) if "last_skill_ab_ok_ms" in row_keys else 0
            last_ab_exit = row["last_skill_ab_exit_code"] if "last_skill_ab_exit_code" in row_keys else None
            last_ab_cmd = str(row["last_skill_ab_cmd"] or "") if "last_skill_ab_cmd" in row_keys else ""
            ab_verified = int(row["skill_ab_verified_after_edit"] or 0) if "skill_ab_verified_after_edit" in row_keys else 0
            ab_evidence_json = str(row["skill_ab_evidence_json"] or "{}") if "skill_ab_evidence_json" in row_keys else "{}"
            search_entries: list[Any] = json.loads(row["search_hashes_json"] or "[]")
            dup_count = int(row["dup_search_count"] or 0)
            offline_flag = int(row["search_offline_error"])

            if written and not definite_fail:
                if any(_requires_verification(wp) for wp in written):
                    facts = json.loads(row["quality_json"])
                    facts.pop("scope", None)
                    cur.execute("UPDATE turn_ledgers SET quality_json=? WHERE host=? AND session_id=?",
                                (json.dumps(facts), host, sid))
                for wp in written:
                    if wp not in edited_files:
                        edited_files.append(wp)
                    if _requires_verification(wp) or is_ui_or_integration_path(wp):
                        last_code_edit = max(ts, last_code_edit + 1)
                        last_verify_ok = 0
                        last_verify_tier = VERIFY_TIER_NONE
                        last_verify_cmd = ""
                        last_verify_related = 1
                        last_e2e_ok = 0
                        last_e2e_exit = None
                        last_e2e_cmd = ""
                        e2e_verified = 0
                    if is_skill_or_rule_path(wp):
                        last_ab_ok = 0
                        last_ab_exit = None
                        last_ab_cmd = ""
                        ab_verified = 0
                        ab_evidence_json = "{}"

            split_related = None
            if action and not written and (action != "commands_exec" or not receipt_text):
                joined = _split_receipt(
                    cur, action, meta, inp, host, sid, row, edited_files, verify_runner,
                    verify_cmd_str, verify_cmd_cwd or hook_cwd, process_ok, definite_fail,
                )
                if joined:
                    verify_runner, split_related, out_blob = joined
                    verify_matched = True
                    verify_cmd_str = "Crossnode " + verify_runner
                    verify_base_tier = VERIFY_TIER_TEST
                    definite_ok = _test_summary_present(out_blob, verify_runner)
                    verify_is_hollow = _is_hollow_verify_output(out_blob, verify_runner)

            if verify_matched and call_id and row["turn_open"]:
                facts = json.loads(row["quality_json"])
                target = (verify_cmd_cwd or hook_cwd) + "\0" + verify_cmd_str
                # Require a real test failure summary, not a timeout or infrastructure error.
                failed_test = definite_fail and bool(re.search(
                    r"(?im)^(?:FAILED \((?:failures|errors)=|.*\b[1-9]\d* failed\b|FAIL: test_)", out_blob))
                passed = definite_ok and not definite_fail and not verify_is_hollow and bool(out_blob.strip())
                if verify_runner in ("unittest", "pytest") and split_related is None:
                    passed = passed and _test_summary_present(out_blob, verify_runner)
                    _attempt(facts, target, failed_test, passed, verify_runner)
                    failed_targets = set(facts.get("failed_test", []))
                    if failed_test:
                        failed_targets.add(facts["target"])
                    elif passed:
                        scope = _extract_test_target_scope(verify_cmd_str)[0]
                        if scope == "suite":
                            failed_targets.clear()
                        else:
                            failed_targets.discard(hashlib.sha256(target.encode()).hexdigest()[:24])
                        if facts.get("scope") != "suite":
                            facts["scope"] = scope
                    facts["failed_test"] = sorted(failed_targets)[:16]
                cur.execute("UPDATE turn_ledgers SET quality_json=? WHERE host=? AND session_id=?",
                            (json.dumps(facts), host, sid))
            if verify_matched:
                edited_code_list = [p for p in edited_files if _requires_verification(p)]
                if definite_fail:
                    # Conservative Fail-Closed: ANY failing verification clears prior verified state
                    # (eliminates dotted-target misparse or hidden regression loopholes).
                    last_verify_ok = 0
                    last_verify_tier = VERIFY_TIER_NONE
                    last_verify_cmd = ""
                    last_verify_related = 1
                elif definite_ok and not verify_is_hollow:
                    if ts > last_code_edit:
                        is_rel = split_related
                        if is_rel is None:
                            is_rel, _scope = _assess_verify_relevance(
                                verify_cmd_str, verify_cmd_cwd or hook_cwd, edited_code_list,
                            )
                        eff_tier = (
                            VERIFY_TIER_RELATED
                            if (verify_base_tier >= VERIFY_TIER_TEST and is_rel and out_blob.strip())
                            else verify_base_tier
                        )
                        # Relevance beats non-relevance; within same relevance, higher tier wins (never let unrelated overwrite related!)
                        prev_rank = (
                            (1 if last_verify_related else 0, last_verify_tier)
                            if (last_verify_ok > last_code_edit and last_verify_tier > VERIFY_TIER_NONE)
                            else (-1, -1)
                        )
                        new_rank = (1 if is_rel else 0, eff_tier)
                        if new_rank >= prev_rank:
                            last_verify_tier = eff_tier
                            last_verify_cmd = verify_cmd_str[:240]
                            last_verify_related = 1 if is_rel else 0
                        last_verify_ok = max(last_verify_ok, ts)

            if e2e_matched:
                if definite_fail or not e2e_is_valid or cmd_exit_rc != 0:
                    last_e2e_ok = 0
                    last_e2e_exit = cmd_exit_rc
                    last_e2e_cmd = e2e_cmd_str
                    e2e_verified = 0
                elif definite_ok and e2e_is_valid and cmd_exit_rc == 0 and ts > last_code_edit:
                    last_e2e_ok = max(ts, last_code_edit + 1)
                    last_e2e_exit = 0
                    last_e2e_cmd = e2e_cmd_str
                    e2e_verified = 1

            if skill_ab_matched:
                if definite_fail or cmd_exit_rc != 0:
                    last_ab_ok = 0
                    last_ab_exit = cmd_exit_rc
                    last_ab_cmd = skill_ab_cmd_str
                    ab_verified = 0
                    ab_evidence_json = "{}"
                elif definite_ok and cmd_exit_rc == 0 and ts > last_code_edit:
                    parsed_ev = _parse_skill_ab_receipt(out_blob)
                    if parsed_ev is not None:
                        last_ab_ok = max(ts, last_code_edit + 1)
                        last_ab_exit = 0
                        last_ab_cmd = skill_ab_cmd_str
                        ab_verified = 1
                        ab_evidence_json = json.dumps(parsed_ev, ensure_ascii=False)
                    else:
                        last_ab_ok = 0
                        last_ab_exit = 0
                        last_ab_cmd = skill_ab_cmd_str
                        ab_verified = 0
                        ab_evidence_json = "{}"

            if research_qs:
                if is_offline_err:
                    offline_flag = 1
                elif research_token_sets:
                    for toks in research_token_sets:
                        if _is_near_duplicate_query(toks, search_entries):
                            dup_count += 1
                        else:
                            search_entries.append(toks)

            cur.execute(
                """
                UPDATE turn_ledgers
                SET edited_files_json = ?,
                    seen_call_ids_json = ?,
                    last_code_edit_ms = ?,
                    last_verify_ok_ms = ?,
                    last_verify_tier = ?,
                    last_verify_cmd = ?,
                    last_verify_related = ?,
                    last_e2e_verify_ok_ms = ?,
                    last_e2e_exit_code = ?,
                    last_e2e_verify_cmd = ?,
                    e2e_verified_after_edit = ?,
                    last_skill_ab_ok_ms = ?,
                    last_skill_ab_exit_code = ?,
                    last_skill_ab_cmd = ?,
                    skill_ab_verified_after_edit = ?,
                    skill_ab_evidence_json = ?,
                    search_hashes_json = ?,
                    dup_search_count = ?,
                    search_offline_error = ?,
                    updated_at_ms = ?
                WHERE host = ? AND session_id = ?
                """,
                (
                    json.dumps(edited_files[-MAX_EDITED_FILES:], ensure_ascii=False),
                    json.dumps(seen_ids),
                    last_code_edit,
                    last_verify_ok,
                    last_verify_tier,
                    last_verify_cmd,
                    last_verify_related,
                    last_e2e_ok,
                    last_e2e_exit,
                    last_e2e_cmd,
                    e2e_verified,
                    last_ab_ok,
                    last_ab_exit,
                    last_ab_cmd,
                    ab_verified,
                    ab_evidence_json,
                    json.dumps(search_entries[-64:], ensure_ascii=False),
                    dup_count,
                    offline_flag,
                    ts,
                    host,
                    sid,
                ),
            )
    finally:
        conn.close()


def summarize_turn_v3(
    data: dict[str, Any],
    *,
    explicit_host: str = "",
    root: Path | None = None,
) -> dict[str, Any]:
    """Return full turn summary for the unified Stop dual-gate."""
    host, sid = _resolve_host_session(data, explicit_host)
    conn = connect(root)
    try:
        row = conn.execute(
            "SELECT * FROM turn_ledgers WHERE host = ? AND session_id = ?",
            (host, sid),
        ).fetchone()
        if row is None:
            return {
                "turn_seq": 0,
                "turn_open": False,
                "empty_templates": (),
                "edited_paths": set(),
                "code_edited_paths": set(),
                "verified_after_code_edit": True,
                "last_verify_tier": VERIFY_TIER_NONE,
                "last_verify_cmd": "",
                "last_verify_related": True,
                "had_code_edits": False,
                "had_any_events": False,
                "code_gate_retries": 0,
                "research_required": False,
                "research_level": 0,
                "distinct_search_count": 0,
                "dup_search_count": 0,
                "search_offline_error": False,
                "research_gate_retried": False,
                "delegate_mode": False,
            }
        grant = conn.execute(
            "SELECT detail_json FROM audit_events WHERE event_type='EMPTY_TEMPLATE' "
            "AND host=? AND session_id=? AND op_id=? ORDER BY event_id DESC LIMIT 1",
            (host, sid, str(row["turn_seq"])),
        ).fetchone() if row["turn_open"] else None
        templates = ()
        if grant:
            try:
                keys = json.loads(grant[0])["keys"]
                if isinstance(keys, list):
                    templates = tuple(k for k in keys if isinstance(k, str))
            except (KeyError, TypeError, ValueError, RecursionError):
                pass  # A malformed receipt never grants an exception.
        edited: set[Path] = set()
        code_edited: set[Path] = set()
        raw_edited = json.loads(row["edited_files_json"] or "[]")
        for raw_p in raw_edited:
            try:
                fp = Path(str(raw_p))
                if fp.is_file():
                    edited.add(fp)
                    if _requires_verification(fp):
                        code_edited.add(fp)
            except Exception:
                pass
        last_code = int(row["last_code_edit_ms"])
        last_ok = int(row["last_verify_ok_ms"])
        searches = json.loads(row["search_hashes_json"] or "[]")
        res_lvl = int(row["research_level"] or 0)
        if res_lvl == 0 and bool(row["research_required"]):
            res_lvl = 1
        row_keys = set(row.keys())
        v_tier = int(row["last_verify_tier"] or 0) if "last_verify_tier" in row_keys else 0
        v_rel = bool(row["last_verify_related"]) if "last_verify_related" in row_keys else True
        try:
            ab_ev = json.loads(row["skill_ab_evidence_json"] or "{}") if "skill_ab_evidence_json" in row_keys else {}
            if not isinstance(ab_ev, dict):
                ab_ev = {}
        except (ValueError, TypeError, RecursionError):
            ab_ev = {}
        return {
            "quality": json.loads(row["quality_json"]),
            "turn_seq": int(row["turn_seq"]),
            "turn_open": bool(row["turn_open"]),
            "empty_templates": templates,
            "edited_paths": edited,
            "code_edited_paths": code_edited,
            "verified_after_code_edit": (last_code == 0) or (last_ok > last_code and v_tier > VERIFY_TIER_NONE),
            "last_code_edit_ms": last_code,
            "last_verify_tier": v_tier,
            "last_verify_cmd": str(row["last_verify_cmd"] or "") if "last_verify_cmd" in row_keys else "",
            "last_verify_related": v_rel,
            "last_e2e_verify_ok_ms": int(row["last_e2e_verify_ok_ms"] or 0) if "last_e2e_verify_ok_ms" in row_keys else 0,
            "last_e2e_exit_code": row["last_e2e_exit_code"] if "last_e2e_exit_code" in row_keys else None,
            "last_e2e_verify_cmd": str(row["last_e2e_verify_cmd"] or "") if "last_e2e_verify_cmd" in row_keys else "",
            "e2e_verified_after_edit": (int(row["e2e_verified_after_edit"] or 0) == 1) if "e2e_verified_after_edit" in row_keys else False,
            "last_skill_ab_ok_ms": int(row["last_skill_ab_ok_ms"] or 0) if "last_skill_ab_ok_ms" in row_keys else 0,
            "last_skill_ab_exit_code": row["last_skill_ab_exit_code"] if "last_skill_ab_exit_code" in row_keys else None,
            "last_skill_ab_cmd": str(row["last_skill_ab_cmd"] or "") if "last_skill_ab_cmd" in row_keys else "",
            "skill_ab_verified_after_edit": (int(row["skill_ab_verified_after_edit"] or 0) == 1) if "skill_ab_verified_after_edit" in row_keys else False,
            "skill_ab_positive_case_passed": ab_ev.get("positive_case_passed"),
            "skill_ab_negative_case_passed": ab_ev.get("negative_case_passed"),
            "skill_ab_guard_reversal_red": ab_ev.get("guard_reversal_red"),
            "skill_ab_no_regression": ab_ev.get("no_regression"),
            "skill_ab_covered_skills": ab_ev.get("covered_skills"),
            "had_code_edits": last_code > 0,
            "had_any_events": bool(raw_edited or last_code > 0 or last_ok > 0 or searches),
            "code_gate_retries": int(row["code_gate_retries"]),
            "research_required": res_lvl > 0,
            "research_level": res_lvl,
            "distinct_search_count": len(searches),
            "dup_search_count": int(row["dup_search_count"] or 0),
            "search_offline_error": bool(row["search_offline_error"]),
            "research_gate_retried": bool(row["research_gate_retried"]),
            "delegate_mode": bool(row["delegate_mode"]) if "delegate_mode" in row.keys() else False,
        }
    finally:
        conn.close()


def _verified_skill_only(row) -> bool:
    """Re-check the dedicated receipt in the live Stop transaction, never promote a code tier."""
    if row["skill_ab_verified_after_edit"] != 1 or row["delegate_mode"]:
        return False
    try:
        paths = json.loads(row["edited_files_json"])
        evidence = json.loads(row["skill_ab_evidence_json"])
    except (TypeError, ValueError, RecursionError):
        return False
    # At the retention limit we cannot prove an earlier code edit was not truncated.
    if not isinstance(paths, list) or len(paths) >= MAX_EDITED_FILES or not isinstance(evidence, dict):
        return False
    required = []
    for raw in paths:
        if not isinstance(raw, str) or not raw.strip():
            return False
        if not (_requires_verification(raw) or is_ui_or_integration_path(raw)):
            continue
        path = PureWindowsPath(raw)
        if (path.name.lower() != "skill.md" or not path.parent.name or ".." in path.parts
                or not is_skill_or_rule_path(raw)):
            return False
        required.append(raw)
    if not required:
        return False
    result = evaluate_skill_regression_gate(
        edited_paths=required, reply="", claims_completion=True,
        skill_ab_verified_after_edit=True, skill_ab_exit_code=row["last_skill_ab_exit_code"],
        last_code_edit_ms=row["last_code_edit_ms"], last_skill_ab_ok_ms=row["last_skill_ab_ok_ms"],
        skill_ab_cmd=row["last_skill_ab_cmd"],
        skill_ab_positive_case_passed=evidence.get("positive_case_passed"),
        skill_ab_negative_case_passed=evidence.get("negative_case_passed"),
        skill_ab_guard_reversal_red=evidence.get("guard_reversal_red"),
        skill_ab_no_regression=evidence.get("no_regression"),
        skill_ab_covered_skills=evidence.get("covered_skills"),
    )
    return result.block_kind == "skill_ab_passed" and not result.blocked


def mark_stop_gate_decision(
    data: dict[str, Any],
    *,
    explicit_host: str = "",
    expected_turn_seq: int | None = None,
    blocked_code: bool = False,
    claims_completion: bool | None = None,
    required_verify_tier: int = VERIFY_TIER_SYNTAX,
    blocked_research: bool = False,
    min_searches_required: int = 0,
    close_turn: bool = False,
    root: Path | None = None,
) -> tuple[bool, bool]:
    """Atomically re-verify live code & research state and record stop-gate decision in one write tx.

    Evaluates live `(last_code_edit_ms, last_verify_ok_ms, last_verify_tier, last_verify_related)`
    strictly against `required_verify_tier` (Tier 0 NEVER counts as verified).
    Subagent calls NEVER modify or close parent's `turn_open`.
    """
    do_code, do_res, _ = mark_stop_gate_decision_ex(
        data,
        explicit_host=explicit_host,
        expected_turn_seq=expected_turn_seq,
        blocked_code=blocked_code,
        claims_completion=claims_completion,
        required_verify_tier=required_verify_tier,
        blocked_research=blocked_research,
        min_searches_required=min_searches_required,
        close_turn=close_turn,
        root=root,
    )
    return do_code, do_res


def mark_stop_gate_decision_ex(
    data: dict[str, Any],
    *,
    explicit_host: str = "",
    expected_turn_seq: int | None = None,
    blocked_code: bool = False,
    claims_completion: bool | None = None,
    required_verify_tier: int = VERIFY_TIER_SYNTAX,
    blocked_research: bool = False,
    min_searches_required: int = 0,
    close_turn: bool = False,
    root: Path | None = None,
    extra_key: str = "",
    observe: bool = False,
) -> tuple[bool, bool, str]:
    """Like `mark_stop_gate_decision`, also returning live block kind (`unverified`|`unrelated`|`tier_insufficient`|``)."""
    if is_subagent_call(data):
        return False, False, ""
    host, sid = _resolve_host_session(data, explicit_host)
    ts = now_ms()
    req_tier = max(VERIFY_TIER_SYNTAX, int(required_verify_tier or VERIFY_TIER_SYNTAX))
    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            row = cur.execute(
                """
                SELECT turn_seq, turn_open, last_code_edit_ms, last_verify_ok_ms, quality_json,
                       last_verify_tier, last_verify_related, edited_files_json, delegate_mode,
                       skill_ab_verified_after_edit, last_skill_ab_exit_code, last_skill_ab_ok_ms,
                       last_skill_ab_cmd, skill_ab_evidence_json,
                       code_gate_retries, research_gate_retried,
                       research_level, research_required, search_hashes_json, search_offline_error
                FROM turn_ledgers WHERE host = ? AND session_id = ?
                """,
                (host, sid),
            ).fetchone()
            if row is None or int(row["turn_open"] or 0) != 1:
                return False, False, ""
            cur_seq = int(row["turn_seq"])
            if expected_turn_seq is not None and cur_seq != expected_turn_seq:
                return False, False, ""
            c_ret = int(row["code_gate_retries"])
            r_ret = int(row["research_gate_retried"])

            last_code = int(row["last_code_edit_ms"] or 0)
            last_ok = int(row["last_verify_ok_ms"] or 0)
            live_tier = int(row["last_verify_tier"] or 0)
            live_related = bool(row["last_verify_related"])
            want_code = (claims_completion if claims_completion is not None else blocked_code)

            live_kind = ""
            if want_code and last_code > 0 and not (
                req_tier == VERIFY_TIER_SYNTAX and _verified_skill_only(row)
            ):
                if last_ok <= last_code or live_tier <= VERIFY_TIER_NONE:
                    live_kind = "unverified"
                elif not live_related:
                    live_kind = "unrelated"
                elif live_tier < req_tier:
                    live_kind = "tier_insufficient"
            do_code = bool(live_kind and c_ret < 2)

            # Keep the research columns for old readers. Search counts cannot prove a claim.
            do_res = False
            facts = json.loads(row["quality_json"])
            seen = facts.get("blocks", [])
            fingerprint = hashlib.sha256(
                f"{last_code}:{live_kind}:{extra_key}".encode()).hexdigest()[:24]
            if do_code or extra_key:
                if observe:
                    facts["observed_stop"] = live_kind or "evidence"
                    do_code = False
                    close_turn = True
                elif fingerprint in seen or len(seen) >= 2:
                    return False, False, "suppressed"
                else:
                    facts["blocks"] = [*seen, fingerprint]
                    # Compare independent attempts only, not delivery retries.
                    issue = (live_kind or extra_key) + ":" + str(facts.get("feedback", {}).get("topic", ""))
                    if facts.get("last_stop_turn") != cur_seq:
                        repeat = (facts.get("last_stop_issue") == issue
                                  and facts.get("last_stop_turn") == cur_seq - 1
                                  and bool(extra_key or facts.get("feedback", {}).get("topic")))
                        facts.update(last_stop_turn=cur_seq, last_stop_issue=issue,
                                     stop_streak=2 if repeat else 1)
                cur.execute("UPDATE turn_ledgers SET quality_json=? WHERE host=? AND session_id=?",
                            (json.dumps(facts), host, sid))

            if not do_code and not extra_key and close_turn:
                facts.pop("stop_streak", None)
                facts.pop("last_stop_issue", None)
                cur.execute("UPDATE turn_ledgers SET quality_json=? WHERE host=? AND session_id=?",
                            (json.dumps(facts), host, sid))
            new_c = c_ret + (1 if do_code else 0)
            new_r = 1 if do_res else r_ret
            new_open = 0 if (close_turn and not do_code and not do_res) else 1
            res = cur.execute(
                """
                UPDATE turn_ledgers
                SET code_gate_retries = ?,
                    research_gate_retried = ?,
                    turn_open = ?,
                    updated_at_ms = ?
                WHERE host = ? AND session_id = ? AND turn_seq = ? AND turn_open = 1
                """,
                (new_c, new_r, new_open, ts, host, sid, cur_seq),
            )
            if res.rowcount != 1:
                return False, False, ""
            return do_code, do_res, (live_kind if do_code else "")
    finally:
        conn.close()


def summarize_turn(data: dict[str, Any]) -> tuple[set[Path], bool, bool]:
    """Backward-compatible wrapper returning (edited_paths, verified_after_code_edit, had_code_edits)."""
    s = summarize_turn_v3(data)
    return s["edited_paths"], s["verified_after_code_edit"], s["had_code_edits"]
