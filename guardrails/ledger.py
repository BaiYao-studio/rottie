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

import hashlib
import io
import json
import os
import re
import shlex
import sqlite3
import urllib.parse
from pathlib import Path
from typing import Any

from .complexity_gate import is_subagent_call
from .db import connect, db_path, immediate_tx, now_ms
from .lease import settle_lease_op
from .path_guard import find_override_file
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
    ws = data.get("workspacePaths")
    if isinstance(ws, list):
        for item in ws:
            if isinstance(item, str) and item.strip():
                key = _normalize_cwd_key(item)
                if key:
                    return key
    return ""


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
    for k in ("tool_response", "result", "output", "stdout", "stderr"):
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
        if script_name.endswith(".py") and (
            script_name.startswith("test_") or script_name.endswith("_test.py")
        ):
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


def _segment_is_verify(seg: str) -> bool:
    matched, _ = _classify_verify_segment(seg)
    return matched


def _classify_verify_command(cmds: list[tuple[str, str]]) -> tuple[bool, str]:
    """Strictly require pure single-command verify invocation; returns `(matched, runner_kind)`."""
    for cmd, _ in cmds:
        s = (cmd or "").strip()
        if not s or VERIFY_DISALLOWED_SYNTAX_RE.search(s):
            continue
        matched, runner_kind = _classify_verify_segment(s)
        if matched:
            return True, runner_kind
    return False, "generic"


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
    root: Path | None = None,
) -> None:
    """Atomically initialize/reset a new user turn in SQLite `turn_ledgers` (never prunes history)."""
    host, sid = _resolve_host_session(data, explicit_host)
    eff_level = int(research_level) if int(research_level) in (0, 1, 2) else (1 if research_required else 0)
    if eff_level == 0 and research_required:
        eff_level = 1
    ts = now_ms()
    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            row = cur.execute(
                "SELECT turn_seq, session_paused FROM turn_ledgers WHERE host = ? AND session_id = ?",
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
                    edited_files_json, seen_call_ids_json, code_gate_retries,
                    research_required, research_level, dup_search_count,
                    search_hashes_json, search_offline_error,
                    research_gate_retried, updated_at_ms
                ) VALUES (?, ?, ?, ?, 1, ?, ?, 0, 0, '[]', '[]', 0, ?, ?, 0, '[]', 0, 0, ?)
                ON CONFLICT(host, session_id) DO UPDATE SET
                    turn_seq = excluded.turn_seq,
                    active_prompt_sha256 = excluded.active_prompt_sha256,
                    turn_open = 1,
                    session_paused = excluded.session_paused,
                    delegate_mode = excluded.delegate_mode,
                    last_code_edit_ms = 0,
                    last_verify_ok_ms = 0,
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
        and Path(wp).suffix.lower() not in PURE_DOC_EXTS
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
            if non_scratch_code_writes and parent_open:
                for wp in non_scratch_code_writes:
                    if wp not in edited_files:
                        edited_files.append(wp)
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
    research_qs = extract_research_queries(tool, inp)
    if not written and not cmds and not research_qs:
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
    verify_matched, verify_runner = _classify_verify_command(cmds) if cmds else (False, "generic")
    out_blob = _extract_tool_output_text(data) if (verify_matched or research_qs) else ""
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
            search_entries: list[Any] = json.loads(row["search_hashes_json"] or "[]")
            dup_count = int(row["dup_search_count"] or 0)
            offline_flag = int(row["search_offline_error"])

            if written and not definite_fail:
                for wp in written:
                    if wp not in edited_files:
                        edited_files.append(wp)
                    if Path(wp).suffix.lower() not in PURE_DOC_EXTS:
                        last_code_edit = max(ts, last_code_edit + 1)
                        last_verify_ok = 0

            if verify_matched:
                if definite_fail:
                    last_verify_ok = 0
                elif definite_ok and not verify_is_hollow:
                    if ts > last_code_edit:
                        last_verify_ok = max(last_verify_ok, ts)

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
                "edited_paths": set(),
                "code_edited_paths": set(),
                "verified_after_code_edit": True,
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
        edited: set[Path] = set()
        code_edited: set[Path] = set()
        raw_edited = json.loads(row["edited_files_json"] or "[]")
        for raw_p in raw_edited:
            try:
                fp = Path(str(raw_p))
                if fp.is_file():
                    edited.add(fp)
                    if fp.suffix.lower() not in PURE_DOC_EXTS:
                        code_edited.add(fp)
            except Exception:
                pass
        last_code = int(row["last_code_edit_ms"])
        last_ok = int(row["last_verify_ok_ms"])
        searches = json.loads(row["search_hashes_json"] or "[]")
        res_lvl = int(row["research_level"] or 0)
        if res_lvl == 0 and bool(row["research_required"]):
            res_lvl = 1
        return {
            "turn_seq": int(row["turn_seq"]),
            "edited_paths": edited,
            "code_edited_paths": code_edited,
            "verified_after_code_edit": (last_code == 0) or (last_ok > last_code),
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


def mark_stop_gate_decision(
    data: dict[str, Any],
    *,
    explicit_host: str = "",
    expected_turn_seq: int | None = None,
    blocked_code: bool = False,
    claims_completion: bool | None = None,
    blocked_research: bool = False,
    min_searches_required: int = 0,
    close_turn: bool = False,
    root: Path | None = None,
) -> tuple[bool, bool]:
    """Atomically re-verify live code & research state and record stop-gate decision in one write tx.

    Subagent calls NEVER modify or close parent's `turn_open`.
    """
    if is_subagent_call(data):
        return False, False
    host, sid = _resolve_host_session(data, explicit_host)
    ts = now_ms()
    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            row = cur.execute(
                """
                SELECT turn_seq, turn_open, last_code_edit_ms, last_verify_ok_ms,
                       code_gate_retries, research_gate_retried,
                       research_level, research_required, search_hashes_json, search_offline_error
                FROM turn_ledgers WHERE host = ? AND session_id = ?
                """,
                (host, sid),
            ).fetchone()
            if row is None or int(row["turn_open"] or 0) != 1:
                return False, False
            cur_seq = int(row["turn_seq"])
            if expected_turn_seq is not None and cur_seq != expected_turn_seq:
                return False, False
            c_ret = int(row["code_gate_retries"])
            r_ret = int(row["research_gate_retried"])

            last_code = int(row["last_code_edit_ms"] or 0)
            last_ok = int(row["last_verify_ok_ms"] or 0)
            live_code_unverified = (last_code > 0 and last_ok <= last_code)
            want_code = (claims_completion if claims_completion is not None else blocked_code)
            do_code = bool(want_code and live_code_unverified and c_ret < 2)

            live_res_need = False
            if blocked_research and r_ret == 0 and not bool(row["search_offline_error"]):
                live_lvl = int(row["research_level"] or 0) or (1 if bool(row["research_required"]) else 0)
                live_min = min_searches_required if min_searches_required > 0 else (3 if live_lvl >= 2 else (2 if live_lvl == 1 else 0))
                live_cnt = len(json.loads(row["search_hashes_json"] or "[]"))
                live_res_need = (live_lvl > 0 and live_cnt < live_min)
            do_res = live_res_need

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
                return False, False
            return do_code, do_res
    finally:
        conn.close()


def summarize_turn(data: dict[str, Any]) -> tuple[set[Path], bool, bool]:
    """Backward-compatible wrapper returning (edited_paths, verified_after_code_edit, had_code_edits)."""
    s = summarize_turn_v3(data)
    return s["edited_paths"], s["verified_after_code_edit"], s["had_code_edits"]
