#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Gate A Real-Device E2E Verification Guard (staged helper for stop_verify_gate.py).

Design contract:
  - Single mechanical enforcement point inside `stop_verify_gate.py` Gate A.
  - Do NOT duplicate these checks in `anti_drift_hook.py`.
  - Install as `guardrails/real_e2e_gate.py` inside a trusted hook root so
    `_preimport_verify_trusted_root()` verifies its directory and ancestry.
  - Fails closed against shell exit-code masking, inline eval bypasses, hollow
    test flags, mock/stub filenames masquerading as E2E, and delivery smuggling
    disguised with a fake "待实机验收" tag.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Iterable, Mapping, Sequence

REAL_E2E_BLOCK_KIND = "real_e2e_missing"
REAL_E2E_STALE_KIND = "real_e2e_stale"
REAL_E2E_UNPROVEN_KIND = "real_e2e_unproven"

PURE_DOC_EXTS = frozenset({".md", ".mdx", ".txt", ".rst"})
UI_FILE_EXTS = frozenset({
    ".css", ".scss", ".less", ".html", ".htm", ".vue", ".svelte", ".tsx", ".jsx",
})
INTEGRATION_CODE_EXTS = frozenset({
    ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".py", ".json",
})
FRONTEND_JS_TS_EXTS = frozenset({
    ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts",
})
UI_PATH_SEGMENTS = frozenset({
    "plugins", "stage-plugins", "ui", "frontend", "web",
    "components", "views", "assets", "pages", "routes", "layouts", "screens", "widgets",
})
FRONTEND_APP_SEGMENTS = frozenset({"src", "app", "client", "renderer"})
BACKEND_EXCLUDE_SEGMENTS = frozenset({
    "api", "server", "backend", "services", "db", "database",
    "migrations", "cli", "scripts", "workers", "jobs",
})
TEST_DIR_SEGMENTS = frozenset({"tests", "__tests__", "spec", "specs"})
INTEGRATION_BASENAMES = frozenset({
    "client.js", "client.mjs", "host.mjs", "host.js",
    "preload.js", "preload.mjs", "content.js", "background.js",
    "popup.js", "webview.js",
})

_TEST_FILE_NAME_RE = re.compile(
    r"^(?:test_[^/\\]+\.py|[^/\\]+_test\.py|[^/\\]+\.(?:test|spec)\.[cm]?[jt]sx?|[^/\\]+_test\.go|[^/\\]+_spec\.rb)$",
    re.I,
)
_TEST_FILE_EXTS = frozenset({".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".go", ".rb"})

# Shell & command inspection constants
_DISALLOWED_CMD_SYNTAX_RE = re.compile(
    r"(?:[|;\r\n`]|"
    r"\$\(|"
    r"(?:2?>|>>)\s*(?:/dev/null|nul\b)|"
    r"ErrorActionPreference|SilentlyContinue|"
    r"\bcmd(?:\.exe)?\s+/[ck]\b|"
    r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*(?:\s-(?:c|command|e|ec|encodedcommand|enc[a-z]*)\b)|"
    r"\b(?:bash|sh|zsh|dash)(?:\.exe)?\s+-(?-i:[a-zA-Z]*c)(?:\b|['\"]))",
    re.I,
)
_CD_HEAD_CMDS = frozenset({"cd", "pushd", "set-location", "sl"})
_NON_VERIFY_HEADS = frozenset({
    "echo", "printf", "write-output", "write-host", "cat", "type",
    "rg", "grep", "findstr", "select-string", "ls", "dir",
    "get-content", "get-childitem", "git", "curl", "wget",
    "cp", "copy", "mv", "move", "rm", "del", "erase", "mkdir", "touch",
})
_HOLLOW_FLAGS_CI = frozenset({
    "--help", "-h", "--version", "--collect-only", "--co",
    "--list", "--list-tests", "--dry-run", "--fixtures",
    "--markers", "--setup-only", "--show-only", "--no-run",
})
_PYTHON_HEAD_RE = re.compile(r"^(?:python(?:\d+(?:\.\d+)*)?|py)$", re.I)
_PYTHON_VALUE_FLAGS_CS = frozenset({"-X", "-W"})
_PYTHON_BOOL_FLAGS = frozenset({"-I", "-B", "-E", "-O", "-OO", "-S", "-s", "-u", "-v", "-q", "-d", "-b", "-bb", "-3"})
_PYTEST_VALUE_FLAGS = frozenset({
    "-k", "-m", "-o", "-c", "-n", "-r", "--rootdir", "--confcutdir",
    "--basetemp", "--junitxml", "--junit-xml", "--cov", "--cov-report",
    "--maxfail", "--tb", "--ignore", "--ignore-glob", "--deselect",
    "--log-level", "--html", "--self-contained-html", "--reruns",
})
_NPM_VALUE_FLAGS = frozenset({"-C", "--prefix", "--cwd", "--filter", "-F", "--workspace", "-w"})
_PLAYWRIGHT_VALUE_FLAGS = frozenset({
    "-c", "--config", "--project", "--reporter", "-o", "--output",
    "-g", "--grep", "--grep-invert", "-j", "--workers", "--retries",
    "--timeout", "--shard", "--max-failures", "--trace", "--global-timeout",
    "--repeat-each", "--tsconfig", "--test-dir",
})
_PLAYWRIGHT_DISALLOWED_FLAGS_CI = frozenset({
    "--pass-with-no-tests", "-u", "--update-snapshots",
    "--only-changed", "--last-failed",
})
_PLAYWRIGHT_PATH_FLAGS = frozenset({"-c", "--config", "--test-dir", "--tsconfig"})
_PLAYWRIGHT_PROJECT_FLAGS = frozenset({"--project"})
_CYPRESS_VALUE_FLAGS = frozenset({
    "-s", "--spec", "-C", "--config-file", "-b", "--browser",
    "-e", "--env", "-c", "--config", "-p", "--port", "-P", "--project",
    "-r", "--reporter", "-o", "--reporter-options", "--tag", "--group",
    "--testing-type",
})
_CYPRESS_PATH_FLAGS = frozenset({"-s", "--spec", "-C", "--config-file", "-P", "--project"})
_PROJECT_EXCLUDE_TOKENS = frozenset({"component", "components", "ct"})
_UNIT_SCRIPTS = frozenset({"test", "unit", "test:unit", "vitest", "jest", "mocha"})
_BUILD_OR_SYNTAX_SCRIPTS = frozenset({"build", "lint", "typecheck", "type-check", "check", "fmt", "format"})
_SYNTAX_OR_BUILD_HEADS = frozenset({
    "ruff", "eslint", "tsc", "mypy", "pyright", "flake8", "pylint", "biome", "oxlint",
})
_UNIT_HEADS = frozenset({"vitest", "jest", "mocha", "rspec", "phpunit", "ctest"})

_E2E_DIR_SEGMENTS = frozenset({
    "e2e", "live-verify", "live_verify", "real-e2e", "real_e2e",
    "browser-e2e", "browser_e2e", "playwright", "cypress",
})
_E2E_EXCLUDE_TOKENS = frozenset({
    "mock", "mocks", "stub", "stubs", "fake", "fakes",
    "unit", "dry", "dryrun", "fixture", "fixtures", "sim", "simulate",
})
_E2E_NON_VERIFY_TOKENS = frozenset({
    "cleanup", "clean", "dump", "config", "setup", "teardown", "install",
    "download", "build", "seed", "reset", "helper", "helpers", "utils", "util",
    "report", "viewer", "debug", "open", "launch", "gen", "codegen",
    "parse", "lint", "fmt", "format", "convert", "export",
})
_E2E_VERIFY_ACTION_TOKENS = frozenset({
    "run", "verify", "test", "tests", "spec", "check", "smoke", "probe", "audit", "qa",
})
_E2E_SCRIPT_STRONG_TOKENS = frozenset({
    "e2e", "playwright", "cypress", "browser",
})
_E2E_SCRIPT_PAIR_LIVE = frozenset({"live", "real"})
_E2E_PKG_BARE_SCRIPTS = frozenset({"e2e", "playwright", "cypress"})

# Prose classification constants (aligned with stop_verify_gate.py conventions)
_FENCED_CODE_RE = re.compile(r"(?ms)^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?^[ \t]*\1[ \t]*$")
_INLINE_CODE_RE = re.compile(r"`[^`\r\n]*`")
_CLAUSE_SPLIT_RE = re.compile(r"[，,。！？；;?!\n]+")
_EXAMPLE_CLAUSE_RE = re.compile(
    r"(?:示例|举例|例如|比如|反例|引用|报错|错误信息|日志|提示语|提示词|规则要求|禁写|不得写)[^，,。]{0,12}[:：]"
)
_COMPLETION_CLAIM_RE = re.compile(
    r"(?:已修复|已修好|已完成|全部搞定|全部通过|已落地|测试通过|修复完成|已交付|交付完成|交付完毕|"
    r"可直接(?:使)?用|已上线|已正式放行|验收通过|已通过验收|"
    r"\b(?:fixed|all tests pass|resolved|completed successfully|ready to ship|delivered)\b)",
    re.I,
)
_DELIVERY_SMUGGLING_RE = re.compile(
    r"(?:已(?:经)?(?:全部|正式|成功)?交付|交付(?:完成|完毕)|"
    r"可(?:以)?直接(?:使)?用|已上线|已正式放行|"
    r"验收(?:已)?通过|已通过验收|(?:实机|真机)(?:已)?通过|"
    r"全部搞定|全部完成|已修复完成|已全部修复|修复完成|"
    r"\b(?:ready to ship|production[- ]ready|delivered)\b)",
    re.I,
)
_CLAIM_NEG_PREFIX_RE = re.compile(
    r"(?:并非|不是|并没有|还未|还没|尚未|未能|无法|没能|不能|不可|不代表|不表示|没有|未确认|"
    r"尚不能|不确定|是否|能否|不应|不该|不能说|没法|禁报|禁止|不得|未(?:证明|证实|宣称|声称|报|交付|完成|修复|通过)|"
    r"\b(?:not|never|no|none|neither|didn't|did\s+not|haven't|have\s+not|hasn't|has\s+not|cannot|can't|failed\s+to)\b)",
    re.I,
)
_PENDING_E2E_RE = re.compile(
    r"(?:「\s*(?:待实机验收|待真机验收|待实机核验|待真机核验|待实机测试)\s*」|"
    r"(?-i:(?<![A-Za-z0-9_])(?:STOP_BLOCKED|BLOCKED\s*[:：])))"
)
_PENDING_RETROSPECTIVE_RE = re.compile(
    r"(?:已解除|已清(?:掉|除|零)?|已关闭|已解决|上轮|上一轮|之前|此前|修好了|已修复|已通过)"
)
_PENDING_NEG_PREFIX_RE = re.compile(
    r"(?:并非|不是|不再是|无需|不需要|不需|不用|免除|跳过|忽略|取消|未标|不标|"
    r"\b(?:not|no|zero|0|no\s+longer|without|skip|bypass|ignore)\b)",
    re.I,
)
_PENDING_OPTIONAL_RE = re.compile(
    r"(?:可选|顺便|仅供参考|建议后续|仅作补充|后续再说|有空再|非必选|\boptional\b|"
    r"(?:以后|下次|后续|若受限|如果受限|应当|应该|须|必须|需|需要)(?:再|请)?(?:标|改标))",
    re.I,
)
_FUTURE_CRITERIA_RE = re.compile(
    r"(?:只有|须|必须|才能|才准|才可|方可|后再|之前|之后|以后|的话|验收标准|通过标准|判定标准|"
    r"下一步|下一轮|下轮|计划|打算|预计|预期|待实施)",
    re.I,
)


@dataclass(frozen=True)
class RealE2EGateResult:
    """Result returned by `evaluate_real_e2e_gate()`."""

    blocked: bool
    block_kind: str
    reason: str
    ui_files: tuple[str, ...]
    unit_cmds: tuple[str, ...]
    e2e_cmds: tuple[str, ...]
    pending_honest: bool


def _collapse_norm_parts(raw_path: str) -> tuple[tuple[str, ...], bool]:
    """Normalize separators, fold `.`/`..` safely, and report whether raw path contained `..`."""
    s = str(raw_path or "").strip().strip("\"'")
    if not s:
        return (), False
    norm = s.replace("\\", "/").lower()
    raw_segs = [seg for seg in norm.split("/") if seg and seg != "."]
    saw_dotdot = any(seg == ".." for seg in raw_segs)
    stack: list[str] = []
    for seg in raw_segs:
        if seg == "..":
            if stack and stack[-1] != ".." and not re.fullmatch(r"[a-z]:", stack[-1]):
                stack.pop()
            else:
                stack.append("..")
        else:
            stack.append(seg)
    return tuple(stack), saw_dotdot


def _norm_parts(raw_path: str) -> tuple[str, ...]:
    parts, _ = _collapse_norm_parts(raw_path)
    return parts


def is_ui_or_integration_path(raw_path: str | PureWindowsPath | object) -> bool:
    """Return True if an edited path affects UI, plugin, frontend, or integration code.

    Pure documentation and clean files under test directories (`tests/`, `__tests__/`,
    `spec/`, `specs/`) or matching standard test filenames are excluded. Any raw path
    containing `..` traversal segments is normalized and NEVER exempted via test dirs.
    """
    parts, saw_dotdot = _collapse_norm_parts(str(raw_path))
    if not parts:
        return False
    name = parts[-1]
    parents = parts[:-1]
    ext = PureWindowsPath(name).suffix.lower()

    if ext in PURE_DOC_EXTS and not saw_dotdot:
        return False
    if not saw_dotdot and any(seg in TEST_DIR_SEGMENTS for seg in parents):
        return False
    if not saw_dotdot and ext in _TEST_FILE_EXTS and _TEST_FILE_NAME_RE.match(name):
        return False

    if ext in UI_FILE_EXTS:
        return True
    if name in INTEGRATION_BASENAMES:
        return True
    if ext in INTEGRATION_CODE_EXTS and any(seg in UI_PATH_SEGMENTS for seg in parents):
        return True
    if (
        ext in FRONTEND_JS_TS_EXTS
        and any(seg in FRONTEND_APP_SEGMENTS for seg in parents)
        and not any(seg in BACKEND_EXCLUDE_SEGMENTS for seg in parents)
    ):
        return True
    return False


def extract_ui_or_integration_files(edited_paths: Iterable[object]) -> tuple[str, ...]:
    """Return sorted unique display paths of edited UI/plugin/integration files."""
    hits: dict[str, str] = {}
    for item in edited_paths:
        raw = str(item or "").strip()
        if raw and is_ui_or_integration_path(raw):
            key = raw.replace("\\", "/").lower()
            hits.setdefault(key, raw)
    return tuple(hits[k] for k in sorted(hits))


def _tokenize_cmd(seg: str) -> list[str] | None:
    """Quote-aware tokenizer preserving Windows backslashes inside paths."""
    tokens: list[str] = []
    cur: list[str] = []
    quote: str | None = None
    in_tok = False
    for ch in seg:
        if quote is not None:
            if ch == quote:
                quote = None
            else:
                cur.append(ch)
            in_tok = True
        elif ch in ("'", '"'):
            quote = ch
            in_tok = True
        elif ch.isspace():
            if in_tok:
                tokens.append("".join(cur))
                cur.clear()
                in_tok = False
        else:
            cur.append(ch)
            in_tok = True
    if quote is not None:
        return None
    if in_tok:
        tokens.append("".join(cur))
    return tokens


def _has_unquoted_single_amp(segment: str) -> bool:
    """Return True if a post-`&&`-split segment contains any unquoted `&`
    other than a single leading PowerShell call operator `& `.
    """
    s = segment.lstrip()
    if s.startswith("&") and not s.startswith("&&"):
        # Allow a single PowerShell call operator at the very start of the segment.
        s = s[1:]
    quote: str | None = None
    for ch in s:
        if quote is not None:
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            continue
        if ch == "&":
            return True
    return quote is not None


def _split_unquoted_and_and(cmd: str) -> list[str] | None:
    """Split on unquoted `&&`; return None if quotes are unclosed or any single `&` remains."""
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if quote is not None:
            buf.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "&" and i + 1 < n and cmd[i + 1] == "&":
            parts.append("".join(buf).strip())
            buf.clear()
            i += 2
            continue
        buf.append(ch)
        i += 1
    if quote is not None:
        return None
    parts.append("".join(buf).strip())
    if any(_has_unquoted_single_amp(p) for p in parts):
        return None
    return parts


def _cmd_head_name(token: str) -> str:
    t = token.strip().strip("\"'")
    base = PureWindowsPath(t.replace("/", "\\")).name.lower()
    for suf in (".exe", ".cmd", ".bat", ".ps1"):
        if base.endswith(suf):
            base = base[: -len(suf)]
    return base


def _unwrap_tokens(tokens: list[str]) -> list[str]:
    """Strip benign invocation prefixes (`&`, `.`, `env`, `cross-env`, `npx`, `uv run`)."""
    toks = list(tokens)
    for _ in range(6):
        if not toks:
            return []
        raw0 = toks[0].strip()
        if raw0 in ("&", "."):
            toks = toks[1:]
            continue
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", raw0):
            toks = toks[1:]
            continue
        head = _cmd_head_name(raw0)
        if head in ("call", "command"):
            toks = toks[1:]
            continue
        if head in ("env", "cross-env"):
            i = 1
            while i < len(toks) and (
                toks[i].startswith("-") or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", toks[i])
            ):
                i += 1
            toks = toks[i:]
            continue
        if head == "timeout" and len(toks) >= 3:
            i = 1
            while i < len(toks) and toks[i].startswith("-"):
                i += 1
            if i < len(toks) and re.fullmatch(r"\d+(?:\.\d+)?[smhd]?", toks[i], re.I):
                toks = toks[i + 1 :]
                continue
        if head in ("npx", "pnpx", "bunx"):
            i = 1
            while i < len(toks) and toks[i].startswith("-"):
                if toks[i].lower() in ("-p", "--package") and i + 1 < len(toks):
                    i += 2
                else:
                    i += 1
            toks = toks[i:]
            continue
        if head in ("uv", "poetry", "pdm") and len(toks) >= 3 and toks[1].lower() == "run":
            i = 2
            while i < len(toks) and toks[i].startswith("-"):
                if toks[i].lower() in (
                    "-p", "--python", "--project", "--directory", "-c", "--with", "--env-file",
                ) and i + 1 < len(toks):
                    i += 2
                else:
                    i += 1
            toks = toks[i:]
            continue
        if head == "pnpm" and len(toks) >= 3 and toks[1].lower() == "exec":
            toks = toks[2:]
            continue
        if head == "npm" and len(toks) >= 3 and toks[1].lower() == "exec":
            i = 2
            while i < len(toks) and toks[i] == "--":
                i += 1
            toks = toks[i:]
            continue
        break
    return toks


def _name_tokens(text: str) -> set[str]:
    return {tok for tok in re.split(r"[^a-z0-9]+", text.lower()) if tok}


def _has_mock_or_unit_token(path_str: str) -> bool:
    norm = path_str.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    tail = "/".join(parts[-3:])
    return bool(_name_tokens(tail) & _E2E_EXCLUDE_TOKENS)


def _is_e2e_identifier(text: str, *, allow_dir_match: bool = False) -> bool:
    if not text or _has_mock_or_unit_token(text):
        return False
    norm = text.replace("\\", "/").lower()
    parts = [p for p in norm.split("/") if p]
    name = parts[-1] if parts else norm
    toks_name = _name_tokens(name)
    # Always reject helper/cleanup/config/dump scripts even inside `e2e/` directories.
    if toks_name & _E2E_NON_VERIFY_TOKENS:
        return False
    if not (toks_name & _E2E_VERIFY_ACTION_TOKENS):
        return False
    if allow_dir_match and any(seg in _E2E_DIR_SEGMENTS for seg in parts[:-1]):
        return True
    if toks_name & _E2E_SCRIPT_STRONG_TOKENS:
        return True
    if toks_name & _E2E_SCRIPT_PAIR_LIVE:
        return True
    return False


def _first_non_flag(args: Sequence[str], value_flags: frozenset[str] = frozenset()) -> tuple[str, int]:
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return (args[i + 1], i + 1) if i + 1 < len(args) else ("", -1)
        if a.startswith("-"):
            low = a.lower()
            if "=" not in a and (a in value_flags or low in value_flags) and i + 1 < len(args):
                i += 2
            else:
                i += 1
            continue
        return a, i
    return "", -1


def _collect_positional_args(args: Sequence[str], value_flags: frozenset[str]) -> list[str]:
    out: list[str] = []
    i = 0
    after_dd = False
    while i < len(args):
        a = args[i]
        if after_dd:
            out.append(a)
            i += 1
            continue
        if a == "--":
            after_dd = True
            i += 1
            continue
        if a.startswith("-"):
            low = a.lower()
            if "=" not in a and (a in value_flags or low in value_flags) and i + 1 < len(args):
                i += 2
            else:
                i += 1
            continue
        out.append(a)
        i += 1
    return out


def _in_e2e_dir(path_str: str) -> bool:
    parts = _norm_parts(path_str)
    return any(seg in _E2E_DIR_SEGMENTS for seg in parts[:-1])


def _classify_pytest_args(args: Sequence[str]) -> str:
    targets = _collect_positional_args(args, _PYTEST_VALUE_FLAGS)
    if not targets:
        return "unit_test"
    has_e2e = False
    for tgt in targets:
        clean = tgt.split("::", 1)[0]
        if _has_mock_or_unit_token(clean):
            return "unit_test"
        norm_parts = _norm_parts(clean)
        # Require an explicit E2E directory segment (never let unit tests like
        # `pytest tests/test_real_e2e_gate.py` pass as real-device verification).
        if any(seg in _E2E_DIR_SEGMENTS for seg in norm_parts):
            has_e2e = True
    return "real_e2e" if has_e2e else "unit_test"


def _has_disallowed_flag_value(
    args: Sequence[str],
    path_flags: frozenset[str],
    grep_flags: frozenset[str] = frozenset(),
) -> bool:
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            break
        key, sep, val = a.partition("=")
        low = key.lower()
        if key in path_flags or low in path_flags:
            target = val if sep else (args[i + 1] if i + 1 < len(args) else "")
            if target and _has_mock_or_unit_token(target):
                return True
            if not sep:
                i += 2
                continue
        elif grep_flags and (key in grep_flags or low in grep_flags):
            pat = val if sep else (args[i + 1] if i + 1 < len(args) else "")
            toks = _name_tokens(pat)
            if toks and toks <= _E2E_EXCLUDE_TOKENS:
                return True
            if not sep:
                i += 2
                continue
        i += 1
    return False


def _has_excluded_project_flag(args: Sequence[str], project_flags: frozenset[str]) -> bool:
    deny = _E2E_EXCLUDE_TOKENS | _PROJECT_EXCLUDE_TOKENS
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            break
        key, sep, val = a.partition("=")
        low = key.lower()
        if key in project_flags or low in project_flags:
            proj = val if sep else (args[i + 1] if i + 1 < len(args) else "")
            if proj and (_name_tokens(proj) & deny):
                return True
            if not sep:
                i += 2
                continue
        i += 1
    return False


def _classify_playwright_args(args: Sequence[str]) -> str:
    sub, idx = _first_non_flag(args, _PLAYWRIGHT_VALUE_FLAGS)
    if sub.lower() != "test" or idx < 0:
        return "none"
    rest = args[idx + 1 :]
    for a in rest:
        if a == "--":
            break
        key = a.partition("=")[0].lower()
        if key in _PLAYWRIGHT_DISALLOWED_FLAGS_CI:
            return "none"
    if _has_disallowed_flag_value(rest, _PLAYWRIGHT_PATH_FLAGS, frozenset({"-g", "--grep"})):
        return "unit_test"
    if _has_excluded_project_flag(rest, _PLAYWRIGHT_PROJECT_FLAGS):
        return "unit_test"
    targets = _collect_positional_args(rest, _PLAYWRIGHT_VALUE_FLAGS)
    if any(_has_mock_or_unit_token(t) for t in targets):
        return "unit_test"
    return "real_e2e"


def _classify_cypress_args(args: Sequence[str]) -> str:
    sub, idx = _first_non_flag(args, _CYPRESS_VALUE_FLAGS)
    if sub.lower() != "run" or idx < 0:
        return "none"
    rest = args[idx + 1 :]
    # Reject component-mode runs (`--component`, `--ct`, `--testing-type=component`).
    i = 0
    while i < len(rest):
        a = rest[i]
        if a == "--":
            break
        low = a.lower()
        if low in ("--component", "--ct"):
            return "unit_test"
        if low.startswith("--testing-type="):
            tt = low.split("=", 1)[1].strip()
            if tt in ("component", "ct"):
                return "unit_test"
        elif low == "--testing-type" and i + 1 < len(rest):
            if rest[i + 1].strip().lower() in ("component", "ct"):
                return "unit_test"
            i += 2
            continue
        i += 1
    if _has_disallowed_flag_value(rest, _CYPRESS_PATH_FLAGS):
        return "unit_test"
    if _has_excluded_project_flag(rest, frozenset({"-P", "--project"})):
        return "unit_test"
    targets = _collect_positional_args(rest, _CYPRESS_VALUE_FLAGS)
    if any(_has_mock_or_unit_token(t) for t in targets):
        return "unit_test"
    return "real_e2e"


def _classify_python_args(args: Sequence[str]) -> str:
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-c":
            return "none"
        if a == "-m":
            if i + 1 >= len(args):
                return "none"
            mod = args[i + 1].lower()
            rest = args[i + 2 :]
            if mod == "pytest":
                return _classify_pytest_args(rest)
            if mod == "unittest":
                return "unit_test"
            if mod == "playwright":
                return _classify_playwright_args(rest)
            if mod in ("py_compile", "compileall", "json.tool"):
                return "syntax_or_build"
            return "none"
        if a in _PYTHON_VALUE_FLAGS_CS and i + 1 < len(args):
            i += 2
            continue
        if a.startswith(("-X", "-W")) and len(a) > 2:
            i += 1
            continue
        if a in _PYTHON_BOOL_FLAGS or a.startswith("-"):
            i += 1
            continue
        # First positional argument is the script path.
        if a.lower().endswith(".py"):
            base = PureWindowsPath(a.replace("/", "\\")).name
            if _has_mock_or_unit_token(a):
                return "unit_test" if _TEST_FILE_NAME_RE.match(base) else "none"
            if _TEST_FILE_NAME_RE.match(base) and not _in_e2e_dir(a):
                return "unit_test"
            if _is_e2e_identifier(a, allow_dir_match=True):
                return "real_e2e"
            if _TEST_FILE_NAME_RE.match(base):
                return "unit_test"
        return "none"
    return "none"


def expand_package_script_command(
    raw_cmd: str,
    *,
    package_scripts: Mapping[str, str] | None = None,
    _allow_pkg_expand: bool = True,
) -> tuple[str, str]:
    """Classify a single command and return `(kind, effective_cmd)`.

    When a package script (`npm run --silent e2e`, `pnpm e2e`, `yarn e2e`, etc.)
    is expanded via trusted `package_scripts`, returns the expanded command body
    so ledger storage and Stop-time re-classification share one canonical string.
    """
    if not isinstance(raw_cmd, str):
        return "none", ""
    cmd = raw_cmd.strip()
    if not cmd or _DISALLOWED_CMD_SYNTAX_RE.search(cmd):
        return "none", cmd

    segments = _split_unquoted_and_and(cmd)
    if not segments:
        return "none", cmd
    had_leading_cd = len(segments) > 1
    if had_leading_cd:
        # Allow only harmless leading `cd`/`pushd`/`Set-Location <dir> && <verify_cmd>`.
        for lead in segments[:-1]:
            ltoks = _tokenize_cmd(lead)
            if not ltoks or _cmd_head_name(ltoks[0]) not in _CD_HEAD_CMDS:
                return "none", cmd
        cmd = segments[-1]
    if not cmd:
        return "none", ""

    raw_toks = _tokenize_cmd(cmd)
    if not raw_toks:
        return "none", cmd
    if _cmd_head_name(raw_toks[0]) in _NON_VERIFY_HEADS:
        return "none", cmd

    toks = _unwrap_tokens(raw_toks)
    if not toks:
        return "none", cmd

    head = _cmd_head_name(toks[0])
    args = toks[1:]
    if head in _NON_VERIFY_HEADS:
        return "none", cmd

    for tok in args:
        if tok == "--":
            break
        if tok == "-V" or tok.lower() in _HOLLOW_FLAGS_CI:
            return "none", cmd

    if head == "playwright":
        return _classify_playwright_args(args), cmd

    if head == "cypress":
        return _classify_cypress_args(args), cmd

    if head in ("npm", "pnpm", "yarn", "bun"):
        sub, idx = _first_non_flag(args, _NPM_VALUE_FLAGS)
        sub_l = sub.lower()
        script = ""
        script_pos = -1
        if sub_l == "run" and idx >= 0:
            sc, rel_pos = _first_non_flag(args[idx + 1 :], _NPM_VALUE_FLAGS)
            script = sc.strip()
            script_pos = (idx + 1 + rel_pos) if rel_pos >= 0 else -1
        elif sub_l == "test":
            script = "test"
            script_pos = idx
        elif head in ("pnpm", "yarn") and sub_l:
            script = sub.strip()
            script_pos = idx
        if script:
            script_l = script.lower()
            if (
                _is_e2e_identifier(script_l, allow_dir_match=False)
                or script_l in _E2E_PKG_BARE_SCRIPTS
            ):
                # P1-A: Refuse expansion when target pkg/dir may differ or extra args follow script name.
                has_dir_or_filter_flag = any(
                    (
                        a.partition("=")[0] in ("-C", "-F")
                        or a.partition("=")[0].lower() in ("--prefix", "--cwd", "--filter", "--workspace", "-w")
                    )
                    for a in args
                    if a != "--"
                )
                has_trailing_args = (
                    ("--" in args)
                    or (script_pos >= 0 and script_pos + 1 < len(args))
                )
                if had_leading_cd or has_dir_or_filter_flag or has_trailing_args:
                    return "unverified_e2e_script", cmd
                if _allow_pkg_expand and isinstance(package_scripts, Mapping):
                    body = package_scripts.get(script)
                    if body is None:
                        body = package_scripts.get(script_l)
                    if isinstance(body, str) and body.strip():
                        # Expand once (fail closed on chained package-script aliases).
                        k_exp, cmd_exp = expand_package_script_command(
                            body, package_scripts=None, _allow_pkg_expand=False
                        )
                        return k_exp, cmd_exp
                return "unverified_e2e_script", cmd
            if script_l in _UNIT_SCRIPTS or script_l.startswith("test:"):
                return "unit_test", cmd
            if script_l in _BUILD_OR_SYNTAX_SCRIPTS:
                return "syntax_or_build", cmd
        return "none", cmd

    if head == "pytest":
        return _classify_pytest_args(args), cmd

    if head in _UNIT_HEADS:
        return "unit_test", cmd

    if head in _SYNTAX_OR_BUILD_HEADS:
        return "syntax_or_build", cmd

    if _PYTHON_HEAD_RE.match(head):
        return _classify_python_args(args), cmd

    if head == "node":
        arg_lows = [a.lower() for a in args]
        if any(a in ("-e", "--eval", "-p", "--print") for a in arg_lows):
            return "none", cmd
        if any(a in ("-c", "--check") for a in arg_lows):
            return "syntax_or_build", cmd
        if "--test" in arg_lows:
            return "unit_test", cmd
        script, _ = _first_non_flag(args)
        if script.lower().endswith((".js", ".mjs", ".cjs")):
            base = PureWindowsPath(script.replace("/", "\\")).name
            if _has_mock_or_unit_token(script):
                return ("unit_test" if _TEST_FILE_NAME_RE.match(base) else "none"), cmd
            if _TEST_FILE_NAME_RE.match(base) and not _in_e2e_dir(script):
                return "unit_test", cmd
            if _is_e2e_identifier(script, allow_dir_match=True):
                return "real_e2e", cmd
            if _TEST_FILE_NAME_RE.match(base):
                return "unit_test", cmd
        return "none", cmd

    return "none", cmd


def classify_verify_command_kind(
    raw_cmd: str,
    *,
    package_scripts: Mapping[str, str] | None = None,
    _allow_pkg_expand: bool = True,
) -> str:
    """Classify a single passing shell command as:
    `real_e2e` | `unit_test` | `syntax_or_build` | `unverified_e2e_script` | `none`.

    Strictly rejects exit-code masking (including single `&`), inline eval
    bypasses, hollow/snapshot-update flags, mock/stub targets (including
    Playwright/Cypress), bare GUI automation calls, and unexpanded package scripts.
    """
    kind, _ = expand_package_script_command(
        raw_cmd,
        package_scripts=package_scripts,
        _allow_pkg_expand=_allow_pkg_expand,
    )
    return kind


def _strip_code_and_quotes(reply: str) -> str:
    txt = _FENCED_CODE_RE.sub("\n", reply or "")
    lines = [ln for ln in txt.splitlines() if not ln.lstrip().startswith(">")]
    return _INLINE_CODE_RE.sub(" ", "\n".join(lines))


def _iter_active_clauses(reply: str) -> list[str]:
    cleaned = _strip_code_and_quotes(reply)
    clauses: list[str] = []
    for cl in _CLAUSE_SPLIT_RE.split(cleaned):
        c = cl.strip()
        if not c or _EXAMPLE_CLAUSE_RE.search(c):
            continue
        clauses.append(c)
    return clauses


def _has_affirmative_regex(clause: str, pat: re.Pattern[str], neg_pat: re.Pattern[str]) -> bool:
    for m in pat.finditer(clause):
        prefix = clause[: m.start()]
        if not neg_pat.search(prefix):
            return True
    return False


def _claims_completion_standalone(reply: str) -> bool:
    for cl in _iter_active_clauses(reply):
        if _FUTURE_CRITERIA_RE.search(cl) and not re.search(r"(?:我已|本轮已|实际已|刚刚|实测)", cl):
            continue
        if _has_affirmative_regex(cl, _COMPLETION_CLAIM_RE, _CLAIM_NEG_PREFIX_RE):
            return True
    return False


def has_honest_pending_e2e_status(reply: str) -> bool:
    """Return True only when the reply honestly marks real-device testing pending
    without smuggling a final delivery / ready-to-ship claim in the same reply.
    """
    has_pending = False
    smuggled_delivery = False
    for cl in _iter_active_clauses(reply):
        if _PENDING_E2E_RE.search(cl):
            if (
                _has_affirmative_regex(cl, _PENDING_E2E_RE, _PENDING_NEG_PREFIX_RE)
                and not _PENDING_OPTIONAL_RE.search(cl)
                and not _PENDING_RETROSPECTIVE_RE.search(cl)
            ):
                has_pending = True
        if _has_affirmative_regex(cl, _DELIVERY_SMUGGLING_RE, _CLAIM_NEG_PREFIX_RE):
            if not _FUTURE_CRITERIA_RE.search(cl):
                smuggled_delivery = True
    return has_pending and not smuggled_delivery


def _as_strict_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def evaluate_real_e2e_gate(
    *,
    edited_paths: Iterable[object],
    reply: str,
    verify_cmds: Sequence[str] | None = None,
    last_verify_cmd: str = "",
    claims_completion: bool | None = None,
    e2e_verified_after_edit: object = None,
    last_code_edit_ms: int = 0,
    last_e2e_verify_ok_ms: int | None = None,
    e2e_exit_code: int | None = None,
    package_scripts: Mapping[str, str] | None = None,
) -> RealE2EGateResult:
    """Evaluate Gate A's real-device E2E requirement (strictly fail-closed).

    Blocks when:
      1. At least one non-doc, non-test UI/plugin/frontend/integration file was edited;
      2. The reply affirmatively claims completion / fix / delivery;
      3. The reply does NOT honestly declare 「待实机验收」 (or BLOCKED / STOP_BLOCKED);
      4. No positively proven real-device E2E command succeeded (exit 0) AFTER the
         last code edit. Bare command strings, non-bool flag types, unexpanded
         package scripts, or missing timestamp/exit proof default to BLOCKED.
    """
    ui_files = extract_ui_or_integration_files(edited_paths)
    if not ui_files:
        return RealE2EGateResult(False, "exempt_non_ui", "", (), (), (), False)

    claims_done = (
        bool(claims_completion)
        if claims_completion is not None
        else _claims_completion_standalone(reply)
    )
    if not claims_done:
        return RealE2EGateResult(False, "no_completion_claim", "", ui_files, (), (), False)

    if has_honest_pending_e2e_status(reply):
        return RealE2EGateResult(False, "honest_pending", "", ui_files, (), (), True)

    candidates: list[str] = []
    for c in (verify_cmds or ()):
        if isinstance(c, str) and c.strip() and c.strip() not in candidates:
            candidates.append(c.strip())
    if isinstance(last_verify_cmd, str) and last_verify_cmd.strip() and last_verify_cmd.strip() not in candidates:
        candidates.append(last_verify_cmd.strip())

    e2e_cmds: list[str] = []
    unit_cmds: list[str] = []
    unverified_scripts: list[str] = []
    for cmd in candidates:
        kind = classify_verify_command_kind(cmd, package_scripts=package_scripts)
        if kind == "real_e2e":
            e2e_cmds.append(cmd)
        elif kind == "unit_test":
            unit_cmds.append(cmd)
        elif kind == "unverified_e2e_script":
            unverified_scripts.append(cmd)

    flag_is_true = (type(e2e_verified_after_edit) is bool and e2e_verified_after_edit is True)
    flag_is_false = (type(e2e_verified_after_edit) is bool and e2e_verified_after_edit is False)
    flag_invalid = (not flag_is_true and not flag_is_false)
    edit_ms = _as_strict_int(last_code_edit_ms)
    e2e_ok_ms = _as_strict_int(last_e2e_verify_ok_ms)
    exit_rc = _as_strict_int(e2e_exit_code)
    exit_invalid = (e2e_exit_code is not None and exit_rc != 0)
    edit_ms_invalid = (last_code_edit_ms is not None and (edit_ms is None or edit_ms < 0))
    has_zero_exit = (exit_rc == 0)
    has_pos_e2e_ms = (e2e_ok_ms is not None and e2e_ok_ms > 0)
    has_pos_edit_ms = (edit_ms is not None and edit_ms > 0)

    # Strictly fail-closed: require ALL positive proof —
    #   (1) `e2e_verified_after_edit` is literal bool True (never None/"false"/"0"/"true"/1),
    #   (2) `e2e_exit_code` is strictly int 0 (never None/bool/non-zero),
    #   (3) `last_e2e_verify_ok_ms` is strictly int > 0,
    #   (4) when `last_code_edit_ms > 0`, `last_e2e_verify_ok_ms > last_code_edit_ms`.
    fresh_ok = False
    is_stale = False
    if e2e_cmds and not exit_invalid and not edit_ms_invalid:
        if flag_is_false:
            fresh_ok = False
            is_stale = has_pos_e2e_ms
        elif flag_is_true and has_pos_e2e_ms and has_zero_exit:
            assert e2e_ok_ms is not None
            if has_pos_edit_ms:
                assert edit_ms is not None
                fresh_ok = e2e_ok_ms > edit_ms
                is_stale = not fresh_ok
            else:
                fresh_ok = True

    if e2e_cmds and fresh_ok:
        return RealE2EGateResult(
            False, "real_e2e_passed", "", ui_files, tuple(unit_cmds), tuple(e2e_cmds), False
        )

    shown_files = "、".join(PureWindowsPath(p.replace("/", "\\")).name for p in ui_files[:3])
    if flag_invalid and e2e_cmds:
        block_kind = REAL_E2E_UNPROVEN_KIND
        reason = (
            f"本轮改动了界面/插件/联调文件（{shown_files}），但 `e2e_verified_after_edit` 字段"
            f"类型异常（{type(e2e_verified_after_edit).__name__}），按 fail-closed 阻断。"
            "请核实账本字段后复跑或改标「待实机验收」。"
        )
    elif e2e_cmds and exit_invalid:
        block_kind = REAL_E2E_UNPROVEN_KIND
        reason = (
            f"本轮改动了界面/插件/联调文件（{shown_files}），但实机 E2E 校验（{e2e_cmds[0]}）"
            f"未以 exit 0 通过（exit={e2e_exit_code}）。请修复并复跑至全绿，"
            "或改标「待实机验收」交用户裁决（禁报已完成/已修复）。"
        )
    elif e2e_cmds and is_stale:
        block_kind = REAL_E2E_STALE_KIND
        reason = (
            f"本轮改动了界面/插件/联调文件（{shown_files}），但实机 E2E 校验（{e2e_cmds[0]}）"
            "早于最后一次代码修改，已失效。请补跑最新版的实机/浏览器/E2E 验收，"
            "或改标「待实机验收」交用户裁决（禁报已完成/已修复）。"
        )
    elif e2e_cmds:
        block_kind = REAL_E2E_UNPROVEN_KIND
        reason = (
            f"本轮改动了界面/插件/联调文件（{shown_files}），虽见实机 E2E 命令文本（{e2e_cmds[0]}），"
            "但缺少“在最后一次代码修改后 exit 0 成功”的时间戳/账本回执证据，按 fail-closed 阻断。"
            "请提供有效实机验收证据，或改标「待实机验收」交用户裁决（禁报已完成/已修复）。"
        )
    elif unverified_scripts:
        block_kind = REAL_E2E_UNPROVEN_KIND
        reason = (
            f"本轮改动了界面/插件/联调文件（{shown_files}），包脚本（{unverified_scripts[0]}）"
            "未附带可核验的 package.json 展开命令，按 fail-closed 不单凭脚本名放行。"
            "请直接运行真实 E2E 命令并留证，或改标「待实机验收」交用户裁决（禁报已完成/已修复）。"
        )
    elif unit_cmds:
        block_kind = REAL_E2E_BLOCK_KIND
        reason = (
            f"本轮改动了界面/插件/联调文件（{shown_files}），但当前仅记录到普通单测/语法检查"
            f"（{unit_cmds[0]}），未见实机/浏览器/E2E 验收记录（如 playwright/e2e/live-verify）。"
            "mock/假桩单测不算交付验收；请补跑真机路径留证，或改标「待实机验收」交用户裁决（禁报已完成/已修复）。"
        )
    else:
        block_kind = REAL_E2E_BLOCK_KIND
        reason = (
            f"本轮改动了界面/插件/联调文件（{shown_files}），未记录到真实运行环境的实机/浏览器/E2E 验收。"
            "请补跑真机路径并留证（零报错、零假降级），或改标「待实机验收」交用户裁决（禁报已完成/已修复）。"
        )
    return RealE2EGateResult(
        True, block_kind, reason, ui_files, tuple(unit_cmds), tuple(e2e_cmds), False
    )


# ---------------------------------------------------------------------------
# Integration instructions for trusted deployment (do NOT modify live hooks
# until Codex + Claude dual review passes and user authorizes deployment).
# ---------------------------------------------------------------------------
STOP_VERIFY_GATE_PATCH_SNIPPET = r'''
# 1) Copy this module to:
#    guardrails/real_e2e_gate.py
#    (Do NOT touch anti_drift_hook.py — keep a single mechanical gate!)
#
# 2) In hooks/stop_verify_gate.py, import alongside other guardrails imports:
from guardrails.real_e2e_gate import evaluate_real_e2e_gate

# 3) In hooks/stop_verify_gate.py Gate A (immediately AFTER line 1282
#    `claims_done = bool(claims_done or claims_tests_passed or claims_bug_fixed)`
#    and BEFORE line 1345 `mark_stop_gate_decision_ex(...)`):
real_e2e_failures = []
e2e_res = evaluate_real_e2e_gate(
    edited_paths=edited_paths,
    reply=last_reply,
    verify_cmds=summary.get("verify_cmds_after_edit") or (),
    last_verify_cmd=summary.get("last_e2e_verify_cmd") or v_cmd,
    claims_completion=True if claims_done else None,
    # Pass raw value (NO bool() coercion — `"false"` / `"0"` must stay rejected!).
    e2e_verified_after_edit=summary.get("e2e_verified_after_edit", False),
    last_code_edit_ms=summary.get("last_code_edit_ms", 0),
    last_e2e_verify_ok_ms=summary.get("last_e2e_verify_ok_ms"),
    e2e_exit_code=summary.get("last_e2e_exit_code"),
    package_scripts=summary.get("package_scripts"),
)
if e2e_res.blocked:
    real_e2e_failures.append(e2e_res.reason)
    failures.append(e2e_res.reason)

# 4) Immediately AFTER `if live_block_kind == "suppressed" or mode == "observe": failures.clear()`:
#    Prevent silent bypass via repeated Stop suppression (`len(seen) >= 2`) or
#    `mode == "observe"`. Agents can still exit cleanly in 1 turn by declaring
#    honest 「待实机验收」 / STOP_BLOCKED / BLOCKED: (host `executionNum >= 2`
#    remains the bounded outer loop guard).
if real_e2e_failures and os.environ.get("AI_GUARDRAILS_ALLOW_HARD_GATE_OBSERVE", "") != "1":
    for msg in real_e2e_failures:
        if msg not in failures:
            failures.append(msg)
'''

LEDGER_COMPANION_PATCH_NOTES = r'''
Companion patch recommended in `guardrails/ledger.py` before enabling Gate A E2E
in production (fixes 3 real gaps found by inspecting live source):

1. `ledger.py:2764` overwrite hazard:
   Currently `if new_rank >= prev_rank:` lets a later `node --test` (tier 4)
   overwrite an earlier `run-v060-live-e2e.mjs` (tier 4) in `last_verify_cmd`.
   Fix: add `last_e2e_verify_ok_ms INTEGER DEFAULT 0`, `last_e2e_exit_code
   INTEGER`, and `last_e2e_verify_cmd TEXT DEFAULT ''` columns to `turn_ledgers`
   (reset on `reset_turn` and code edit), expose them in `summarize_turn_v3()`
   (`ledger.py:2816-2905`) along with `e2e_verified_after_edit` and
   `last_code_edit_ms` (set `last_e2e_exit_code = 0` strictly on verified pass).

2. `ledger.py:915-995` (`_classify_verify_command`) coverage gap:
   Currently `node tests/v060-live-verify/run-v060-live-e2e.mjs`, `python
   tests/run-shuji-browser.py`, and `playwright test` are not all
   recognized as verify commands. Reuse `classify_verify_command_kind(cmd) ==
   "real_e2e"` strictly for updating `last_e2e_verify_*` (never allow arbitrary
   `node app.js` or `python script.py` to satisfy Gate A!).

3. `stop_verify_gate.py:189` fallback `CODE_EXTS`:
   Currently `CODE_EXTS = {".py", ".json", ".ps1", ".sh"}` omits UI extensions;
   passing `edited_paths` (not just `edited_code`) into `evaluate_real_e2e_gate`
   closes that gap immediately for `.css/.html/.vue/.tsx/.jsx/.js/.mjs`.

4. Production integration gate (`seq 392` #2–#4):
   Do NOT merge live until `ledger.py` implements schema migration + reset +
   exit-0 recording + `summarize_turn_v3()` fields (`last_e2e_verify_ok_ms`,
   `last_e2e_exit_code`, `last_e2e_verify_cmd`, `e2e_verified_after_edit`,
   optional `package_scripts` read from trusted `package.json`), AND dual review
   confirms the `suppressed` / `mode == "observe"` policy above.
'''
