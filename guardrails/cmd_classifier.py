#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Deterministic, sub-20ms shell command & high-cost execution classifier (v3.3).

Hardening in v3.3:
  - Removed dead `DRY_RUN_FLAG_RE` (never auto-allows generic `--dry-run`).
  - `_unwrap_head` penetrates `&`/`.`/`call`/`env [K=V...]`/`command` and inline `K=V`
    assignments; 2-letter PowerShell aliases (`rd/ri/ni/sc/ac/mi/cpi/clc`) are matched
    STRICTLY at the unwrapped command head position.
  - Dual-view parsing (raw segment boundaries + quote/backtick-stripped tokens) defeats
    `git "-c"`, `git commit "--no-verify"`, `git push "--force"`, `echo $(...)`, PS
    intra-word backtick obfuscation, `-e`/`-ec`/`-enc*`/`-encodedcommand`, `--%`, and
    `fastsh` `$OUT_*`/`$FILE_*` dynamic injection.
  - Strict pause-mode readonly set (`is_strict_pause_readonly`): ONLY builtin viewers
    `cat/head/tail/wc/ls/dir/pwd/Get-Content/Get-ChildItem/Select-String` with zero
    redirects, subexpressions, or external binary fallback (excludes `rg`/`git`/`python`/`mypy`).
  - Normal-mode readonly whitelist removes `py_compile`/`mypy`/`pytest`/`ruff`/`node --check`,
    keeping ONLY `python -I -m json.tool` (strict `-I`, `<=1` positional arg).
  - Silent hard-deny for Per-CLI argument injection: `git -c/--config-env/--upload-pack*/--output`,
    `rg --pre/-z/--search-zip`, `sort --compress-program`, `sed e/w/-i`, `find -exec/-execdir/-ok/-delete`,
    `awk system()/pipe/redirect`, `uniq` 2nd positional output file.
  - Decouples read/write direction from `effective_cwd` (`cat protected > ./tmp.txt` allowed;
    `cwd` in `extra_protected_roots` with no write into it is not falsely hard-denied).
  - `.py` wrapper inspection uses `ast.parse` + `tokenize` to strip comments/docstrings
    (NEVER exempts `tests/` by filename).
"""
from __future__ import annotations

import ast
import io
import os
import re
import tokenize
from pathlib import Path

from .path_guard import (
    GuardPolicyConfig,
    ProfileIsolation,
    ReparsePointError,
    UntrustedPathError,
    assert_no_reparse_point_ancestry,
    canonical_path,
    classify_path_operation,
    expand_path_text,
    has_reparse_point_in_tree,
    is_same_or_under,
    match_protected_or_ancestor,
    match_protected_path,
    norm_slash,
)

# Commands that mutate files/directories when invoked at the UNWRAPPED head position
HEAD_MUTATE_CMDS = frozenset({
    "rm", "del", "erase", "mv", "cp", "copy", "move", "ren", "tee", "truncate", "dd",
    "rmdir", "rd", "ri", "ni", "sc", "ac", "mi", "cpi", "clc",
    "chmod", "chown", "attrib", "icacls", "takeown", "mklink", "ln",
    "remove-item", "set-content", "add-content", "out-file", "clear-content",
    "move-item", "rename-item", "copy-item", "new-item", "set-item",
})

HEAD_DELETE_OR_MOVE_CMDS = frozenset({
    "rm", "del", "erase", "mv", "move", "ren", "rmdir", "rd", "ri", "mi",
    "remove-item", "move-item", "rename-item",
})

HEAD_COPY_CMDS = frozenset({"cp", "copy", "copy-item", "cpi"})

# Inline API / subcommand mutation patterns inside command bodies (excludes 2-letter PS aliases!)
SHELL_MUTATE_BODY_RE = re.compile(
    r"(?:Remove-Item|Set-Content|Add-Content|Out-File|Clear-Content|Move-Item|Rename-Item|Copy-Item|"
    r"New-Item|Set-Item|WriteAllText|WriteAllBytes|write_text|write_bytes|shutil\.copy|shutil\.move|"
    r"shutil\.rmtree|os\.replace|os\.remove|os\.rename|unlink|open\s*\([^)]*['\"][wax+]|"
    r"\[(?:System\.)?IO\.(?:File|Directory)\]::(?:Delete|Write|Move|Copy|Replace|Append)|"
    r"perl\s+-[a-zA-Z]*i|"
    r"\bcurl\b[^\n;|&]*\s(?:-o|--output)\b|Invoke-WebRequest[^\n;|&]*-OutFile\b|"
    r"\bgit\s+(?:-[A-Za-z]\s+\S+\s+)*(?:checkout|restore|apply|clean|reset)\b)",
    re.I,
)

# Retained name for compatibility with external callers if any
SHELL_MUTATE_RE = SHELL_MUTATE_BODY_RE

LINK_CREATE_RE = re.compile(
    r"(?:\bmklink\b|\bln\s+-[a-zA-Z]*s|New-Item\b[^\n;|&]*-ItemType\s+(?:Junction|SymbolicLink|HardLink))",
    re.I,
)

DELETE_OR_MOVE_BODY_RE = re.compile(
    r"(?:Remove-Item|Move-Item|Rename-Item|shutil\.rmtree|shutil\.move|os\.remove|os\.rename|os\.replace|unlink|"
    r"\[(?:System\.)?IO\.(?:File|Directory)\]::(?:Delete|Move|Replace))",
    re.I,
)

GH_MUTATE_RE = re.compile(
    r"\bgh(?:\.exe)?\s+(?:repo\s+(?:edit|delete|rename|archive|set-default|create)|"
    r"release\s+(?:create|delete|edit|upload)|"
    r"pr\s+(?:merge|close|edit)|"
    r"api\b[^\n;|&]*(?:-X|--method)\s*(?:POST|PUT|PATCH|DELETE)\b)",
    re.I,
)

_PS_ENC_FLAG_RE = re.compile(
    r"^-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)$",
    re.I,
)

SUBEXPR_OR_DAG_RE = re.compile(
    r"(?:\$\(|@\(|\$(?:\{(?:OUT|FILE)_[A-Za-z0-9_]+\}|(?:OUT|FILE)_[A-Za-z0-9_]+)|(?:^|\s)--%(?:\s|$))",
)

SHELL_DYNAMIC_EXEC_RE = re.compile(
    r"(?:\b(?:python|python3|py)(?:\.exe)?\b[^\n;|&]*\s-c\b|"
    r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n;|&]*\s-(?:c|cmd|command|e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\b|"
    r"\b(?:bash|sh|zsh|dash)(?:\.exe)?\b[^\n;|&]*\s-[a-z]*c\b|"
    r"\bcmd(?:\.exe)?\b[^\n;|&]*\s/[ck]\b|"
    r"\b(?:node|perl|ruby)(?:\.exe)?\b[^\n;|&]*\s-e\b|"
    r"\b(?:eval|iex|Invoke-Expression|base64|certutil)\b|"
    r"\bfind\b[^\n;|&]*\s-(?:exec|execdir|ok|okdir)\b|"
    r"\$\(|@\(|\$(?:\{(?:OUT|FILE)_[A-Za-z0-9_]+\}|(?:OUT|FILE)_[A-Za-z0-9_]+)|(?:^|\s)--%(?:\s|$)|"
    r"`[^`\r\n]{2,}`)",
    re.I,
)

HARMLESS_REDIRECT_RE = re.compile(
    r"(?<!\S)(?:[12]?>>?\s*(?:/dev/null|\$null|NUL\b)|2>&1|1>&2)(?=\s|$|[;&|)])",
    re.I,
)
WRITE_REDIRECT_RE = re.compile(r"(?:[0-9*]?>>?|&>|>\||<<-?)")
REDIRECT_TARGET_RE = re.compile(
    r"(?:(?<!\S)(?:[0-9*]?>>?|&>|>\||[12]?>>?)\s*)(\"[^\"]+\"|'[^']+'|[^\s;&|()]+)",
)
QUOTE_OBFUSCATION_RE = re.compile(r"""([A-Za-z0-9_-])['"`]([A-Za-z0-9_-])""")

# Pause-mode STRICT builtin-only viewers (NO rg, NO git, NO python, NO mypy, NO sed/awk/find/sort/uniq)
STRICT_PAUSE_READONLY_HEADS = frozenset({
    "cat", "head", "tail", "wc", "ls", "dir", "pwd",
    "get-content", "get-childitem", "select-string",
})

# Normal-mode zero-side-effect readonly heads (removed find/py_compile/mypy/pytest/ruff/node)
READONLY_HEAD_CMDS = frozenset({
    "rg", "grep", "egrep", "fgrep", "findstr", "select-string", "sls",
    "cat", "type", "get-content", "gc", "head", "tail", "less", "more",
    "wc", "ls", "dir", "get-childitem", "gci", "fd", "stat",
    "file", "sha256sum", "get-filehash", "diff", "fc", "outline", "slice",
    "get-item", "gi", "test-path", "resolve-path", "measure-object",
    "select-object", "where-object", "sort-object", "format-table", "format-list",
    "write-output", "write-host", "echo", "pwd", "get-location",
})

GIT_READONLY_SUBS = frozenset({"status", "diff", "log", "show", "rev-parse", "rev-list", "branch", "tag", "ls-files", "grep"})

EXEC_STARTER_RE = re.compile(
    r"(?:^|[;&|(\n]\s*)(?:(?:python|python3|py|powershell|pwsh|bash|sh|node|cmd|uv|poetry|conda|call|env|command|&|\.)(?:\.exe)?\b|(?:\./|\.\\|[A-Za-z]:[/\\]))",
    re.I,
)
HTTP_MUTATE_RE = re.compile(
    r"(?:\bcurl\b[^\n;|&]*(?:\s(?:-X|--request)\s+(?:POST|PUT|PATCH|DELETE)\b|\s(?:-d|--data|--data-raw|--data-binary|--data-urlencode|--json|-F|--form|-T|--upload-file)\b)|"
    r"Invoke-(?:RestMethod|WebRequest)\b[^\n;|&]*(?:-Method\s+(?:Post|Put|Patch|Delete)\b|-Body\b|-InFile\b)|"
    r"requests\.(?:post|put|patch|delete)\b|urllib\.request\.Request\([^)]*data=|urlopen\([^)]*data=|"
    r"http\.client[^\n]*request\s*\(\s*['\"](?:POST|PUT))",
    re.I,
)
CHAIN_RE = re.compile(r"(?:&&|\|\||[;|\r\n]|\$\(|@\(|`)")
SAFE_CACHE_NAMES = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
LEASE_CLI_MUTATE_RE = re.compile(
    r"(?:guardrails-lease(?:\.cmd)?|lease_cli\.py)\b[^\n;|&]*\b(?:grant|revoke|reset-trip)\b",
    re.I,
)
BACKGROUND_OR_PERSISTENT_RE = re.compile(
    r"(?:\b(?:Start-Process|nohup|screen|tmux)\b|(?<!&)&\s*$)",
    re.I,
)
WRAPPER_SCRIPT_EXTS = {".py", ".ps1", ".sh", ".js", ".mjs", ".cjs", ".cmd", ".bat"}
MAX_WRAPPER_INSPECT_BYTES = 256 * 1024
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def _clean_token(tok: str) -> str:
    """Strip outer matching quotes, intra-word quote splits, and PowerShell backtick escapes."""
    s = tok.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        s = s[1:-1]
    for _ in range(2):
        s = re.sub(r"""(?<=[A-Za-z0-9_./\\:-])['"]([A-Za-z0-9_./\\:-]*)['"]""", r"\1", s)
        s = re.sub(r"""['"]([A-Za-z0-9_./\\:-]*)['"](?=[A-Za-z0-9_./\\:-])""", r"\1", s)
        s = re.sub(r"([A-Za-z0-9_-])`([A-Za-z0-9_-])", r"\1\2", s)
        s = re.sub(r"^`([A-Za-z0-9_-])", r"\1", s)
    if s.startswith("\\") and len(s) >= 2 and s[1].isalpha():
        s = s[1:]
    return s


def _head_basename(tok: str) -> str:
    cleaned = _clean_token(tok)
    if not cleaned:
        return ""
    name = Path(cleaned).name.lower()
    if name.endswith(".exe"):
        name = name[:-4]
    return name


def _unwrap_head(toks: list[str]) -> list[str]:
    """Penetrate head wrappers (`&`, `.`, `call`, `env [K=V...]`, `command`, inline `K=V`)."""
    cur = [_clean_token(t) for t in toks if t and t.strip()]
    for _ in range(12):
        if not cur:
            break
        first = cur[0]
        fl = _head_basename(first)
        if first in ("&", ".") or fl == "call":
            cur = cur[1:]
            continue
        if _ENV_ASSIGN_RE.match(first):
            cur = cur[1:]
            continue
        if fl == "command":
            idx = 1
            while idx < len(cur):
                a = cur[idx]
                if a in ("-v", "-V"):
                    return cur  # `command -v` is lookup, not execution
                if a == "--":
                    idx += 1
                    break
                if a == "-p":
                    idx += 1
                    continue
                break
            cur = cur[idx:]
            continue
        if fl == "env":
            idx = 1
            while idx < len(cur):
                a = cur[idx]
                if a == "--":
                    idx += 1
                    break
                if a in ("-u", "-C", "--unset", "--chdir") and idx + 1 < len(cur):
                    idx += 2
                    continue
                if a.startswith(("-i", "-0", "--ignore-environment", "--unset=", "--chdir=")):
                    idx += 1
                    continue
                if _ENV_ASSIGN_RE.match(a):
                    idx += 1
                    continue
                break
            cur = cur[idx:]
            continue
        break
    return cur


def _extract_py_executable_surface(content: str) -> str:
    """Extract executable Python source surface with comments & docstrings stripped via AST+tokenize."""
    docstring_starts: set[tuple[int, int]] = set()
    ast_literals: list[str] = []

    try:
        tree = ast.parse(content)
        doc_nodes: set[int] = set()
        for node in ast.walk(tree):
            body = getattr(node, "body", None)
            if isinstance(body, list) and body:
                first = body[0]
                if (
                    isinstance(first, ast.Expr)
                    and isinstance(first.value, ast.Constant)
                    and isinstance(first.value.value, str)
                ):
                    doc_nodes.add(id(first.value))
                    docstring_starts.add((first.value.lineno, first.value.col_offset))

        def _eval_str_expr(expr: ast.AST) -> str | None:
            if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
                if id(expr) in doc_nodes:
                    return None
                return expr.value
            if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
                left = _eval_str_expr(expr.left)
                right = _eval_str_expr(expr.right)
                if left is not None and right is not None:
                    return left + right
            return None

        for node in ast.walk(tree):
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                folded = _eval_str_expr(node)
                if folded:
                    ast_literals.append(folded)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in doc_nodes:
                ast_literals.append(node.value)
    except SyntaxError:
        pass

    code_tokens: list[str] = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(content).readline):
            if tok.type == tokenize.COMMENT:
                continue
            if tok.type == tokenize.STRING and tok.start in docstring_starts:
                continue
            if tok.string:
                code_tokens.append(tok.string)
    except (tokenize.TokenError, IndentationError):
        return content

    return " ".join(code_tokens) + ("\n" + "\n".join(ast_literals) if ast_literals else "")


def inspect_executed_script_for_high_cost(
    seg: str,
    effective_cwd: str,
    cfg: GuardPolicyConfig,
) -> tuple[str, str]:
    """1-layer off-lock (<2ms) static source inspection of local scripts executed via
    an interpreter. Uses AST+tokenize comment/docstring stripping for `.py` files and
    NEVER exempts `tests/` by filename."""
    if not cfg.high_cost_patterns and not cfg.high_cost_endpoints:
        return "", ""
    toks = _unwrap_head(_safe_tokens(seg))
    if not toks:
        return "", ""
    head = _head_basename(toks[0])
    interpreters = {"python", "python3", "py", "powershell", "pwsh", "bash", "sh", "node", "cmd"}
    if head not in interpreters:
        return "", ""
    script_tok = ""
    i = 1
    while i < len(toks):
        t = _clean_token(toks[i])
        tl = t.lower()
        if tl in ("-i", "-u", "-b", "-e", "-s", "-noprofile", "-file"):
            i += 1
            continue
        if tl in ("-x", "-executionpolicy") and i + 1 < len(toks):
            i += 2
            continue
        if tl in ("-c", "-m", "-command", "-encodedcommand") or _PS_ENC_FLAG_RE.fullmatch(t):
            return "", ""
        if t.startswith("-"):
            i += 1
            continue
        script_tok = t
        break
    if not script_tok:
        return "", ""
    cp = canonical_path(script_tok, effective_cwd)
    if cp is None or not cp.is_file() or cp.suffix.lower() not in WRAPPER_SCRIPT_EXTS:
        return "", ""
    try:
        with cp.open("rb") as f:
            raw = f.read(MAX_WRAPPER_INSPECT_BYTES + 1)
    except OSError:
        return "ask", f"[高成本套壳脚本透视确认] 无法读取待执行脚本 {cp.name} 进行静态检查，请人工确认后再开跑。"
    if len(raw) > MAX_WRAPPER_INSPECT_BYTES:
        return "ask", f"[高成本套壳脚本透视确认] 待执行脚本 {cp.name} 体积超过静态检查上限（{MAX_WRAPPER_INSPECT_BYTES // 1024}KB），请人工确认后再开跑。"
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        content = raw.decode("utf-16", errors="replace")
    else:
        content = raw.decode("utf-8-sig", errors="replace")

    scan_surface = _extract_py_executable_surface(content) if cp.suffix.lower() == ".py" else content

    for pat in cfg.high_cost_patterns:
        m = pat.search(scan_surface)
        if m:
            return "ask", f"[高成本套壳脚本透视确认] 执行脚本 {cp.name} 内部调用了受控高成本目标（{m.group(0)}），请人工确认后再开跑。"
    for ep_pat in cfg.high_cost_endpoints:
        m_ep = ep_pat.search(scan_surface)
        if m_ep:
            return "ask", f"[高成本套壳脚本透视确认] 执行脚本 {cp.name} 内部包含高成本接口目标（{m_ep.group(0)}），请人工确认后再开跑。"
    return "", ""


def deobfuscate(cmd: str) -> str:
    out = cmd
    for _ in range(2):
        out = re.sub(r"""(?<=[A-Za-z0-9_-])['"]([A-Za-z0-9_-]+)['"]""", r"\1", out)
        out = re.sub(r"""['"]([A-Za-z0-9_-]+)['"](?=[A-Za-z0-9_-])""", r"\1", out)
        out = re.sub(r"""(?<=[A-Za-z0-9_-])(?:''|"")(?=[A-Za-z0-9_-])""", "", out)
        out = QUOTE_OBFUSCATION_RE.sub(r"\1\2", out)
        out = re.sub(r"([A-Za-z0-9_-])`(-)", r"\1\2", out)
        out = re.sub(r"(-)`([A-Za-z0-9_-])", r"\1\2", out)
        out = re.sub(r"(?:^|(?<=[\s;|&(]))`([A-Za-z-])", r"\1", out)
    out = re.sub(r"(?:^|(?<=[\s;|&(]))\\([A-Za-z])", r"\1", out)
    return out


def strip_quoted_literals(cmd: str) -> tuple[str, bool]:
    out: list[str] = []
    quote: str | None = None
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if quote is None:
            if ch in ("'", '"'):
                quote = ch
                out.append(" ")
            else:
                out.append(ch)
        else:
            if ch == "\\" and quote == '"' and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
        i += 1
    return "".join(out), (quote is None)


def has_write_redirection(cmd: str) -> bool:
    stripped, balanced = strip_quoted_literals(cmd)
    target = stripped if balanced else cmd
    cleaned = HARMLESS_REDIRECT_RE.sub(" ", target)
    return bool(WRITE_REDIRECT_RE.search(cleaned))


def _extract_redirect_targets(seg: str) -> list[str]:
    """Extract target file paths of shell write redirections (excluding /dev/null, $null, NUL)."""
    cleaned = HARMLESS_REDIRECT_RE.sub(" ", seg)
    targets: list[str] = []
    # Strip single/double quoted non-target substrings carefully by scanning outside quotes
    quote: str | None = None
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if quote is not None:
            if ch == "\\" and quote == '"' and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch == ">" or (ch == "&" and i + 1 < n and cleaned[i + 1] == ">"):
            # Advance past redirect operator (>, >>, >|, &>, >&)
            j = i + 1
            if ch == "&":
                j += 1
            elif j < n and cleaned[j] in (">", "|"):
                j += 1
            elif j < n and cleaned[j] == "&":
                # fd duplication like 2>&1
                i = j + 1
                continue
            while j < n and cleaned[j] in (" ", "\t"):
                j += 1
            if j < n:
                if cleaned[j] in ("'", '"'):
                    q = cleaned[j]
                    k = j + 1
                    while k < n and cleaned[k] != q:
                        if cleaned[k] == "\\" and q == '"' and k + 1 < n:
                            k += 2
                            continue
                        k += 1
                    tok = cleaned[j + 1 : k]
                    i = k + 1
                else:
                    k = j
                    while k < n and cleaned[k] not in (" ", "\t", ";", "|", "&", ")", "\r", "\n"):
                        k += 1
                    tok = cleaned[j:k]
                    i = k
                t_clean = tok.strip().strip("\"'")
                if t_clean and t_clean.lower() not in ("/dev/null", "$null", "nul"):
                    targets.append(t_clean)
                continue
        i += 1
    return targets


def _scan_surface(cmd: str) -> tuple[str, str]:
    deob = deobfuscate(cmd)
    if SHELL_DYNAMIC_EXEC_RE.search(cmd) or SHELL_DYNAMIC_EXEC_RE.search(deob):
        return cmd, deob
    stripped, balanced = strip_quoted_literals(deob)
    if not balanced:
        return cmd, deob
    return stripped, deobfuscate(stripped)


def _split_segments(cmd: str) -> list[str]:
    segs: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if quote is None:
            if ch in ("'", '"'):
                quote = ch
                buf.append(ch)
            elif ch in (";", "\n", "\r"):
                seg = "".join(buf).strip()
                if seg:
                    segs.append(seg)
                buf = []
            elif ch in ("&", "|") and i + 1 < n and cmd[i + 1] == ch:
                seg = "".join(buf).strip()
                if seg:
                    segs.append(seg)
                buf = []
                i += 2
                continue
            elif ch == "&":
                prev_ch = cmd[i - 1] if i > 0 else ""
                next_ch = cmd[i + 1] if i + 1 < n else ""
                is_redir = (
                    prev_ch == ">"
                    or next_ch == ">"
                    or (prev_ch == "<" and (next_ch.isdigit() or next_ch == "-"))
                )
                if not is_redir and "".join(buf).strip():
                    segs.append("".join(buf).strip())
                    buf = []
                else:
                    buf.append(ch)
            elif ch == "|":
                seg = "".join(buf).strip()
                if seg:
                    segs.append(seg)
                buf = []
            else:
                buf.append(ch)
        else:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(cmd[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segs.append(tail)
    return segs


def _extract_subexpr_segments(cmd: str) -> list[str]:
    """Extract inner command strings inside `$(...)` and `@(...)` for recursive inspection."""
    found: list[str] = []
    i = 0
    n = len(cmd)
    while i < n - 1:
        if cmd[i] in ("$", "@") and cmd[i + 1] == "(":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if cmd[j] == "(":
                    depth += 1
                elif cmd[j] == ")":
                    depth -= 1
                j += 1
            inner = cmd[i + 2 : j - 1].strip() if depth == 0 else cmd[i + 2 :].strip()
            if inner:
                found.extend(_split_segments(inner))
            i = j
            continue
        i += 1
    return found


def _tokenize_for_unwrap(seg: str) -> list[str]:
    """Quote- and brace-aware tokenizer preserving outer quotes/braces and `\\"` / `` `" `` escapes."""
    toks: list[str] = []
    i = 0
    n = len(seg)
    while i < n:
        while i < n and seg[i].isspace():
            i += 1
        if i >= n:
            break
        start = i
        if seg[i] == "{":
            depth = 1
            quote: str | None = None
            i += 1
            while i < n and depth > 0:
                ch = seg[i]
                if quote is not None:
                    if quote == '"' and ch in ("\\", "`") and i + 1 < n:
                        i += 2
                        continue
                    if ch == quote:
                        if quote == "'" and i + 1 < n and seg[i + 1] == "'":
                            i += 2
                            continue
                        quote = None
                else:
                    if ch in ("'", '"'):
                        quote = ch
                    elif ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                i += 1
            toks.append(seg[start:i])
            continue
        quote = None
        while i < n:
            ch = seg[i]
            if quote is not None:
                if quote == '"' and ch in ("\\", "`") and i + 1 < n:
                    i += 2
                    continue
                if ch == quote:
                    if quote == "'" and i + 1 < n and seg[i + 1] == "'":
                        i += 2
                        continue
                    quote = None
                i += 1
            else:
                if ch.isspace():
                    break
                if ch in ("'", '"'):
                    quote = ch
                i += 1
        toks.append(seg[start:i])
    return toks


def _unwrap_single_shell_string(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        q = s[0]
        inner = s[1:-1]
        if q == '"':
            inner = inner.replace('\\"', '"').replace('`"', '"')
        else:
            inner = inner.replace("''", "'")
        return inner.strip()
    if len(s) >= 2 and s[0] == "{" and s[-1] == "}":
        return s[1:-1].strip()
    return s


def _split_cmd_ampersand_segments(inner: str) -> list[str]:
    """Split `cmd /c` single-`&` chained commands outside quotes while preserving `&&`."""
    segs: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if quote is not None:
            buf.append(ch)
            if quote == '"' and ch == "\\" and i + 1 < n:
                buf.append(inner[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "&":
            # Skip redirection like `2>&1`
            if i > 0 and inner[i - 1] == ">":
                buf.append(ch)
                i += 1
                continue
            seg = "".join(buf).strip()
            if seg:
                segs.append(seg)
            buf = []
            if i + 1 < n and inner[i + 1] == "&":
                i += 2
            else:
                i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segs.append(tail)
    return segs


_PS_CMD_FLAG_RE = re.compile(r"^-(?:c|cmd|co|com|comm|comma|comman|command)$", re.I)
_PS_VALUE_FLAGS = frozenset({
    "-executionpolicy", "-ep", "-windowstyle", "-w", "-inputformat", "-if",
    "-outputformat", "-of", "-workingdirectory", "-wd", "-configurationname",
    "-settingsfile", "-version",
})
_SHELL_WRAPPER_HEADS = frozenset({"powershell", "pwsh", "cmd", "bash", "sh", "zsh", "dash", "ash"})


def _extract_wrapped_interpreter_commands(seg: str) -> list[str]:
    """Extract inner commands carried by `pwsh`/`powershell -Command`, `cmd /c`, or `bash`/`sh -c`."""
    raw_toks = _tokenize_for_unwrap(seg)
    if not raw_toks:
        return []
    # Peel leading head wrappers (`&`, `.`, `call`, `env`, `command`, `K=V`) while preserving raw payload tokens
    idx_start = 0
    for _ in range(12):
        if idx_start >= len(raw_toks):
            return []
        t0 = _clean_token(raw_toks[idx_start])
        h0 = _head_basename(t0)
        if t0 in ("&", ".") or h0 == "call" or _ENV_ASSIGN_RE.match(t0):
            idx_start += 1
            continue
        if h0 == "command":
            idx_start += 1
            while idx_start < len(raw_toks):
                a = _clean_token(raw_toks[idx_start])
                if a in ("-v", "-V"):
                    return []
                if a == "--":
                    idx_start += 1
                    break
                if a == "-p":
                    idx_start += 1
                    continue
                break
            continue
        if h0 == "env":
            idx_start += 1
            while idx_start < len(raw_toks):
                a = _clean_token(raw_toks[idx_start])
                if a == "--":
                    idx_start += 1
                    break
                if a in ("-u", "-C", "--unset", "--chdir") and idx_start + 1 < len(raw_toks):
                    idx_start += 2
                    continue
                if a.startswith(("-i", "-0", "--ignore-environment", "--unset=", "--chdir=")) or _ENV_ASSIGN_RE.match(a):
                    idx_start += 1
                    continue
                break
            continue
        break

    if idx_start >= len(raw_toks):
        return []
    head = _head_basename(raw_toks[idx_start])
    if head not in _SHELL_WRAPPER_HEADS:
        return []

    rest = raw_toks[idx_start + 1 :]
    payloads: list[str] = []

    if head in ("powershell", "pwsh"):
        i = 0
        while i < len(rest):
            raw_a = rest[i]
            a = _clean_token(raw_a)
            al = a.lower()
            if al in _PS_VALUE_FLAGS and i + 1 < len(rest):
                i += 2
                continue
            if ":" in a or "=" in a:
                flag_part, val_part = re.split(r"[:=]", raw_a, maxsplit=1)
                if _PS_CMD_FLAG_RE.fullmatch(_clean_token(flag_part)):
                    tail = [val_part] + rest[i + 1 :]
                    joined = _unwrap_single_shell_string(tail[0]) if len(tail) == 1 else " ".join(
                        _unwrap_single_shell_string(x) for x in tail
                    )
                    if joined:
                        payloads.append(joined)
                    break
            if _PS_CMD_FLAG_RE.fullmatch(a):
                tail = rest[i + 1 :]
                if tail:
                    if len(tail) == 1:
                        inner = _unwrap_single_shell_string(tail[0])
                    else:
                        inner = " ".join(tail)
                    if inner:
                        payloads.append(inner)
                break
            if al in ("-file", "-f") or _PS_ENC_FLAG_RE.fullmatch(a):
                break
            if a.startswith("-"):
                i += 1
                continue
            break
    elif head == "cmd":
        i = 0
        while i < len(rest):
            raw_a = rest[i]
            a = _clean_token(raw_a)
            al = a.lower()
            if al in ("/c", "/k"):
                tail = rest[i + 1 :]
                if tail:
                    inner = _unwrap_single_shell_string(tail[0]) if len(tail) == 1 else " ".join(tail)
                    if inner:
                        payloads.append(inner)
                        payloads.extend(_split_cmd_ampersand_segments(inner))
                break
            if al.startswith(("/c", "/k")) and len(raw_a) > 2:
                attached = raw_a[2:]
                tail = [attached] + rest[i + 1 :]
                inner = _unwrap_single_shell_string(tail[0]) if len(tail) == 1 else " ".join(tail)
                if inner:
                    payloads.append(inner)
                    payloads.extend(_split_cmd_ampersand_segments(inner))
                break
            if al.startswith("/"):
                i += 1
                continue
            break
    elif head in ("bash", "sh", "zsh", "dash", "ash"):
        i = 0
        while i < len(rest):
            a = _clean_token(rest[i])
            al = a.lower()
            if al == "--":
                break
            if al == "-o" and i + 1 < len(rest):
                i += 2
                continue
            if al == "-c" or (al.startswith("-") and not al.startswith("--") and "c" in al[1:]):
                if i + 1 < len(rest):
                    inner = _unwrap_single_shell_string(rest[i + 1])
                    if inner:
                        payloads.append(inner)
                break
            if al.startswith("-"):
                i += 1
                continue
            break

    out: list[str] = []
    seen: set[str] = set()
    for p in payloads:
        for sub in [p] + _split_segments(p) + _extract_subexpr_segments(p):
            s = sub.strip()
            if s and s not in seen:
                seen.add(s)
                out.append(s)
    return out


def _safe_tokens(seg: str) -> list[str]:
    return _tokenize_for_unwrap(seg)


def _has_dynamic_or_subexpr(seg: str) -> bool:
    if SUBEXPR_OR_DAG_RE.search(seg):
        return True
    if SHELL_DYNAMIC_EXEC_RE.search(seg):
        return True
    return False


def is_strict_pause_readonly(cmd: str, engine: str = "") -> bool:
    """Pause-mode ultra-narrow builtin viewer whitelist.

    Allows ONLY `cat`, `head`, `tail`, `wc`, `ls`, `dir`, `pwd`, `Get-Content`,
    `Get-ChildItem`, `Select-String` with NO write redirects, NO chaining, NO subexpressions,
    NO scriptblocks, NO wrapper heads, and NO path-qualified/external `.exe` override.
    Explicitly excludes `rg`, `git`, `python`, `mypy`, `pytest`, `ruff`, `node`, `sed`, `awk`, `find`.
    """
    s = (cmd or "").strip()
    if not s:
        return True
    if has_write_redirection(s) or _has_dynamic_or_subexpr(s):
        return False
    # Forbid chaining (`;`, `&&`, `||`, newlines), backticks, scriptblocks `{}`
    stripped, balanced = strip_quoted_literals(s)
    if not balanced:
        return False
    if re.search(r"(?:&&|\|\||[;\r\n`{}]|\$\(|@\()", stripped):
        return False
    # Split strictly on single pipe `|`; every stage must be in STRICT_PAUSE_READONLY_HEADS
    stages = _split_segments(s)
    if not stages:
        return False
    for stg in stages:
        raw_toks = _safe_tokens(stg)
        if not raw_toks:
            return False
        raw_head = raw_toks[0].strip()
        # Reject quoted/obfuscated heads, path-qualified binaries, .exe/.cmd/.bat/.ps1 overrides, wrappers
        if any(c in raw_head for c in ("/", "\\", "`", "'", '"', "$", "=")):
            return False
        low_head = raw_head.lower()
        if low_head.endswith((".exe", ".bat", ".cmd", ".ps1", ".com")):
            return False
        if low_head not in STRICT_PAUSE_READONLY_HEADS:
            return False
        # Reject mutating flags on any stage
        for a in raw_toks[1:]:
            al = _clean_token(a).lower()
            if al in ("-outfile", "-o", "--output", "-i", "--in-place"):
                return False
    return True


def _static_git_query(args: list[str]) -> bool:
    if len(args) < 3:
        return False
    path = args[1]
    if len(path) > 1 and path[0] == path[-1] and path[0] in "\"'":
        path = path[1:-1]
    if not re.fullmatch(r"[A-Za-z]:[\\/][\w .()\\/-]*", path):
        return False
    if any(part in (".", "..") or part.endswith((" ", ".")) for part in re.split(r"[\\/]", path[3:])):
        return False
    tail = args[2:]
    while tail and tail[0] in ("--no-optional-locks", "--no-pager"):
        tail = tail[1:]
    if not tail:
        return False
    sub = tail[0]
    if sub == "log" and ("-1" not in tail or "--no-pager" not in args[2:]):
        return False
    if sub == "diff" and ("--no-pager" not in args[2:]
                          or not {"--no-ext-diff", "--no-textconv"}.issubset(tail)
                          or not {"--stat", "--name-only"}.intersection(tail)):
        return False
    allowed = {
        "status": ("-s", "--short", "--branch", "--porcelain", "--porcelain=v1", "--porcelain=v2"),
        "rev-parse": ("HEAD", "--short", "--show-toplevel", "--is-inside-work-tree"),
        "ls-files": ("--cached", "--modified", "--others", "--exclude-standard"),
        "log": ("-1", "--oneline", "--no-decorate", "--no-color"),
        "diff": ("--stat", "--name-only", "--cached", "--no-ext-diff", "--no-textconv"),
    }
    return sub in allowed and all(arg in allowed[sub] for arg in tail[1:])


def _check_per_cli_injection(raw_seg: str, norm_toks: list[str]) -> tuple[str, str, str]:
    """Silent hard-deny for Per-CLI argument injection & obfuscated PowerShell flags.

    Returns (level, rule_id, reason).
    """
    if not norm_toks:
        return "", "", ""
    head = _head_basename(norm_toks[0])
    rest = norm_toks[1:]

    # 1. PowerShell encoded command / stop-parsing `--%`
    if head in ("powershell", "pwsh"):
        for a in rest:
            if a == "--%":
                return "deny", "PER_CLI_INJECT", "[护栏参数注入拦截] 禁止使用 PowerShell `--%` 停止解析绕过静态检查。"
            if _PS_ENC_FLAG_RE.fullmatch(a):
                return "deny", "PER_CLI_INJECT", f"[护栏参数注入拦截] 禁止使用 PowerShell 编码命令参数 `{a}` 绕过静态检查。"

    # 2. git `-c` / `--config-env` / `--upload-pack*` / `--output`
    if head == "git":
        before_dd = True
        sub_seen = False
        i = 0
        while i < len(rest):
            a = rest[i]
            al = a.lower()
            if a == "--":
                before_dd = False
                break
            if not sub_seen:
                # Git short options are case sensitive. Limit the change to static
                # directory selection and a read-only query; keep all later guards.
                if a == "-C":
                    if i != 0 or not _static_git_query(rest):
                        return "deny", "PER_CLI_INJECT", "Git 工作目录或查询参数无法确认为静态只读。"
                    i += 2
                    continue
                if al.startswith("-c"):
                    return "deny", "PER_CLI_INJECT", f"[护栏参数注入拦截] 禁止使用 `git {a}` 临时注入配置。"
                if al == "--config-env" or al.startswith("--config-env="):
                    return "deny", "PER_CLI_INJECT", f"[护栏参数注入拦截] 禁止使用 `git {a}` 通过环境变量注入配置。"
                if al in ("--git-dir", "--work-tree"):
                    i += 2
                    continue
                if a.startswith("-"):
                    i += 1
                    continue
                sub_seen = True
                i += 1
                continue
            if before_dd:
                if al == "--upload-pack" or al.startswith("--upload-pack=") or al == "--receive-pack" or al.startswith("--receive-pack=") or al.startswith("--exec="):
                    return "deny", "PER_CLI_INJECT", f"[护栏参数注入拦截] 禁止使用 `git {a}` 指定外部执行程序。"
                if al == "--output" or al.startswith("--output="):
                    return "deny", "PER_CLI_INJECT", f"[护栏参数注入拦截] 禁止使用 `git {a}` 直接写盘绕过路径护栏。"
            i += 1

    # 3. rg `--pre` / `-z` / `--search-zip`
    if head == "rg":
        for a in rest:
            if a == "--":
                break
            al = a.lower()
            if al == "--pre" or al.startswith("--pre="):
                return "deny", "PER_CLI_INJECT", f"[护栏参数注入拦截] 禁止使用 `rg {a}` 调用外部预处理器命令。"
            if al in ("-z", "--search-zip") or (a.startswith("-") and not a.startswith("--") and "z" in a[1:]):
                return "deny", "PER_CLI_INJECT", f"[护栏参数注入拦截] 禁止使用 `rg {a}` 调用外部解压程序。"

    # 4. sort `--compress-program`
    if head == "sort":
        for a in rest:
            if a == "--":
                break
            al = a.lower()
            if al == "--compress-program" or al.startswith("--compress-program="):
                return "deny", "PER_CLI_INJECT", f"[护栏参数注入拦截] 禁止使用 `sort {a}` 执行外部压缩命令。"

    # 5. sed `e` / `w` / `-i` / `-f`
    if head == "sed":
        scripts: list[str] = []
        i = 0
        pos_seen = False
        while i < len(rest):
            a = rest[i]
            if a == "--":
                break
            al = a.lower()
            if al == "--in-place" or al.startswith("--in-place=") or al == "-i" or (a.startswith("-i") and len(a) > 2) or (a.startswith("-") and not a.startswith("--") and "i" in a[1:]):
                return "deny", "PER_CLI_INJECT", f"[护栏参数注入拦截] 禁止使用 `sed {a}` 原地写盘，请改用标准编辑工具。"
            if al in ("-f", "--file") or al.startswith("--file="):
                return "deny", "PER_CLI_INJECT", f"[护栏参数注入拦截] 禁止使用 `sed {a}` 加载外部脚本。"
            if al in ("-e", "--expression") and i + 1 < len(rest):
                scripts.append(rest[i + 1])
                i += 2
                continue
            if al.startswith("--expression="):
                scripts.append(a.split("=", 1)[1])
                i += 1
                continue
            if not a.startswith("-") and not pos_seen and not scripts:
                scripts.append(a)
                pos_seen = True
            i += 1
        for sc in scripts:
            # Match `s/.../.../e`, `s/.../.../w file`, standalone `e`, or `w/W <file>` command
            if re.search(r"(?:^|[;\n]|/[^/]*/|\d|\$)\s*(?:e(?:\s|$|[;\n])|[wW]\s+\S)", sc):
                return "deny", "PER_CLI_INJECT", "[护栏参数注入拦截] 禁止使用 `sed` 的 `e`/`w` 执行或写文件指令。"
            if re.search(r"s([/|#@]).*?\1.*?\1[a-zA-Z0-9]*[ewW]", sc):
                return "deny", "PER_CLI_INJECT", "[护栏参数注入拦截] 禁止使用 `sed` 替换标志 `e`/`w` 执行命令或写盘。"

    # 6. find `-exec` / `-execdir` / `-ok` / `-okdir` / `-delete` / `-fprint*`
    if head == "find":
        for a in rest:
            al = a.lower()
            if al in ("-exec", "-execdir", "-ok", "-okdir", "-delete", "-fls", "-fprint", "-fprint0", "-fprintf"):
                return "deny", "PER_CLI_INJECT", f"[护栏参数注入拦截] 禁止使用 `find {a}` 执行命令、删文件或写盘。"

    # 7. awk `system()` / pipe / file redirection
    if head in ("awk", "gawk", "mawk", "nawk"):
        awk_scripts: list[str] = []
        i = 0
        while i < len(rest):
            a = rest[i]
            if a == "--":
                if i + 1 < len(rest):
                    awk_scripts.append(rest[i + 1])
                break
            al = a.lower()
            if al in ("-f", "--file") or al.startswith("--file="):
                return "deny", "PER_CLI_INJECT", f"[护栏参数注入拦截] 禁止使用 `awk {a}` 加载外部脚本。"
            if al in ("-e", "--source") and i + 1 < len(rest):
                awk_scripts.append(rest[i + 1])
                i += 2
                continue
            if al in ("-F", "-v", "--assign", "--field-separator") and i + 1 < len(rest):
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            awk_scripts.append(a)
            break
        for sc in awk_scripts:
            if re.search(r"\bsystem\s*\(", sc, re.I):
                return "deny", "PER_CLI_INJECT", "[护栏参数注入拦截] 禁止在 `awk` 中调用 `system()` 执行外部命令。"
            # Check pipe (`|` outside `||`) or output redirect (`>` / `>>`) inside awk program
            sc_no_str = re.sub(r'"(?:\\.|[^"\\])*"', '""', sc)
            if re.search(r"(?<!\|)\|(?!\|)", sc_no_str) or re.search(r"(?:>>|(?<![<>!=])>(?!=))", sc_no_str):
                return "deny", "PER_CLI_INJECT", "[护栏参数注入拦截] 禁止在 `awk` 中使用管道执行或文件重定向写盘。"

    # 8. uniq 2nd positional output file write
    if head == "uniq":
        pos: list[str] = []
        i = 0
        while i < len(rest):
            a = rest[i]
            if a == "--":
                pos.extend(rest[i + 1 :])
                break
            al = a.lower()
            if al in ("-f", "-s", "-w", "--skip-fields", "--skip-chars", "--check-chars") and i + 1 < len(rest):
                i += 2
                continue
            if a.startswith("-") and a != "-":
                i += 1
                continue
            pos.append(a)
            i += 1
        if len(pos) >= 2:
            return "deny", "PER_CLI_INJECT", f"[护栏参数注入拦截] 禁止使用 `uniq` 第二位置参数直接写盘（{pos[1]}）。"

    return "", "", ""


def _is_safe_python_json_tool(norm_toks: list[str]) -> bool:
    """Strictly allow ONLY `python -I -m json.tool [<=1 positional infile]`."""
    if not norm_toks:
        return False
    head = _head_basename(norm_toks[0])
    if head not in ("python", "python3", "py"):
        return False
    has_isolated = False
    m_idx = -1
    for i in range(1, len(norm_toks)):
        t = norm_toks[i]
        if t == "-I":
            has_isolated = True
        elif t == "-m":
            m_idx = i
            break
        elif t in ("-X",):
            continue
        elif t in ("-c",):
            return False
    if not has_isolated or m_idx < 0 or m_idx + 1 >= len(norm_toks):
        return False
    if norm_toks[m_idx + 1] != "json.tool":
        return False
    # Count positional args after `json.tool` (2nd positional arg writes an output file!)
    pos = 0
    i = m_idx + 2
    while i < len(norm_toks):
        a = norm_toks[i]
        if a == "--indent" and i + 1 < len(norm_toks):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        pos += 1
        i += 1
    return pos <= 1


_FILTER_LITERAL = r"'[A-Za-z0-9._ |+:-]{1,160}'"
_FILTER_LIST = rf"@\(\s*{_FILTER_LITERAL}(?:\s*,\s*{_FILTER_LITERAL}){{0,15}}\s*\)"
_FILTER_TEST = rf"\$_\.(?:Name|ProcessName|CommandLine|Path)\s+-(?:in\s+{_FILTER_LIST}|(?:eq|ne|match)\s+{_FILTER_LITERAL})"
_FILTER_ONLY = re.compile(rf"Where-Object\s+\{{\s*{_FILTER_TEST}(?:\s+-(?:and|or)\s+{_FILTER_TEST}){{0,5}}\s*\}}",re.I|re.ASCII)

def _static_property_filter(seg: str) -> bool:
    # A literal array in a property comparison is data, not a target path.
    # No variables beyond $_, invocations, switches, nested expressions or writes.
    return (len(seg)<=2048 and "\n" not in seg and "\r" not in seg
            and bool(_FILTER_ONLY.fullmatch(seg.strip(" \t"))))

def _is_pure_readonly_segment(seg: str) -> bool:
    if re.match(r"^\s*Where-Object\s+\{",seg,re.I|re.ASCII):
        return _static_property_filter(seg)
    if has_write_redirection(seg) or _has_dynamic_or_subexpr(seg) or SHELL_MUTATE_BODY_RE.search(seg):
        return False
    raw_toks = _safe_tokens(seg)
    if not raw_toks:
        return True
    toks = _unwrap_head(raw_toks)
    if not toks:
        return False
    inj_lvl, _, _ = _check_per_cli_injection(seg, toks)
    if inj_lvl:
        return False
    head = _head_basename(toks[0])
    if head in HEAD_MUTATE_CMDS:
        return False
    if head in READONLY_HEAD_CMDS:
        return True
    if head == "git":
        i = 1
        while i < len(toks):
            t = toks[i]
            if t in ("-C", "--git-dir", "--work-tree"):
                i += 2
                continue
            if t.startswith("-"):
                i += 1
                continue
            sub = t.lower()
            if sub in GIT_READONLY_SUBS:
                if sub == "branch" and any(x in ("-d", "-D", "--delete", "-m", "-M", "-c", "-C") for x in toks[i + 1 :]):
                    return False
                if sub == "tag" and any(x in ("-d", "--delete", "-a", "-s", "-f", "--force") for x in toks[i + 1 :]):
                    return False
                return True
            return False
    if _is_safe_python_json_tool(toks):
        return True
    return False


def _segment_mutates_implicit_cwd(norm_toks: list[str], raw_seg: str) -> bool:
    """Return True when a command mutates `effective_cwd` implicitly without explicit file target tokens."""
    if not norm_toks:
        return False
    head = _head_basename(norm_toks[0])
    if head == "git":
        for a in norm_toks[1:]:
            if a.startswith("-"):
                continue
            return a.lower() in ("checkout", "restore", "apply", "clean", "reset")
    return False


def _extract_copy_destinations(norm_toks: list[str]) -> list[str]:
    """Extract destination path(s) for `cp` / `copy` / `Copy-Item` / `cpi` (leaving source readonly)."""
    rest = norm_toks[1:]
    dests: list[str] = []
    pos: list[str] = []
    i = 0
    while i < len(rest):
        a = rest[i]
        al = a.lower()
        if al in ("-t", "--target-directory", "-destination") and i + 1 < len(rest):
            dests.append(rest[i + 1])
            i += 2
            continue
        if al.startswith("--target-directory="):
            dests.append(a.split("=", 1)[1])
            i += 1
            continue
        if a.startswith("-"):
            i += 1
            continue
        pos.append(a)
        i += 1
    if not dests and len(pos) >= 2:
        dests.append(pos[-1])
    return dests


_NON_PATH_URL_RE = re.compile(r"^(?:https?|ftps?|wss?|ssh|git|s3|gs|oci)://\S+$", re.I)
_NON_PATH_GIT_SCP_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:[^\s]+$")
_NON_PATH_PYTEST_NODE_RE = re.compile(r"^[^:*?\"<>|]+\.py(?:::[A-Za-z_][A-Za-z0-9_]*)+$")
_PYTEST_NODE_HEADS = frozenset({"pytest", "py.test", "python", "python3", "py", "uv", "poetry"})
_PLAIN_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_WIN_ABS_PATH_RE = re.compile(r"^[A-Za-z]:[/\\]")
_SHELL_REDIR_TOKEN_RE = re.compile(r"^(?:[0-9*]?>>?|&>>?|>\||<<-?|<<<|<|[0-9]+>&[0-9-]+)")


def _root_in_text_boundary(root_norm: str, text_norm: str) -> bool:
    """Match normalized root path on strict path-component boundaries (never sibling prefixes)."""
    if not root_norm or not text_norm:
        return False
    rn = root_norm.rstrip("/")
    if not rn:
        return False
    pat = rf"(?:^|[\s\"'`,;=:(]){re.escape(rn)}(?:$|[\s\"'`,;):/\\])"
    return bool(re.search(pat, text_norm))


def _is_non_path_colon_token(tok: str, *, head: str = "") -> bool:
    """Return True ONLY for context-verified non-filesystem colon tokens (never `file://` or ADS)."""
    if ":" not in tok:
        return False
    low = tok.lower()
    if low.startswith("file:") or ":$data" in low or "::$data" in low:
        return False
    if _NON_PATH_URL_RE.match(tok):
        return True
    if head == "git" and _NON_PATH_GIT_SCP_RE.match(tok):
        return True
    if head in _PYTEST_NODE_HEADS and _NON_PATH_PYTEST_NODE_RE.match(tok):
        return True
    return False


def _filter_non_code_arg_tokens(head: str, args: list[str]) -> list[str]:
    """Exclude ONLY inline-code payload tokens bound to interpreter eval flags.

    Preserves case sensitivity for POSIX shells, keeps all non-code options/filenames/argv
    arguments intact so file-path arguments (including ADS paths) are strictly checked.
    """
    if not args:
        return []
    out: list[str] = []
    i = 0
    n = len(args)

    if head in ("python", "python3", "py", "pypy", "pypy3"):
        seen_code_or_script = False
        while i < n:
            raw_t = args[i]
            t = _clean_token(raw_t)
            if not seen_code_or_script:
                if t in ("--", "-"):
                    seen_code_or_script = True
                    out.append(raw_t)
                    i += 1
                    continue
                if t in ("-X", "-W", "-Q", "--check-hash-based-pycs"):
                    out.append(raw_t)
                    if i + 1 < n:
                        out.append(args[i + 1])
                    i += 2
                    continue
                if t == "-m" or (
                    t.startswith("-") and not t.startswith("--") and len(t) >= 2 and t.endswith("m")
                    and all(ch in "BbEIOqSsUuVv" for ch in t[1:-1])
                ):
                    seen_code_or_script = True
                    out.append(raw_t)
                    if i + 1 < n:
                        out.append(args[i + 1])
                    i += 2
                    continue
                if t.startswith("-m") and len(t) > 2:
                    seen_code_or_script = True
                    out.append(raw_t)
                    i += 1
                    continue
                if t == "-c" or (
                    t.startswith("-") and not t.startswith("--") and len(t) >= 2 and t.endswith("c")
                    and all(ch in "BbEIOqSsUuVv" for ch in t[1:-1])
                ):
                    seen_code_or_script = True
                    i += 2  # skip `-c` and its inline code payload; keep subsequent sys.argv args!
                    continue
                if t.startswith("-c") and len(t) > 2:
                    seen_code_or_script = True
                    i += 1  # skip attached `-c<code>`; keep subsequent sys.argv args!
                    continue
                if t.startswith("-"):
                    out.append(raw_t)
                    i += 1
                    continue
                seen_code_or_script = True
            out.append(raw_t)
            i += 1
        return out

    if head in ("node", "nodejs", "deno", "bun"):
        seen_script = False
        while i < n:
            raw_t = args[i]
            t = _clean_token(raw_t)
            if not seen_script:
                if t in ("--", "-"):
                    seen_script = True
                    out.append(raw_t)
                    i += 1
                    continue
                if t in ("-e", "--eval", "-p", "--print"):
                    seen_script = True
                    i += 2
                    continue
                if t.startswith(("--eval=", "-e=", "--print=", "-p=")):
                    seen_script = True
                    i += 1
                    continue
                if t.startswith("-"):
                    out.append(raw_t)
                    i += 1
                    continue
                seen_script = True
            out.append(raw_t)
            i += 1
        return out

    if head in ("ruby", "perl"):
        valid_short = "aFlnpSsvwW0i" if head == "perl" else "adlnpSvw"
        eval_chars = ("e", "E") if head == "perl" else ("e",)
        seen_script = False
        while i < n:
            raw_t = args[i]
            t = _clean_token(raw_t)
            if not seen_script:
                if t in ("--", "-"):
                    seen_script = True
                    out.append(raw_t)
                    i += 1
                    continue
                if t in ("-e", "-E") and t[1] in eval_chars:
                    i += 2
                    continue
                if (
                    t.startswith("-")
                    and not t.startswith("--")
                    and len(t) >= 2
                    and t[-1] in eval_chars
                    and all(ch in valid_short for ch in t[1:-1])
                ):
                    i += 2
                    continue
                if t.startswith("-") and len(t) > 2 and t[1] in eval_chars:
                    i += 1
                    continue
                if t.startswith("-"):
                    out.append(raw_t)
                    i += 1
                    continue
                seen_script = True
            out.append(raw_t)
            i += 1
        return out

    if head in ("bash", "sh", "zsh", "dash", "ash"):
        posix_short = "abefhikmnuvxBCHPTls"
        while i < n:
            raw_t = args[i]
            t = _clean_token(raw_t)
            if t == "--":
                out.extend(args[i:])
                break
            if t == "-o" and i + 1 < n:
                out.extend(args[i : i + 2])
                i += 2
                continue
            # Strictly lowercase `-c` only (NEVER uppercase `-C` noclobber!)
            if t == "-c" or (
                t.startswith("-")
                and not t.startswith("--")
                and "c" in t[1:]
                and all(ch in (posix_short + "c") for ch in t[1:])
            ):
                # Inline shell command is already unwrapped & checked per-segment by `_extract_wrapped_interpreter_commands`
                out.extend(args[i + 2 :])
                break
            if t.startswith("-"):
                out.append(raw_t)
                i += 1
                continue
            out.extend(args[i:])
            break
        return out

    if head in ("powershell", "pwsh"):
        while i < n:
            raw_t = args[i]
            t = _clean_token(raw_t)
            tl = t.lower()
            if tl in _PS_VALUE_FLAGS and i + 1 < n:
                out.extend(args[i : i + 2])
                i += 2
                continue
            if ":" in t or "=" in t:
                flag_part, _ = re.split(r"[:=]", raw_t, maxsplit=1)
                if _PS_CMD_FLAG_RE.fullmatch(_clean_token(flag_part)) or _PS_ENC_FLAG_RE.fullmatch(_clean_token(flag_part)):
                    break
            if _PS_CMD_FLAG_RE.fullmatch(t) or _PS_ENC_FLAG_RE.fullmatch(t):
                # `-Command` payload is already unwrapped & inspected per-segment
                break
            if tl in ("-file", "-f"):
                out.extend(args[i:])
                break
            if t.startswith("-"):
                out.append(raw_t)
                i += 1
                continue
            out.extend(args[i:])
            break
        return out

    if head == "cmd":
        while i < n:
            raw_t = args[i]
            t = _clean_token(raw_t)
            tl = t.lower()
            if tl in ("/c", "/k") or (tl.startswith(("/c", "/k")) and len(raw_t) > 2):
                # `/c` payload is already unwrapped & inspected per-segment
                break
            if tl.startswith("/"):
                out.append(raw_t)
                i += 1
                continue
            out.extend(args[i:])
            break
        return out

    return list(args)


def _cmd_targets_protected(
    seg: str,
    effective_cwd: str,
    cfg: GuardPolicyConfig,
    *,
    include_ancestors: bool = False,
) -> tuple[str, str]:
    """Check if a mutating segment targets a protected path, decoupling read/write direction & `effective_cwd`.

    Returns (level, hit_label) where level in {'deny', 'ask', ''}.
    """
    raw_toks = _safe_tokens(seg)
    norm_toks = _unwrap_head(raw_toks)
    head = _head_basename(norm_toks[0]) if norm_toks else ""
    deob = deobfuscate(seg)

    # Case 1: Pure readonly head whose ONLY mutation is output redirection (`cat protected > ./tmp.txt`)
    # -> Inspect ONLY the redirection destination(s), NEVER the read-only input source or unrelated cwd!
    has_redir = has_write_redirection(seg)
    only_redir = (
        has_redir
        and head in READONLY_HEAD_CMDS
        and not SHELL_MUTATE_BODY_RE.search(seg)
        and not _has_dynamic_or_subexpr(seg)
        and not LINK_CREATE_RE.search(seg)
    )
    if only_redir:
        redir_targets = _extract_redirect_targets(deob)
        if not redir_targets:
            # Unparseable write redirect -> fail-closed against effective_cwd if protected
            if effective_cwd:
                lvl, hit = classify_path_operation(effective_cwd, "", cfg, check_ancestors=False)
                if lvl:
                    return lvl, f"redirect-cwd={effective_cwd} ({hit})"
            return "", ""
        worst_lvl = ""
        worst_hit = ""
        for rt in redir_targets:
            lvl, hit = classify_path_operation(rt, effective_cwd, cfg, check_ancestors=False)
            if lvl == "deny":
                return "deny", hit
            if lvl == "ask" and not worst_lvl:
                worst_lvl, worst_hit = lvl, hit
        return worst_lvl, worst_hit

    # Case 2: Copy commands (`cp` / `Copy-Item` / `cpi`): source is read-only, check destination(s) only!
    if head in HEAD_COPY_CMDS and not has_redir and not _has_dynamic_or_subexpr(seg):
        dests = _extract_copy_destinations(norm_toks)
        worst_lvl = ""
        worst_hit = ""
        for dst in dests:
            lvl, hit = classify_path_operation(dst, effective_cwd, cfg, check_ancestors=False)
            if lvl == "deny":
                return "deny", hit
            if lvl == "ask" and not worst_lvl:
                worst_lvl, worst_hit = lvl, hit
        return worst_lvl, worst_hit

    # Case 3: General mutating / dynamic / delete / move segment
    # Priority invariant: `deny` returns immediately; `ask` is recorded as candidate (`worst_lvl`)
    # and never short-circuits subsequent `deny` checks!
    worst_lvl = ""
    worst_hit = ""

    # 3a. Check string-concatenation & raw/deobfuscated surface against NEVER_UNLOCK / protected regexes & roots
    unconcat = re.sub(r"""['"]\s*\+\s*['"]""", "", deob)
    for variant in (seg, deob, unconcat):
        norm_v = expand_path_text(variant).replace("\\\\", "/").replace("\\", "/")
        norm_v_slash = norm_slash(norm_v)
        for pat in cfg.hard_deny_regexes:
            if pat.search(norm_v):
                return "deny", pat.pattern
        for root in cfg.hard_deny_roots:
            rn = norm_slash(root)
            if _root_in_text_boundary(rn, norm_v_slash):
                return "deny", str(root)
    for variant in (seg, deob, unconcat):
        norm_v = expand_path_text(variant).replace("\\\\", "/").replace("\\", "/")
        norm_v_slash = norm_slash(norm_v)
        for pat in cfg.protected_regexes:
            if pat.search(norm_v):
                if not worst_lvl:
                    worst_lvl, worst_hit = "ask", pat.pattern
        for root in cfg.protected_roots:
            rn = norm_slash(root)
            if _root_in_text_boundary(rn, norm_v_slash):
                if not worst_lvl:
                    worst_lvl, worst_hit = "ask", str(root)

    # 3b. Check explicit redirect targets unconditionally, then non-code argument tokens
    for rt in _extract_redirect_targets(deob):
        lvl, hit = classify_path_operation(rt, effective_cwd, cfg, check_ancestors=include_ancestors)
        if lvl == "deny":
            return "deny", hit
        if lvl == "ask" and not worst_lvl:
            worst_lvl, worst_hit = lvl, hit

    cand_tokens = _filter_non_code_arg_tokens(head, norm_toks[1:])
    for tok in cand_tokens:
        cleaned = tok.strip("\"'`,;")
        if not cleaned or _SHELL_REDIR_TOKEN_RE.match(cleaned):
            continue
        if cleaned.startswith("-"):
            low_c = cleaned.lower()
            if low_c.startswith(("-path:", "-literalpath:", "-lp:", "-pspath:", "-destination:", "-path=", "-literalpath=", "-lp=", "-destination=")):
                cleaned = re.split(r"[:=]", cleaned, maxsplit=1)[1].strip("\"'`,;")
                if not cleaned:
                    continue
            else:
                continue
        if _is_non_path_colon_token(cleaned, head=head):
            continue
        if "=" in cleaned:
            key_part, val = cleaned.split("=", 1)
            val_clean = val.strip("\"'`,;")
            if _PLAIN_KEY_RE.fullmatch(key_part) and val_clean:
                if _is_non_path_colon_token(val_clean, head=head):
                    continue
                if any(c in val_clean for c in ("/", "\\", "~", ":")):
                    lvl, hit = classify_path_operation(val_clean, effective_cwd, cfg, check_ancestors=include_ancestors)
                    if lvl == "deny":
                        return "deny", hit
                    if lvl == "ask" and not worst_lvl:
                        worst_lvl, worst_hit = lvl, hit
                    if _WIN_ABS_PATH_RE.match(val_clean):
                        continue
        if any(c in cleaned for c in ("/", "\\", ".", "~", ":")) or effective_cwd:
            lvl, hit = classify_path_operation(cleaned, effective_cwd, cfg, check_ancestors=include_ancestors)
            if lvl == "deny":
                return "deny", hit
            if lvl == "ask" and not worst_lvl:
                worst_lvl, worst_hit = lvl, hit
            if "*" in cleaned or "?" in cleaned:
                prefix = re.split(r"[*?]", cleaned, maxsplit=1)[0]
                if prefix:
                    parent = str(Path(prefix).parent) if not prefix.endswith(("/", "\\")) else prefix
                    cp_parent = canonical_path(parent, effective_cwd)
                    if cp_parent is not None:
                        for root in cfg.protected_roots:
                            if is_same_or_under(root, cp_parent) or is_same_or_under(cp_parent, root):
                                pn = norm_slash(cp_parent)
                                if any(k in pn for k in ("/.gemini", "/.codex", "/.claude", "/.cursor", "/.agents", "/.cache", "/agent-guardrails-kit", "/chezmoi")):
                                    return "deny", f"wildcard:{cleaned}"

    # 3c. Check `effective_cwd` ONLY when the command mutates CWD implicitly (e.g. `git clean`, `git reset`,
    #     or inline code mutation without explicit absolute target outside protected root) OR when CWD itself is NEVER_UNLOCK
    if effective_cwd:
        cwd_lvl, cwd_hit = classify_path_operation(effective_cwd, "", cfg, check_ancestors=False)
        if cwd_lvl == "deny":
            # CWD is inside NEVER_UNLOCK (e.g. ~/.gemini/config/hooks): block mutating/dynamic execution there
            if _segment_mutates_implicit_cwd(norm_toks, seg) or SHELL_MUTATE_BODY_RE.search(seg) or head in HEAD_MUTATE_CMDS or has_redir:
                return "deny", f"cwd={effective_cwd} ({cwd_hit})"
        elif cwd_lvl == "ask" and not worst_lvl:
            if _segment_mutates_implicit_cwd(norm_toks, seg):
                worst_lvl, worst_hit = "ask", f"cwd={effective_cwd} ({cwd_hit})"
            # Dynamic exec (e.g. `python -c "open('x.py','w')..."`) with explicit file-write API inside protected cwd
            elif _has_dynamic_or_subexpr(seg) and SHELL_MUTATE_BODY_RE.search(seg):
                worst_lvl, worst_hit = "ask", f"cwd={effective_cwd} ({cwd_hit})"

    return worst_lvl, worst_hit


# Windows Registry & Environment persistence protection (Option A)
_PS_REMOVE_ITEM_HEADS = frozenset({"remove-item", "rm", "ri", "del", "rd", "erase", "rmdir"})
_PS_REG_MUTATE_HEADS = frozenset({
    "set-itemproperty", "new-itemproperty", "remove-itemproperty", "clear-itemproperty",
    "new-item", "set-item", "clear-item", "rename-item", "move-item", "copy-item",
    "sp", "rp", "clp", "ni", "si", "cli", "rni", "mi", "cpi",
})
_REG_PROVIDER_RE = re.compile(
    r"(?:(?:Microsoft\.PowerShell\.Core\\)?Registry::|(?<![A-Za-z0-9_])(?:HKLM|HKCU|HKCR|HKU|HKCC):|"
    r"(?<![A-Za-z0-9_])(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG|HKLM|HKCU)(?:[/\\]|$))",
    re.I,
)
_PROTECTED_HKCU_SUBKEYS = (
    "environment",
    "software\\microsoft\\windows\\currentversion\\run",
    "software\\microsoft\\windows\\currentversion\\runonce",
    "software\\microsoft\\windows\\currentversion\\runservices",
    "software\\microsoft\\windows\\currentversion\\runservicesonce",
    "software\\microsoft\\command processor",
    "software\\microsoft\\windows\\currentversion\\policies",
    "software\\policies",
    "software\\microsoft\\windows nt\\currentversion\\winlogon",
    "software\\classes\\mscfile",
    "software\\classes\\ms-settings",
)
_PS_SINGLE_QUOTES = frozenset({"'", "\u2018", "\u2019", "\u201a", "\u201b"})
_PS_DOUBLE_QUOTES = frozenset({'"', "\u201c", "\u201d", "\u201e"})
_SET_ENV_VAR_CALL_RE = re.compile(
    r"(?:\[(?:System\.)?Environment\]::\s*['\"\u2018\u2019\u201a\u201b\u201c\u201d\u201e]?|\b)"
    r"SetEnvironmentVariable['\"\u2018\u2019\u201a\u201b\u201c\u201d\u201e]?\s*\(",
    re.I,
)
_SAFE_ENV_PROCESS_SCOPE_RE = re.compile(
    r"""^(?:['"]process['"]|\[(?:system\.)?environmentvariabletarget\]::process)$""",
    re.I,
)
_PS_PROFILE_VAR_RE = re.compile(r"(?<![A-Za-z0-9_])\$profile(?:\.[A-Za-z0-9_]+)?(?![A-Za-z0-9_])", re.I)

_PS_RECURSE_PREFIXES = frozenset({"-r", "-re", "-rec", "-recu", "-recur", "-recurs", "-recurse", "--recursive"})
_PS_FORCE_PREFIXES = frozenset({"-f", "-fo", "-for", "-forc", "-force", "--force"})
_PS_TARGET_PARAM_NAMES = frozenset({"-path", "-literalpath", "-lp", "-pspath"})
_PS_REG_EXTRA_TARGET_PARAMS = frozenset({"-destination", "-newname"})
_PS_SKIP_VALUE_PARAMS = frozenset({
    "-filter", "-include", "-exclude", "-stream",
    "-erroraction", "-ea", "-warningaction", "-wa", "-informationaction", "-ia",
    "-errorvariable", "-ev", "-outvariable", "-ov", "-warningvariable", "-wv",
    "-informationvariable", "-iv", "-outbuffer", "-ob", "-pipelinevariable", "-pv",
    "-credential",
})


def _parse_ps_bool_switch(val: str) -> bool | None:
    """Parse explicit PowerShell switch value (`$true`/`true`/`1` -> True, `$false`/`false`/`0` -> False, else None)."""
    v = _clean_token(val).strip().lower()
    if v in ("$true", "true", "1"):
        return True
    if v in ("$false", "false", "0"):
        return False
    return None


def _expand_ps_target_value(raw_val: str) -> list[str]:
    v = _clean_token(raw_val).strip()
    if not v:
        return []
    # Preserve quoted path intact; split bare PowerShell array syntax `dir1,dir2` or `"a b","c d"`
    raw_stripped = raw_val.strip()
    if "," in raw_stripped:
        parts: list[str] = []
        buf: list[str] = []
        q: str | None = None
        i = 0
        n = len(raw_stripped)
        while i < n:
            ch = raw_stripped[i]
            if q is not None:
                buf.append(ch)
                if q == '"' and ch in ("\\", "`") and i + 1 < n:
                    buf.append(raw_stripped[i + 1])
                    i += 2
                    continue
                if ch == q:
                    if q == "'" and i + 1 < n and raw_stripped[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    q = None
            else:
                if ch in ("'", '"'):
                    q = ch
                    buf.append(ch)
                elif ch == ",":
                    parts.append("".join(buf))
                    buf = []
                else:
                    buf.append(ch)
            i += 1
        parts.append("".join(buf))
        if len(parts) > 1:
            non_empty = [_clean_token(p).strip() for p in parts]
            non_empty = [p for p in non_empty if p]
            if non_empty:
                return non_empty
    return [v]


def _parse_ps_delete_args(
    head: str,
    rest: list[str],
    *,
    is_reg_mut: bool = False,
) -> tuple[bool, bool, list[str], bool, bool]:
    """Unified PowerShell / cmd / POSIX argument parser for `Remove-Item` (all 6 aliases)
    and registry mutator cmdlets.

    Returns `(has_recurse, has_force, targets, target_indeterminate, used_ps_recurse)`.
    """
    has_recurse = False
    has_force = False
    used_ps_recurse = False
    target_indeterminate = False
    targets: list[str] = []

    target_params = _PS_TARGET_PARAM_NAMES | (_PS_REG_EXTRA_TARGET_PARAMS if is_reg_mut else frozenset())
    after_dd = False
    i = 0
    while i < len(rest):
        a = rest[i]
        al = a.lower()
        if after_dd:
            targets.extend(_expand_ps_target_value(a))
            i += 1
            continue
        if a == "--":
            after_dd = True
            i += 1
            continue

        # 1. Colon/equals-bound PowerShell parameters (e.g. `-Path:dir`, `-LiteralPath:dir`, `-Recurse:$true`, `-r:1`)
        if a.startswith("-") and (":" in a or "=" in a):
            pname, pval = re.split(r"[:=]", a, maxsplit=1)
            pl = pname.lower()
            if pl in target_params:
                expanded = _expand_ps_target_value(pval)
                if not expanded:
                    target_indeterminate = True
                else:
                    targets.extend(expanded)
                i += 1
                continue
            if pl in _PS_RECURSE_PREFIXES:
                bv = _parse_ps_bool_switch(pval)
                if bv is not False:
                    has_recurse = True
                    used_ps_recurse = True
                i += 1
                continue
            if pl in _PS_FORCE_PREFIXES:
                bv = _parse_ps_bool_switch(pval)
                if bv is not False:
                    has_force = True
                i += 1
                continue
            # Other bound switch/parameter (`-Confirm:$false`, `-ErrorAction:SilentlyContinue`, etc.)
            i += 1
            continue

        # 2. Separated named target parameter (`-Path target`, `-LiteralPath target`, `-lp target`)
        if al in target_params:
            if i + 1 < len(rest):
                expanded = _expand_ps_target_value(rest[i + 1])
                if not expanded:
                    target_indeterminate = True
                else:
                    targets.extend(expanded)
                i += 2
            else:
                target_indeterminate = True
                i += 1
            continue

        # 3. Separated non-target value-taking PowerShell parameters (`-Filter *.txt`, `-ErrorAction SilentlyContinue`)
        if al in _PS_SKIP_VALUE_PARAMS:
            i += 2 if (i + 1 < len(rest)) else 1
            continue

        # 4. Recurse & Force flags (PowerShell / POSIX / cmd)
        if al in _PS_RECURSE_PREFIXES or (head in ("rd", "rmdir") and al == "-s"):
            has_recurse = True
            if al.startswith("-rec") or al == "-re":
                used_ps_recurse = True
            i += 1
            continue
        if al in _PS_FORCE_PREFIXES or (head in ("rd", "rmdir") and al == "-q"):
            has_force = True
            i += 1
            continue
        if al in ("-rf", "-fr"):
            has_recurse = True
            has_force = True
            i += 1
            continue
        if head == "rm" and re.fullmatch(r"-[rfivdp]+", al):
            if "r" in al[1:]:
                has_recurse = True
            if "f" in al[1:]:
                has_force = True
            i += 1
            continue
        if head in ("del", "erase", "rd", "rmdir") and re.fullmatch(r"/[a-z](?::[^\s]+)?", al):
            if al == "/s":
                has_recurse = True
            elif al in ("/q", "/f"):
                has_force = True
            i += 1
            continue

        # 5. PowerShell splatting (`@params`) -> indeterminate target (Fail-Closed)
        if a.startswith("@") and len(a) > 1:
            targets.append(a)
            target_indeterminate = True
            i += 1
            continue

        # 6. Other unrecognized `-flag`
        if a.startswith("-"):
            i += 1
            continue

        # 7. Positional target
        targets.extend(_expand_ps_target_value(a))
        i += 1

    return has_recurse, has_force, targets, target_indeterminate, used_ps_recurse


def _scan_call_args(text: str, open_paren_idx: int) -> tuple[list[str] | None, bool]:
    """Quote- (single/double + PS backtick) and nested-delimiter-aware call argument scanner."""
    n = len(text)
    if open_paren_idx < 0 or open_paren_idx >= n or text[open_paren_idx] != "(":
        return None, False

    args: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    paren_depth = 0
    bracket_depth = 0
    brace_depth = 0
    closed = False
    i = open_paren_idx + 1

    while i < n:
        ch = text[i]
        if quote is not None:
            if quote == "single":
                if ch in _PS_SINGLE_QUOTES and i + 1 < n and text[i + 1] in _PS_SINGLE_QUOTES:
                    buf.append(ch)
                    buf.append(text[i + 1])
                    i += 2
                    continue
                buf.append(ch)
                if ch in _PS_SINGLE_QUOTES:
                    quote = None
                i += 1
                continue
            # Double-quoted string: PowerShell backtick escape (`") or doubled quote ("")
            if ch == "`" and i + 1 < n:
                buf.append(ch)
                buf.append(text[i + 1])
                i += 2
                continue
            if ch in _PS_DOUBLE_QUOTES and i + 1 < n and text[i + 1] in _PS_DOUBLE_QUOTES:
                buf.append(ch)
                buf.append(text[i + 1])
                i += 2
                continue
            buf.append(ch)
            if ch in _PS_DOUBLE_QUOTES:
                quote = None
            i += 1
            continue

        if ch in _PS_SINGLE_QUOTES:
            quote = "single"
            buf.append(ch)
        elif ch in _PS_DOUBLE_QUOTES:
            quote = "double"
            buf.append(ch)
        elif ch == "(":
            paren_depth += 1
            buf.append(ch)
        elif ch == ")":
            if paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
                args.append("".join(buf).strip())
                closed = True
                break
            if paren_depth > 0:
                paren_depth -= 1
                buf.append(ch)
            else:
                return None, False
        elif ch == "[":
            bracket_depth += 1
            buf.append(ch)
        elif ch == "]":
            if bracket_depth <= 0:
                return None, False
            bracket_depth -= 1
            buf.append(ch)
        elif ch == "{":
            brace_depth += 1
            buf.append(ch)
        elif ch == "}":
            if brace_depth <= 0:
                return None, False
            brace_depth -= 1
            buf.append(ch)
        elif ch == "," and paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
            args.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1

    if not closed or quote is not None or paren_depth != 0 or bracket_depth != 0 or brace_depth != 0:
        return None, False
    return args, True


def _normalize_reg_path(raw: str) -> tuple[str, str] | None:
    """Parse a Windows registry path into `(hive, subkey_lower_backslash)` or None if not registry."""
    s = raw.strip().strip("\"'")
    if not s:
        return None
    s_bs = s.replace("/", "\\")
    s_low = s_bs.lower()
    for prefix in ("microsoft.powershell.core\\registry::", "registry::"):
        if s_low.startswith(prefix):
            s_bs = s_bs[len(prefix):]
            s_low = s_bs.lower()
            break
    hive_map = (
        ("hkey_local_machine", "hklm"),
        ("hklm", "hklm"),
        ("hkey_current_user", "hkcu"),
        ("hkcu", "hkcu"),
        ("hkey_classes_root", "hkcr"),
        ("hkcr", "hkcr"),
        ("hkey_users", "hku"),
        ("hku", "hku"),
        ("hkey_current_config", "hkcc"),
        ("hkcc", "hkcc"),
    )
    for raw_h, canon_h in hive_map:
        if s_low == raw_h or s_low == raw_h + ":" or s_low.startswith((raw_h + "\\", raw_h + ":\\", raw_h + ":")):
            rest = s_bs[len(raw_h):]
            if rest.startswith(":"):
                rest = rest[1:]
            sub = rest.strip("\\").lower()
            return canon_h, sub
    return None


def _is_protected_reg_target(hive: str, subkey: str, *, include_ancestors: bool = False) -> str:
    if hive in ("hklm", "hkcr", "hku"):
        return f"protected_hive:{hive.upper()}"
    if hive == "hkcu":
        for prot in _PROTECTED_HKCU_SUBKEYS:
            if subkey == prot or subkey.startswith(prot + "\\"):
                return f"protected_hkcu:{prot}"
            if include_ancestors:
                if subkey == "" or prot.startswith(subkey + "\\"):
                    return f"ancestor_of_protected_hkcu:{prot}"
    return ""


def _has_reg_wildcard_or_dynamic(tok: str) -> bool:
    return any(ch in tok for ch in ("*", "?", "[", "$", "%", "`")) or tok.startswith("@")


def _check_windows_persistence_and_registry(
    raw_seg: str,
    norm_toks: list[str],
    all_cmd_text: str = "",
    *,
    has_unwrapped_children: bool = False,
) -> tuple[str, str, str]:
    """Silent hard-deny for Windows persistence, registry, env var, and PowerShell profile tampering."""
    if not norm_toks:
        return "", "", ""
    head = _head_basename(norm_toks[0])
    rest = norm_toks[1:]
    deob = deobfuscate(raw_seg)

    # Pure readonly viewers (e.g. `rg "HKLM:" docs/`, `cat script.ps1`) are exempt
    if head in READONLY_HEAD_CMDS and not has_write_redirection(raw_seg) and not _has_dynamic_or_subexpr(raw_seg):
        return "", "", ""

    # 1. `setx` persistent environment variable mutation
    if head == "setx" or (
        head not in READONLY_HEAD_CMDS
        and not has_unwrapped_children
        and re.search(r"(?:^|[;&|(\s])setx(?:\.exe)?(?:\s|$)", deob, re.I)
    ):
        return "deny", "WIN_PERSIST_ENV_DENY", "[Windows 防炸红线硬拦截] 禁止使用 `setx` 修改持久化用户/系统环境变量。"

    # 2. `[Environment]::SetEnvironmentVariable(...)` with quote & nested-paren aware scanner
    if not has_unwrapped_children:
        for scan_txt in (raw_seg, deob):
            for m_env in _SET_ENV_VAR_CALL_RE.finditer(scan_txt):
                open_idx = m_env.end() - 1
                args, ok = _scan_call_args(scan_txt, open_idx)
                if not ok or args is None:
                    return (
                        "deny",
                        "WIN_PERSIST_ENV_DENY",
                        "[Windows 防炸红线硬拦截] `SetEnvironmentVariable(...)` 参数解析不完整或括号/引号不配对，按 Fail-Closed 拒绝。",
                    )
                if len(args) < 2 or (len(args) == 1 and not args[0]):
                    return (
                        "deny",
                        "WIN_PERSIST_ENV_DENY",
                        "[Windows 防炸红线硬拦截] `SetEnvironmentVariable(...)` 参数异常或可能通过动态参数传递持久化作用域，按 Fail-Closed 拒绝。",
                    )
                if len(args) >= 3:
                    scope_arg = args[2].strip()
                    if len(args) > 3 or not _SAFE_ENV_PROCESS_SCOPE_RE.fullmatch(scope_arg):
                        return (
                            "deny",
                            "WIN_PERSIST_ENV_DENY",
                            "[Windows 防炸红线硬拦截] 禁止通过 `[Environment]::SetEnvironmentVariable` 修改持久化/动态/非 Process 作用域环境变量。",
                        )

    # 3. `wmic environment`
    if head == "wmic" and any(a.lower() == "environment" for a in rest):
        return "deny", "WIN_PERSIST_ENV_DENY", "[Windows 防炸红线硬拦截] 禁止使用 `wmic environment` 读写/修改系统环境变量。"
    if not has_unwrapped_children and re.search(r"\bwmic(?:\.exe)?\b[^\n;|&]*\benvironment\b", deob, re.I):
        return "deny", "WIN_PERSIST_ENV_DENY", "[Windows 防炸红线硬拦截] 禁止使用 `wmic environment` 修改系统环境变量。"

    # 4. PowerShell `$PROFILE` write/delete/redirect
    if _PS_PROFILE_VAR_RE.search(deob):
        if (
            head in HEAD_MUTATE_CMDS
            or SHELL_MUTATE_BODY_RE.search(deob)
            or has_write_redirection(raw_seg)
        ):
            return "deny", "NEVER_UNLOCK_PROFILE_DENY", "[Windows 防炸红线硬拦截] 禁止修改或删除 PowerShell `$PROFILE` 启动脚本。"

    # 5. `reg.exe` subcommands (`import` unconditional; `add`/`delete`/`copy`/`restore`/`load` protected + ancestor)
    if head == "reg":
        sub = rest[0].lower() if rest else ""
        sub_args = rest[1:]
        if sub == "import":
            return "deny", "WIN_REG_IMPORT_DENY", "[Windows 防炸红线硬拦截] 一律禁止执行 `reg import` 导入注册表文件。"
        if sub in ("add", "delete", "copy", "restore", "load"):
            is_delete = (sub == "delete")
            reg_targets = [a for a in sub_args if not a.startswith(("/", "-"))]
            if not reg_targets:
                return "deny", "WIN_REG_MUTATE_DENY", f"[Windows 防炸红线硬拦截] 无法静态解析 `reg {sub}` 目标键，按 Fail-Closed 拒绝。"
            for rt in reg_targets[:2]:
                if _has_reg_wildcard_or_dynamic(rt):
                    return "deny", "WIN_REG_MUTATE_DENY", f"[Windows 防炸红线硬拦截] 禁止对动态/通配符注册表路径执行 `reg {sub}`（{rt}）。"
                parsed = _normalize_reg_path(rt)
                if parsed is not None:
                    hive, subkey = parsed
                    hit = _is_protected_reg_target(hive, subkey, include_ancestors=is_delete)
                    if hit:
                        return "deny", "WIN_REG_MUTATE_DENY", f"[Windows 防炸红线硬拦截] 禁止 `reg {sub}` 操作受保护注册表键或其上级祖先键（{rt}，命中：{hit}）。"
    elif (
        head not in READONLY_HEAD_CMDS
        and not has_unwrapped_children
        and re.search(r"(?:^|[;&|(\s\"'`{])reg(?:\.exe)?\s+import(?:\s|$|[\"'`;&|})])", deob, re.I)
    ):
        return "deny", "WIN_REG_IMPORT_DENY", "[Windows 防炸红线硬拦截] 一律禁止执行 `reg import` 导入注册表文件。"

    # 6. PowerShell `Remove-Item` (ALL aliases: rm/ri/del/rd/erase/rmdir) & Registry ItemProperty/Item mutators
    is_ps_rm = head in _PS_REMOVE_ITEM_HEADS
    is_ps_reg_mut = head in _PS_REG_MUTATE_HEADS
    if is_ps_rm or is_ps_reg_mut:
        has_recurse, _, targets, target_indeterminate, _ = _parse_ps_delete_args(
            head, rest, is_reg_mut=is_ps_reg_mut
        )

        # Context check: does this command or any earlier segment reference a registry provider?
        cmd_has_reg_ctx = bool(_REG_PROVIDER_RE.search(deob) or (all_cmd_text and _REG_PROVIDER_RE.search(all_cmd_text)))
        if cmd_has_reg_ctx and (target_indeterminate or not targets):
            return (
                "deny",
                "WIN_REG_MUTATE_DENY",
                f"[Windows 防炸红线硬拦截] 检测到注册表上下文下的不确定/缺失目标 `{head}`，按 Fail-Closed 拒绝。",
            )
        for t in targets:
            parsed = _normalize_reg_path(t)
            if parsed is not None:
                hive, subkey = parsed
                # Wildcard or dynamic expression inside a registry provider path -> DENY
                if _has_reg_wildcard_or_dynamic(t):
                    return (
                        "deny",
                        "WIN_REG_MUTATE_DENY",
                        f"[Windows 防炸红线硬拦截] 禁止对含通配符或动态表达式的注册表路径执行 `{head}`（{t}）。",
                    )
                check_anc = bool(is_ps_rm and has_recurse)
                hit = _is_protected_reg_target(hive, subkey, include_ancestors=check_anc)
                if hit:
                    return (
                        "deny",
                        "WIN_REG_MUTATE_DENY",
                        f"[Windows 防炸红线硬拦截] 禁止通过 `{head}` 修改/删除受保护注册表键或递归删除其上级祖先键（{t}，命中：{hit}）。",
                    )
            elif cmd_has_reg_ctx:
                # Dynamic/splatted/relative target when registry provider context is active -> Fail-Closed DENY
                if _has_reg_wildcard_or_dynamic(t) or is_ps_rm:
                    return (
                        "deny",
                        "WIN_REG_MUTATE_DENY",
                        f"[Windows 防炸红线硬拦截] 检测到注册表上下文下的动态/不确定目标 `{head} {t}`，按 Fail-Closed 拒绝。",
                    )

    return "", "", ""


def _check_git_destructive(seg: str) -> tuple[str, str]:
    toks = _unwrap_head(_safe_tokens(seg))
    if not toks:
        return "", ""
    head = _head_basename(toks[0])
    if head != "git":
        return "", ""

    i = 1
    while i < len(toks):
        t = toks[i]
        tl = t.lower()
        if t == "-c" and i + 1 < len(toks):
            if "hookspath" in toks[i + 1].lower():
                return "deny", "git -c core.hooksPath (hook bypass)"
            i += 2
            continue
        if tl.startswith("-c") and "hookspath" in tl:
            return "deny", "git -c core.hooksPath (hook bypass)"
        if t == "-C" or tl in ("--git-dir", "--work-tree"):
            i += 2
            continue
        if t.startswith("-"):
            i += 1
            continue
        break

    if i >= len(toks):
        return "", ""
    sub = toks[i].lower()
    rest = toks[i + 1 :]

    if sub == "config":
        low_rest = [a.lower() for a in rest]
        if any("hookspath" in a for a in low_rest):
            is_explicit_read = any(a in ("--get", "--get-all", "--show-origin", "-l", "--list", "get", "list") for a in low_rest)
            is_explicit_write = any(a in ("--add", "--replace-all", "--unset", "--unset-all", "set", "unset") for a in low_rest)
            pos_args = [a for a in low_rest if not a.startswith("-")]
            if is_explicit_write or (not is_explicit_read and len(pos_args) >= 2):
                return "deny", "git config core.hooksPath (persistent hook bypass)"
    elif sub == "commit":
        ci = 0
        while ci < len(rest):
            a = rest[ci]
            if a == "--":
                break
            if a == "--no-verify":
                return "deny", "git commit --no-verify"
            if a in ("-m", "-F", "-C", "-c", "-t", "-u", "--message", "--file", "--author", "--date"):
                ci += 2
                continue
            if a.startswith("-") and not a.startswith("--"):
                flags = a[1:]
                for ch in flags:
                    if ch == "n":
                        return "deny", f"git commit {a} (--no-verify)"
                    if ch in ("m", "F", "C", "c", "t", "u"):
                        break
            ci += 1
    elif sub == "push":
        if "--no-verify" in rest:
            return "deny", "git push --no-verify"
        if "--mirror" in rest:
            return "deny", "git push --mirror"
        for a in rest:
            if a in ("--force", "-f", "--delete", "-d"):
                return "ask", f"git push {a}"
            if a.startswith("+") and len(a) > 1:
                return "ask", f"git push {a} (force refspec)"
        if not any(a in ("--dry-run", "-n") for a in rest):
            return "ask", "git push (发布到远程仓库)"
    elif sub == "reset":
        if "--hard" in rest:
            return "ask", "git reset --hard"
    elif sub == "clean":
        has_f = False
        has_d = False
        has_x = False
        for a in rest:
            if a == "--force":
                has_f = True
            elif a.startswith("-") and not a.startswith("--"):
                fl = a[1:]
                if "f" in fl:
                    has_f = True
                if "d" in fl:
                    has_d = True
                if "x" in fl:
                    has_x = True
        if has_f and has_d and has_x:
            return "deny", "git clean -fdx (deletes ignored files & untracked dirs)"
        if has_f:
            return "ask", "git clean -f"
    elif sub == "branch":
        if "-D" in rest:
            return "ask", "git branch -D"
    elif sub == "stash":
        if any(a in ("clear", "drop") for a in rest):
            return "ask", "git stash clear/drop"
    elif sub == "checkout":
        if "--" in rest:
            idx = rest.index("--")
            targets = rest[idx + 1 :]
            if any(t in (".", "./", "*") for t in targets):
                return "ask", "git checkout -- ."
    elif sub == "restore":
        non_flags = [a for a in rest if not a.startswith("-")]
        if any(t in (".", "./", "*") for t in non_flags):
            return "ask", "git restore ."
    return "", ""


def _check_fs_destructive(
    seg: str,
    effective_cwd: str,
    cfg: GuardPolicyConfig,
    workspace_roots: tuple[Path, ...],
) -> tuple[str, str]:
    toks = _unwrap_head(_safe_tokens(seg))
    if not toks:
        return "", ""
    head = _head_basename(toks[0])
    rest = toks[1:]
    low_seg = seg.lower()

    is_rec_force = False
    is_shell_recursive = False
    is_python_rmtree = False
    target_indeterminate = False
    label = ""
    target_args: list[str] = []

    if head in _PS_REMOVE_ITEM_HEADS:
        has_r, has_f, target_args, target_indeterminate, used_ps_recurse = _parse_ps_delete_args(
            head, rest, is_reg_mut=False
        )
        if has_r:
            is_shell_recursive = True
        if has_r and (has_f or head in ("remove-item", "ri") or used_ps_recurse):
            is_rec_force = True
            if head in ("rd", "rmdir") and not used_ps_recurse:
                label = f"{head} /s /q"
            else:
                label = f"{head} recursive" + ("+force" if has_f else "")
    elif (
        head in ("python", "python3", "py", "powershell", "pwsh", "cmd")
        and ("shutil.rmtree" in low_seg or re.search(r"io\.directory\]::delete\s*\([^)]*,\s*(?:\$true|true)\b", low_seg))
    ):
        is_rec_force = True
        is_python_rmtree = "shutil.rmtree" in low_seg
        label = "shutil.rmtree (non-following)" if is_python_rmtree else "Directory::Delete"

    if not is_rec_force and not is_shell_recursive:
        return "", ""

    # Full-chain reparse-point check (ancestry + bounded non-following tree scan) for shell recursive deletes
    # Note: Python `shutil.rmtree()` is distinguished explicitly (non-following on Python 3.12; TOCTOU caveats remain).
    if is_shell_recursive and not is_python_rmtree:
        if target_indeterminate or not target_args:
            return "deny", f"{head} recursive with indeterminate or missing target (Fail-Closed)"
        for t in target_args:
            t_clean = t.strip("\"'")
            if not t_clean:
                return "deny", f"{head} recursive with empty target (Fail-Closed)"
            if _normalize_reg_path(t_clean) is not None:
                continue
            t_expanded = expand_path_text(t_clean)
            if t_clean.startswith("@") or "$" in t_expanded or re.search(r"%[^%\s]+%", t_expanded):
                return "deny", f"{head} recursive with dynamic/splatted target ({t_clean})"
            if t_clean in ("/", "\\", "~", ".", "..") or re.fullmatch(r"[A-Za-z]:[/\\]?", t_clean) or ".." in Path(t_clean).parts:
                return "deny", f"{head} recursive targeting root/home/parent ({t_clean})"
            try:
                verified_t = assert_no_reparse_point_ancestry(t_clean, allow_missing_leaf=True, cwd=effective_cwd)
            except UntrustedPathError as exc:
                return "deny", f"{head} recursive reparse-point ancestry check failed ({t_clean}: {exc})"
            try:
                if verified_t.exists():
                    has_rp, rp_why = has_reparse_point_in_tree(verified_t)
                    if has_rp:
                        return "deny", f"{head} recursive target contains reparse point/junction ({t_clean}: {rp_why})"
            except OSError as exc:
                return "deny", f"{head} recursive target inspection failed ({t_clean}: {exc})"

    if not is_rec_force:
        return "", ""

    home_cp = canonical_path(str(Path.home()))
    resolved_targets: list[tuple[str, Path | None]] = []
    for t in target_args:
        t_clean = t.strip("\"'")
        if t_clean in ("/", "\\", "~", ".", "..") or re.fullmatch(r"[A-Za-z]:[/\\]?", t_clean) or ".." in Path(t_clean).parts:
            return "deny", f"{label} targeting root/home/parent ({t_clean})"
        anc_hit = match_protected_or_ancestor(t_clean, effective_cwd, cfg)
        if anc_hit:
            return "deny", f"{label} targeting protected root or parent ({anc_hit})"
        cp = canonical_path(t_clean, effective_cwd)
        if cp is not None:
            if home_cp is not None and norm_slash(cp) == norm_slash(home_cp):
                return "deny", f"{label} targeting HOME"
            if workspace_roots and not any(is_same_or_under(cp, wr) for wr in workspace_roots):
                return "deny", f"{label} outside workspace ({t_clean})"
        resolved_targets.append((t_clean, cp))

    if resolved_targets and workspace_roots:
        all_safe_cache = True
        for t_clean, cp in resolved_targets:
            if cp is None or Path(t_clean).is_absolute() or cp.name not in SAFE_CACHE_NAMES:
                all_safe_cache = False
                break
            raw_p = (Path(effective_cwd) / t_clean) if effective_cwd else Path(t_clean)
            is_junc = getattr(raw_p, "is_junction", lambda: False)()
            if raw_p.is_symlink() or is_junc or not any(cp != wr and is_same_or_under(cp, wr) for wr in workspace_roots):
                all_safe_cache = False
                break
        if all_safe_cache:
            return "", ""

    return "ask", label


_NETWORK_TOOL = re.compile(
    r"(?<![\w.-])(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|python[w\d.]*|py|node|"
    r"nodejs|http|httpie|requests|fetch|webclient|httpclient|git|pip\d*|npm|openssl|nc|ssh)(?:\.exe)?\b", re.I)
_PROXY_OPTION = re.compile(r"""(?:^|\s)(?:-x|--proxy|(?i:-proxy))(?:\s+|=)["']?([^\s'"]+)""")
_PATH_ARG = re.compile(r"""["']([^"'\r\n]+)["']|([^\s"'<>|;,()=]+)""")


def _proxy_denied(seg: str, profile: ProfileIsolation) -> bool:
    if not profile.domains or not _NETWORK_TOOL.search(seg):
        return False
    if not any(re.search(r"(?<![\w-])" + re.escape(d) + r"(?![\w-])", seg, re.I)
               for d in profile.domains):
        return False
    if not profile.port or re.search(r"(?i)--no-?proxy|--next\b|\bno_proxy\s*=|\s#|--config\b", seg):
        return True
    options = _PROXY_OPTION.findall(seg)
    if len(options) != 1:
        return True
    endpoint = rf"(?:(?:https?|socks5h?)://)?(?:localhost|127\.0\.0\.1):{profile.port}/?"
    if not re.fullmatch(endpoint, options[0], re.I):
        return True
    # Only accept switches belonging to clients which implement them.
    head = _NETWORK_TOOL.search(seg).group().lower().removesuffix(".exe")
    option = _PROXY_OPTION.search(seg).group().lstrip().split("=")[0].split()[0]
    return not ((head == "curl" and option in {"-x", "--proxy"}) or
                (head in {"iwr", "irm", "invoke-webrequest", "invoke-restmethod"} and option.lower() == "-proxy"))


def _profile_command(cmd: str, cwd: str, segments: list[str], wrappers: set[str],
                     profile: ProfileIsolation) -> tuple[str, str, str] | None:
    if cwd and profile.blocked(cwd, ""):
        return "deny", "Restricted working directory", "NEVER_UNLOCK_PROFILE_PATH"
    for seg in [cmd, *segments]:
        for rule, pattern, reason in profile.rules:
            if pattern.search(seg):
                return "deny", reason, "NEVER_UNLOCK_PROFILE_" + rule
        if any(re.search(rf"(?<!\d){p}(?!\d)", seg) for p in profile.other_ports):
            return "deny", "Foreign proxy port", "NEVER_UNLOCK_PROFILE_PROXY"
    for seg in segments:
        if seg in wrappers:
            continue
        if _proxy_denied(seg, profile):
            return "deny", "Explicit slot proxy required", "NEVER_UNLOCK_PROFILE_PROXY"
        write = not _is_pure_readonly_segment(seg)
        if write and cwd and profile.blocked(cwd, "", write=True):
            return "deny", "Restricted working directory", "NEVER_UNLOCK_PROFILE_PATH"
        tree = bool(re.search(r"(?i)\b(?:rm|mv|rd|del|move|rmdir|remove-item|move-item|"
                              r"get-childitem|ls|dir|find|rg|grep|copy-item|cp|robocopy)\b", seg))
        # Scan embedded literals as well as argv, including escaped Windows script strings.
        surface = seg.replace("\\\"", '"').replace("\\\\", "\\")
        normalized = norm_slash(expand_path_text(surface))
        roots = profile.restricted + (profile.templates if write else ())
        if any(_root_in_text_boundary(norm_slash(root), normalized) for root in roots):
            return "deny", "Restricted path in command", "NEVER_UNLOCK_PROFILE_PATH"
        if profile.siblings:
            # Also find nested paths in interpreter source and quoted argv.
            for tail in normalized.split(norm_slash(profile.root) + "/")[1:]:
                name = re.split(r"""[/\s'"<>;,)|]""", tail, 1)[0]
                if profile.slot_pattern.fullmatch(name) and name.casefold() != profile.slot:
                    return "deny", "Sibling path in command", "NEVER_UNLOCK_PROFILE_PATH"
        for match in _PATH_ARG.finditer(surface):
            arg = match.group(1) or match.group(2)
            if "://" in arg and not arg.lower().startswith("file://"):
                continue
            if arg.lower().startswith("file://"):
                arg = arg[7:]
            if not ("/" in arg or "\\" in arg or arg.startswith(("$", "%", "~"))
                    or arg in (".", "..") or (cwd and not arg.startswith("-") and
                    any(Path(cwd) / arg == p for p in roots))):
                continue
            if arg.startswith("-") or (arg.startswith("/") and os.name == "nt" and "/" not in arg[1:] and "\\" not in arg):
                continue
            if profile.blocked(arg, cwd, write=write, tree=tree):
                return "deny", "Restricted path in command", "NEVER_UNLOCK_PROFILE_PATH"
    return None


def classify_command_ex(
    cmd: str,
    effective_cwd: str,
    cfg: GuardPolicyConfig,
    workspace_roots: tuple[Path, ...] = (),
) -> tuple[str, str, str]:
    """Return `(level, reason, rule_id)` where level in {'deny', 'ask', 'neutral'}."""
    deob = deobfuscate(cmd)
    # Preserve raw segment boundaries first, collect subexpression segments (`$(...)`, `@(...)`),
    # AND recursively unwrap interpreter-hosted inner commands (`pwsh -Command`, `cmd /c`, `bash -c`).
    raw_segs = _split_segments(cmd)
    deob_segs = _split_segments(deob)
    all_segs: list[str] = []
    seen_seg: set[str] = set()
    unwrapped_parents: set[str] = set()

    def _enqueue_seg(s: str) -> None:
        st = s.strip()
        if st and st not in seen_seg:
            seen_seg.add(st)
            all_segs.append(st)

    for s in raw_segs + deob_segs + _extract_subexpr_segments(cmd) + _extract_subexpr_segments(deob):
        _enqueue_seg(s)

    # Bounded recursive unwrapping (max 4 levels) for shell/interpreter wrappers
    frontier = list(all_segs)
    for _ in range(4):
        next_frontier: list[str] = []
        for s in frontier:
            children = _extract_wrapped_interpreter_commands(s)
            if children:
                unwrapped_parents.add(s)
                for ch in children:
                    for variant in (ch, deobfuscate(ch)):
                        vt = variant.strip()
                        if vt and vt not in seen_seg:
                            seen_seg.add(vt)
                            all_segs.append(vt)
                            next_frontier.append(vt)
        if not next_frontier:
            break
        frontier = next_frontier

    if cfg.override_error:
        return "deny", "Invalid guard override", "NEVER_UNLOCK_CONFIG_DENY"
    if cfg.profile_isolation:
        denied = _profile_command(cmd, effective_cwd, all_segs, unwrapped_parents, cfg.profile_isolation)
        if denied:
            return denied

    # 0. Block AI self-grant / self-reset of Stage-Only leases (NEVER_UNLOCK)
    if LEASE_CLI_MUTATE_RE.search(deob) or LEASE_CLI_MUTATE_RE.search(cmd):
        return (
            "deny",
            "[护栏物理防线拦截·终局禁令请勿重试] 禁止 AI 通过命令自行签发、吊销或复位临时通行证（仅限人类在真实物理终端操作）。",
            "LEASE_SELF_MUTATE_DENY",
        )

    # 1. Per-CLI argument injection & Windows persistence/registry red lines (silent hard-deny)
    for seg in all_segs:
        norm_toks = _unwrap_head(_safe_tokens(seg))
        inj_lvl, inj_rule, inj_reason = _check_per_cli_injection(seg, norm_toks)
        if inj_lvl == "deny":
            return "deny", inj_reason, inj_rule
        if len(norm_toks) >= 3 and _head_basename(norm_toks[0]) == "git" and norm_toks[1] == "-C":
            target = canonical_path(norm_toks[2].strip("\"'"), effective_cwd)
            if not target or not any(w.is_absolute() and is_same_or_under(target, w) for w in workspace_roots):
                return "deny", "Git query outside registered workspace", "GIT_QUERY_SCOPE"
        win_lvl, win_rule, win_reason = _check_windows_persistence_and_registry(
            seg,
            norm_toks,
            all_cmd_text=deob,
            has_unwrapped_children=(seg in unwrapped_parents),
        )
        if win_lvl == "deny":
            return "deny", win_reason, win_rule

    # 2. Protected root / NEVER_UNLOCK check PER SEGMENT (decoupling read/write direction & cwd!)
    for seg in all_segs:
        seg_scan, seg_scan_deob = _scan_surface(seg)
        norm_toks = _unwrap_head(_safe_tokens(seg))
        head = _head_basename(norm_toks[0]) if norm_toks else ""
        seg_mutating = bool(
            head in HEAD_MUTATE_CMDS
            or SHELL_MUTATE_BODY_RE.search(seg_scan)
            or SHELL_MUTATE_BODY_RE.search(seg_scan_deob)
            or LINK_CREATE_RE.search(seg)
            or has_write_redirection(seg)
            or _has_dynamic_or_subexpr(seg)
        )
        if not seg_mutating or _is_pure_readonly_segment(seg):
            continue
        is_del_or_mv = bool(
            head in HEAD_DELETE_OR_MOVE_CMDS
            or DELETE_OR_MOVE_BODY_RE.search(seg_scan)
            or DELETE_OR_MOVE_BODY_RE.search(seg_scan_deob)
        )
        prot_lvl, prot_hit = _cmd_targets_protected(seg, effective_cwd, cfg, include_ancestors=is_del_or_mv)
        if prot_lvl:
            seg_head = (norm_toks[0] if norm_toks else "cmd")[:24]
            rule_id = "NEVER_UNLOCK_CMD_DENY" if prot_lvl == "deny" else "PROTECTED_CMD_DENY"
            return (
                "deny",
                f"[护栏物理防线拦截] 禁止通过命令修改/删除/链接受保护护栏或信任链路径（子命令：{seg_head}，命中：{prot_hit}）。",
                rule_id,
            )

    # 3. Junction / symlink creation targeting protected parents
    if LINK_CREATE_RE.search(deob):
        norm_d = expand_path_text(deob).replace("\\", "/").lower()
        if any(k in norm_d for k in ("/.gemini", "/.codex", "/.claude", "/.cursor", "/.agents", "/.cache", "/agent-guardrails-kit", "/chezmoi")):
            return (
                "deny",
                "[护栏物理防线拦截·终局禁令请勿重试] 禁止对受保护配置目录创建 Junction/符号链接绕过路径校验。",
                "NEVER_UNLOCK_LINK_DENY",
            )

    # 4. Destructive git / filesystem commands per segment
    ask_reasons: list[str] = []
    for seg in all_segs:
        g_lvl, g_lbl = _check_git_destructive(seg)
        if g_lvl == "deny":
            return "deny", f"[高危禁令硬拦截·终局禁令请勿重试] 禁止绕过校验或执行绝对禁令：{g_lbl}。", "GIT_BYPASS_DENY"
        if g_lvl == "ask":
            ask_reasons.append(f"高危 Git 操作：{g_lbl}")

        norm_toks = _unwrap_head(_safe_tokens(seg))
        seg_head_name = _head_basename(norm_toks[0]) if norm_toks else ""
        if seg_head_name == "gh":
            m_gh = GH_MUTATE_RE.search(deobfuscate(seg))
            if m_gh:
                ask_reasons.append(f"修改线上 GitHub 仓库/发布状态：{m_gh.group(0)[:40]}")

        f_lvl, f_lbl = _check_fs_destructive(seg, effective_cwd, cfg, workspace_roots)
        if f_lvl == "deny":
            return "deny", f"[高危禁令硬拦截] 禁止跨工作区/根目录/受保护父目录强制递归删除：{f_lbl}。", "FS_DESTRUCTIVE_DENY"
        if f_lvl == "ask":
            ask_reasons.append(f"破坏性递归删除：{f_lbl}")

    # 5. High-cost execution sinks (always evaluated even if ask_reasons is non-empty!)
    hc_reasons: list[str] = []
    all_readonly = bool(raw_segs) and all(_is_pure_readonly_segment(s) for s in raw_segs)
    if not all_readonly:
        for seg in all_segs:
            if _is_pure_readonly_segment(seg):
                continue
            for pat in cfg.high_cost_patterns:
                m = pat.search(seg)
                if m and (EXEC_STARTER_RE.search(seg) or "runpy" in seg.lower() or "exec(" in seg.lower()):
                    hc_reasons.append(f"[高成本执行确认] 检测到执行高成本脚本（{m.group(0)}），请人工确认后再开跑。")
            for ep_pat in cfg.high_cost_endpoints:
                m_ep = ep_pat.search(seg)
                if m_ep and HTTP_MUTATE_RE.search(seg):
                    hc_reasons.append(f"[高成本接口提交确认] 检测到向高成本端点发起写入/提交请求（{m_ep.group(0)}），请人工确认。")
            w_lvl, w_reason = inspect_executed_script_for_high_cost(seg, effective_cwd, cfg)
            if w_lvl == "deny":
                return "deny", w_reason, "WRAPPER_HIGH_COST_DENY"
            if w_lvl and w_reason:
                hc_reasons.append(w_reason)

    if ask_reasons and hc_reasons:
        combined_ask = "[高危有损操作确认] " + "；".join(dict.fromkeys(ask_reasons)) + " | " + " | ".join(dict.fromkeys(hc_reasons))
        return "ask", combined_ask, "HIGH_CONSEQUENCE_ASK"
    if ask_reasons:
        return "ask", "[高危有损操作确认] " + "；".join(dict.fromkeys(ask_reasons)) + "。请人工确认后再执行。", "HIGH_CONSEQUENCE_ASK"
    if hc_reasons:
        return "ask", " | ".join(dict.fromkeys(hc_reasons)), "HIGH_COST_ASK"

    return "neutral", "", ""


def classify_command(
    cmd: str,
    effective_cwd: str,
    cfg: GuardPolicyConfig,
    workspace_roots: tuple[Path, ...] = (),
) -> tuple[str, str]:
    lvl, reason, _ = classify_command_ex(cmd, effective_cwd, cfg, workspace_roots)
    return lvl, reason
