#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cross-Platform Stop Dual-Verification Gate (v3.2+ Universal).

Enforces BOTH gates cleanly in a single merged Stop decision (zero infinite loops):
  - Gate A (Code Verification): syntax checks + requires passing test/verify after
    last non-doc code edit (`.md/.mdx/.txt/.rst` edits exempt from forcing re-test!).
  - Gate B (Universal Deep Research): when current turn requested deep research
    (tech OR non-tech/meme/primary-source digging), blocks premature stopping ONCE
    if fewer than 2 distinct external search/fetch queries were executed (unless
    offline/no-network error occurred or Codex unobserved hosted search).
  - Phantom local `file:///` Markdown link check.
"""
from __future__ import annotations

import ctypes
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


def _preimport_assert_no_reparse(raw_path: str, allow_missing_leaf: bool = False) -> None:
    p = Path(os.path.abspath(raw_path))
    parts = [s for s in p.parts[1:] if s not in ("", ".")]
    if os.name == "nt":
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetFileAttributesW.argtypes = [ctypes.c_wchar_p]
        k32.GetFileAttributesW.restype = ctypes.c_uint32
        cur = Path(p.anchor)
        for seg in [None, *parts]:
            if seg is not None:
                cur = cur / seg
            q = str(cur)
            if len(q) >= 248 and not q.startswith(("\\\\?\\", "\\\\.\\")):
                q = ("\\\\?\\UNC\\" + q[2:]) if q.startswith("\\\\") else ("\\\\?\\" + q)
            ctypes.set_last_error(0)
            attrs = int(k32.GetFileAttributesW(q))
            if attrs == 0xFFFFFFFF:
                err = int(ctypes.get_last_error())
                if allow_missing_leaf and seg is not None and err in (2, 3):
                    return
                raise ValueError(f"attr_failed:{cur}:winerr={err}")
            if attrs & 0x0400:
                raise ValueError(f"reparse_detected:{cur}")
    else:
        _darwin_ssv = {"/var": "private/var", "/tmp": "private/tmp", "/etc": "private/etc"}
        cur = Path(p.anchor)
        for seg in [None, *parts]:
            if seg is not None:
                cur = cur / seg
            try:
                st = os.lstat(cur)
            except FileNotFoundError:
                if allow_missing_leaf and seg is not None:
                    return
                raise ValueError(f"missing:{cur}")
            if stat.S_ISLNK(st.st_mode):
                cur_s = str(cur)
                if sys.platform == "darwin" and cur_s in _darwin_ssv:
                    try:
                        if os.readlink(cur) == _darwin_ssv[cur_s]:
                            priv_cur = Path(f"/{_darwin_ssv[cur_s]}")
                            st_priv = os.lstat(priv_cur)
                            if stat.S_ISDIR(st_priv.st_mode) and not stat.S_ISLNK(st_priv.st_mode) and getattr(st_priv, "st_uid", -1) == 0:
                                cur = priv_cur
                                continue
                    except OSError:
                        pass
                raise ValueError(f"symlink_detected:{cur}")


def _preimport_verify_trusted_root(script_file: str) -> Path:
    raw_abs = os.path.abspath(script_file)
    _preimport_assert_no_reparse(raw_abs, allow_missing_leaf=False)
    st_script = os.lstat(raw_abs)
    if not stat.S_ISREG(st_script.st_mode) or stat.S_ISLNK(st_script.st_mode):
        raise ValueError(f"script_not_regular_file:{raw_abs}")
    parent = Path(os.path.dirname(raw_abs))
    dev_root_allowed = os.environ.get("AI_GUARDRAILS_ALLOW_DEV_ROOT", "").strip() == "1"
    candidates: tuple[Path, ...] = (parent, parent.parent) if dev_root_allowed else (parent,)
    pkg_parent: Path | None = None
    for cand in candidates:
        gdir = cand / "guardrails"
        _preimport_assert_no_reparse(str(gdir), allow_missing_leaf=True)
        try:
            st_gdir = os.lstat(gdir)
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(st_gdir.st_mode) or stat.S_ISLNK(st_gdir.st_mode):
            raise ValueError(f"guardrails_pkg_not_dir:{gdir}")
        init_py = gdir / "__init__.py"
        _preimport_assert_no_reparse(str(init_py), allow_missing_leaf=False)
        st_init = os.lstat(init_py)
        if not stat.S_ISREG(st_init.st_mode) or stat.S_ISLNK(st_init.st_mode):
            raise ValueError(f"guardrails_init_not_regular_file:{init_py}")
        _preimport_assert_no_reparse(str(gdir / "__pycache__"), allow_missing_leaf=True)
        pkg_parent = cand
        break
    if pkg_parent is None:
        raise ValueError("guardrails_pkg_missing")
    if dev_root_allowed:
        return pkg_parent
    home = Path.home()
    codex_env = os.environ.get("CODEX_HOME", "").strip()
    codex_home = Path(codex_env).expanduser() if codex_env else (home / ".codex")
    allowed = [
        home / ".gemini" / "config" / "hooks",
        home / ".gemini" / "config" / "hooks" / "guardrails-kit",
        home / ".claude" / "hooks",
        home / ".claude" / "hooks" / "guardrails-kit",
        codex_home / "hooks",
        codex_home / "hooks" / "guardrails-kit",
        home / ".codex" / "hooks",
        home / ".codex" / "hooks" / "guardrails-kit",
    ]
    extra = os.environ.get("AI_GUARDRAILS_TRUSTED_HOOK_ROOTS", "").strip()
    if extra:
        for item in extra.split(os.pathsep):
            if item.strip():
                allowed.append(Path(item.strip()).expanduser())
    p_norm = os.path.normcase(str(parent)).replace("\\", "/").rstrip("/")
    pkg_parent_norm = os.path.normcase(str(pkg_parent)).replace("\\", "/").rstrip("/")
    pkg_dir_norm = os.path.normcase(str(pkg_parent / "guardrails")).replace("\\", "/").rstrip("/")
    for root in allowed:
        r_abs = os.path.abspath(str(root))
        r_norm = os.path.normcase(r_abs).replace("\\", "/").rstrip("/")
        if p_norm == r_norm and pkg_parent_norm == r_norm and pkg_dir_norm == f"{r_norm}/guardrails":
            _preimport_assert_no_reparse(r_abs, allow_missing_leaf=False)
            return pkg_parent
    raise ValueError(f"untrusted_hook_root:{parent}")


def _preimport_peek_host() -> str:
    args = sys.argv[1:]
    for i, a in enumerate(args):
        if a == "--host" and i + 1 < len(args):
            return args[i + 1].strip().lower()
        if a.startswith("--host="):
            return a.split("=", 1)[1].strip().lower()
    return os.environ.get("AI_GUARDRAILS_HOST", "").strip().lower() or "antigravity"


try:
    _PKG_ROOT = _preimport_verify_trusted_root(__file__)
except Exception as _trust_exc:
    _msg = f"[UNTRUSTED_HOOK_ROOT] 拒绝在非受信任目录或含重解析点路径加载 Hook（{_trust_exc}）。"
    sys.stderr.write(_msg + "\n")
    _h = _preimport_peek_host()
    _out = {"decision": "block", "reason": _msg} if _h in ("codex", "claude_code") else {"decision": "continue", "reason": _msg}
    sys.stdout.write(json.dumps(_out, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    raise SystemExit(0)

if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from guardrails.complexity_gate import MIN_SEARCHES_BY_LEVEL, is_subagent_call  # noqa: E402
from guardrails.db import append_nonblocking_audit  # noqa: E402
from guardrails.ledger import mark_stop_gate_decision, summarize_turn_v3  # noqa: E402
from guardrails.protocol import (  # noqa: E402
    PATCH_HEADER_RE,
    detect_protocol,
    emit_json,
    extract_session_id,
    format_stop,
    parse_explicit_host,
    read_stdin_json,
)
from guardrails.sanitizer import extract_real_markdown_file_paths  # noqa: E402

CODE_EXTS = {".py", ".json", ".ps1", ".sh"}
TOTAL_BUDGET_SECONDS = 6.0
WRITE_TOOL_RE = re.compile(
    r"(?:write_file|edit_file|apply_edits|apply_patch|\bWrite\b|\bEdit\b|\bMultiEdit\b|\bNotebookEdit\b)",
    re.I,
)
COMPLETION_CLAIM_RE = re.compile(
    r"(?:已修复|已修好|已完成|全部搞定|全部通过|已落地|测试通过|修复完成|\b(?:fixed|all tests pass|resolved|completed successfully)\b)",
    re.I,
)
PLAN_CONFIRM_REPLY_RE = re.compile(
    r"(?:(?:我)?先(?:把.*)?复述一遍|先停下来等你|等你(?:点头|拍板|确认)|确认(?:后|没领会错)再(?:搜|查|动手|开始)|还没搜(?:资料)?|本窗口.*还是.*子代理)",
    re.I,
)
_OPENING_QUOTE_CHARS = ('"', "'", "“", "‘", "「", "『", "`")
_DIVIDER_RE = re.compile(r"^ {0,3}(?:[-*_][ \t]*){3,}$")
_SETEXT_UNDERLINE_RE = re.compile(r"^ {0,3}(?:=+|-+)[ \t]*$")
_HEADING_LINE_RE = re.compile(r"^ {0,3}#{1,6}(?:[ \t]|$)")
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_LEADING_LIST_RE = re.compile(r"^ {0,3}(?:(?:[-*+])|(?:\d+[.)、]))(?:[ \t]|$)")
_ACK_TOKEN_RE = re.compile(
    r"^(?:嗯+|确实|是的|对|没错|哈+|(?:完全)?(?:明白|懂|理解|了解)(?:了)?"
    r"|收到(?:了)?|看清(?:了)?|看懂(?:了)?|好(?:的)?|没问题"
    r"|got\s+it|understood|makes\s+sense|fair\s+enough|noted|okay|ok|ah|oh|yes|yeah|indeed)",
    re.I,
)
_MAX_LEADING_ACKS = 2
_SYC_NOUN_PAT = r"(?:办法|思路|方案|做法|设计|主意|点子|想法|策略|切入点|角度|提议|安排|打法)"
_SYC_PRAISE_ADJ_PAT = r"(?:聪明|机智|高明|巧妙|绝|厉害|牛|神|赞|棒|妙)"
# Group 1 allows Chinese enumeration comma `、` (e.g. "你这个办法太聪明、太省时间了");
# Group 2 forbids `、` to avoid false positives on noun lists like "好问题、坏问题" / "你说的对、错两个标签".
SYCOPHANCY_OPENER_RE = re.compile(
    r"^(?:"
    r"("
    rf"(?:(?:你|您)的?(?:这个|这套|这种|这)?{_SYC_NOUN_PAT}|(?:你|您)这招)(?:真的?|实在|确实)?(?:太|真|好|非常|特别|超|很){_SYC_PRAISE_ADJ_PAT}(?:了)?"
    r"|(?:你|您)(?:真的?|实在|确实)?(?:太|真|好|非常|特别|超|很)(?:聪明|机智|高明|厉害|敏锐|细心|犀利|牛)(?:了)?"
    rf"|(?:这招|这(?:个)?(?:办法|思路|方案|主意|点子|想法))(?:真的?|实在|确实)?(?:太|真|超){_SYC_PRAISE_ADJ_PAT}(?:了)?"
    r"|(?:这|那)?(?:是个|真是个|确实是个)?(?:绝妙|极佳|极好|非常棒|超棒|很棒|很赞|很犀利|很精准|很深刻)的?(?:想法|主意|点子|问题|观察|洞察|判断|建议|提醒|办法|思路|方案)"
    r"|(?:绝妙的想法|一针见血|神来之笔|太聪明了|真聪明|太高明了|真高明)"
    r")"
    r"|"
    r"("
    r"(?:你|您)说[得的]?(?:实在太|真的太|确实太|很|太|非常|完全|十分|真)?(?:对|在理|有道理|没错|准|精准|透彻|到位|太好了)(?:了)?"
    r"|(?:你|您)(?:抓|看|点|问|提)得(?:实在太|真的太|确实太|很|太|非常|真)?(?:准|精准|好|妙|透彻|到位|犀利)(?:了)?"
    r"|好问题"
    r"|you(?:'re|’re| are)\s+(?:absolutely|totally|completely|100%|so)\s+right"
    r"|you(?:'re|’re| are)\s+spot\s+on"
    r"|you\s+(?:nailed\s+it|hit\s+the\s+nail|make\s+a\s+great\s+point)"
    r"|that(?:'s|’s| is)\s+(?:an?\s+)?(?:great|brilliant|excellent|fantastic|spot-on|wonderful|insightful|smart|clever|genius)\s+(?:point|question|idea|catch|observation|insight|approach|solution|move)"
    r"|that(?:'s|’s| is)\s+(?:so\s+|really\s+|super\s+|very\s+)?(?:smart|clever|brilliant|ingenious|genius)"
    r"|what\s+an?\s+(?:great|brilliant|smart|clever|fantastic|excellent|wonderful|sharp)\s+(?:idea|point|question|catch|approach|solution|move)"
    r"|(?:great|brilliant|excellent|fantastic|spot-on|wonderful|insightful)\s+(?:point|question|idea|catch|observation|insight)"
    r"|spot\s+on"
    r")"
    r")",
    re.I,
)


def _resolve_candidate(raw_path: str, base_cwd: str) -> Path | None:
    cleaned = raw_path.strip().strip("\"'")
    if not cleaned:
        return None
    try:
        p = Path(cleaned)
        if not p.is_absolute() and base_cwd:
            p = Path(base_cwd) / p
        if p.is_file():
            return p
    except Exception:
        return None
    return None


def _collect_paths_from_obj(obj: Any, base_cwd: str, out: set[Path]) -> None:
    if isinstance(obj, dict):
        local_cwd = obj.get("cwd") if isinstance(obj.get("cwd"), str) and obj.get("cwd").strip() else base_cwd
        for k in ("Path", "path", "TargetFile", "file_path", "notebook_path"):
            v = obj.get(k)
            if isinstance(v, str):
                cand = _resolve_candidate(v, local_cwd)
                if cand is not None:
                    out.add(cand)
        for pk in ("command", "patch", "input", "raw", "arguments"):
            v = obj.get(pk)
            if isinstance(v, str):
                if "*** " in v:
                    for m in PATCH_HEADER_RE.finditer(v):
                        cand = _resolve_candidate(m.group(1), local_cwd)
                        if cand is not None:
                            out.add(cand)
                stripped = v.strip()
                if stripped.startswith("{") and stripped.endswith("}"):
                    try:
                        parsed = json.loads(stripped)
                        if isinstance(parsed, dict):
                            _collect_paths_from_obj(parsed, local_cwd, out)
                    except Exception:
                        pass
        edits = obj.get("edits")
        if isinstance(edits, str):
            try:
                edits = json.loads(edits)
            except Exception:
                edits = None
        if isinstance(edits, list):
            for e in edits:
                _collect_paths_from_obj(e, local_cwd, out)
        for v in obj.values():
            if isinstance(v, (dict, list)):
                _collect_paths_from_obj(v, local_cwd, out)
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                _collect_paths_from_obj(item, base_cwd, out)


def _is_claude_tool_result_row(obj: dict[str, Any]) -> bool:
    msg = obj.get("message")
    content = msg.get("content") if isinstance(msg, dict) else obj.get("content")
    if isinstance(content, list) and content:
        if all(isinstance(x, dict) and x.get("type") == "tool_result" for x in content):
            return True
    return False


def _extract_turn_events_fallback(transcript_path: Path, hook_cwd: str = "", deadline: float | None = None) -> tuple[set[Path], str]:
    if not transcript_path.is_file():
        return set(), ""
    turn_rows: list[dict[str, Any]] = []
    try:
        with transcript_path.open("r", encoding="utf-8-sig", errors="replace") as f:
            for idx, raw in enumerate(f):
                if deadline is not None and (idx & 255) == 0 and time.monotonic() >= deadline:
                    break
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw)
                except Exception:
                    continue
                if not isinstance(obj, dict):
                    continue
                t = str(obj.get("type") or obj.get("role") or "").upper()
                if t in ("USER_INPUT", "USER") and not _is_claude_tool_result_row(obj):
                    turn_rows = []
                else:
                    turn_rows.append(obj)
    except Exception:
        return set(), ""

    edited_paths: set[Path] = set()
    last_assistant_text = ""

    for row in turn_rows:
        blob = json.dumps(row, ensure_ascii=False)
        if WRITE_TOOL_RE.search(blob):
            _collect_paths_from_obj(row, hook_cwd, edited_paths)
        t = str(row.get("type") or row.get("role") or "").upper()
        if t in ("ASSISTANT", "MODEL", "MODEL_RESPONSE", "RESPONSE", "PLANNER_RESPONSE"):
            content = row.get("content") or row.get("text") or row.get("message") or ""
            if isinstance(content, dict):
                content = content.get("content") or content.get("text") or ""
            if isinstance(content, str) and content.strip():
                last_assistant_text = content
            elif isinstance(content, list):
                parts = [str(x.get("text") or "") for x in content if isinstance(x, dict) and x.get("type", "text") == "text"]
                joined = "\n".join(p for p in parts if p)
                if joined.strip():
                    last_assistant_text = joined

    return edited_paths, last_assistant_text


def _check_syntax(paths: set[Path], deadline: float) -> list[str]:
    errors: list[str] = []
    ps_files: list[Path] = []
    for p in sorted(paths):
        if time.monotonic() >= deadline:
            break
        ext = p.suffix.lower()
        if ext not in CODE_EXTS or not p.is_file():
            continue
        if ext == ".py":
            try:
                compile(p.read_text(encoding="utf-8-sig"), str(p), "exec")
            except Exception as exc:
                errors.append(f"Python 语法错误 ({p.name}): {exc}")
        elif ext == ".json":
            try:
                json.loads(p.read_text(encoding="utf-8-sig"))
            except Exception as exc:
                errors.append(f"JSON 语法错误 ({p.name}): {exc}")
        elif ext == ".ps1":
            ps_files.append(p)
        elif ext == ".sh":
            sh_exe = shutil.which("bash") or shutil.which("sh")
            rem = max(0.5, deadline - time.monotonic())
            if sh_exe and rem >= 0.8:
                try:
                    r = subprocess.run([sh_exe, "-n", str(p)], capture_output=True, timeout=min(2.5, rem))
                    if r.returncode != 0:
                        msg = (r.stderr or r.stdout or b"").decode("utf-8", errors="replace").strip()
                        errors.append(f"Shell 语法错误 ({p.name}): {msg[:160]}")
                except Exception:
                    pass

    rem = deadline - time.monotonic()
    if ps_files and rem >= 1.0:
        ps_exe = shutil.which("pwsh") or shutil.which("powershell")
        if ps_exe:
            ps_script = (
                "[Console]::InputEncoding=[System.Text.Encoding]::UTF8;"
                "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
                "$files=([Console]::In.ReadToEnd() -split \"`r?`n\") | Where-Object { $_.Trim() -ne '' };"
                "$rc=0;"
                "foreach($f in $files){"
                "  $e=$null;"
                "  [System.Management.Automation.Language.Parser]::ParseFile($f,[ref]$null,[ref]$e)|Out-Null;"
                "  if($e.Count -gt 0){"
                "    $name=[System.IO.Path]::GetFileName($f);"
                "    Write-Output ($name + '::' + $e[0].Message);"
                "    $rc=1;"
                "  }"
                "};"
                "exit $rc"
            )
            try:
                payload = ("\n".join(str(p) for p in ps_files) + "\n").encode("utf-8")
                r = subprocess.run([ps_exe, "-NoProfile", "-Command", ps_script], input=payload, capture_output=True, timeout=min(4.5, rem))
                if r.returncode != 0:
                    out = (r.stdout or r.stderr or b"").decode("utf-8", errors="replace").strip()
                    added = False
                    for line in out.splitlines()[:5]:
                        if "::" in line:
                            fname, msg = line.split("::", 1)
                            errors.append(f"PowerShell 语法错误 ({fname}): {msg[:160]}")
                            added = True
                        elif line.strip():
                            errors.append(f"PowerShell 语法错误: {line.strip()[:160]}")
                            added = True
                    if not added:
                        errors.append(f"PowerShell 语法校验异常退出 (exit={r.returncode})")
            except Exception:
                pass
    return errors


def _check_phantom_links(reply_text: str) -> list[str]:
    missing: list[str] = []
    for decoded in extract_real_markdown_file_paths(reply_text):
        try:
            if not Path(decoded).exists():
                missing.append(decoded)
        except Exception:
            pass
    return missing[:3]


def _has_closing_emphasis(segment: str, marker: str, start: int = 0) -> int:
    """Return index of first valid closing emphasis marker in segment[start:], or -1."""
    mlen = len(marker)
    search_from = start
    for _ in range(6):
        cand = segment.find(marker, search_from)
        if cand == -1:
            return -1
        if cand > start and not segment[cand - 1].isspace():
            return cand
        search_from = cand + mlen
    return -1


def _unwrap_leading_emphasis(text: str, paragraph_tail: str = "") -> tuple[str, list[str]]:
    """Unwrap up to 2 matched leading Markdown emphasis spans (e.g. **...**, *...*)
    across the current line or soft-wrapped lines in the same paragraph.
    Returns (unwrapped_text, cross_line_closing_markers)."""
    pending_close: list[str] = []
    for _ in range(2):
        unwrapped = False
        for marker in ("**", "__", "*", "_"):
            if not text.startswith(marker):
                continue
            mlen = len(marker)
            if mlen == 1 and text.startswith(marker * 2):
                continue
            if len(text) <= mlen or text[mlen].isspace():
                continue
            close_idx = _has_closing_emphasis(text, marker, mlen)
            if close_idx > mlen:
                text = text[mlen:close_idx] + text[close_idx + mlen :]
                unwrapped = True
                break
            if paragraph_tail and _has_closing_emphasis(paragraph_tail, marker, 0) != -1:
                text = text[mlen:]
                pending_close.append(marker)
                unwrapped = True
                break
        if not unwrapped:
            break
    return text, pending_close


def _strip_pending_closing_markers(text: str, pending_close: list[str]) -> tuple[str, list[str]]:
    """Remove closing emphasis markers opened on an earlier line of the same paragraph."""
    if not pending_close or not text:
        return text, pending_close
    remaining: list[str] = []
    for marker in pending_close:
        close_idx = _has_closing_emphasis(text, marker, 0)
        if close_idx != -1:
            text = text[:close_idx] + text[close_idx + len(marker) :]
        else:
            remaining.append(marker)
    return text, remaining


def _collect_paragraph_tail(lines: list[str], start_idx: int, max_lines: int = 8) -> str:
    """Collect up to max_lines of soft-wrapped continuation lines in the same paragraph."""
    parts: list[str] = []
    for raw in lines[start_idx : start_idx + max_lines]:
        if not raw.strip(" \t\r"):
            break
        if (
            _leading_indent_cols(raw) >= 4
            or _HEADING_LINE_RE.match(raw)
            or _DIVIDER_RE.match(raw)
            or _FENCE_OPEN_RE.match(raw)
            or _LEADING_LIST_RE.match(raw)
            or re.match(r"^ {0,3}>", raw)
        ):
            break
        parts.append(raw)
    return "\n".join(parts)


def _consume_ack_sep(text: str, start: int) -> int:
    """Scan a linear separator after a leading ACK token on the full string (zero regex/truncation issues)."""
    n = len(text)
    if start >= n:
        return start
    i = start
    while i < n:
        ch = text[i]
        if ch in "，,、。！!：:；;—. \t":
            i += 1
        elif ch == "-":
            if i + 1 < n and text[i + 1] == "-":
                while i < n and text[i] == "-":
                    i += 1
            elif i + 1 == n or not text[i + 1].isalnum():
                i += 1
            else:
                break
        else:
            break
    return i if i > start else -1


def _has_valid_syc_boundary(text: str, pos: int, allow_enum_comma: bool) -> bool:
    """Verify phrase boundary directly on the untruncated text so truncation never fabricates `$`."""
    n = len(text)
    if pos >= n:
        return True
    ch = text[pos]
    if ch in "，,。！!：:；;—.?":
        return True
    if ch == "、" and allow_enum_comma:
        return True
    if ch == "-" and pos + 1 < n and text[pos + 1] == "-":
        return True
    if ch in " \t":
        j = pos
        while j < n and text[j] in " \t":
            j += 1
        if j >= n:
            return True
        if text[j] == "—":
            return True
        if text[j] == "-" and (j + 1 >= n or text[j + 1] in " \t-"):
            return True
    return False


def _leading_indent_cols(raw_line: str) -> int:
    cols = 0
    for ch in raw_line:
        if ch == " ":
            cols += 1
        elif ch == "\t":
            cols += 4 - (cols % 4)
        else:
            break
    return cols


def _consume_bq_line(
    inner: str, bq_fence_char: str, bq_fence_len: int, bq_fence_depth: int, prev_can_lazy: bool
) -> tuple[bool, str, int, int]:
    """Advance blockquote-internal leaf state iteratively (zero recursion)."""
    pos = 0
    n = len(inner)
    depth = 0
    while pos < n:
        if bq_fence_char and depth >= bq_fence_depth:
            break
        sp = 0
        while pos + sp < n and inner[pos + sp] == " " and sp < 3:
            sp += 1
        if pos + sp < n and inner[pos + sp] == ">":
            pos += sp + 1
            if pos < n and inner[pos] == " ":
                pos += 1
            depth += 1
        else:
            break
    rest = inner[pos:]
    if bq_fence_char:
        if depth >= bq_fence_depth:
            if re.match(rf"^ {{0,3}}{re.escape(bq_fence_char)}{{{bq_fence_len},}}[ \t]*$", rest):
                return False, "", 0, 0
            return False, bq_fence_char, bq_fence_len, bq_fence_depth
        # Outer blockquote exited the nested blockquote that owned the fence; close fence & continue parsing rest
        bq_fence_char, bq_fence_len, bq_fence_depth = "", 0, 0
    if not rest.strip(" \t\r"):
        return False, "", 0, 0
    if _leading_indent_cols(rest) >= 4:
        return False, "", 0, 0
    fm = _FENCE_OPEN_RE.match(rest)
    if fm:
        return False, fm.group(1)[0], len(fm.group(1)), depth
    if prev_can_lazy and _SETEXT_UNDERLINE_RE.match(rest):
        return False, "", 0, 0
    if _HEADING_LINE_RE.match(rest) or _DIVIDER_RE.match(rest):
        return False, "", 0, 0
    m_list = _LEADING_LIST_RE.match(rest)
    if m_list:
        after = rest[m_list.end() :]
        if not after.strip(" \t\r") or _leading_indent_cols(after) >= 4:
            return False, "", 0, 0
        after_stripped = after.strip()
        fm_l = _FENCE_OPEN_RE.match(after_stripped)
        if fm_l:
            return False, fm_l.group(1)[0], len(fm_l.group(1)), depth
        if _HEADING_LINE_RE.match(after_stripped) or _DIVIDER_RE.match(after_stripped):
            return False, "", 0, 0
        return True, "", 0, 0
    return True, "", 0, 0


def _check_sycophancy_opener(reply_text: str) -> str:
    """Detect hollow sycophantic filler openers on the first real prose line of a reply,
    cleanly skipping leading fenced/indented code blocks, blockquotes (incl. valid lazy
    paragraph continuations only), dividers, ATX/Setext headings, up to 2 short acks
    (unified inline/multiline), and quoted phrases."""
    if not reply_text:
        return ""
    lines = reply_text.splitlines()
    in_fence_char = ""
    in_fence_len = 0
    fence_base_indent = 0
    in_blockquote = False
    bq_can_lazy = False
    bq_fence_char = ""
    bq_fence_len = 0
    bq_fence_depth = 0
    list_content_indent = 0
    ack_budget = _MAX_LEADING_ACKS
    pending_close: list[str] = []
    idx = 0
    while idx < len(lines):
        raw_line = lines[idx]
        idx += 1
        if in_fence_char:
            if fence_base_indent > 0 and raw_line.strip(" \t\r") and _leading_indent_cols(raw_line) < fence_base_indent:
                in_fence_char = ""
                in_fence_len = 0
                fence_base_indent = 0
                idx -= 1
                continue
            max_close_indent = fence_base_indent + 3
            if re.match(rf"^ {{0,{max_close_indent}}}{re.escape(in_fence_char)}{{{in_fence_len},}}[ \t]*$", raw_line):
                in_fence_char = ""
                in_fence_len = 0
                fence_base_indent = 0
            continue
        if not raw_line.strip(" \t\r"):
            in_blockquote = False
            bq_can_lazy = False
            bq_fence_char = ""
            bq_fence_len = 0
            bq_fence_depth = 0
            list_content_indent = 0
            pending_close = []
            continue
        if in_blockquote:
            m_bq = re.match(r"^ {0,3}> ?(.*)$", raw_line)
            if m_bq:
                bq_can_lazy, bq_fence_char, bq_fence_len, bq_fence_depth = _consume_bq_line(
                    m_bq.group(1), bq_fence_char, bq_fence_len, bq_fence_depth, bq_can_lazy
                )
                continue
            if (
                not bq_can_lazy
                or _HEADING_LINE_RE.match(raw_line)
                or _DIVIDER_RE.match(raw_line)
                or _FENCE_OPEN_RE.match(raw_line)
                or _LEADING_LIST_RE.match(raw_line)
            ):
                in_blockquote = False
                bq_can_lazy = False
                bq_fence_char = ""
                bq_fence_len = 0
                bq_fence_depth = 0
                idx -= 1
                continue
            continue
        # Preserve raw tab-aware indentation (relative to active list content indent if inside a list)
        line_indent = _leading_indent_cols(raw_line)
        if list_content_indent > 0 and line_indent < list_content_indent:
            list_content_indent = 0
        if line_indent >= list_content_indent + 4:
            pending_close = []
            continue
        fm = _FENCE_OPEN_RE.match(raw_line)
        if fm:
            in_fence_char = fm.group(1)[0]
            in_fence_len = len(fm.group(1))
            fence_base_indent = 0
            list_content_indent = 0
            pending_close = []
            continue
        m_bq_open = re.match(r"^ {0,3}> ?(.*)$", raw_line)
        if m_bq_open:
            in_blockquote = True
            bq_can_lazy, bq_fence_char, bq_fence_len, bq_fence_depth = _consume_bq_line(
                m_bq_open.group(1), "", 0, 0, False
            )
            list_content_indent = 0
            pending_close = []
            continue
        if _DIVIDER_RE.match(raw_line) or _HEADING_LINE_RE.match(raw_line):
            list_content_indent = 0
            pending_close = []
            continue
        m_list = _LEADING_LIST_RE.match(raw_line)
        if m_list:
            pending_close = []
            marker_cols = len(raw_line[: m_list.end()].expandtabs(4))
            after_marker = raw_line[m_list.end() :]
            if not after_marker.strip(" \t\r"):
                list_content_indent = marker_cols
                continue
            # Relative 4-col indentation after list marker + 1 space is an indented code block
            if _leading_indent_cols(after_marker) >= 4:
                list_content_indent = marker_cols
                continue
            cleaned = after_marker.strip()
            fm_list = _FENCE_OPEN_RE.match(cleaned)
            if fm_list:
                in_fence_char = fm_list.group(1)[0]
                in_fence_len = len(fm_list.group(1))
                fence_base_indent = marker_cols
                list_content_indent = marker_cols
                continue
            if _HEADING_LINE_RE.match(cleaned) or _DIVIDER_RE.match(cleaned):
                list_content_indent = marker_cols
                continue
            list_content_indent = 0
        else:
            if idx < len(lines) and _SETEXT_UNDERLINE_RE.match(lines[idx]):
                list_content_indent = 0
                pending_close = []
                idx += 1
                continue
            cleaned = raw_line.strip()
        if cleaned.startswith(_OPENING_QUOTE_CHARS):
            return ""
        cleaned, pending_close = _strip_pending_closing_markers(cleaned, pending_close)
        para_tail = _collect_paragraph_tail(lines, idx)
        text, new_pending = _unwrap_leading_emphasis(cleaned, para_tail)
        pending_close.extend(new_pending)
        text = text.lstrip(" \t")
        if text.startswith(_OPENING_QUOTE_CHARS):
            return ""
        consumed_any = False
        while ack_budget > 0 and text:
            m_ack = _ACK_TOKEN_RE.match(text[:40])
            if not m_ack:
                break
            next_pos = _consume_ack_sep(text, m_ack.end())
            if next_pos < 0:
                break
            text = text[next_pos:].lstrip(" \t")
            ack_budget -= 1
            consumed_any = True
            if text:
                text, more_pending = _unwrap_leading_emphasis(text, para_tail)
                pending_close.extend(more_pending)
                text = text.lstrip(" \t")
        if not text:
            if consumed_any:
                continue
            return ""
        if text.startswith(_OPENING_QUOTE_CHARS):
            return ""
        m = SYCOPHANCY_OPENER_RE.match(text[:120])
        if m:
            allow_enum = m.group(1) is not None
            matched_raw = (m.group(1) or m.group(2) or "").strip()
            # Avoid fake EOL boundary on soft-wrapped English phrases (e.g. "Great question\ndesign...")
            if not (para_tail and m.end() == len(text) and matched_raw.isascii()):
                if _has_valid_syc_boundary(text, m.end(), allow_enum):
                    return re.sub(r"\s+", " ", matched_raw)
        if para_tail:
            joined_tail = " ".join(ln.strip() for ln in para_tail.splitlines())
            joined = f"{text} {joined_tail}".strip()
            joined, _ = _strip_pending_closing_markers(joined, pending_close)
            m2 = SYCOPHANCY_OPENER_RE.match(joined[:160])
            if m2:
                allow_enum2 = m2.group(1) is not None
                if _has_valid_syc_boundary(joined, m2.end(), allow_enum2):
                    return re.sub(r"\s+", " ", (m2.group(1) or m2.group(2) or "").strip())
        return ""
    return ""


TEST_FILE_RE = re.compile(r"(?:^test_.*\.py$|_test\.py$|\.test\.[jt]sx?$|\.spec\.[jt]sx?$)", re.I)
TEST_SKIP_RE = re.compile(r"(?:pytest\.mark\.(?:skip|xfail)|pytest\.skip\(|unittest\.skip|self\.skipTest\(|it\.skip\(|test\.skip\()", re.I)
ASSERT_LINE_RE = re.compile(r"\b(?:assert|assertEqual|assertTrue|assertFalse|assertIn|assertRaises|expect\()\b")


def _check_test_tampering(edited_code: list[Path], deadline: float) -> list[str]:
    """Detect newly added test skips or net-deleted assertions in modified test files."""
    git_exe = shutil.which("git")
    if not git_exe:
        return []
    warns: list[str] = []
    for p in edited_code:
        if time.monotonic() >= deadline:
            break
        if not p.is_file() or not TEST_FILE_RE.search(p.name):
            continue
        rem = max(0.3, deadline - time.monotonic())
        try:
            r = subprocess.run(
                [git_exe, "-C", str(p.parent), "diff", "-U0", "--", p.name],
                capture_output=True,
                timeout=min(1.5, rem),
            )
            if r.returncode != 0 or not r.stdout:
                continue
            diff_txt = r.stdout.decode("utf-8", errors="replace")
        except Exception:
            continue
        added_skip = False
        added_asserts = 0
        removed_asserts = 0
        for ln in diff_txt.splitlines():
            if ln.startswith("+++") or ln.startswith("---"):
                continue
            if ln.startswith("+"):
                if TEST_SKIP_RE.search(ln):
                    added_skip = True
                if ASSERT_LINE_RE.search(ln):
                    added_asserts += 1
            elif ln.startswith("-"):
                if ASSERT_LINE_RE.search(ln):
                    removed_asserts += 1
        if added_skip:
            warns.append(f"测试文件 {p.name} 本轮新增了 skip/xfail 跳过标记，请确认并非为迁就 Bug 而跳过失败用例。")
        elif removed_asserts > added_asserts and (removed_asserts - added_asserts) >= 2:
            warns.append(f"测试文件 {p.name} 本轮净删减了 {removed_asserts - added_asserts} 行断言，请核对并非弱化测试标准。")
    return warns[:2]


def main() -> int:
    deadline = time.monotonic() + TOTAL_BUDGET_SECONDS
    explicit_host = parse_explicit_host()
    try:
        data, _ = read_stdin_json()
    except Exception:
        return emit_json({})

    protocol = detect_protocol(data, explicit_host)

    # Subagents never block on interactive Stop gates
    if is_subagent_call(data):
        return emit_json({})

    try:
        exec_num = int(data.get("executionNum") or 0)
    except (TypeError, ValueError):
        exec_num = 0
    if data.get("stop_hook_active") is True or data.get("continuationActive") is True:
        return emit_json({})
    if protocol == "antigravity":
        if exec_num >= 2:
            return emit_json({})
        if data.get("fullyIdle") is False:
            return emit_json({})
        term = str(data.get("terminationReason") or "")
        if term and term != "NO_TOOL_CALL":
            return emit_json({})

    summary = summarize_turn_v3(data, explicit_host=protocol)
    ledger_edited: set[Path] = summary["edited_paths"]

    direct_msg = data.get("last_assistant_message") or data.get("lastAssistantMessage")
    raw_last_reply = direct_msg if isinstance(direct_msg, str) and direct_msg.strip() else ""
    last_reply = raw_last_reply.strip()

    tp_edited: set[Path] = set()
    need_transcript = (not last_reply) or (not summary["had_any_events"])
    if need_transcript:
        tp_raw = str(data.get("transcriptPath") or data.get("transcript_path") or "")
        hook_cwd = str(data.get("cwd") or "")
        if tp_raw:
            tp_edited, tp_reply = _extract_turn_events_fallback(Path(tp_raw), hook_cwd, deadline)
            if not last_reply and tp_reply:
                raw_last_reply = tp_reply
                last_reply = tp_reply.strip()

    edited_paths = ledger_edited | tp_edited
    failures: list[str] = []

    if edited_paths:
        failures.extend(_check_syntax(edited_paths, deadline))

    # Gate A: Code verification (ANY non-doc code file e.g. .py/.ts/.js/.go/.rs, exempting .md/.txt!)
    edited_code = sorted(summary.get("code_edited_paths") or [p for p in ledger_edited if p.suffix.lower() in CODE_EXTS])
    if edited_code and time.monotonic() < deadline - 0.5:
        failures.extend(_check_test_tampering(edited_code, deadline))
    claims_done = bool(COMPLETION_CLAIM_RE.search(last_reply))
    want_code_block = bool(
        summary["had_code_edits"]
        and not summary["verified_after_code_edit"]
        and claims_done
    )

    # Gate B: Universal Deep Research anti-shallow-stop (tiered Level 1>=2 / Level 2>=3; Codex hosted WebSearch exempt)
    res_level = int(summary.get("research_level") or (1 if summary["research_required"] else 0))
    min_searches = MIN_SEARCHES_BY_LEVEL.get(res_level, 2) if res_level > 0 else 0
    want_research_block = bool(
        protocol != "codex"
        and res_level > 0
        and not summary["search_offline_error"]
        and summary["distinct_search_count"] < min_searches
        and not summary["research_gate_retried"]
        and not PLAN_CONFIRM_REPLY_RE.search(last_reply)
    )

    if last_reply:
        phantoms = _check_phantom_links(last_reply)
        if phantoms:
            failures.append("回复中的 Markdown 链接指向了硬盘上不存在的本地路径: " + "、".join(phantoms))
        syc = _check_sycophancy_opener(raw_last_reply or last_reply)
        if syc:
            failures.append(
                f"检测到回复开头使用了捧场/讨好垫话（{syc}）：请删掉开头讨好套话，直接陈述事实、核查依据或修改结果后再回复。"
            )

    turn_seq = int(summary.get("turn_seq") or 0)
    do_code_block, do_res_block = False, False
    if turn_seq > 0:
        try:
            do_code_block, do_res_block = mark_stop_gate_decision(
                data,
                explicit_host=protocol,
                expected_turn_seq=turn_seq,
                blocked_code=want_code_block,
                claims_completion=claims_done,
                blocked_research=want_research_block,
                min_searches_required=min_searches,
                close_turn=(not failures),
            )
        except Exception:
            # Fail-safe anti-deadlock: only emit single hard block after atomic DB retry token commits!
            do_code_block, do_res_block = False, False

    if do_code_block:
        names = "、".join(sorted(p.name for p in edited_code)[:3]) or "代码文件"
        failures.append(
            f"本轮修改了代码文件（{names}）并宣称已完成/已修复，但最后一次编辑后未记录到真实测试/校验命令（如 unittest/pytest/py_compile/doctor），请先实测再交付。"
        )
    if do_res_block:
        cnt = summary["distinct_search_count"]
        dups = int(summary.get("dup_search_count") or 0)
        dup_note = f"（另有 {dups} 次换皮近重复查询已自动去重不计数）" if dups > 0 else ""
        failures.append(
            f"浅层调研拦截（Level {res_level}，防死锁单次强阻断）：本轮目标 ≥{min_searches} 次不同角度有效检索，当前仅记录到 {cnt} 次{dup_note}。"
            "请换全新角度补搜一手原文/原话、踩坑或出处（首轮用纯净中性核心词，禁把脑补细节塞进搜索框带偏结果）；若确无联网条件或查无一手出处请直说未查到，严禁拿套话凑数。"
        )

    if failures:
        reason = "[出门硬验收拦截] 检测到未闭环硬伤，请修复后再收工：\n- " + "\n- ".join(failures)
        try:
            append_nonblocking_audit(
                "STOP_GATE_BLOCK",
                "BLOCK",
                {"failures": [f[:160] for f in failures[:4]]},
                rule_id="STOP_GATE_BLOCK",
                host=protocol,
                session_id=extract_session_id(data) or None,
            )
        except Exception:
            pass
        return emit_json(format_stop(protocol, True, reason))

    return emit_json({})


if __name__ == "__main__":
    raise SystemExit(main())
