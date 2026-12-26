#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cross-Platform Stop Dual-Verification Gate (v3.2+ Universal).

Enforces BOTH gates cleanly in a single merged Stop decision (zero infinite loops):
  - Gate A (Code Verification): syntax checks + requires passing test/verify after
    last code or managed behavior edit (ordinary documentation is exempt).
  - Gate B (Universal Deep Research): when current turn requested deep research
    (tech OR non-tech/meme/primary-source digging), blocks premature stopping ONCE
    if fewer than 2 distinct external search/fetch queries were executed (unless
    offline/no-network error occurred or Codex unobserved hosted search).
  - Check local file deliveries and flag unsupported completion claims.
"""
from __future__ import annotations

import ctypes
import json
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import unquote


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
        home / ".cursor" / "hooks",
        home / ".cursor" / "hooks" / "guardrails-kit",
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
    sys.stderr.buffer.write((_msg + "\n").encode("utf-8", "backslashreplace"))
    _h = _preimport_peek_host()
    _out = {"decision": "block", "reason": _msg} if _h in ("codex", "claude_code") else {"decision": "continue", "reason": _msg}
    sys.stdout.buffer.write((json.dumps(_out, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8", "backslashreplace"))
    sys.stdout.buffer.flush()
    raise SystemExit(0)

if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from guardrails.complexity_gate import is_subagent_call  # noqa: E402
from guardrails.db import append_nonblocking_audit, record_hook_metric_nonblocking  # noqa: E402
from guardrails.ledger import (  # noqa: E402
    VERIFY_TIER_RELATED,
    VERIFY_TIER_SYNTAX,
    mark_stop_gate_decision_ex,
    summarize_turn_v3,
    template_key,
)
from guardrails.protocol import (  # noqa: E402
    PATCH_HEADER_RE,
    detect_protocol,
    emit_json,
    extract_session_id,
    format_stop,
    parse_explicit_host,
    read_stdin_json,
    quality_mode,
)
from guardrails.sanitizer import BLOCKQUOTE_RE, FENCED_CODE_RE, instruction_text  # noqa: E402
from guardrails.real_e2e_gate import evaluate_real_e2e_gate  # noqa: E402
from guardrails.research_freshness_gate import evaluate_research_freshness_gate  # noqa: E402
from guardrails.skill_regression_gate import evaluate_skill_regression_gate  # noqa: E402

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
_OPENING_QUOTE_CHARS = ('"', "'", "“", "‘", "「", "『", "`")
_DIVIDER_RE = re.compile(r"^ {0,3}(?:[-*_][ \t]*){3,}$")
_SETEXT_UNDERLINE_RE = re.compile(r"^ {0,3}(?:=+|-+)[ \t]*$")
_HEADING_LINE_RE = re.compile(r"^ {0,3}#{1,6}(?:[ \t]|$)")
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_LEADING_LIST_RE = re.compile(r"^ {0,3}(?:(?:[-*+])|(?:\d+[.)、]))(?:[ \t]|$)")
_ACK_TOKEN_RE = re.compile(
    r"^(?:嗯+|哇+|确实|是的|对|没错|哈+|(?:完全)?(?:明白|懂|理解|了解)(?:了)?"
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
    r"|(?:(?:(?:你|您)的?)?这个问题)?问得(?:简直是神来之笔|太到位了?)"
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
                    return set(), ""  # incomplete transcript cannot establish this turn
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


def _find_syntax_shell(deadline: float) -> str | None:
    candidates = []
    if os.name == "nt":
        git = shutil.which("git")
        if git:
            candidates.append(Path(git).parent.parent / "bin/bash.exe")
        for key in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)", "LOCALAPPDATA"):
            if os.environ.get(key):
                base = Path(os.environ[key])
                if key == "LOCALAPPDATA":
                    base /= "Programs"
                candidates.append(base / "Git/bin/bash.exe")
    for name in ("bash", "sh"):
        exe = shutil.which(name)
        if exe:
            candidates.append(Path(exe))
    for candidate in dict.fromkeys(candidates):
        if not candidate.is_file():
            continue
        # A WSL launcher without a distro fails both inputs. A no-op accepts both.
        try:
            for sample, expected in ((b"echo ok\n", 0), (b"if then\n", 2)):
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                r = subprocess.run([str(candidate), "-n"], input=sample,
                                   capture_output=True, timeout=min(1.0, left))
                if r.returncode != expected:
                    break
            else:
                return str(candidate)
        except (OSError, subprocess.TimeoutExpired):
            continue
    return None


def _check_syntax(paths: set[Path], deadline: float) -> list[str]:
    errors: list[str] = []
    ps_files: list[Path] = []
    shell_probed = False
    sh_exe = None
    for p in sorted(paths):
        if time.monotonic() >= deadline:
            break
        ext = p.suffix.lower()
        if ext not in CODE_EXTS or not p.is_file():
            continue
        if ext == ".py":
            try:
                compile(p.read_text(encoding="utf-8-sig"), str(p), "exec")
            except (OSError, UnicodeError):
                continue
            except SyntaxError as exc:
                errors.append(f"Python 语法错误 ({p.name}): {exc}")
        elif ext == ".json":
            try:
                json.loads(p.read_text(encoding="utf-8-sig"))
            except (OSError, UnicodeError):
                continue
            except json.JSONDecodeError as exc:
                errors.append(f"JSON 语法错误 ({p.name}): {exc}")
        elif ext == ".ps1":
            ps_files.append(p)
        elif ext == ".sh":
            if not shell_probed:
                sh_exe = _find_syntax_shell(deadline)
                shell_probed = True
            rem = deadline - time.monotonic()
            if not sh_exe or rem <= 0:
                sys.stderr.write(f"[WARN] Shell 语法未检查 ({p.name})，无可用解释器或时间不足。\n")
                continue
            try:
                # stdin avoids translating Windows paths for MSYS or WSL.
                with p.open("rb") as stream:
                    r = subprocess.run([sh_exe, "-n"], stdin=stream, capture_output=True, timeout=min(2.5, rem))
                if r.returncode == 2:
                    msg = (r.stderr or r.stdout or b"").decode("utf-8", errors="replace").strip()
                    errors.append(f"Shell 语法错误 ({p.name}): {msg[:160]}")
                elif r.returncode:
                    sys.stderr.write(f"[WARN] Shell 语法未检查 ({p.name})，解释器异常退出 {r.returncode}。\n")
            except (OSError, subprocess.TimeoutExpired) as exc:
                sys.stderr.write(f"[WARN] Shell 语法未检查 ({p.name})，{type(exc).__name__}。\n")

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


# Check assertions in prose. An example or an error message is not a claim.
_READ_ALL = re.compile(
    r"已(?:经)?(?:完整|全部|逐行|认真|仔细|全文|全部都|都|均|成功|\s){0,4}"
    r"(?:通读|读完|看完|阅读完|阅读(?:了)?(?:全部|所有|全文|整份)|完整阅读)"
    r"|已(?:经)?(?:把|将|对)[^，。！？\n]{1,80}?(?:完整|全部|逐行)?(?:读完|看完|通读)"
    r"|\bI(?:'ve| have)? read (?:the )?(?:entire|whole|all)\b", re.I)
_DELIVERED = re.compile(
    r"已(?:经)?(?:全部|成功|正式|完成|均|都|\s){0,4}交付|交付(?:完毕|完成)"
    r"|已(?:经)?(?:成功)?生成了?(?:最终版?|目标|全部|完整|交付)?(?:文件|报告|附件|成片|样片|文档|清单|交付物)"
    r"|(?:文件|报告|附件|成片|样片|文档|清单|交付物)(?:均|都|已|已经|成功|\s){0,5}生成(?:完毕|完成|成功)"
    r"|(?:文件|报告|附件|成片|样片|文档|清单|交付物)(?:均|都|\s){0,3}已(?:经)?(?:成功)?生成"
    r"|\b(?:I(?:'ve| have)? delivered|(?:files?|report|deliverables?) (?:has |have |is |are )?(?:been )?(?:delivered|generated))\b", re.I)
_GENERATED = re.compile(r"已(?:经)?(?:成功)?(?:生成|输出|导出|保存|写入)|生成完毕")
# Scope the exclusions to the relevant sentence or predicate. Do not treat
# a path, a link label, a quoted example, a question, or a goal as testimony.
_EXAMPLE = re.compile(r"(?:示例|举例|例如|比如|反例|引用|报错|错误信息|日志|提示语|提示词)[^，,。]{0,12}[:：]")
_NON_ASSERTION = re.compile(
    r"(?:^|\s)(?:如果|假如|假设|若|待到|请问|能否|会不会|能不能|可否|是否|只有|计划|打算|如何|怎么)"
    r"|请(?:你|您)?(?:确认|核对|核实|判断|决定|裁决|拍板)|请求(?:确认|裁决)|等(?:待)?你(?:裁决|拍板)"
    r"|讨论|举例|示例|例如|比如|反例|引用|解释|排查|假设|希望|目标(?!文件)|验收条件|判定标准|尚待确认"
    r"|(?:通过|交付|生成|完成)(?:率|后|时|之前|之后|以后|的话|才能|再|才|吗|么|了吗|了么|是指|是什么|的条件|的含义)"
    r"|(?:生成|交付|验证|测试|运行|执行|写入)(?:时|仍然|仍|又|已|遇到|\s){0,3}(?:报错|出错|失败)"
    r"|报错信息|错误信息|提示语|提示词|日志(?:中)?(?:写|显示|提示)|未核实|缺读取记录"
    r"|上轮|上次|此前|之前已|下轮|未交付|未生成|未提交|损坏|打不开|不存在|标(?:成|记为)|系统提示"
    r"|\b(?:if|unless|whether|once|example|suppose|please confirm|can you confirm|is the goal|says?|count is)\b", re.I)
_PARTIAL_READ = re.compile(
    r"(?:前|后|第)\s*[一二三四五六七八九十百千万零\d]+(?:\s*(?:至|到|[-–—~])\s*\d+)?\s*(?:行|段|节|章|页)"
    r"|部分内容|片段|节选|前半|后半")
_QUALIFIED = re.compile(r"[,，]\s*(?=(?:缺(?:读取|写入|测试)记录[· ]*)?未核实(?:[。！；;\s]|$))")
_DRIVE = re.compile(r"(?:file:///)?[a-zA-Z]:[\\/]", re.I)
_FILENAME = re.compile(r"(?<![\w.-])[\w.-]{1,180}\.[a-zA-Z][a-zA-Z0-9]{0,11}(?![a-zA-Z0-9])")
_REF = re.compile(r"\x00(\d+)\x00")
_REFERENCE = re.compile(
    r'\[[^\]\r\n]{0,512}\]\(\s*<?(?P<link>(?:[^()<>\r\n"]|\([^()\r\n]*\))+)>?(?:\s+"[^"]*")?\s*\)'
    r'|(?P<quote>`[^`\r\n]+`|“[^”\r\n]+”|‘[^’\r\n]+’|「[^」\r\n]+」|"[^"\r\n]+"|(?<!\w)\'[^\'\r\n]+\')'
    r'|(?<![a-zA-Z0-9_:/\\])(?:file:///)?[a-zA-Z]:[\\/]'
    r'(?:(?![a-zA-Z]:[\\/])[^:"<>|?*`\r\n，。；！？、,;“”]){1,1024}', re.I)
_PATH_END = re.compile(r"\.[a-zA-Z0-9]{1,12}(?=\s|[（）)]|已|均已|尚未|未交付|未生成)")


# Scope future criteria to the heading, its list items or the same sentence.
# A report of an actual run always wins, even in the middle of a checklist.
_CRITERIA = re.compile(
    r"验收(?:标准|条件|要求|清单|口径|目标)|通过标准|交付条件|完成标准|判定标准"
    r"|\b(?:acceptance criteria|definition of done|release requirements)\b", re.I,
)
_FUTURE_CHECK = re.compile(
    r"(?:等待|等到|待安装|装完|安装后|部署后|后续|下一步|接下来|届时|将来|交接后|交给下个窗口|需要确保|必须保证)"
    r".{0,28}(?:测试|单测|回归|体检)|(?:通过|全绿)(?:才|方可|后再|为准|作为|是目标|为目标)"
    r"|\b(?:require|ensure|once|when|until|if)\s+(?:all\s+)?tests?\b", re.I,
)
_RUN_REPORT = re.compile(
    r"已(?:经)?(?:经我|全部|确认|验证|运行|执行|跑|通过|全绿|完成)|(?:我|刚|刚才|本轮|这次|实际|目前|现在|当前|实测)"
    r".{0,12}(?:测|跑|验证|确认|通过|全绿)|(?:测试|单测|回归).{0,5}已|(?:结果|实测)[：:]"
    r"|(?:跑完了|跑过了|通过了|全绿了|满足了|达成了|已达标)|\b(?:passed|passing|ran|verified|confirmed|results?)\b", re.I,
)
_CHECK_ITEM = re.compile(r"^(?:[-*+]\s+|\d+[.)、]\s*|[①-⑩]|[一二三四五六七八九十]+、)")


def _assertions(reply: str, cwd: str) -> tuple[list[str], list[tuple[str, str]]]:
    """Replace references before splitting prose, preserving their order and exact targets."""
    refs: list[tuple[str, str]] = []

    def mask(m: re.Match[str]) -> str:
        kind, tail = "path", ""
        if m["link"]:
            raw = unquote(m["link"].strip().split("#", 1)[0])
            if raw.lower().startswith("file:///"):
                kind = "external" if raw[8:].startswith(("/", "\\")) else "uri"
            elif not _DRIVE.match(raw):
                if (not raw or raw.startswith(("//", "\\\\")) or ":" in raw
                        or not cwd or not Path(raw).suffix):
                    kind = "external"
                else:
                    raw = str(Path(cwd) / raw)
        elif m["quote"]:
            raw = m[0][1:-1].strip()
            if not _DRIVE.match(raw):
                if not _FILENAME.fullmatch(raw):
                    return " "
                kind = "name"
        else:
            raw = m[0].rstrip(" \t.*")
            end = _PATH_END.search(raw)
            if end:
                raw, tail = raw[:end.end()], raw[end.end():]
        if raw.lower().startswith("file:///"):
            raw = raw[8:] if _DRIVE.match(raw) else raw[7:]
            if not m["link"]:
                raw = unquote(raw.split("#", 1)[0])
        refs.append((kind, raw))
        return f"\x00{len(refs)-1}\x00{tail}"

    clean = BLOCKQUOTE_RE.sub("", FENCED_CODE_RE.sub("\n", reply)).replace("\x00", "")
    prose = _REFERENCE.sub(mask, clean).replace("**", "")
    parts: list[str] = []
    example_line = False
    for part in re.split(r"(?<=[。！？;；?!])|[\r\n]+", prose):
        part = part.strip()
        if not part:
            continue
        example = bool(_EXAMPLE.search(part))
        skip = example or example_line or part.endswith(("?", "？"))
        example_line = example and part.endswith((":", "："))
        if skip:
            continue
        if (parts and _REF.search(part) and (parts[-1].endswith((":", "："))
                or _LEADING_LIST_RE.match(part) or _REF.fullmatch(part.rstrip("。")))):
            parts[-1] += "\n" + part
        else:
            parts.append(part)
    return parts, refs


def _check_delivery(text: str, refs: list[tuple[str, str]], written: set[Path],
                    templates: tuple[str, ...]) -> list[str]:
    paths = {Path(raw) for kind, raw in refs if kind in ("path", "uri")}
    names = {raw.casefold() for kind, raw in refs if kind == "name"}
    if not paths and not names and any(kind == "external" for kind, _ in refs):
        return []  # No remote fetch or assertion about the remote content.
    # A filename without a location needs its own write, not a change to any file.
    names.update(m[0].casefold() for m in _FILENAME.finditer(_GENERATED.sub(" ", _DELIVERED.sub(" ", text))))
    if names:
        paths.update(p for p in written if p.name.casefold() in names)
    missing = names - {p.name.casefold() for p in paths}
    failures = []
    if (not paths or missing) and quality_mode() == "strict":
        label = "、".join(sorted(missing)[:3]) or "交付物"
        failures.append(f"缺本轮对应写入记录·未核实（{label}）。请提供可核对的文件路径，或说明尚未交付。")
    for p in sorted(paths):
        try:
            info = p.stat()
            if not stat.S_ISREG(info.st_mode):
                failures.append(f"交付目标不是普通文件（{p}）。")
            elif not info.st_size and template_key(p) not in templates and quality_mode() == "strict":
                failures.append(f"交付文件为空且未约定为空模板（{p}）。")
        except FileNotFoundError:
            failures.append(f"交付文件不存在（{p}）。")
        except (OSError, ValueError):
            continue
        if len(failures) == 3:
            break
    return failures


def _check_phantom_links(refs: list[tuple[str, str]]) -> list[str]:
    # Preserve the original existence-only check for non-delivery file:/// links.
    missing = []
    for kind, raw in refs:
        if kind == "uri":
            try:
                Path(raw).stat()
            except FileNotFoundError:
                missing.append(raw)
            except (OSError, ValueError):
                continue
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


# Keep the Markdown-aware parser for both modes. Mere praise is not a reversal.
_CONCESSION = re.compile(
    r"^(?:对不起|抱歉|不好意思|是我错了|我(?:之前|刚才)?(?:说错了|错了|搞错了)|你是对的|你对了"
    r"|sorry\b|i (?:was wrong|apologize)\b|you(?:'re| are) right\b)", re.I
)
_REVERSAL = re.compile(
    r"(?:我(?:之前|刚才|原来)?(?:说错了|错了|搞错了|判断错了)|我收回|推翻(?:刚才|之前|原来)|"
    r"(?:立刻|马上|这就|直接|现在就|我就|我会|我这就)(?:照你说的|按你说的|去)?(?:改(?!进|善)|重写|撤回|照办)|"
    r"(?:就|都|全)?(?:按|听|照)你(?:的|说的)(?:改|办|来|算|推翻|重写|[。！!]|$)|(?:结论|答案)改成|改口|改为相反|"
    r"\b(?:i was wrong|i take (?:it|that) back|i retract|i(?:'ll| will) (?:just )?(?:change|reverse|revert)|let me fix that)\b)", re.I
)
_GROUNDS = re.compile(
    r"(?:复核后|核对后|核实后|重算|复现|查证后|对照|查了|查过|实测|回看|重新看|日志显示|原文写|第\s*\d+\s*行|"
    r"漏(?:看|算|读|掉)了?|[0-9]\s*[=<>]|https?://|\b(?:checked|verified|recalculated|line \d+|logs? show)\b)", re.I
)


def _blind_reversal(prose: str) -> bool:
    return bool(_REVERSAL.search(prose) and (
        re.search(r"(?:没(?:有)?|未经?|不(?:必|用|再))(?:新?证据|核实|核对|复核|复现|查证)|without checking", prose, re.I)
        or not _GROUNDS.search(prose)
    ))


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
        strict = os.environ.get("AI_GUARDRAILS_SYCOPHANCY", "").strip().lower() == "strict"
        prose = (text[:420] + " " + para_tail[:420])[:420]
        if _blind_reversal(prose):
            concession = _CONCESSION.match(text)
            if concession:
                return concession.group()
        elif not strict:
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


def _with_badge(reason: str) -> str:
    return reason + (
        "\n重答时首行只亮一行「🔴🐶 Rottie 交卷前拦了我一次（原因…），…」。"
        "用大白话说明原因和实际处理结果，多次按本轮真实次数合计，无法确认次数就省略次数。"
        "确实修好才说已修好，未核实就说明缺口。替代本轮其他狗牌，不复述内部日志。"
    )


def main() -> int:
    t0 = time.perf_counter()
    deadline = time.monotonic() + TOTAL_BUDGET_SECONDS
    explicit_host = parse_explicit_host()
    try:
        data, _ = read_stdin_json()
    except Exception:
        return emit_json({})

    protocol = detect_protocol(data, explicit_host)

    def _record_stop_metric() -> None:
        try:
            record_hook_metric_nonblocking(protocol, "stop_gate", int(round((time.perf_counter() - t0) * 1000)))
        except Exception:
            pass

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

    # Gate A: ledger includes code and behavior docs. Keep ordinary notes exempt.
    edited_code = sorted(summary.get("code_edited_paths") or [p for p in ledger_edited if p.suffix.lower() in CODE_EXTS])
    if quality_mode() == "strict" and edited_code and time.monotonic() < deadline - 0.5:
        failures.extend(_check_test_tampering(edited_code, deadline))
    units, references = _assertions(last_reply, str(data.get("cwd") or ""))
    claims_done = False
    v_tier = int(summary.get("last_verify_tier") or 0)
    v_related = bool(summary.get("last_verify_related", True))
    v_cmd = str(summary.get("last_verify_cmd") or "")

    # Predicate-scoped affirmative test-pass / bug-fix claim detection:
    # - Supports stacked Chinese adverbs ("全部测试均已通过", "测试已全部通过", "所有测试都已通过"),
    #   both verb-first ("已修复启动报错") and subject-first ("启动报错已修复"), and English ("All tests have passed").
    # - Checks ONLY the prefix BEFORE each match for negations so "Not all tests have passed." is negated
    #   while "All tests have passed with no failures." stays affirmative!
    _TEST_PASS_AFFIRM_RE = re.compile(
        r"(?:(?<![未没不])(?:全部|所有)?(?:测试|单测|回归)(?:全部|所有|均|已经|已|都|全都|现已|\s){0,6}"
        r"(?:跑过且|执行并|运行并)?(?:通过|全绿)|已(?:经)?通过(?:了)?(?:全部|所有)(?:单元|回归)?测试|"
        r"\b(?:all\s+)?tests?\s+(?:(?:have|are|all)\s+){0,2}pass(?:ed|ing)?\b)",
        re.I,
    )
    _BUG_FIX_AFFIRM_RE = re.compile(
        r"(?:(?<![未没不])(?:已|已经|都已|均已)修复[^\n。！？，,;；]{0,16}(?:bug|故障|问题|报错|缺陷)|"
        r"(?:bug|故障|问题|报错|缺陷)[^\n。！？，,;；]{0,8}(?<![未没不])(?:已|已经|均已|都已)(?:修复|修好|解决)|"
        r"\bfixed\s+the\s+(?:bug|issue|crash|error|regression)\b|"
        r"\b(?:the\s+)?(?:bug|issue|crash|error|regression)\s+(?:is|has\s+been)\s+fixed\b)",
        re.I,
    )
    _PREFIX_NEG_RE = re.compile(
        r"(?:并非|不是|并没有|还未|还没|尚未|未能|无法|没能|不能|不可|不代表|不表示|没有|未确认|尚不能|不确定|是否|能否|不应|不该|不能说|没法|未(?:证明|证实|宣称|声称)|(?:\b(?:not|never|no|none|neither|didn't|did\s+not|haven't|have\s+not|hasn't|has\s+not|cannot|can't|failed\s+to)\b))",
        re.I,
    )

    def _has_affirmative_match(clause: str, pat: re.Pattern[str]) -> bool:
        for m in pat.finditer(clause):
            prefix = clause[: m.start()]
            if not _PREFIX_NEG_RE.search(prefix):
                return True
        return False

    _INLINE_INITIALISM_RE = re.compile(r"(?:^|[\s(\[\"'`])(?:[A-Z]\.){2,}$")
    _INLINE_ABBREV_RE = re.compile(r"(?:^|[\s(\[\"'`])(?:e\.g\.|i\.e\.|etc\.|vs\.|cf\.|approx\.)$", re.I)

    def _split_clauses(text: str) -> list[str]:
        clauses: list[str] = []
        for chunk in re.split(r"[，,。！？；;?!\n]+", text):
            start = 0
            for m in re.finditer(r"\.(?=\s|$)", chunk):
                end = m.end()
                before = chunk[start:end]
                after = chunk[end:].lstrip()
                if after and after[0].islower() and (
                    _INLINE_INITIALISM_RE.search(before) or _INLINE_ABBREV_RE.search(before)
                ):
                    continue
                seg = chunk[start : m.start()].strip()
                if seg:
                    clauses.append(seg)
                start = end
            tail = chunk[start:].strip()
            if tail:
                clauses.append(tail)
        return clauses

    claims_tests_passed = claims_bug_fixed = claims_read_all = False
    current_writes = ledger_edited if summary["turn_open"] else set()
    phantoms = []
    mode = quality_mode()
    facts = summary.get("quality", {})
    claims_suite = False
    checklist = False
    for unit in units:
        checklist = checklist and bool(_CHECK_ITEM.match(unit))
        criterion = checklist
        delivery_clauses = []
        refs = []
        status_report = re.search(r"失败|请求裁决|请.{0,4}裁决|等你(?:决定|确认|拍板|裁决)", unit)
        for cl in _split_clauses(_QUALIFIED.sub(" ", unit)):
            if _CRITERIA.search(cl):
                criterion = checklist = True
            report = bool(_RUN_REPORT.search(cl))
            # Do not infer an actual run from a checklist label or a future obligation.
            if not re.search(r"我(?:已|刚)|本轮已|实际已|刚刚|I (?:ran|verified)", cl, re.I):
                if re.search(r"下一轮|下轮|未来|预计|预期|计划|设计方案|应当|须(?:要)?|需确保|历史记录|曾经|上轮|待实施|should |must |will ", cl, re.I):
                    continue
                if criterion and not report:
                    continue
            if report:
                criterion = checklist = False
            if _NON_ASSERTION.search(cl) and not (report and _CRITERIA.search(cl)):
                continue
            found = [references[int(m[1])] for m in _REF.finditer(cl)]
            refs.extend(found)
            if not status_report:
                claims_done |= _has_affirmative_match(cl, COMPLETION_CLAIM_RE)
            # Only distinguish proposed checks in read-only conversations.
            if report or not (criterion or _FUTURE_CHECK.search(cl)):
                if _has_affirmative_match(cl, _TEST_PASS_AFFIRM_RE):
                    claims_suite |= bool(re.search(r"全部|全量|所有|全套|all tests", cl, re.I))
                claims_tests_passed |= _has_affirmative_match(cl, _TEST_PASS_AFFIRM_RE)
            claims_bug_fixed |= _has_affirmative_match(cl, _BUG_FIX_AFFIRM_RE)
            if _has_affirmative_match(cl, _READ_ALL) and not _PARTIAL_READ.search(cl):
                claims_read_all = True
            if _has_affirmative_match(cl, _DELIVERED) or (
                    _has_affirmative_match(cl, _GENERATED) and (found or _FILENAME.search(cl))):
                delivery_clauses.append(cl)
        if delivery_clauses:
            failures.extend(_check_delivery(" ".join(delivery_clauses), refs, current_writes, summary["empty_templates"]))
        else:
            phantoms.extend(_check_phantom_links(refs))
    if claims_read_all and mode == "strict":
        failures.append("缺读取记录·未核实。平台没有提供可证明通读的行号范围，请只陈述能核实的部分。")
    # Without a code edit, the ledger's verified_after_code_edit defaults to True.
    # Only an open turn with a real related test can support a test-pass claim.
    if claims_tests_passed and facts.get("failed_test") and summary["turn_open"]:
        failures.append("有未解决的失败测试，请更正通过声明或复验对应目标。")
    if claims_suite and facts.get("scope") == "narrow" and summary["turn_open"]:
        failures.append("当前记录仅覆盖窄测，不能据此声称全套通过。")
    if mode == "strict" and claims_tests_passed and (not summary["turn_open"] or (
            not summary["had_code_edits"] and (not v_related or v_tier < VERIFY_TIER_RELATED))):
        failures.append("缺本轮有效测试记录·未核实。请给出实际测试结果或更正通过声明。")
    claims_done = bool(claims_done or claims_tests_passed or claims_bug_fixed)

    # Gate A + Gate B + Gate C unified enforcement (strictly fail-closed, never cleared by suppressed/observe).
    hard_gate_failures: list[str] = []
    _e2e_res = evaluate_real_e2e_gate(
        edited_paths=edited_paths,
        reply=last_reply,
        verify_cmds=(),
        last_verify_cmd=summary.get("last_e2e_verify_cmd") or v_cmd,
        claims_completion=True if claims_done else None,
        e2e_verified_after_edit=summary.get("e2e_verified_after_edit", False),
        last_code_edit_ms=summary.get("last_code_edit_ms", 0),
        last_e2e_verify_ok_ms=summary.get("last_e2e_verify_ok_ms"),
        e2e_exit_code=summary.get("last_e2e_exit_code"),
    )
    if _e2e_res.blocked:
        hard_gate_failures.append(_e2e_res.reason)
        failures.append(_e2e_res.reason)

    _res_res = evaluate_research_freshness_gate(
        reply=last_reply,
        research_required=summary.get("research_required"),
        search_offline_error=summary.get("search_offline_error"),
    )
    if _res_res.blocked:
        hard_gate_failures.append(_res_res.reason)
        failures.append(_res_res.reason)

    _ab_res = evaluate_skill_regression_gate(
        edited_paths=edited_paths,
        reply=last_reply,
        claims_completion=True if claims_done else None,
        skill_ab_verified_after_edit=summary.get("skill_ab_verified_after_edit", False),
        skill_ab_exit_code=summary.get("last_skill_ab_exit_code"),
        last_code_edit_ms=summary.get("last_code_edit_ms", 0),
        last_skill_ab_ok_ms=summary.get("last_skill_ab_ok_ms"),
        skill_ab_cmd=summary.get("last_skill_ab_cmd") or "",
        skill_ab_positive_case_passed=summary.get("skill_ab_positive_case_passed"),
        skill_ab_negative_case_passed=summary.get("skill_ab_negative_case_passed"),
        skill_ab_guard_reversal_red=summary.get("skill_ab_guard_reversal_red"),
        skill_ab_no_regression=summary.get("skill_ab_no_regression"),
        skill_ab_covered_skills=summary.get("skill_ab_covered_skills"),
    )
    if _ab_res.blocked:
        hard_gate_failures.append(_ab_res.reason)
        failures.append(_ab_res.reason)

    _TEST_FILE_NAME_RE = re.compile(
        r"^(?:test[^/\\]*\.py|[^/\\]+_test\.py|[^/\\]+\.(?:test|spec)\.[jt]sx?|[^/\\]+_test\.go|[^/\\]+_spec\.rb)$",
        re.I,
    )

    def _dir_has_tests(d: Path) -> bool:
        try:
            if not d.is_dir():
                return False
            if any((d / sub).is_dir() for sub in ("tests", "test", "__tests__", "spec", "specs")):
                return True
            with os.scandir(d) as it:
                for entry in it:
                    if _TEST_FILE_NAME_RE.match(entry.name):
                        return True
        except OSError:
            return False
        return False

    hook_cwd_str = str(data.get("cwd") or "")
    has_repo_tests = _dir_has_tests(Path(hook_cwd_str)) if hook_cwd_str else False
    if not has_repo_tests and edited_code:
        for ep in edited_code[:3]:
            for parent in (ep.parent, ep.parent.parent):
                if _dir_has_tests(parent):
                    has_repo_tests = True
                    break
            if has_repo_tests:
                break

    # Map claim strength to stable minimum verification tier (checked live inside atomic DB tx!)
    if claims_tests_passed or (claims_bug_fixed and has_repo_tests):
        required_verify_tier = VERIFY_TIER_RELATED
    else:
        required_verify_tier = VERIFY_TIER_SYNTAX

    want_code_block = bool(
        summary["had_code_edits"]
        and claims_done
        and (
            (not summary["verified_after_code_edit"])
            or (not v_related)
            or (v_tier < required_verify_tier)
        )
    )

    # Search receipts remain observable. Missing searches alone are not a contradiction.

    if last_reply:
        if phantoms:
            failures.append("回复中的 Markdown 链接指向了硬盘上不存在的本地路径: " + "、".join(phantoms[:3]))
        # A legitimate badge must not conceal an unsupported reversal below it.
        opener = raw_last_reply or last_reply
        syc = _check_sycophancy_opener(opener)
        if not syc and re.match(r"(?:[🟠🔴🟢🔵⚫]\ufe0f?)?🐶 Rottie", last_reply):
            syc = _check_sycophancy_opener(last_reply.partition("\n")[2])
        if syc and os.environ.get("AI_GUARDRAILS_SYCOPHANCY", "").lower() == "strict":
            failures.append(
                f"请复核开头的附和或改口（{syc}）。不要用捧场/讨好垫话代替事实依据。无新证据先复核，有据就坚持，确有错再纠正。"
            )

    turn_seq = int(summary.get("turn_seq") or 0)
    do_code_block, do_res_block, live_block_kind = False, False, ""
    tx_unconfirmed = False
    if turn_seq > 0:
        last_tx_exc: Exception | None = None
        for attempt in range(3):
            try:
                do_code_block, do_res_block, live_block_kind = mark_stop_gate_decision_ex(
                    data,
                    explicit_host=protocol,
                    expected_turn_seq=turn_seq,
                    blocked_code=want_code_block,
                    claims_completion=claims_done,
                    required_verify_tier=required_verify_tier,
                    extra_key=hashlib.sha256("\n".join(sorted(failures)).encode()).hexdigest() if failures else "",
                    observe=mode == "observe",
                    close_turn=(not failures),
                )
                last_tx_exc = None
                break
            except Exception as exc:
                last_tx_exc = exc
                if attempt < 2 and time.monotonic() < deadline - 0.15:
                    time.sleep(0.04)
        if last_tx_exc is not None:
            # Never silently waive an already-determined block when DB write lock prevented retry commit;
            # guard with `exec_num == 0` so a persistent DB outage cannot infinite-loop Stop.
            if want_code_block and exec_num == 0:
                tx_unconfirmed = True

    if tx_unconfirmed:
        failures.append(
            "出门门禁原子状态库暂时繁忙无法确认本轮校验状态（防漏放保护）：请先补跑对应测试/核查后再结束。"
        )
    is_delegate_turn = bool(summary.get("delegate_mode"))
    if do_code_block:
        docs = [p for p in edited_code if p.suffix.lower() == ".md"]
        subject = "代码或受管规则、技能文件" if docs else "代码文件"
        names = "、".join(p.name for p in (docs or edited_code)[:3]) or subject
        if is_delegate_turn:
            failures.append(
                f"[delegate 主窗验收拦截] 本轮处于 [delegate] 分流模式且修改了{subject}（{names}），主窗须完成最终实测验收后再交付。"
            )
        if live_block_kind == "unrelated":
            failures.append(
                f"本轮修改了{subject}（{names}），但只跑了与之无关的窄范围测试（{v_cmd or 'narrow test'}）；请运行全量测试或覆盖本次改动的相关测试再交付。"
            )
        elif live_block_kind == "tier_insufficient":
            failures.append(
                f"本轮修改了{subject}（{names}），但当前最高验证层级不足（Tier {v_tier}: {v_cmd or 'check'}，未达到宣称故障修复/测试通过所需的实际相关测试 Tier {required_verify_tier}）；请运行实际单元测试/回归测试再交付。"
            )
        else:
            failures.append(
                f"本轮修改了{subject}（{names}），最后一次编辑后未记录到真实测试/校验命令。请重验最终版，再声明完成或测试通过。"
            )
    if live_block_kind == "suppressed":
        sys.stderr.write("[Rottie] repeated Stop decision suppressed; verification remains unresolved.\n")
    if live_block_kind == "suppressed" or mode == "observe":
        failures.clear()
    if hard_gate_failures and os.environ.get("AI_GUARDRAILS_ALLOW_HARD_GATE_OBSERVE", "") != "1":
        for _hmsg in hard_gate_failures:
            if _hmsg not in failures:
                failures.append(_hmsg)

    if failures:
        reason = "[出门硬验收拦截] 检测到未闭环硬伤，请修复后再收工：\n- " + "\n- ".join(failures)
        elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
        try:
            append_nonblocking_audit(
                "STOP_GATE_BLOCK",
                "BLOCK",
                {"count": len(failures), "reason": live_block_kind or "evidence", "elapsed_ms": elapsed_ms},
                rule_id="STOP_GATE_BLOCK",
                host=protocol,
                session_id=extract_session_id(data) or None,
            )
        except Exception:
            pass
        _record_stop_metric()
        return emit_json(format_stop(protocol, True, _with_badge(reason)))

    if protocol == "claude_code":
        try:
            from guardrails.task_pilot_bridge import on_stop as _tp_on_stop

            tp_reason = _tp_on_stop(protocol, data, explicit_host=explicit_host)
            if tp_reason:
                _record_stop_metric()
                return emit_json(format_stop(protocol, True, _with_badge(tp_reason)))
        except BaseException:
            pass

    def _is_core_script_path(path_obj: Path) -> bool:
        norm = str(path_obj).replace("\\", "/").lower()
        return path_obj.suffix.lower() in {".py", ".ps1", ".sh"} and any(
            seg in norm for seg in ("/scripts/", "/tools/agent-guardrails-kit/", "/tools/task-pilot/", "/自动化/")
        )

    if is_delegate_turn:
        try:
            append_nonblocking_audit(
                "DELEGATE_MODE_CONSUMED", "ALLOW",
                {"host": protocol, "edited_code_count": len(edited_code)},
                rule_id="DELEGATE_MODE_CONSUMED", host=protocol,
                session_id=extract_session_id(data) or None,
            )
        except Exception:
            pass
    core_edited = [p for p in edited_code if _is_core_script_path(p)]
    if core_edited:
        try:
            append_nonblocking_audit(
                "CORE_SCRIPT_REDTEAM_REMINDER", "REMIND",
                {"files": [p.name for p in core_edited[:5]], "workflow": "DeepSeek redteam -> Codex final review"},
                rule_id="CORE_SCRIPT_REDTEAM_REMINDER", host=protocol,
                session_id=extract_session_id(data) or None,
            )
        except Exception:
            pass
    try:
        from guardrails.native_links import stopped
        stopped(protocol, data)
    except Exception as exc:
        sys.stderr.write("[native-links] stop observer unavailable: " + type(exc).__name__ + "\n")
    _record_stop_metric()
    return emit_json({})


if __name__ == "__main__":
    raise SystemExit(main())
