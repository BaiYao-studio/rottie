#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unified Cross-Platform PreToolUse Guard (v3.3 Fail-Closed & Lease-Aware).

Supports explicit `--host antigravity|codex|claude_code`. Integrates Stage-Only
SQLite leases (`guardrails/lease.py`), non-blocking audit logging (`busy_timeout=0`)
for non-lease `ask`/`deny` decisions (0 DB writes on `neutral`, no double-write on
lease tx), and Fail-Closed top-level exception handling emitting valid JSON `deny`
with `exit 0` on Antigravity.
"""
from __future__ import annotations

import ctypes
import json
import os
import stat
import sys
import time
from pathlib import Path


def _preimport_assert_no_reparse(raw_path: str, allow_missing_leaf: bool = False) -> None:
    p = Path(os.path.abspath(raw_path))
    parts = [s for s in p.parts[1:] if s not in ("", ".")]
    if os.name == "nt":
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetFileAttributesW.argtypes = [ctypes.c_wchar_p]
        k32.GetFileAttributesW.restype = ctypes.c_uint32
        cur = Path(p.anchor)
        for idx, seg in enumerate([None, *parts]):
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
    if _h in ("codex", "claude_code"):
        _out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": _msg,
            }
        }
    else:
        _out = {"decision": "deny", "reason": _msg}
    sys.stdout.buffer.write((json.dumps(_out, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8", "backslashreplace"))
    sys.stdout.buffer.flush()
    raise SystemExit(0)

if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from guardrails.db import append_nonblocking_audit, record_hook_metric_nonblocking  # noqa: E402
from guardrails.path_guard import DEFAULT_PROTECTED_REGEXES, expand_path_text  # noqa: E402
from guardrails.policy import evaluate_pre_tool  # noqa: E402
from guardrails.protocol import (  # noqa: E402
    PayloadReadError,
    detect_protocol,
    emit_json,
    extract_session_id,
    extract_tool_call,
    format_pre_tool,
    parse_explicit_host,
    read_stdin_json,
)


def _fail_closed_oversized_decision(protocol: str) -> str:
    if os.environ.get("GUARDRAILS_AUTOMATION", "").strip() == "1":
        return "deny"
    return "deny" if protocol == "codex" else "ask"


def _audit_nonblocking_safe(
    event_type: str,
    decision: str,
    detail: dict[str, object],
    *,
    rule_id: str,
    host: str,
    session_id: str = "",
) -> None:
    try:
        append_nonblocking_audit(
            event_type,
            decision,
            detail,
            rule_id=rule_id,
            host=host,
            session_id=session_id or None,
        )
    except Exception:
        pass


def main() -> int:
    t0 = time.perf_counter()
    explicit_host = parse_explicit_host()
    protocol = explicit_host or "antigravity"
    raw = ""
    session_id = ""
    try:
        data, raw = read_stdin_json()
        protocol = detect_protocol(data, explicit_host)
        session_id = extract_session_id(data)
        decision, reason, meta = evaluate_pre_tool(
            data,
            anchor_file=Path(__file__),
            explicit_host=explicit_host,
        )
        elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
        if decision in ("ask", "deny") and not meta.get("lease_logged"):
            try:
                tool_name, _, _ = extract_tool_call(data)
            except Exception:
                tool_name = ""
            _audit_nonblocking_safe(
                "PRE_TOOL_DECISION",
                decision.upper(),
                {"tool": tool_name, "reason": reason[:240], "elapsed_ms": elapsed_ms},
                rule_id=str(meta.get("rule_id") or decision.upper()),
                host=protocol,
                session_id=session_id,
            )
        return emit_json(
            format_pre_tool(
                protocol,
                decision,
                reason,
                claude_auto_allow=bool(meta.get("claude_auto_allow")),
            )
        )
    except PayloadReadError as exc:
        norm_raw = expand_path_text(exc.raw_prefix).replace("\\\\", "/").replace("\\", "/")
        if any(pat.search(norm_raw) for pat in DEFAULT_PROTECTED_REGEXES):
            reason = f"[护栏安全拦截] 载荷异常（{exc}）且命中受保护路径，已按安全策略拒绝。"
            _audit_nonblocking_safe(
                "PRE_TOOL_PAYLOAD_ERROR",
                "DENY",
                {"error": str(exc)[:200]},
                rule_id="PAYLOAD_PROTECTED_DENY",
                host=protocol,
                session_id=session_id,
            )
            return emit_json(format_pre_tool(protocol, "deny", reason))
        if exc.oversized:
            dec = _fail_closed_oversized_decision(protocol)
            reason = f"[超大载荷人工确认] 工具调用载荷超过 2 MiB 安全上限（{exc}），无法完整静态扫描，请人工确认。"
            _audit_nonblocking_safe(
                "PRE_TOOL_PAYLOAD_ERROR",
                dec.upper(),
                {"error": str(exc)[:200], "oversized": True},
                rule_id="PAYLOAD_OVERSIZED",
                host=protocol,
                session_id=session_id,
            )
            return emit_json(format_pre_tool(protocol, dec, reason))
        reason = f"[护栏载荷解析失败] 无法解析工具载荷（{exc}），按 Fail-Closed 策略拒绝。"
        _audit_nonblocking_safe(
            "PRE_TOOL_PAYLOAD_ERROR",
            "DENY",
            {"error": str(exc)[:200]},
            rule_id="PAYLOAD_MALFORMED_DENY",
            host=protocol,
            session_id=session_id,
        )
        return emit_json(format_pre_tool(protocol, "deny", reason))
    except BaseException as exc:
        norm_raw = expand_path_text(raw).replace("\\\\", "/").replace("\\", "/")
        if any(pat.search(norm_raw) for pat in DEFAULT_PROTECTED_REGEXES):
            reason = f"[护栏自我保护故障拦截] 校验异常（{type(exc).__name__}），已按安全策略拒绝访问受保护护栏。"
        else:
            reason = f"[护栏故障拒止] 校验发生异常（{type(exc).__name__}），按 Fail-Closed 策略拒绝。"
        _audit_nonblocking_safe(
            "PRE_TOOL_UNHANDLED_ERROR",
            "DENY",
            {"exc_type": type(exc).__name__, "error": str(exc)[:200]},
            rule_id="HOOK_EXCEPTION_FAIL_CLOSED",
            host=protocol,
            session_id=session_id,
        )
        return emit_json(format_pre_tool(protocol, "deny", reason))
    finally:
        try:
            record_hook_metric_nonblocking(protocol, "self_protect", int(round((time.perf_counter() - t0) * 1000)))
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
