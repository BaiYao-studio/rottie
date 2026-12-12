#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lightweight PostToolUse & PostToolUseFailure Ledger + Lease Settlement Hook (v3.2+).

Records edited file paths (with pure-doc `.md/.txt` exemption), verified test runs,
distinct external research queries/URLs, and settles IN_FLIGHT Stage-Only Lease
operations into `guardrails.db`. Always exits 0 with `{}`.
"""
from __future__ import annotations

import ctypes
import json
import os
import stat
import sys
from pathlib import Path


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


try:
    _PKG_ROOT = _preimport_verify_trusted_root(__file__)
except Exception as _trust_exc:
    _msg = f"[UNTRUSTED_HOOK_ROOT] 拒绝在非受信任目录或含重解析点路径加载 Hook（{_trust_exc}）。"
    sys.stderr.write(_msg + "\n")
    sys.stdout.write(json.dumps({"decision": "deny", "reason": _msg}, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    raise SystemExit(2)

if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from guardrails.ledger import record_post_tool  # noqa: E402
from guardrails.protocol import emit_json, parse_explicit_host, read_stdin_json  # noqa: E402


def main() -> int:
    explicit_host = parse_explicit_host()
    try:
        data, _ = read_stdin_json()
        record_post_tool(data, explicit_host=explicit_host)
    except Exception:
        pass
    return emit_json({})


if __name__ == "__main__":
    raise SystemExit(main())
