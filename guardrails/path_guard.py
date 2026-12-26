#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""Canonical path normalization & protected-root matching (v3.3 Windows/macOS/Linux).

Hardening in v3.3:
  - Complete `NEVER_UNLOCK` trust entrypoints across Antigravity, Codex (dynamic
    `$CODEX_HOME` + `project_doc_fallback_filenames`), Claude Code, PowerShell user
    profiles, workspace/parent rules & MCP configs, `.git/hooks`, `.git/config`,
    `local_guard_overrides.json`, `state_root`, `site-packages`, and credentials.
  - Lexical pre-check rejects NTFS ADS colons outside drive prefix (`settings.json::$DATA`)
    and Win32 trailing dots/spaces (`settings.json.`).
  - Top-down segment-by-segment `os.lstat()` walk: encounters with reparse points or
    symlinks call `Path.resolve(strict=True)` and Fail-Closed on `(OSError, RuntimeError)`
    (broken/cyclic links) or any non-`FileNotFoundError` `OSError`.
  - Resolves the ENTIRE longest existing prefix via `Path.resolve(strict=True)` to expand
    Windows 8.3 short filenames before appending uncreated tail segments (NEVER falls back
    to `os.path.abspath`).
  - Evaluates BOTH the raw directory entry path AND the resolved target path, plus
    parent-directory move/delete reverse-containment checks.
  - Threat model note: user-space hooks do not defend against same-privilege malicious
    NTFS hardlinks or TOCTOU races.
"""
from __future__ import annotations

import ctypes
import json
import os
import re
import site
import stat
import sys
from dataclasses import dataclass
from pathlib import Path

from . import state_root

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

_UNC_EXT_PREFIX_RE = re.compile(r"^(?:\\\\\?\\UNC\\|//\?/UNC/)", re.I)
_EXT_PREFIX_RE = re.compile(r"^(?:\\\\\?\\|//\?/|\\\\\.\\|//\./)")
_ENV_HOME_RE = re.compile(r"(?:%USERPROFILE%|\$env:USERPROFILE|\$\{?HOME\}?|\$USERPROFILE)", re.I)
_ENV_CODEX_HOME_RE = re.compile(r"(?:%CODEX_HOME%|\$env:CODEX_HOME|\$\{?CODEX_HOME\}?)", re.I)
_WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class UntrustedPathError(ValueError):
    """Raised when a path fails lexical checks or strict physical `lstat`+`resolve`."""


class ReparsePointError(UntrustedPathError):
    """Raised when a reparse point / symlink is detected or Win32 attribute query fails."""


_WIN_INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
_WIN_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_WIN_ERR_FILE_NOT_FOUND = 2
_WIN_ERR_PATH_NOT_FOUND = 3
_KERNEL32 = None


def _get_kernel32():
    global _KERNEL32
    if _KERNEL32 is None and os.name == "nt":
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetFileAttributesW.argtypes = [ctypes.c_wchar_p]
        k32.GetFileAttributesW.restype = ctypes.c_uint32
        k32.GetVolumePathNameW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
        k32.GetVolumePathNameW.restype = ctypes.c_int
        k32.GetVolumeNameForVolumeMountPointW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
        k32.GetVolumeNameForVolumeMountPointW.restype = ctypes.c_int
        _KERNEL32 = k32
    return _KERNEL32


def _to_win32_query_path(path_str: str) -> str:
    if len(path_str) >= 248 and not path_str.startswith(("\\\\?\\", "\\\\.\\")):
        if path_str.startswith("\\\\"):
            return "\\\\?\\UNC\\" + path_str[2:]
        return "\\\\?\\" + path_str
    return path_str


def _win_get_file_attributes(path_str: str) -> tuple[int, int]:
    """Return `(attrs, win_error)` via Win32 `GetFileAttributesW` without following reparse points."""
    k32 = _get_kernel32()
    if k32 is None:
        raise RuntimeError("Win32 kernel32 unavailable")
    q = _to_win32_query_path(path_str)
    ctypes.set_last_error(0)
    attrs = int(k32.GetFileAttributesW(q))
    err = int(ctypes.get_last_error()) if attrs == _WIN_INVALID_FILE_ATTRIBUTES else 0
    return attrs, err


def _join_raw_absolute(raw_path: str | Path, cwd: str = "") -> Path:
    raw_str = str(raw_path)
    raw_preserved = _strip_outer_quotes_preserve_trailing_space(raw_str)
    if not raw_preserved.strip():
        raise ReparsePointError("empty_path")
    bad_raw = has_unsafe_lexical_path(raw_preserved)
    if bad_raw:
        raise ReparsePointError(bad_raw)
    expanded = expand_path_text(raw_str)
    if not expanded:
        raise ReparsePointError("empty_expanded_path")
    bad = has_unsafe_lexical_path(expanded)
    if bad:
        raise ReparsePointError(bad)
    p = Path(expanded)
    if not p.is_absolute():
        base = Path(expand_path_text(cwd)) if cwd else Path(os.getcwd())
        if not base.is_absolute():
            base = Path(os.getcwd()) / base
        p = base / p
    if not p.anchor:
        raise ReparsePointError("missing_path_anchor")
    return p


def assert_no_reparse_point_ancestry(
    raw_path: str | Path,
    *,
    allow_missing_leaf: bool = False,
    cwd: str = "",
) -> Path:
    """Fail-Closed check from volume anchor down to leaf BEFORE resolving any symlink/junction.

    On Windows, calls Win32 `GetFileAttributesW` on every prefix from volume root down to the
    target leaf and rejects `FILE_ATTRIBUTE_REPARSE_POINT (0x0400)` as well as ANY query error
    other than `ERROR_FILE_NOT_FOUND (2)` / `ERROR_PATH_NOT_FOUND (3)` when `allow_missing_leaf=True`.
    """
    p = _join_raw_absolute(raw_path, cwd=cwd)
    anchor_str = p.anchor
    raw_parts = [seg for seg in p.parts[1:] if seg not in ("", ".")]

    if os.name == "nt":
        a_attrs, a_err = _win_get_file_attributes(anchor_str)
        if a_attrs == _WIN_INVALID_FILE_ATTRIBUTES:
            raise ReparsePointError(f"anchor_attr_failed:{anchor_str}:winerr={a_err}")
        if a_attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT:
            raise ReparsePointError(f"reparse_point_detected:{anchor_str}")

        cur = Path(anchor_str)
        missing_started = False
        for idx, seg in enumerate(raw_parts):
            if seg == "..":
                if missing_started:
                    raise ReparsePointError(f"traversal_after_missing:{p}")
                cur = cur.parent
                continue
            cur = cur / seg
            if missing_started:
                continue
            attrs, err = _win_get_file_attributes(str(cur))
            if attrs == _WIN_INVALID_FILE_ATTRIBUTES:
                if allow_missing_leaf and err in (_WIN_ERR_FILE_NOT_FOUND, _WIN_ERR_PATH_NOT_FOUND):
                    # Verify no `..` in remaining uncreated tail
                    if any(rem == ".." for rem in raw_parts[idx + 1 :]):
                        raise ReparsePointError(f"traversal_after_missing:{p}")
                    missing_started = True
                    continue
                raise ReparsePointError(f"attr_query_failed:{cur}:winerr={err}")
            if attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT:
                raise ReparsePointError(f"reparse_point_detected:{cur}")
        return cur

    # POSIX fallback
    cur = Path(anchor_str)
    try:
        st_a = os.lstat(cur)
        if stat.S_ISLNK(st_a.st_mode):
            raise ReparsePointError(f"reparse_point_detected:{cur}")
    except OSError as exc:
        raise ReparsePointError(f"anchor_lstat_failed:{cur}:{exc}") from exc

    _darwin_ssv_links = {"/var": "private/var", "/tmp": "private/tmp", "/etc": "private/etc"}
    missing_started = False
    for idx, seg in enumerate(raw_parts):
        if seg == "..":
            if missing_started:
                raise ReparsePointError(f"traversal_after_missing:{p}")
            cur = cur.parent
            continue
        cur = cur / seg
        if missing_started:
            continue
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            if allow_missing_leaf:
                if any(rem == ".." for rem in raw_parts[idx + 1 :]):
                    raise ReparsePointError(f"traversal_after_missing:{p}")
                missing_started = True
                continue
            raise ReparsePointError(f"path_not_found:{cur}")
        except OSError as exc:
            raise ReparsePointError(f"lstat_failed:{cur}:{exc}") from exc
        if _is_link_or_reparse(st):
            cur_s = str(cur)
            if sys.platform == "darwin" and cur_s in _darwin_ssv_links:
                try:
                    if os.readlink(cur) == _darwin_ssv_links[cur_s]:
                        priv_cur = Path(f"/{_darwin_ssv_links[cur_s]}")
                        st_priv = os.lstat(priv_cur)
                        if stat.S_ISDIR(st_priv.st_mode) and not stat.S_ISLNK(st_priv.st_mode) and getattr(st_priv, "st_uid", -1) == 0:
                            cur = priv_cur
                            continue
                except OSError:
                    pass
            raise ReparsePointError(f"reparse_point_detected:{cur}")
    return cur


def has_reparse_point_in_tree(
    root_path: str | Path,
    *,
    max_entries: int = 50000,
    max_depth: int = 64,
    cwd: str = "",
) -> tuple[bool, str]:
    """Non-following bounded `os.scandir` check for any reparse point / symlink inside a tree.

    First verifies full ancestry via `assert_no_reparse_point_ancestry`. Fail-Closed on any
    stat/scandir error or bound overflow.
    """
    try:
        verified = assert_no_reparse_point_ancestry(root_path, allow_missing_leaf=False, cwd=cwd)
    except UntrustedPathError as exc:
        return True, str(exc)

    try:
        st_root = os.lstat(verified)
    except OSError as exc:
        return True, f"root_lstat_failed:{verified}:{exc}"
    if _is_link_or_reparse(st_root):
        return True, f"reparse_point_detected:{verified}"
    if not stat.S_ISDIR(st_root.st_mode):
        return False, ""

    queue: list[tuple[str, int]] = [(str(verified), 0)]
    seen_entries = 0
    while queue:
        cur_dir, depth = queue.pop(0)
        if depth > max_depth:
            return True, f"tree_depth_limit_exceeded:{cur_dir}"
        try:
            with os.scandir(cur_dir) as it:
                for entry in it:
                    seen_entries += 1
                    if seen_entries > max_entries:
                        return True, f"tree_entry_limit_exceeded:{cur_dir}"
                    try:
                        if entry.is_symlink():
                            return True, f"symlink_in_tree:{entry.path}"
                        st = entry.stat(follow_symlinks=False)
                    except OSError as exc:
                        return True, f"entry_stat_failed:{entry.path}:{exc}"
                    if _is_link_or_reparse(st):
                        return True, f"reparse_in_tree:{entry.path}"
                    if stat.S_ISDIR(st.st_mode):
                        queue.append((entry.path, depth + 1))
        except OSError as exc:
            return True, f"scandir_failed:{cur_dir}:{exc}"
    return False, ""


def get_volume_guid(path: str | Path, *, cwd: str = "") -> str:
    """Return the canonical Win32 volume GUID (`\\\\?\\Volume{...}\\`) or POSIX `dev:<id>`.

    Always checks existing ancestry for reparse points first (Fail-Closed).
    """
    verified = assert_no_reparse_point_ancestry(path, allow_missing_leaf=True, cwd=cwd)
    existing = verified
    while not existing.exists():
        parent = existing.parent
        if parent == existing:
            break
        existing = parent
    if not existing.exists():
        raise UntrustedPathError(f"no_existing_ancestor_for_volume:{path}")

    if os.name == "nt":
        k32 = _get_kernel32()
        if k32 is None:
            raise UntrustedPathError("win32_kernel32_unavailable")
        vol_path_buf = ctypes.create_unicode_buffer(1024)
        ctypes.set_last_error(0)
        ok1 = k32.GetVolumePathNameW(str(existing), vol_path_buf, len(vol_path_buf))
        if not ok1:
            raise UntrustedPathError(f"GetVolumePathNameW_failed:{existing}:winerr={ctypes.get_last_error()}")
        vol_guid_buf = ctypes.create_unicode_buffer(1024)
        ctypes.set_last_error(0)
        ok2 = k32.GetVolumeNameForVolumeMountPointW(vol_path_buf.value, vol_guid_buf, len(vol_guid_buf))
        if not ok2:
            raise UntrustedPathError(
                f"GetVolumeNameForVolumeMountPointW_failed:{vol_path_buf.value}:winerr={ctypes.get_last_error()}"
            )
        return vol_guid_buf.value.strip().lower()

    st = os.lstat(existing)
    return f"dev:{st.st_dev}"


def get_trusted_hook_roots(*, allow_dev_env: bool = True) -> list[Path]:
    """Return hardcoded live hook roots across Antigravity, Claude Code, and Codex.

    In test mode (`allow_dev_env=True`), `AI_GUARDRAILS_TRUSTED_HOOK_ROOTS` can explicitly
    override/add test roots separated by `os.pathsep`.
    """
    home = Path.home()
    codex_home = get_codex_home()
    roots: list[Path] = [
        home / ".gemini" / "config" / "hooks",
        home / ".gemini" / "config" / "hooks" / "guardrails-kit",
        home / ".claude" / "hooks",
        home / ".claude" / "hooks" / "guardrails-kit",
        home / ".cursor" / "hooks",
        home / ".cursor" / "hooks" / "guardrails-kit",
        codex_home / "hooks",
        codex_home / "hooks" / "guardrails-kit",
    ]
    default_codex_hooks = home / ".codex" / "hooks"
    if norm_slash(default_codex_hooks) != norm_slash(codex_home / "hooks"):
        roots.append(default_codex_hooks)
        roots.append(default_codex_hooks / "guardrails-kit")
    if allow_dev_env:
        extra = os.environ.get("AI_GUARDRAILS_TRUSTED_HOOK_ROOTS", "").strip()
        if extra:
            for raw_item in extra.split(os.pathsep):
                item = raw_item.strip()
                if item:
                    roots.append(Path(item).expanduser())
    return roots


def verify_trusted_hook_root(
    script_path: str | Path,
    *,
    allow_dev_env: bool = True,
) -> tuple[bool, str]:
    """Verify that `script_path` and its `guardrails/` package live under the SAME trusted
    hook root with ZERO reparse points anywhere in ancestry and a regular `__init__.py`.

    In production mode (`AI_GUARDRAILS_ALLOW_DEV_ROOT != "1"`), ONLY `script_dir / "guardrails"`
    is permitted (parent fallback `script_dir.parent / "guardrails"` is strictly forbidden).
    """
    try:
        verified_script = assert_no_reparse_point_ancestry(script_path, allow_missing_leaf=False)
    except UntrustedPathError as exc:
        return False, f"script_reparse_or_untrusted:{exc}"

    try:
        st_script = os.lstat(verified_script)
    except OSError as exc:
        return False, f"script_lstat_failed:{exc}"
    if not stat.S_ISREG(st_script.st_mode) or _is_link_or_reparse(st_script):
        return False, f"script_not_regular_file:{verified_script}"

    parent = verified_script.parent
    dev_root_allowed = bool(
        allow_dev_env and os.environ.get("AI_GUARDRAILS_ALLOW_DEV_ROOT", "").strip() == "1"
    )
    cand_parents: tuple[Path, ...] = (parent, parent.parent) if dev_root_allowed else (parent,)

    # Verify candidate `guardrails/` package directory, required regular `__init__.py`, and `__pycache__`
    pkg_parent: Path | None = None
    pkg_dir: Path | None = None
    for cand_parent in cand_parents:
        cand = cand_parent / "guardrails"
        try:
            assert_no_reparse_point_ancestry(cand, allow_missing_leaf=True)
        except UntrustedPathError as exc:
            return False, f"guardrails_pkg_reparse:{exc}"
        try:
            st_gdir = os.lstat(cand)
        except FileNotFoundError:
            continue
        except OSError as exc:
            return False, f"guardrails_pkg_lstat_failed:{exc}"
        if not stat.S_ISDIR(st_gdir.st_mode) or _is_link_or_reparse(st_gdir):
            return False, f"guardrails_pkg_not_dir:{cand}"

        init_py = cand / "__init__.py"
        try:
            assert_no_reparse_point_ancestry(init_py, allow_missing_leaf=False)
        except UntrustedPathError as exc:
            return False, f"guardrails_init_missing_or_reparse:{exc}"
        try:
            st_init = os.lstat(init_py)
        except OSError as exc:
            return False, f"guardrails_init_lstat_failed:{exc}"
        if not stat.S_ISREG(st_init.st_mode) or _is_link_or_reparse(st_init):
            return False, f"guardrails_init_not_regular_file:{init_py}"

        pycache = cand / "__pycache__"
        try:
            assert_no_reparse_point_ancestry(pycache, allow_missing_leaf=True)
        except UntrustedPathError as exc:
            return False, f"guardrails_pkg_entry_reparse:{exc}"

        pkg_parent = cand_parent
        pkg_dir = cand
        break

    if pkg_dir is None or pkg_parent is None:
        return False, "guardrails_pkg_missing"

    if dev_root_allowed:
        return True, f"dev_root_allowed:{parent}"

    parent_norm = norm_slash(parent)
    pkg_parent_norm = norm_slash(pkg_parent)
    pkg_dir_norm = norm_slash(pkg_dir)
    trusted = get_trusted_hook_roots(allow_dev_env=allow_dev_env)
    for root in trusted:
        try:
            if root.exists():
                root = assert_no_reparse_point_ancestry(root, allow_missing_leaf=False)
        except UntrustedPathError:
            continue
        root_norm = norm_slash(root)
        if (
            parent_norm == root_norm
            and pkg_parent_norm == root_norm
            and pkg_dir_norm == f"{root_norm}/guardrails"
        ):
            return True, f"trusted_root:{root}"
    return False, f"untrusted_hook_root:{parent}"


def strip_extended_prefix(s: str) -> str:
    """Normalize Windows extended paths while preserving UNC absolute prefix `\\\\`."""
    if _UNC_EXT_PREFIX_RE.match(s):
        return "\\\\" + _UNC_EXT_PREFIX_RE.sub("", s)
    return _EXT_PREFIX_RE.sub("", s)


def get_codex_home() -> Path:
    """Dynamically resolve `$CODEX_HOME` (defaulting to `~/.codex`)."""
    env_ch = os.environ.get("CODEX_HOME", "").strip()
    if env_ch:
        return Path(env_ch).expanduser()
    return Path.home() / ".codex"


def expand_path_text(raw: str) -> str:
    s = raw.strip().strip("\"'")
    if not s:
        return ""
    home_str = str(Path.home())
    codex_home_str = str(get_codex_home())
    s = _ENV_HOME_RE.sub(lambda _: home_str, s)
    s = _ENV_CODEX_HOME_RE.sub(lambda _: codex_home_str, s)
    s = strip_extended_prefix(s)
    if s == "~" or s.startswith(("~/", "~\\")):
        s = home_str + s[1:]
    if os.name != "nt" and "\\" in s and not os.path.lexists(s):
        s = s.replace("\\", "/")
    return s


def has_unsafe_lexical_path(raw_expanded: str) -> str:
    """Lexical Fail-Closed gate for NTFS ADS colons and Win32 trailing dots/spaces."""
    if not raw_expanded:
        return ""
    if "\x00" in raw_expanded:
        return "nul_byte_in_path"

    s = strip_extended_prefix(raw_expanded)
    # 1. Reject any colon outside a valid Windows drive prefix `^[A-Za-z]:`
    if _WIN_DRIVE_PREFIX_RE.match(s):
        rest = s[2:]
        if ":" in rest:
            return "ntfs_ads_colon"
        if rest and rest[0] not in ("/", "\\"):
            return "drive_relative_path"
    elif ":" in s:
        return "ntfs_ads_colon"

    # 2. Reject Win32 trailing dot or trailing space on any path segment (except `.` and `..`)
    body = s[2:] if _WIN_DRIVE_PREFIX_RE.match(s) else s
    for seg in re.split(r"[/\\]+", body):
        if seg in ("", ".", ".."):
            continue
        if seg.endswith(".") or seg.endswith(" "):
            return "win32_trailing_dot_or_space"
    return ""


def _is_link_or_reparse(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _REPARSE_ATTR)


def _strip_outer_quotes_preserve_trailing_space(raw: str) -> str:
    s = raw.strip("\r\n")
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        s = s[1:-1]
    return s


def resolve_canonical_strict(raw: str, cwd: str = "") -> tuple[Path, Path] | None:
    """Strictly resolve `raw` relative to `cwd` via top-down `os.lstat()` + prefix `resolve(strict=True)`.

    Returns `(entry_path, target_path)`:
      - `entry_path`: canonical parent prefix + final directory entry name (without following a leaf symlink).
      - `target_path`: canonical fully-resolved destination (with Windows 8.3 short names expanded on
        the entire longest existing prefix, then uncreated tail segments joined).

    Raises `UntrustedPathError` (Fail-Closed) on:
      - NTFS ADS colons, Win32 trailing dots/spaces, drive-relative paths
      - Broken or cyclic symlinks / junctions
      - Any non-`FileNotFoundError` `OSError` (permission denied, invalid name, etc.)
      - Unresolvable drive/UNC anchor
    NEVER falls back to `os.path.abspath`.
    """
    raw_preserved = _strip_outer_quotes_preserve_trailing_space(raw)
    if not raw_preserved.strip():
        return None
    bad_raw = has_unsafe_lexical_path(raw_preserved)
    if bad_raw:
        raise UntrustedPathError(bad_raw)
    expanded = expand_path_text(raw)
    if not expanded:
        return None
    bad = has_unsafe_lexical_path(expanded)
    if bad:
        raise UntrustedPathError(bad)

    p = Path(expanded)
    if not p.is_absolute():
        if cwd:
            cwd_exp = expand_path_text(cwd)
            if cwd_exp:
                bad_cwd = has_unsafe_lexical_path(cwd_exp)
                if bad_cwd:
                    raise UntrustedPathError(f"cwd:{bad_cwd}")
                base = Path(cwd_exp)
                if not base.is_absolute():
                    base = Path.cwd() / base
                p = base / p
            else:
                p = Path.cwd() / p
        else:
            p = Path.cwd() / p

    anchor_str = p.anchor
    if not anchor_str:
        raise UntrustedPathError("missing_path_anchor")
    anchor = Path(anchor_str)
    try:
        os.lstat(anchor)
    except OSError as exc:
        raise UntrustedPathError(f"unresolvable_anchor:{exc}") from exc

    raw_parts = list(p.parts[1:])
    cur = anchor
    missing_tail: list[str] = []
    entry_candidate: Path | None = None

    last_real_idx = -1
    for idx in range(len(raw_parts) - 1, -1, -1):
        if raw_parts[idx] not in ("", "."):
            last_real_idx = idx
            break

    for idx, seg in enumerate(raw_parts):
        if seg in ("", "."):
            continue
        if seg == "..":
            if missing_tail:
                missing_tail.pop()
            else:
                try:
                    cur = cur.resolve(strict=True)
                except (OSError, RuntimeError) as exc:
                    raise UntrustedPathError(f"resolve_parent_failed:{exc}") from exc
                cur = cur.parent
            continue

        if missing_tail:
            missing_tail.append(seg)
            continue

        if idx == last_real_idx:
            try:
                resolved_parent = cur.resolve(strict=True)
            except (OSError, RuntimeError) as exc:
                raise UntrustedPathError(f"resolve_parent_failed:{exc}") from exc
            entry_candidate = resolved_parent / seg

        cand = cur / seg
        try:
            st = os.lstat(cand)
        except FileNotFoundError:
            missing_tail.append(seg)
            continue
        except OSError as exc:
            raise UntrustedPathError(f"lstat_failed:{exc}") from exc

        if _is_link_or_reparse(st):
            try:
                cur = cand.resolve(strict=True)
            except (OSError, RuntimeError) as exc:
                raise UntrustedPathError(f"broken_or_cyclic_link:{exc}") from exc
        else:
            cur = cand

    # Expand 8.3 short filenames & canonical casing across the ENTIRE longest existing prefix
    try:
        resolved_prefix = cur.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise UntrustedPathError(f"resolve_prefix_failed:{exc}") from exc

    target = resolved_prefix.joinpath(*missing_tail) if missing_tail else resolved_prefix
    entry = entry_candidate if (entry_candidate is not None and not missing_tail) else target

    norm_entry = Path(strip_extended_prefix(os.path.normcase(str(entry))))
    norm_target = Path(strip_extended_prefix(os.path.normcase(str(target))))
    return norm_entry, norm_target


def canonical_path(raw: str, cwd: str = "") -> Path | None:
    """Resolve raw path relative to cwd strictly (Fail-Closed; never falls back to `abspath`)."""
    try:
        res = resolve_canonical_strict(raw, cwd)
    except UntrustedPathError:
        return None
    if res is None:
        return None
    return res[1]


def norm_slash(p: Path | str) -> str:
    s = strip_extended_prefix(os.path.normcase(str(p)))
    return s.replace("\\", "/").rstrip("/")


def is_same_or_under(candidate: Path, root: Path) -> bool:
    c = norm_slash(candidate)
    r = norm_slash(root)
    if not c or not r:
        return False
    return c == r or c.startswith(r + "/")


@dataclass(frozen=True)
class ProfileIsolation:
    root: Path
    slot: str
    slot_pattern: re.Pattern[str]
    siblings: bool
    restricted: tuple[Path, ...]
    templates: tuple[Path, ...]
    rules: tuple[tuple[str, re.Pattern[str], str], ...]
    domains: tuple[str, ...]
    port: int | None
    other_ports: frozenset[int]

    def blocked(self, raw: str, cwd: str, *, write: bool = False, tree: bool = False) -> bool:
        if not raw.strip():
            return True
        path = Path(expand_path_text(raw))
        if not path.is_absolute():
            path = Path(cwd) / path
        roots = self.restricted + (self.templates if write else ())

        def forbidden(p: Path) -> bool:
            if any(is_same_or_under(p, r) or (tree and is_same_or_under(r, p)) for r in roots):
                return True
            if not self.siblings:
                return False
            if tree and is_same_or_under(self.root, p):
                return True
            if is_same_or_under(p, self.root):
                tail = p.parts[len(self.root.parts):]
                if not tail:
                    return True
                name = tail[0]
                return name.casefold() != self.slot.casefold() and bool(
                    self.slot_pattern.fullmatch(name) or any(c in name for c in "*?["))
            return False

        try:
            lexical = Path(os.path.abspath(path))
            if forbidden(lexical):
                return True
            if any(c in raw for c in "*?["):
                # Resolve only the literal prefix. A wildcard inside the fleet
                # root must never be able to enumerate the other slots.
                base = Path(path.anchor)
                for part in path.parts[1:]:
                    if any(c in part for c in "*?["):
                        break
                    base /= part
                if forbidden(base) or (self.siblings and is_same_or_under(self.root, base)):
                    return True
                if any(is_same_or_under(root, base) for root in roots):
                    return True
                path = base
            pair = resolve_canonical_strict(str(path))
            return not pair or any(forbidden(p) for p in pair)
        except (OSError, RuntimeError, ValueError):
            return True


def parse_profile_isolation(obj: object, anchor_file: Path | None = None) -> ProfileIsolation | None:
    allowed = {"scoped_profile_roots", "slot_dir_regex", "isolate_sibling_slots",
               "deny_read_write_paths", "deny_template_write_paths", "deny_command_regexes",
               "require_slot_proxy_for_domains", "slot_proxy_ports"}
    if not isinstance(obj, dict) or set(obj) - allowed:
        raise ValueError("Invalid profile_isolation fields")

    def strings(key: str) -> list[str]:
        values = obj.get(key, [])
        if not isinstance(values, list) or any(not isinstance(v, str) or not v.strip() for v in values):
            raise ValueError(f"Invalid {key}")
        return [v.strip() for v in values]

    def paths(key: str) -> tuple[Path, ...]:
        result = tuple(Path(expand_path_text(v)) for v in strings(key))
        if any(not p.is_absolute() or ".." in p.parts for p in result):
            raise ValueError(f"Expected absolute paths in {key}")
        return result

    roots = paths("scoped_profile_roots")
    pattern = obj.get("slot_dir_regex", r"^slot_[1-9]\d*$")
    siblings = obj.get("isolate_sibling_slots", True)
    if not roots or not isinstance(pattern, str) or not pattern.strip() or type(siblings) is not bool:
        raise ValueError("Invalid profile scope")
    slot_re = re.compile(pattern, re.I)
    restricted = paths("deny_read_write_paths")
    templates = paths("deny_template_write_paths")
    rules = []
    entries = obj.get("deny_command_regexes", [])
    if not isinstance(entries, list):
        raise ValueError("Invalid command rules")
    for item in entries:
        if (not isinstance(item, dict) or set(item) != {"id", "pattern", "reason"}
                or any(not isinstance(v, str) or not v.strip() for v in item.values())):
            raise ValueError("Invalid command rule")
        rules.append((item["id"], re.compile(item["pattern"], re.I), item["reason"]))
    domains = tuple(strings("require_slot_proxy_for_domains"))
    if any(not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*", d, re.I) for d in domains):
        raise ValueError("Invalid proxy domain")
    ports = obj.get("slot_proxy_ports", {})
    if not isinstance(ports, dict) or any(
        not slot_re.fullmatch(k) or type(v) is not int or not 1 <= v <= 65535 for k, v in ports.items()
    ):
        raise ValueError("Invalid slot proxy ports")
    if len({k.casefold() for k in ports}) != len(ports):
        raise ValueError("Conflicting slot proxy ports")
    ports = {k.casefold(): v for k, v in ports.items()}
    active = set()
    for candidate in (os.environ.get("CODEX_HOME"), anchor_file):
        if not candidate:
            continue
        home = Path(os.path.abspath(candidate))
        for root in roots:
            if is_same_or_under(home, root):
                tail = home.parts[len(root.parts):]
                if tail and slot_re.fullmatch(tail[0]):
                    active.add((root, tail[0].casefold()))
    if not active:
        return None
    if len(active) != 1:
        raise ValueError("Conflicting profile identities")
    root, slot = active.pop()
    port = ports.get(slot)
    return ProfileIsolation(root, slot, slot_re, siblings, restricted, templates, tuple(rules),
                            domains, port, frozenset(v for v in ports.values() if v != port))


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate override key")
    return result


@dataclass(frozen=True)
class GuardPolicyConfig:
    protected_roots: tuple[Path, ...]
    hard_deny_roots: tuple[Path, ...]
    protected_regexes: tuple[re.Pattern[str], ...]
    hard_deny_regexes: tuple[re.Pattern[str], ...]
    high_cost_patterns: tuple[re.Pattern[str], ...]
    high_cost_endpoints: tuple[re.Pattern[str], ...]
    override_error: str = ""
    lease_protected_roots: tuple[Path, ...] = ()
    lease_protected_regexes: tuple[re.Pattern[str], ...] = ()
    profile_isolation: ProfileIsolation | None = None


def _dedup_canonical(raw_roots: list[Path]) -> tuple[Path, ...]:
    out: list[Path] = []
    seen: set[str] = set()
    for r in raw_roots:
        cp = canonical_path(str(r))
        if cp is not None:
            k = norm_slash(cp)
            if k not in seen:
                seen.add(k)
                out.append(cp)
    return tuple(out)


def _load_codex_fallback_doc_names(codex_home: Path) -> list[str]:
    cfg_p = codex_home / "config.toml"
    if not cfg_p.is_file():
        return []
    names: list[str] = []
    try:
        raw_bytes = cfg_p.read_bytes()
        if tomllib is not None:
            parsed = tomllib.loads(raw_bytes.decode("utf-8-sig"))
            val = parsed.get("project_doc_fallback_filenames")
            if isinstance(val, list):
                for item in val:
                    if isinstance(item, str) and item.strip():
                        names.append(item.strip())
        else:
            txt = raw_bytes.decode("utf-8-sig", errors="replace")
            m = re.search(r"project_doc_fallback_filenames\s*=\s*\[([^\]]*)\]", txt)
            if m:
                for tok in re.findall(r"""["']([^"']+)["']""", m.group(1)):
                    if tok.strip():
                        names.append(tok.strip())
    except Exception:
        pass
    return names


def _default_roots() -> tuple[list[Path], list[Path], list[re.Pattern[str]]]:
    home = Path.home()
    codex_home = get_codex_home()
    codex_dirs: list[Path] = [codex_home]
    if norm_slash(codex_home) != norm_slash(home / ".codex"):
        codex_dirs.append(home / ".codex")

    hard_deny: list[Path] = [
        # State & credentials
        state_root(),
        home / ".cache" / "ai-prompt-hooks",
        home / ".ssh",
        home / ".gnupg",
        home / ".aws",
        home / ".config" / "gcloud",
        home / ".config" / "chezmoi" / "key.txt",
        home / ".config" / "rclone" / "rclone.conf",
        # Antigravity trust entrypoints
        home / ".gemini" / "GEMINI.md",
        home / ".gemini" / "AGENTS.md",
        home / ".gemini" / "config" / "hooks.json",
        home / ".gemini" / "config" / "hooks",
        home / ".gemini" / "config" / "AGENTS.md",
        home / ".gemini" / "config" / "GEMINI.md",
        home / ".gemini" / "config" / "rules",
        home / ".gemini" / "config" / "plugins",
        home / ".gemini" / "config" / "mcp_config.json",
        home / ".gemini" / "antigravity-cli" / "settings.json",
        # Claude Code trust entrypoints
        home / ".claude.json",
        home / ".claude" / "settings.json",
        home / ".claude" / "settings.local.json",
        home / ".claude" / "hooks",
        home / ".claude" / "CLAUDE.md",
        home / ".claude" / "rules",
        # Cursor trust entrypoints
        home / ".cursor" / "hooks.json",
        home / ".cursor" / "hooks",
        home / ".cursor" / "rules",
        # Global .agents trust entrypoints
        home / ".agents" / "hooks",
        home / ".agents" / "hooks.json",
        home / ".agents" / "mcp_config.json",
        home / ".agents" / "rules",
        home / ".agents" / "AGENTS.md",
        home / ".agents" / "GEMINI.md",
        # PowerShell user profiles (Windows PowerShell 5.1 + PowerShell 7+)
        home / "Documents" / "WindowsPowerShell" / "Microsoft.PowerShell_profile.ps1",
        home / "Documents" / "WindowsPowerShell" / "profile.ps1",
        home / "Documents" / "PowerShell" / "Microsoft.PowerShell_profile.ps1",
        home / "Documents" / "PowerShell" / "profile.ps1",
    ]
    for cdir in codex_dirs:
        hard_deny.extend([
            cdir / "config.toml",
            cdir / "hooks.json",
            cdir / "hooks",
            cdir / "rules",
            cdir / "AGENTS.md",
            cdir / "AGENTS.override.md",
        ])

    try:
        user_site = site.getusersitepackages()
        if user_site:
            hard_deny.append(Path(user_site))
    except Exception:
        pass
    try:
        for sp in site.getsitepackages() or []:
            if sp:
                hard_deny.append(Path(sp))
    except Exception:
        pass

    extra_hard_regexes: list[re.Pattern[str]] = []
    for fname in _load_codex_fallback_doc_names(codex_home):
        extra_hard_regexes.append(re.compile(rf"{_START}{re.escape(fname)}{_END}", re.I))

    protected: list[Path] = list(hard_deny)
    return protected, hard_deny, extra_hard_regexes


_START = r"""(?:^|[/\\"'(\s=])"""
_END = r"""(?=$|["'\s;,)\]])"""
_SEG_END = r"""(?:/|$|["' \t;,)\]])"""

DEFAULT_HARD_DENY_REGEXES: tuple[re.Pattern[str], ...] = (
    re.compile(rf"{_START}\.cache/(?:ai-guardrails-state|ai-prompt-hooks){_SEG_END}", re.I),
    re.compile(rf"{_START}(?:guardrails\.db(?:-wal|-shm)?|probe_profile\.json){_END}", re.I),
    re.compile(rf"{_START}(?:usercustomize\.py|sitecustomize\.py|[^/\s\"']+\.pth){_END}", re.I),
    re.compile(rf"{_START}(?:\.(?:ssh|gnupg|aws){_SEG_END}|rclone\.conf{_END}|chezmoi/key\.txt{_END})", re.I),
    re.compile(rf"{_START}\.(?:bashrc|zshrc|profile|bash_profile|zprofile){_END}", re.I),
    re.compile(rf"{_START}(?:Documents|OneDrive[^/\s\"']*/Documents)/(?:WindowsPowerShell|PowerShell)/(?:Microsoft\.PowerShell_profile|profile)\.ps1{_END}", re.I),
)

# Global AND workspace/parent-directory host/git/rules/MCP entrypoints that a Stage-Only Lease may NEVER unlock
NEVER_UNLOCK_CONFIG_REGEXES: tuple[re.Pattern[str], ...] = (
    # Antigravity global & workspace
    re.compile(rf"{_START}\.gemini/(?:GEMINI\.md|AGENTS\.md){_END}", re.I),
    re.compile(rf"{_START}\.gemini/(?:config/|hooks|settings|antigravity-cli/settings\.json)", re.I),
    re.compile(rf"{_START}\.agents/(?:hooks(?:/|\.json)?|mcp_config\.json|rules{_SEG_END}|agents\.md{_END}|gemini\.md{_END})", re.I),
    # Codex global & workspace
    re.compile(rf"{_START}\.codex{_SEG_END}", re.I),
    # Claude Code global & workspace
    re.compile(rf"{_START}\.claude\.json{_END}", re.I),
    re.compile(rf"{_START}\.claude{_SEG_END}", re.I),
    # Cursor global & workspace
    re.compile(rf"{_START}\.cursor/(?:hooks(?:/|\.json)?|rules{_SEG_END}|mcp\.json{_END})", re.I),
    re.compile(rf"{_START}\.mcp\.json{_END}", re.I),
    # Workspace & parent auto-loaded instruction docs across all 3 hosts
    re.compile(rf"{_START}(?:AGENTS(?:\.override)?\.md|CLAUDE(?:\.local)?\.md|GEMINI\.md){_END}", re.I),
    # Git hooks & config
    re.compile(rf"{_START}\.git/(?:[^/\s\"']+/)*(?:hooks{_SEG_END}|config{_END})", re.I),
    # Runtime & override config
    re.compile(rf"{_START}_guardrails_runtime{_SEG_END}", re.I),
    re.compile(rf"{_START}local_guard_overrides\.json{_END}", re.I),
    *DEFAULT_HARD_DENY_REGEXES,
)

DEFAULT_PROTECTED_REGEXES: tuple[re.Pattern[str], ...] = (
    *NEVER_UNLOCK_CONFIG_REGEXES,
)

TRUST_DIR_MARKERS = (
    ".git/hooks",
    ".git/config",
    ".git/HEAD",
    ".gemini/config",
    ".gemini/hooks",
    ".gemini/GEMINI.md",
    ".gemini/AGENTS.md",
    ".agents/hooks",
    ".agents/hooks.json",
    ".agents/mcp_config.json",
    ".agents/rules",
    ".agents/AGENTS.md",
    ".agents/GEMINI.md",
    ".codex",
    ".claude",
    ".cursor/hooks",
    ".cursor/hooks.json",
    ".cursor/rules",
    ".mcp.json",
    "AGENTS.md",
    "AGENTS.override.md",
    "CLAUDE.md",
    "CLAUDE.local.md",
    "GEMINI.md",
    "local_guard_overrides.json",
)

_DIRECT_PARENT_TRUST_MARKERS: dict[str, tuple[str, ...]] = {
    ".git": ("config", "HEAD", "hooks"),
    ".agents": ("hooks", "hooks.json", "mcp_config.json", "rules", "AGENTS.md", "GEMINI.md"),
    ".gemini": ("config", "hooks", "GEMINI.md", "AGENTS.md", "settings.json", "antigravity-cli/settings.json"),
    ".cursor": ("hooks", "hooks.json", "rules", "mcp.json"),
}


# Injected by verified Rottie launcher (Verified.exec_module) as (Path, bytes).
# Under Rottie's managed Verified loader, load_policy_config() consumes these
# verified in-memory bytes directly without reopening disk or falling back.
_VERIFIED_OVERRIDE_SNAPSHOT: tuple[Path, bytes] | None = None


def _get_verified_override_snapshot() -> tuple[Path, bytes] | None:
    snap = _VERIFIED_OVERRIDE_SNAPSHOT
    if snap is not None:
        if not (
            isinstance(snap, tuple)
            and len(snap) == 2
            and isinstance(snap[0], Path)
            and isinstance(snap[1], (bytes, bytearray))
        ):
            raise ValueError("Invalid verified override snapshot")
        return snap[0], bytes(snap[1])
    if type(globals().get("__loader__")).__name__ == "Verified":
        raise ValueError("Missing verified override snapshot under managed Rottie loader")
    return None


def find_override_file(anchor_file: Path | None = None) -> Path | None:
    snap = _get_verified_override_snapshot()
    if snap is not None:
        return snap[0]
    env_p = os.environ.get("AI_GUARD_LOCAL_CONFIG", "").strip()
    if env_p:
        p = Path(env_p).expanduser()
        return p if p.is_file() else None
    candidates: list[Path] = []
    if anchor_file is not None:
        candidates.append(anchor_file.resolve().with_name("local_guard_overrides.json"))
        candidates.append(anchor_file.resolve().parent / "local_guard_overrides.json")
    candidates.append(state_root() / "local_guard_overrides.json")
    candidates.append(Path.home() / ".gemini" / "config" / "hooks" / "local_guard_overrides.json")
    for c in candidates:
        if c.is_file():
            return c
    return None


def load_policy_config(anchor_file: Path | None = None) -> GuardPolicyConfig:
    roots, hard_deny, extra_hard_re = _default_roots()
    hard_regexes = list(NEVER_UNLOCK_CONFIG_REGEXES) + extra_hard_re
    regexes = list(hard_regexes)
    lease_roots: list[Path] = []
    lease_regexes: list[re.Pattern[str]] = []
    hc_pats: list[re.Pattern[str]] = []
    hc_eps: list[re.Pattern[str]] = []
    profile = None
    ov_err = ""

    snap = _get_verified_override_snapshot()
    managed = snap is not None
    ov_path = snap[0] if snap is not None else find_override_file(anchor_file)
    if ov_path is not None:
        hard_deny.append(ov_path)
        roots.append(ov_path)
        try:
            raw_text = snap[1].decode("utf-8-sig") if snap is not None else ov_path.read_text(encoding="utf-8-sig")
            raw = json.loads(raw_text, object_pairs_hook=_unique_object)
            if not isinstance(raw, dict):
                raise ValueError("override JSON root must be an object")

            def _read_str_list(key: str) -> list[str]:
                val = raw.get(key)
                if val is None:
                    return []
                if not isinstance(val, list):
                    raise ValueError(f"{key} must be a JSON array")
                out_list: list[str] = []
                for item in val:
                    if not isinstance(item, str) or not item.strip():
                        raise ValueError(f"invalid entry in {key}")
                    out_list.append(item.strip())
                return out_list

            staged_roots = [Path(r) for r in _read_str_list("extra_protected_roots")]
            staged_pats = [re.compile(p, re.I) for p in _read_str_list("extra_protected_paths")]
            staged_hc = [re.compile(p, re.I) for p in _read_str_list("high_cost_patterns")]
            staged_eps = [re.compile(p, re.I) for p in _read_str_list("high_cost_endpoints")]
            if "profile_isolation" in raw:
                profile = parse_profile_isolation(raw["profile_isolation"], anchor_file)
            # Commit atomically only after full validation succeeds
            lease_roots.extend(staged_roots)
            lease_regexes.extend(staged_pats)
            roots.extend(staged_roots)
            regexes.extend(staged_pats)
            hc_pats.extend(staged_hc)
            hc_eps.extend(staged_eps)
        except Exception as exc:
            if managed:
                raise ValueError(f"Corrupt verified override snapshot {ov_path}: {exc}") from exc
            ov_err = f"Corrupt override config {ov_path}: {exc}"
            print(f"[guardrails] WARN: {ov_err}", file=sys.stderr)

    return GuardPolicyConfig(
        protected_roots=_dedup_canonical(roots),
        hard_deny_roots=_dedup_canonical(hard_deny),
        protected_regexes=tuple(regexes),
        hard_deny_regexes=tuple(hard_regexes),
        high_cost_patterns=tuple(hc_pats),
        high_cost_endpoints=tuple(hc_eps),
        override_error=ov_err,
        profile_isolation=profile,
        lease_protected_roots=_dedup_canonical(lease_roots),
        lease_protected_regexes=tuple(lease_regexes),
    )


def _match_single_path_candidate(p: Path, cfg: GuardPolicyConfig) -> tuple[str, str]:
    ns = norm_slash(p)
    for root in cfg.hard_deny_roots:
        if is_same_or_under(p, root):
            return "deny", str(root)
    for pat in cfg.hard_deny_regexes:
        if pat.search(ns):
            return "deny", pat.pattern
    for root in cfg.lease_protected_roots:
        if is_same_or_under(p, root):
            return "ask", str(root)
    for pat in cfg.lease_protected_regexes:
        if pat.search(ns):
            return "ask", pat.pattern
    for root in cfg.protected_roots:
        if is_same_or_under(p, root):
            return "ask", str(root)
    for pat in cfg.protected_regexes:
        if pat.search(ns):
            return "ask", pat.pattern
    return "", ""


def _dir_contains_trust_marker(directory: Path) -> str:
    """Check if an existing directory directly contains known NEVER_UNLOCK trust files/dirs
    or is itself a sensitive trust directory (e.g. `.git` containing `config`/`HEAD`/`hooks`).

    Fail-Closed on `PermissionError` or any non-(FileNotFoundError, NotADirectoryError) `OSError`.
    """
    try:
        st_dir = os.lstat(directory)
    except (FileNotFoundError, NotADirectoryError):
        return ""
    except OSError as exc:
        return f"unreadable-dir:{type(exc).__name__}"

    if not stat.S_ISDIR(st_dir.st_mode):
        return ""

    dir_name_low = directory.name.lower()
    dir_norm = norm_slash(directory)
    markers_to_check: list[tuple[str, str]] = []

    if dir_name_low in _DIRECT_PARENT_TRUST_MARKERS:
        for rel in _DIRECT_PARENT_TRUST_MARKERS[dir_name_low]:
            markers_to_check.append((rel, f"{dir_name_low}/{rel}"))
    elif "/.git/" in (dir_norm + "/"):
        for rel in _DIRECT_PARENT_TRUST_MARKERS[".git"]:
            markers_to_check.append((rel, f".git/{rel}"))

    for rel in TRUST_DIR_MARKERS:
        markers_to_check.append((rel, rel))

    for rel, label in markers_to_check:
        cand = directory / rel
        try:
            os.lstat(cand)
            return f"contains-trust-entry:{label}"
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            return f"unreadable-trust-entry:{label}:{type(exc).__name__}"

    if dir_name_low == ".git":
        return "protected-trust-dir:.git"
    return ""


def classify_path_operation(
    raw_path: str,
    cwd: str,
    cfg: GuardPolicyConfig,
    *,
    check_ancestors: bool = False,
) -> tuple[str, str]:
    """Classify a file operation evaluating BOTH directory entry AND resolved target.

    Returns ('deny'|'ask'|'', matched_label):
      - 'deny': NEVER_UNLOCK trust entrypoint, untrusted/broken/ADS path, or ancestor of NEVER_UNLOCK
      - 'ask' : Lease-protected root (e.g. `extra_protected_roots`)
      - ''    : Unprotected path
    """
    try:
        resolved_pair = resolve_canonical_strict(raw_path, cwd)
    except UntrustedPathError as exc:
        return "deny", f"untrusted_path:{exc}"

    candidates: list[Path] = []
    if resolved_pair is not None:
        entry_p, target_p = resolved_pair
        candidates.append(entry_p)
        if norm_slash(target_p) != norm_slash(entry_p):
            candidates.append(target_p)

    # Pass 1: Hard-deny (`NEVER_UNLOCK`) ALWAYS wins across entry, target, raw lexical form, and ancestors!
    for cand in candidates:
        lvl, hit = _match_single_path_candidate(cand, cfg)
        if lvl == "deny":
            return "deny", hit

    raw_norm = expand_path_text(raw_path).replace("\\", "/")
    if raw_norm:
        for pat in cfg.hard_deny_regexes:
            if pat.search(raw_norm):
                return "deny", pat.pattern

    if check_ancestors:
        for cand in candidates:
            for root in cfg.hard_deny_roots:
                if is_same_or_under(root, cand):
                    return "deny", f"ancestor-of:{root}"
            marker_hit = _dir_contains_trust_marker(cand)
            if marker_hit:
                return "deny", marker_hit

    # Pass 2: Lease-eligible protected roots (`extra_protected_roots` / custom `protected_roots`)
    for cand in candidates:
        lvl, hit = _match_single_path_candidate(cand, cfg)
        if lvl == "ask":
            return "ask", hit

    if raw_norm:
        for pat in cfg.lease_protected_regexes:
            if pat.search(raw_norm):
                return "ask", pat.pattern
        for pat in cfg.protected_regexes:
            if pat.search(raw_norm):
                return "ask", pat.pattern

    if check_ancestors:
        for cand in candidates:
            for root in cfg.protected_roots:
                if is_same_or_under(root, cand):
                    return "ask", f"ancestor-of:{root}"

    return "", ""


def classify_protected_path(raw_path: str, cwd: str, cfg: GuardPolicyConfig) -> tuple[str, str]:
    """Return ('deny'|'ask'|'', matched_label) evaluated on both directory entry & resolved target."""
    return classify_path_operation(raw_path, cwd, cfg, check_ancestors=False)


def match_protected_path(raw_path: str, cwd: str, cfg: GuardPolicyConfig) -> str:
    _, label = classify_protected_path(raw_path, cwd, cfg)
    return label


def match_protected_or_ancestor(raw_path: str, cwd: str, cfg: GuardPolicyConfig) -> str:
    """Return match if raw_path is under a protected root OR is an ancestor containing one."""
    _, label = classify_path_operation(raw_path, cwd, cfg, check_ancestors=True)
    return label


def is_never_unlockable_path(
    raw_path: str,
    cwd: str,
    cfg: GuardPolicyConfig,
    *,
    check_ancestors: bool = False,
) -> str:
    """Return non-empty reason if raw_path is a live hook/host/git/secret/state/trust path
    that a Stage-Only Lease may NEVER unlock (checked on entry, resolved target, & lexical forms)."""
    lvl, hit = classify_path_operation(raw_path, cwd, cfg, check_ancestors=check_ancestors)
    if lvl == "deny":
        return hit
    raw_norm = expand_path_text(raw_path).replace("\\", "/")
    cp = canonical_path(raw_path, cwd)
    canon_norm = norm_slash(cp) if cp is not None else ""
    for candidate in (canon_norm, raw_norm):
        if not candidate:
            continue
        for pat in NEVER_UNLOCK_CONFIG_REGEXES:
            if pat.search(candidate):
                return pat.pattern
    return ""
