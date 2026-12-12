#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Incremental Raw-Byte Stealth Snapshot & Reconciled Transaction Restore Engine (Option A).

Design invariants:
  - Pure Python 3.10+ stdlib (zero third-party dependencies, `-I -S -X utf8` safe).
  - Never mutates main `.git/index`, working-tree HEAD, or user branches.
  - All internal `git` subprocesses strip inherited `GIT_*` path overrides, inject
    `GIT_NO_LAZY_FETCH=1`, `GIT_NO_REPLACE_OBJECTS=1`, `GIT_ATTR_NOSYSTEM=1`,
    `GIT_CONFIG_NOSYSTEM=1`, disable hooks/fsmonitor/autocrlf/LFS filters, and run
    inside a Win11 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) on Windows.
  - Full-chain Win32 `GetFileAttributesW` reparse-point ancestry check covers workspace
    root, `.git`, gitdir, common dir, object store, lock, UUID, status, tx/backup/recycle
    dirs, `journal.json`, temp index, and every read/write target.
  - Zero-bypass `<=10MB` raw-byte + UTF-8 + UTF-16LE/BE + path-name secret scanning with
    word boundaries (never bare `sk-`), Fail-Closed on scanner error.
  - Idempotent disk-truth reconciliation restore/recover covering all 12+3 states,
    preserving user edits and corrupt backups as `NEEDS_MANUAL_RECOVERY`.
  - `status` is 100% strictly read-only.
"""
from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator

if __name__ == "__main__":
    _pkg_parent = str(Path(__file__).resolve().parent.parent)
    if _pkg_parent not in sys.path:
        sys.path.insert(0, _pkg_parent)

from guardrails.path_guard import (
    ReparsePointError,
    UntrustedPathError,
    assert_no_reparse_point_ancestry,
    get_volume_guid,
    has_unsafe_lexical_path,
    is_never_unlockable_path,
    load_policy_config,
    norm_slash,
)

SNAPSHOT_SCHEMA_VERSION = 1
MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap per file
FAST_IMPORT_THRESHOLD = 20

SKIP_DIR_NAMES = frozenset({
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
})

WIN_RESERVED_DEVICE_NAMES = frozenset({
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
})

_UUID4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_SAFE_SNAP_ID_RE = re.compile(r"^[A-Za-z0-9._-]{4,80}$")
_SAFE_TX_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,79}$")
_WT_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_OID_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")

# Word-bounded raw-byte secret rules (NEVER bare `sk-`; prevents false positives on task-list/mask-image/risk-score).
# Patterns omit leading lookbehind so CPython's C `sre` fastsearch jumps directly to literal prefixes;
# exact left/right word-boundary checks are enforced via `_WORD_BYTES` on every candidate match!
_WORD_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
_TOKEN_EXT_BYTES = _WORD_BYTES | frozenset(b"-")
RAW_BYTE_SECRET_RULES: tuple[tuple[str, bytes, re.Pattern[bytes], bool], ...] = (
    ("OPENAI_PROJECT_KEY", b"sk-proj-", re.compile(rb"sk-proj-[A-Za-z0-9_-]{20,}"), True),
    ("ANTHROPIC_API_KEY", b"sk-ant-", re.compile(rb"sk-ant-[A-Za-z0-9_-]{20,}"), True),
    ("GENERIC_SK_KEY", b"sk-", re.compile(rb"sk-[A-Za-z0-9_-]{24,}"), True),
    ("GITHUB_FINE_PAT", b"github_pat_", re.compile(rb"github_pat_[A-Za-z0-9_]{22,}"), False),
    ("GITHUB_TOKEN", b"gh", re.compile(rb"gh[pousr]_[A-Za-z0-9]{25,}"), False),
    ("HUGGINGFACE_TOKEN", b"hf_", re.compile(rb"hf_[A-Za-z0-9]{25,}"), False),
    ("GOOGLE_API_KEY", b"AIza", re.compile(rb"AIza[0-9A-Za-z\-_]{30,}"), True),
    ("AWS_ACCESS_KEY", b"A", re.compile(rb"(?:AKIA|ASIA)[0-9A-Z]{16}"), False),
    ("SLACK_TOKEN", b"xox", re.compile(rb"xox[baprs]-[0-9A-Za-z-]{15,}"), True),
    ("AGE_SECRET_KEY", b"AGE-SECRET-KEY-1", re.compile(rb"AGE-SECRET-KEY-1[0-9A-Z]{40,}"), False),
    ("PEM_PRIVATE_KEY", b"PRIVATE KEY-----", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"), False),
    ("JWT_TOKEN", b"eyJ", re.compile(rb"eyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}"), True),
)

_SECRET_LITERAL_PREFIXES = (
    "sk-", "github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
    "hf_", "AIza", "AKIA", "ASIA",
    "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-",
    "AGE-SECRET-KEY-1", "PRIVATE KEY-----", "eyJ",
)
_FAST_ASCII_LITERALS: tuple[bytes, ...] = tuple(p.encode("ascii") for p in _SECRET_LITERAL_PREFIXES)
_FAST_UTF16LE_LITERALS: tuple[bytes, ...] = tuple(p.encode("utf-16-le") for p in _SECRET_LITERAL_PREFIXES)
_FAST_UTF16BE_LITERALS: tuple[bytes, ...] = tuple(p.encode("utf-16-be") for p in _SECRET_LITERAL_PREFIXES)

_SENSITIVE_FILENAME_EXACT = frozenset({
    ".env", ".netrc", ".npmrc", ".pypirc", "rclone.conf", "credentials.json",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
})
_SENSITIVE_FILE_EXTS = frozenset({".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"})
_SAFE_ENV_SAMPLES = frozenset({".env.example", ".env.sample", ".env.template"})

_GIT_STRIP_ENV_KEYS = (
    "GIT_DIR",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_INDEX_FILE",
    "GIT_WORK_TREE",
    "GIT_GRAFT_FILE",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_EXTERNAL_DIFF",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_REPLACE_REF_BASE",
)
_GIT_STRIP_ENV_KEYS_SET = frozenset(k.upper() for k in _GIT_STRIP_ENV_KEYS)

_EPOCH_DIFF_100NS = 116444736000000000


class SnapshotError(RuntimeError):
    """Operational error in snapshot/restore engine."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class SnapshotTimeoutError(SnapshotError):
    """Raised when an internal git step exceeds the configured budget."""


# ---------------------------------------------------------------------------
# Win32 Job Object & Exclusive Non-Write-Shared File Reader
# ---------------------------------------------------------------------------
if os.name == "nt":
    import msvcrt
    from ctypes import wintypes

    class _FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]

    class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", ctypes.c_uint32),
            ("ftCreationTime", _FILETIME),
            ("ftLastAccessTime", _FILETIME),
            ("ftLastWriteTime", _FILETIME),
            ("dwVolumeSerialNumber", ctypes.c_uint32),
            ("nFileSizeHigh", ctypes.c_uint32),
            ("nFileSizeLow", ctypes.c_uint32),
            ("nNumberOfLinks", ctypes.c_uint32),
            ("nFileIndexHigh", ctypes.c_uint32),
            ("nFileIndexLow", ctypes.c_uint32),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", ctypes.c_uint32),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", ctypes.c_uint32),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", ctypes.c_uint32),
            ("SchedulingClass", ctypes.c_uint32),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class _STARTUPINFOEXW(ctypes.Structure):
        _fields_ = [
            ("StartupInfo", _STARTUPINFOW),
            ("lpAttributeList", ctypes.c_void_p),
        ]

    class _PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    _K32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _K32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    _K32.CreateJobObjectW.restype = ctypes.c_void_p
    _K32.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    _K32.SetInformationJobObject.restype = ctypes.c_int
    _K32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _K32.AssignProcessToJobObject.restype = ctypes.c_int
    _K32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    _K32.TerminateJobObject.restype = ctypes.c_int
    _K32.CloseHandle.argtypes = [ctypes.c_void_p]
    _K32.CloseHandle.restype = ctypes.c_int
    _K32.InitializeProcThreadAttributeList.argtypes = [
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    _K32.InitializeProcThreadAttributeList.restype = wintypes.BOOL
    _K32.UpdateProcThreadAttribute.argtypes = [
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.c_size_t,
        wintypes.LPVOID,
        ctypes.c_size_t,
        wintypes.LPVOID,
        wintypes.LPVOID,
    ]
    _K32.UpdateProcThreadAttribute.restype = wintypes.BOOL
    _K32.DeleteProcThreadAttributeList.argtypes = [wintypes.LPVOID]
    _K32.DeleteProcThreadAttributeList.restype = None
    _K32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
    _K32.SetHandleInformation.restype = wintypes.BOOL
    _K32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.BOOL,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.LPCWSTR,
        wintypes.LPVOID,
        ctypes.POINTER(_PROCESS_INFORMATION),
    ]
    _K32.CreateProcessW.restype = wintypes.BOOL
    _K32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _K32.WaitForSingleObject.restype = wintypes.DWORD
    _K32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _K32.GetExitCodeProcess.restype = wintypes.BOOL

    _K32.CreateFileW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
    ]
    _K32.CreateFileW.restype = ctypes.c_void_p
    _K32.GetFileInformationByHandle.argtypes = [ctypes.c_void_p, ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION)]
    _K32.GetFileInformationByHandle.restype = ctypes.c_int
    _K32.ReadFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
    _K32.ReadFile.restype = ctypes.c_int

    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    _GENERIC_READ = 0x80000000
    _FILE_SHARE_READ = 0x00000001
    _OPEN_EXISTING = 3
    _FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    _FILE_ATTRIBUTE_DIRECTORY = 0x0010
    _FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _JOB_OBJECT_EXTENDED_LIMIT_INFO = 9
    _PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
    _PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D
    _EXTENDED_STARTUPINFO_PRESENT = 0x00080000
    _CREATE_NEW_PROCESS_GROUP = 0x00000200
    _CREATE_UNICODE_ENVIRONMENT = 0x00000400
    _CREATE_NO_WINDOW = 0x08000000
    _STARTF_USESTDHANDLES = 0x00000100
    _HANDLE_FLAG_INHERIT = 0x00000001
    _WAIT_OBJECT_0 = 0x00000000
    _WAIT_TIMEOUT = 0x00000102
    _ERROR_INSUFFICIENT_BUFFER = 122
else:  # pragma: no cover
    _K32 = None
    _CREATE_NO_WINDOW = 0


def _win32_long_path(path_str: str) -> str:
    if os.name == "nt" and len(path_str) >= 248 and not path_str.startswith(("\\\\?\\", "\\\\.\\")):
        if path_str.startswith("\\\\"):
            return "\\\\?\\UNC\\" + path_str[2:]
        return "\\\\?\\" + path_str
    return path_str


def _create_kill_on_close_job() -> int | None:
    if os.name != "nt" or _K32 is None:
        return None
    ctypes.set_last_error(0)
    hjob = _K32.CreateJobObjectW(None, None)
    if not hjob:
        return None
    info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    ctypes.set_last_error(0)
    ok = _K32.SetInformationJobObject(
        hjob, _JOB_OBJECT_EXTENDED_LIMIT_INFO, ctypes.byref(info), ctypes.sizeof(info)
    )
    if not ok:
        _K32.CloseHandle(hjob)
        return None
    return int(hjob)


def _run_win11_job_git(
    cmd: list[str],
    args: list[str],
    cwd: Path,
    env: dict[str, str],
    *,
    input_bytes: bytes | None,
    timeout: float,
) -> tuple[int, bytes, bytes]:
    """Spawn git atomically bound to a Win11 KILL_ON_JOB_CLOSE Job Object (Fail-Closed)."""
    if _K32 is None:
        raise SnapshotError("job_object_failed", "Win32 kernel32 handle unavailable for Job Object isolation")

    hjob = _create_kill_on_close_job()
    if not hjob:
        err = int(ctypes.get_last_error())
        raise SnapshotError(
            "job_object_failed",
            f"Failed to create/configure Win32 Job Object (KILL_ON_JOB_CLOSE, winerror={err})",
        )

    exe = cmd[0]
    if Path(exe).suffix.lower() in (".cmd", ".bat"):
        comspec = os.environ.get("COMSPEC") or r"C:\Windows\System32\cmd.exe"
        inner = subprocess.list2cmdline(cmd)
        app_name, cmd_line = comspec, f'"{comspec}" /d /s /c "{inner}"'
    else:
        app_name, cmd_line = exe, subprocess.list2cmdline(cmd)

    cmd_buf = ctypes.create_unicode_buffer(cmd_line)
    env_items = sorted(env.items(), key=lambda kv: kv[0].upper())
    env_str = "\0".join(f"{k}={v}" for k, v in env_items) + "\0\0"
    env_buf = ctypes.create_unicode_buffer(env_str)

    h_proc = None
    attr_buf = None
    attr_initialized = False
    stdin_f = None
    stdout_f = None
    stderr_f = None

    try:
        if input_bytes is not None:
            stdin_f = tempfile.TemporaryFile(mode="w+b", prefix="aisnap_in_")
            if input_bytes:
                stdin_f.write(input_bytes)
                stdin_f.flush()
            os.lseek(stdin_f.fileno(), 0, os.SEEK_SET)
        else:
            stdin_f = open(os.devnull, "rb")

        stdout_f = tempfile.TemporaryFile(mode="w+b", buffering=0, prefix="aisnap_out_")
        stderr_f = tempfile.TemporaryFile(mode="w+b", buffering=0, prefix="aisnap_err_")

        h_in = msvcrt.get_osfhandle(stdin_f.fileno())
        h_out = msvcrt.get_osfhandle(stdout_f.fileno())
        h_err = msvcrt.get_osfhandle(stderr_f.fileno())

        unique_handles: list[int] = []
        for h in (h_in, h_out, h_err):
            ctypes.set_last_error(0)
            if not _K32.SetHandleInformation(h, _HANDLE_FLAG_INHERIT, _HANDLE_FLAG_INHERIT):
                err = int(ctypes.get_last_error())
                raise SnapshotError("job_object_failed", f"SetHandleInformation failed (winerror={err})")
            if h not in unique_handles:
                unique_handles.append(h)

        attr_size = ctypes.c_size_t(0)
        ctypes.set_last_error(0)
        _K32.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(attr_size))
        last_err = int(ctypes.get_last_error())
        if attr_size.value == 0 or last_err != _ERROR_INSUFFICIENT_BUFFER:
            raise SnapshotError(
                "job_object_failed",
                f"InitializeProcThreadAttributeList size query failed (winerror={last_err})",
            )

        attr_buf = ctypes.create_string_buffer(attr_size.value)
        ctypes.set_last_error(0)
        if not _K32.InitializeProcThreadAttributeList(attr_buf, 2, 0, ctypes.byref(attr_size)):
            err = int(ctypes.get_last_error())
            raise SnapshotError(
                "job_object_failed",
                f"InitializeProcThreadAttributeList failed (winerror={err})",
            )
        attr_initialized = True

        job_array = (wintypes.HANDLE * 1)(hjob)
        ctypes.set_last_error(0)
        if not _K32.UpdateProcThreadAttribute(
            attr_buf,
            0,
            _PROC_THREAD_ATTRIBUTE_JOB_LIST,
            job_array,
            ctypes.sizeof(job_array),
            None,
            None,
        ):
            err = int(ctypes.get_last_error())
            raise SnapshotError(
                "job_object_failed",
                f"UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_JOB_LIST) failed (winerror={err})",
            )

        handle_array = (wintypes.HANDLE * len(unique_handles))(*unique_handles)
        ctypes.set_last_error(0)
        if not _K32.UpdateProcThreadAttribute(
            attr_buf,
            0,
            _PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handle_array,
            ctypes.sizeof(handle_array),
            None,
            None,
        ):
            err = int(ctypes.get_last_error())
            raise SnapshotError(
                "job_object_failed",
                f"UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_HANDLE_LIST) failed (winerror={err})",
            )

        si_ex = _STARTUPINFOEXW()
        si_ex.StartupInfo.cb = ctypes.sizeof(_STARTUPINFOEXW)
        si_ex.StartupInfo.dwFlags = _STARTF_USESTDHANDLES
        si_ex.StartupInfo.hStdInput = h_in
        si_ex.StartupInfo.hStdOutput = h_out
        si_ex.StartupInfo.hStdError = h_err
        si_ex.lpAttributeList = ctypes.addressof(attr_buf)

        pi = _PROCESS_INFORMATION()
        creation_flags = (
            _EXTENDED_STARTUPINFO_PRESENT
            | _CREATE_NEW_PROCESS_GROUP
            | _CREATE_NO_WINDOW
            | _CREATE_UNICODE_ENVIRONMENT
        )

        ctypes.set_last_error(0)
        ok = _K32.CreateProcessW(
            app_name,
            cmd_buf,
            None,
            None,
            True,
            creation_flags,
            ctypes.cast(env_buf, wintypes.LPVOID),
            str(cwd),
            ctypes.byref(si_ex),
            ctypes.byref(pi),
        )
        if not ok:
            err = int(ctypes.get_last_error())
            raise SnapshotError(
                "job_object_failed",
                f"CreateProcessW(PROC_THREAD_ATTRIBUTE_JOB_LIST) failed (winerror={err})",
            )

        h_proc = pi.hProcess
        if pi.hThread:
            _K32.CloseHandle(pi.hThread)

        _K32.DeleteProcThreadAttributeList(attr_buf)
        attr_initialized = False

        wait_ms = max(50, min(int(max(0.05, timeout) * 1000), 0x7FFFFFFF))
        wait_res = int(_K32.WaitForSingleObject(h_proc, wait_ms))
        if wait_res == _WAIT_TIMEOUT:
            _K32.TerminateJobObject(hjob, 1)
            _K32.CloseHandle(hjob)
            hjob = None
            _K32.WaitForSingleObject(h_proc, 3000)
            raise SnapshotTimeoutError("git_timeout", f"git {' '.join(args[:3])} timed out after {timeout:.2f}s")
        if wait_res != _WAIT_OBJECT_0:
            err = int(ctypes.get_last_error())
            _K32.TerminateJobObject(hjob, 1)
            _K32.CloseHandle(hjob)
            hjob = None
            _K32.WaitForSingleObject(h_proc, 3000)
            raise SnapshotError("git_wait_failed", f"WaitForSingleObject returned {wait_res} (winerror={err})")

        code = wintypes.DWORD(0)
        if not _K32.GetExitCodeProcess(h_proc, ctypes.byref(code)):
            rc = -1
        else:
            rc = int(code.value)

        # Close Job Object BEFORE reading output so any stray grandchild is atomically terminated
        _K32.CloseHandle(hjob)
        hjob = None
        _K32.CloseHandle(h_proc)
        h_proc = None

        stdout_f.seek(0)
        out = stdout_f.read()
        stderr_f.seek(0)
        err_bytes = stderr_f.read()
        return rc, out, err_bytes
    finally:
        if attr_initialized and attr_buf is not None:
            try:
                _K32.DeleteProcThreadAttributeList(attr_buf)
            except Exception:
                pass
        if hjob is not None:
            try:
                _K32.TerminateJobObject(hjob, 1)
            except Exception:
                pass
            try:
                _K32.CloseHandle(hjob)
            except Exception:
                pass
        if h_proc is not None:
            try:
                _K32.WaitForSingleObject(h_proc, 2000)
            except Exception:
                pass
            try:
                _K32.CloseHandle(h_proc)
            except Exception:
                pass
        for fh in (stdin_f, stdout_f, stderr_f):
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass


def _close_job_and_wait(hjob: int | None, proc: subprocess.Popen[bytes] | None) -> None:
    """Atomically terminate & close Win32 Job Object and wait for process exit + handle release."""
    if hjob is not None and os.name == "nt" and _K32 is not None:
        try:
            _K32.TerminateJobObject(hjob, 1)
        except Exception:
            pass
        try:
            _K32.CloseHandle(hjob)
        except Exception:
            pass
    if proc is not None:
        try:
            if proc.poll() is None:
                proc.kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=2.0)
        except Exception:
            pass


def read_file_exclusive_no_write_share(
    path: Path,
    *,
    max_bytes: int = MAX_FILE_BYTES,
) -> tuple[bytes | None, str, tuple[int, int]]:
    """Read a regular file rejecting active writers (`FILE_SHARE_READ` only on Windows).

    Returns `(raw_bytes_or_none, status_code, (size, mtime_ns))`.
    Status is `""` on success, `"inconsistent_active_write"` on sharing violation,
    `"inconsistent_mid_read"` on size/mtime drift during read, `"too_large"`,
    `"reparse_or_dir"`, or `"open_failed:..."`.
    """
    if os.name == "nt" and _K32 is not None:
        q = _win32_long_path(str(path))
        ctypes.set_last_error(0)
        h = _K32.CreateFileW(
            q,
            _GENERIC_READ,
            _FILE_SHARE_READ,
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if not h or h == _INVALID_HANDLE_VALUE:
            err = int(ctypes.get_last_error())
            if err in (32, 33):  # ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION
                return None, "inconsistent_active_write", (0, 0)
            return None, f"open_failed:winerr={err}", (0, 0)
        try:
            info1 = _BY_HANDLE_FILE_INFORMATION()
            if not _K32.GetFileInformationByHandle(h, ctypes.byref(info1)):
                return None, "inconsistent_stat_before", (0, 0)
            attrs = info1.dwFileAttributes
            if (attrs & _FILE_ATTRIBUTE_REPARSE_POINT) or (attrs & _FILE_ATTRIBUTE_DIRECTORY):
                return None, "reparse_or_dir", (0, 0)
            size1 = (info1.nFileSizeHigh << 32) | info1.nFileSizeLow
            ft1 = (info1.ftLastWriteTime.dwHighDateTime << 32) | info1.ftLastWriteTime.dwLowDateTime
            mtime1_ns = (ft1 - _EPOCH_DIFF_100NS) * 100
            if size1 > max_bytes:
                return None, "too_large", (size1, mtime1_ns)

            chunks: list[bytes] = []
            total = 0
            buf_size = min(max(size1, 4096), 256 * 1024)
            buf = ctypes.create_string_buffer(buf_size)
            bytes_read = ctypes.c_uint32(0)
            while True:
                ok = _K32.ReadFile(h, buf, buf_size, ctypes.byref(bytes_read), None)
                if not ok:
                    return None, f"read_failed:winerr={ctypes.get_last_error()}", (size1, mtime1_ns)
                n = int(bytes_read.value)
                if n == 0:
                    break
                total += n
                if total > max_bytes:
                    return None, "too_large", (total, mtime1_ns)
                chunks.append(buf.raw[:n])

            info2 = _BY_HANDLE_FILE_INFORMATION()
            if not _K32.GetFileInformationByHandle(h, ctypes.byref(info2)):
                return None, "inconsistent_stat_after", (size1, mtime1_ns)
            size2 = (info2.nFileSizeHigh << 32) | info2.nFileSizeLow
            ft2 = (info2.ftLastWriteTime.dwHighDateTime << 32) | info2.ftLastWriteTime.dwLowDateTime
            mtime2_ns = (ft2 - _EPOCH_DIFF_100NS) * 100
            if size1 != size2 or mtime1_ns != mtime2_ns or total != size1:
                return None, "inconsistent_mid_read", (size2, mtime2_ns)
            return b"".join(chunks), "", (size1, mtime1_ns)
        finally:
            _K32.CloseHandle(h)

    # POSIX fallback
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        return None, f"open_failed:{exc}", (0, 0)
    try:
        st1 = os.fstat(fd)
        if not stat.S_ISREG(st1.st_mode):
            return None, "reparse_or_dir", (0, 0)
        if st1.st_size > max_bytes:
            return None, "too_large", (st1.st_size, st1.st_mtime_ns)
        chunks_p: list[bytes] = []
        total_p = 0
        while True:
            part = os.read(fd, 65536)
            if not part:
                break
            total_p += len(part)
            if total_p > max_bytes:
                return None, "too_large", (total_p, st1.st_mtime_ns)
            chunks_p.append(part)
        st2 = os.fstat(fd)
        if st1.st_size != st2.st_size or st1.st_mtime_ns != st2.st_mtime_ns or total_p != st1.st_size:
            return None, "inconsistent_mid_read", (st2.st_size, st2.st_mtime_ns)
        return b"".join(chunks_p), "", (st1.st_size, st1.st_mtime_ns)
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# Zero-Bypass Secret Scanner (Raw Bytes + UTF-8 + UTF-16LE/BE + Path Names)
# ---------------------------------------------------------------------------
def _identify_secret_rule(data: bytes) -> str:
    if not any(lit in data for lit in _FAST_ASCII_LITERALS):
        return ""
    n = len(data)
    for rule_id, hint, pat, hyphen_boundary in RAW_BYTE_SECRET_RULES:
        if hint not in data:
            continue
        if rule_id == "AWS_ACCESS_KEY" and (b"AKIA" not in data and b"ASIA" not in data):
            continue
        if rule_id == "PEM_PRIVATE_KEY":
            if pat.search(data):
                return rule_id
            continue
        right_set = _TOKEN_EXT_BYTES if hyphen_boundary else _WORD_BYTES
        for m in pat.finditer(data):
            s_idx, e_idx = m.start(), m.end()
            if s_idx > 0 and data[s_idx - 1] in _WORD_BYTES:
                continue
            if e_idx < n and data[e_idx] in right_set:
                continue
            return rule_id
    return ""


def scan_raw_bytes_for_secrets(raw_bytes: bytes) -> str:
    """Scan arbitrary `<=10MB` raw bytes (UTF-8/ASCII/binary + UTF-16LE/BE even & odd offset).

    Uses C-speed `bytes.__contains__` literal-prefix prefilters before word-bounded regexes
    so 20MB+ repos scan in tens of milliseconds with ZERO loss of detection coverage.
    Fail-Closed on any error.
    """
    try:
        if not raw_bytes:
            return ""
        hit = _identify_secret_rule(raw_bytes)
        if hit:
            return hit

        if b"\x00" in raw_bytes:
            # Exact UTF-16LE prefilter (catches BOM + BOM-less + odd/even binary-embedded UTF-16LE)
            if any(lit in raw_bytes for lit in _FAST_UTF16LE_LITERALS):
                for off in (0, 1):
                    sliced = raw_bytes[off:]
                    if len(sliced) < 16:
                        continue
                    if len(sliced) & 1:
                        sliced = sliced[:-1]
                    dec_bytes = sliced.decode("utf-16-le", errors="ignore").encode("utf-8", errors="ignore")
                    hit = _identify_secret_rule(dec_bytes)
                    if hit:
                        return f"{hit}_UTF16LE"

            # Exact UTF-16BE prefilter (catches BOM + BOM-less + odd/even binary-embedded UTF-16BE)
            if any(lit in raw_bytes for lit in _FAST_UTF16BE_LITERALS):
                for off in (0, 1):
                    sliced = raw_bytes[off:]
                    if len(sliced) < 16:
                        continue
                    if len(sliced) & 1:
                        sliced = sliced[:-1]
                    dec_bytes = sliced.decode("utf-16-be", errors="ignore").encode("utf-8", errors="ignore")
                    hit = _identify_secret_rule(dec_bytes)
                    if hit:
                        return f"{hit}_UTF16BE"
        return ""
    except Exception:
        return "SCAN_ERROR_FAIL_CLOSED"


def scan_rel_path_for_secrets(rel_path: str) -> tuple[str, bool]:
    """Check a relative path for sensitive filenames or embedded secret tokens.

    Returns `(reason, must_redact_path)`.
    """
    try:
        hit = scan_raw_bytes_for_secrets(rel_path.encode("utf-8", errors="replace"))
        if hit:
            return f"secret_in_path:{hit}", True
        parts = [seg for seg in rel_path.replace("\\", "/").split("/") if seg]
        if not parts:
            return "", False
        leaf_low = parts[-1].lower()
        stem_low = leaf_low.split(".", 1)[0]
        if stem_low in WIN_RESERVED_DEVICE_NAMES:
            return "reserved_device_name", False
        if leaf_low in _SAFE_ENV_SAMPLES:
            return "", False
        if leaf_low in _SENSITIVE_FILENAME_EXACT or leaf_low.startswith(".env."):
            return "sensitive_filename", False
        ext = Path(leaf_low).suffix.lower()
        if ext in _SENSITIVE_FILE_EXTS:
            return "sensitive_extension", False
        if leaf_low.startswith(("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "service-account")):
            return "sensitive_filename", False
        if leaf_low == "key.txt" and any(p.lower() == "chezmoi" for p in parts[:-1]):
            return "sensitive_filename", False
        return "", False
    except Exception:
        return "path_scan_error_fail_closed", True


def _redact_rel_path(rel_path: str) -> str:
    h = hashlib.sha256(rel_path.encode("utf-8", errors="replace")).hexdigest()[:16]
    return f"<redacted:sha256:{h}>"


# ---------------------------------------------------------------------------
# Isolated Git Runner & Repo Discovery
# ---------------------------------------------------------------------------
def _git_exe() -> str:
    exe = shutil.which("git")
    if not exe:
        raise SnapshotError("git_missing", "git executable not found on PATH")
    return exe


def build_clean_git_env(
    *,
    index_file: Path | None = None,
    allow_lazy_fetch: bool = False,
    for_commit: bool = False,
) -> dict[str, str]:
    env = os.environ.copy()
    for k in list(env.keys()):
        ku = k.upper()
        if ku in _GIT_STRIP_ENV_KEYS_SET or ku.startswith("GIT_TRACE"):
            env.pop(k, None)
    # Explicitly disable Git Trace2 targets via env vars ("0" overrides global ~/.gitconfig
    # trace2.*Target, whereas `-c trace2.*Target=` is ignored by Git's Trace2 config reader).
    env["GIT_TRACE2"] = "0"
    env["GIT_TRACE2_EVENT"] = "0"
    env["GIT_TRACE2_PERF"] = "0"
    if not allow_lazy_fetch:
        env["GIT_NO_LAZY_FETCH"] = "1"
    else:
        env.pop("GIT_NO_LAZY_FETCH", None)
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    env["GIT_ATTR_NOSYSTEM"] = "1"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_LFS_SKIP_SMUDGE"] = "1"
    if index_file is not None:
        env["GIT_INDEX_FILE"] = str(index_file)
    if for_commit:
        env.setdefault("GIT_AUTHOR_NAME", "ai-snap")
        env.setdefault("GIT_AUTHOR_EMAIL", "ai-snap@local")
        env.setdefault("GIT_COMMITTER_NAME", "ai-snap")
        env.setdefault("GIT_COMMITTER_EMAIL", "ai-snap@local")
    return env


def run_git_isolated(
    args: list[str],
    cwd: Path,
    *,
    input_bytes: bytes | None = None,
    timeout: float = 10.0,
    index_file: Path | None = None,
    allow_lazy_fetch: bool = False,
    for_commit: bool = False,
) -> tuple[int, bytes, bytes]:
    """Run git with fully sanitized env, disabled hooks/filters/replace-objects/trace2, and Win11 Job Object."""
    null_dev = "NUL" if os.name == "nt" else "/dev/null"
    cmd = [
        _git_exe(),
        "--no-replace-objects",
        "-c", f"core.hooksPath={null_dev}",
        "-c", "core.fsmonitor=false",
        "-c", "core.autocrlf=false",
        "-c", "filter.lfs.process=",
        "-c", "filter.lfs.clean=",
        "-c", "filter.lfs.smudge=",
        "-c", "filter.lfs.required=false",
        *args,
    ]
    env = build_clean_git_env(
        index_file=index_file,
        allow_lazy_fetch=allow_lazy_fetch,
        for_commit=for_commit,
    )
    if os.name == "nt":
        return _run_win11_job_git(
            cmd,
            args,
            cwd,
            env,
            input_bytes=input_bytes,
            timeout=timeout,
        )

    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd),
            env=env,
            stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            out, err = proc.communicate(input=input_bytes, timeout=max(0.05, timeout))
        except subprocess.TimeoutExpired as exc:
            _close_job_and_wait(None, proc)
            proc = None
            raise SnapshotTimeoutError("git_timeout", f"git {' '.join(args[:3])} timed out after {timeout:.2f}s") from exc
        rc = int(proc.returncode if proc.returncode is not None else -1)
        proc = None
        return rc, out, err
    finally:
        if proc is not None:
            _close_job_and_wait(None, proc)


def compute_git_blob_oid(raw_bytes: bytes, obj_format: str = "sha1") -> str:
    header = f"blob {len(raw_bytes)}\0".encode("ascii")
    if obj_format == "sha1":
        h = hashlib.sha1()
    elif obj_format == "sha256":
        h = hashlib.sha256()
    else:
        raise SnapshotError("unsupported_object_format", f"Unsupported Git object format: {obj_format}")
    h.update(header)
    h.update(raw_bytes)
    return h.hexdigest()


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    assert_no_reparse_point_ancestry(path, allow_missing_leaf=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    assert_no_reparse_point_ancestry(path.parent, allow_missing_leaf=False)
    payload = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    assert_no_reparse_point_ancestry(tmp_path, allow_missing_leaf=True)
    fd = os.open(str(tmp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


def _discover_repo(cwd: str | Path, timeout: float = 5.0) -> dict[str, Any] | None:
    """Discover Git repo, verify full reparse-point ancestry on ALL Git paths, and validate HEAD state."""
    cwd_p = assert_no_reparse_point_ancestry(cwd, allow_missing_leaf=False)
    if not cwd_p.is_dir():
        raise SnapshotError("invalid_cwd", f"Working directory does not exist: {cwd_p}")

    rc, out, err = run_git_isolated(
        ["rev-parse", "--path-format=absolute", "--show-toplevel", "--git-dir", "--git-common-dir", "--show-object-format"],
        cwd_p,
        timeout=timeout,
    )
    if rc != 0:
        err_txt = err.decode("utf-8", errors="replace").lower()
        if "not a git repository" in err_txt:
            # If `.git` physically exists in cwd (or parents), a "not a git repository" error means CORRUPT `.git`!
            chk = cwd_p
            for _ in range(32):
                dot_git = chk / ".git"
                try:
                    os.lstat(dot_git)
                    raise SnapshotError(
                        "corrupt_repo",
                        f"Found .git at {dot_git} but git rev-parse rejected repository: {err_txt.strip()}",
                    )
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    raise SnapshotError("corrupt_repo", f"Unreadable .git at {dot_git}: {exc}") from exc
                if chk.parent == chk:
                    break
                chk = chk.parent
            return None
        raise SnapshotError("git_rev_parse_failed", f"git rev-parse failed (rc={rc}): {err_txt.strip()}")

    lines = [ln.strip() for ln in out.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    if len(lines) < 4:
        raise SnapshotError("git_rev_parse_malformed", f"Unexpected rev-parse output: {lines!r}")

    toplevel = Path(lines[0])
    git_dir = Path(lines[1])
    git_common_dir = Path(lines[2])
    obj_format = lines[3].lower()
    if obj_format not in ("sha1", "sha256"):
        raise SnapshotError("unsupported_object_format", f"Unsupported object format: {obj_format}")

    # Full-chain reparse-point checks across workspace root, `.git`, gitdir, common dir, and object store
    for label, p in (
        ("toplevel", toplevel),
        ("dot_git", toplevel / ".git"),
        ("git_dir", git_dir),
        ("git_common_dir", git_common_dir),
        ("objects_dir", git_common_dir / "objects"),
    ):
        try:
            assert_no_reparse_point_ancestry(p, allow_missing_leaf=False)
        except UntrustedPathError as exc:
            raise SnapshotError("reparse_blocked", f"Reparse point blocked on {label}: {exc}") from exc

    if not (git_common_dir / "objects").is_dir():
        raise SnapshotError("corrupt_repo", f"Git objects directory missing: {git_common_dir / 'objects'}")

    # Exact HEAD state check: symbolic-ref rc==0 -> branch; rc==1 -> detached; rc==128/other -> corrupt!
    rc_sym, out_sym, err_sym = run_git_isolated(["symbolic-ref", "--quiet", "HEAD"], toplevel, timeout=timeout)
    head_oid: str | None = None
    head_ref: str = ""
    is_unborn = False

    if rc_sym == 0:
        head_ref = out_sym.decode("utf-8", errors="replace").strip()
        if not head_ref:
            raise SnapshotError("corrupt_repo", "Empty symbolic-ref HEAD")
        rc_ex, _, err_ex = run_git_isolated(["show-ref", "--exists", head_ref], toplevel, timeout=timeout)
        if rc_ex == 0:
            rc_v, out_v, err_v = run_git_isolated(
                ["rev-parse", "--verify", "--quiet", f"{head_ref}^{{commit}}"], toplevel, timeout=timeout
            )
            if rc_v != 0:
                raise SnapshotError("corrupt_repo", f"HEAD ref {head_ref} is not a valid commit: {err_v.decode('utf-8', 'replace').strip()}")
            head_oid = out_v.decode("utf-8", errors="replace").strip()
        elif rc_ex == 2:
            is_unborn = True
            head_oid = None
        else:
            raise SnapshotError("corrupt_repo", f"git show-ref --exists failed (rc={rc_ex}): {err_ex.decode('utf-8', 'replace').strip()}")
    elif rc_sym == 1:
        rc_v, out_v, err_v = run_git_isolated(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"], toplevel, timeout=timeout)
        if rc_v != 0:
            raise SnapshotError("corrupt_repo", f"Detached HEAD does not resolve to valid commit: {err_v.decode('utf-8', 'replace').strip()}")
        head_oid = out_v.decode("utf-8", errors="replace").strip()
    else:
        raise SnapshotError(
            "corrupt_repo",
            f"git symbolic-ref HEAD failed with error (rc={rc_sym}): {err_sym.decode('utf-8', 'replace').strip()}",
        )

    return {
        "toplevel": toplevel,
        "git_dir": git_dir,
        "git_common_dir": git_common_dir,
        "obj_format": obj_format,
        "head_oid": head_oid,
        "head_ref": head_ref,
        "is_unborn": is_unborn,
    }


@contextmanager
def _worktree_lock(git_dir: Path, timeout_sec: float = 2.0) -> Iterator[None]:
    snap_dir = git_dir / "ai-snap"
    assert_no_reparse_point_ancestry(snap_dir, allow_missing_leaf=True)
    snap_dir.mkdir(parents=True, exist_ok=True)
    assert_no_reparse_point_ancestry(snap_dir, allow_missing_leaf=False)
    lock_path = snap_dir / "wt.lock"
    assert_no_reparse_point_ancestry(lock_path, allow_missing_leaf=True)

    with lock_path.open("a+b") as lf:
        if os.name == "nt":
            from msvcrt import LK_NBLCK, LK_UNLCK, locking

            def _acq() -> None:
                lf.seek(0)
                locking(lf.fileno(), LK_NBLCK, 1)

            def _rel() -> None:
                lf.seek(0)
                locking(lf.fileno(), LK_UNLCK, 1)
        else:  # pragma: no cover
            from fcntl import LOCK_EX, LOCK_NB, LOCK_UN, flock

            def _acq() -> None:
                flock(lf, LOCK_EX | LOCK_NB)

            def _rel() -> None:
                flock(lf, LOCK_UN)

        deadline = time.monotonic() + timeout_sec
        acquired = False
        while True:
            try:
                _acq()
                acquired = True
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise SnapshotError("lock_busy", f"Could not acquire worktree lock {lock_path}")
                time.sleep(0.01)
        try:
            yield
        finally:
            if acquired:
                try:
                    _rel()
                except OSError:
                    pass


def _ensure_worktree_id_locked(git_dir: Path) -> str:
    """Create or read `<gitdir>/ai-snap-wt-id` atomically UNDER worktree lock (temp + fsync + os.link/replace).

    Guarantees concurrent readers can NEVER observe a 0-byte or partial UUID file.
    """
    wt_file = git_dir / "ai-snap-wt-id"
    assert_no_reparse_point_ancestry(wt_file, allow_missing_leaf=True)

    def _read_and_validate() -> str:
        assert_no_reparse_point_ancestry(wt_file, allow_missing_leaf=False)
        raw = wt_file.read_bytes().decode("utf-8", errors="strict").strip().lower()
        if not _UUID4_RE.fullmatch(raw):
            raise SnapshotError("corrupt_wt_id", f"Corrupt worktree UUID file: {wt_file}")
        return raw

    if wt_file.exists():
        u = _read_and_validate()
    else:
        new_uuid = str(uuid.uuid4())
        tmp = git_dir / f".ai-snap-wt-id.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
        assert_no_reparse_point_ancestry(tmp, allow_missing_leaf=True)
        fd = os.open(str(tmp), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write((new_uuid + "\n").encode("ascii"))
                f.flush()
                os.fsync(f.fileno())
            try:
                os.link(tmp, wt_file)
                u = new_uuid
            except FileExistsError:
                u = _read_and_validate()
            except OSError:
                os.replace(tmp, wt_file)
                u = _read_and_validate()
        finally:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
    return hashlib.sha256(f"{norm_slash(git_dir)}:{u}".encode("utf-8")).hexdigest()[:16]


def _read_worktree_id_readonly(git_dir: Path) -> str | None:
    wt_file = git_dir / "ai-snap-wt-id"
    if not wt_file.exists():
        return None
    assert_no_reparse_point_ancestry(wt_file, allow_missing_leaf=False)
    raw = wt_file.read_bytes().decode("utf-8", errors="strict").strip().lower()
    if not _UUID4_RE.fullmatch(raw):
        raise SnapshotError("corrupt_wt_id", f"Corrupt worktree UUID file: {wt_file}")
    return hashlib.sha256(f"{norm_slash(git_dir)}:{raw}".encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Candidate Enumeration, Incremental Snapshot Take & Turn Hook Entry
# ---------------------------------------------------------------------------
def _check_git_ignored(toplevel: Path, rel_paths: list[str], timeout: float) -> set[str]:
    if not rel_paths:
        return set()
    payload = b"".join(p.encode("utf-8", errors="surrogateescape") + b"\0" for p in rel_paths)
    rc, out, err = run_git_isolated(
        ["check-ignore", "--no-index", "-z", "--stdin"],
        toplevel,
        input_bytes=payload,
        timeout=timeout,
    )
    if rc not in (0, 1):
        raise SnapshotError(
            "check_ignore_failed",
            f"git check-ignore --no-index failed (rc={rc}): {err.decode('utf-8', 'replace').strip()}",
        )
    if rc == 1 or not out:
        return set()
    return {p.decode("utf-8", errors="surrogateescape") for p in out.split(b"\0") if p}


def _enumerate_workspace_files(
    toplevel: Path,
    timeout: float,
) -> tuple[list[tuple[str, Path, int, int]], list[dict[str, str]], list[str]]:
    """Non-following `os.scandir` walk returning `(candidates, excluded_manifest, scan_errors)`.

    Each candidate is `(rel_posix, abs_path, st_size, st_mtime_ns)`.
    Any non-policy `OSError`/`PermissionError` during directory/file enumeration is recorded in
    `scan_errors` so callers abort rather than publishing an incomplete snapshot.
    """
    raw_candidates: list[tuple[str, Path, int, int]] = []
    excluded: list[dict[str, str]] = []
    scan_errors: list[str] = []
    stack: list[tuple[Path, str]] = [(toplevel, "")]
    reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

    while stack:
        cur_dir, rel_prefix = stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                entries = list(it)
        except OSError as exc:
            scan_errors.append(f"{rel_prefix or '.'}(scandir_error:{type(exc).__name__})")
            continue

        entries.sort(key=lambda e: e.name)
        for entry in entries:
            name = entry.name
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            try:
                if entry.is_symlink():
                    excluded.append({"path": rel, "reason": "reparse_point"})
                    continue
                st = entry.stat(follow_symlinks=False)
            except OSError as exc:
                scan_errors.append(f"{rel}(stat_error:{type(exc).__name__})")
                continue

            attrs = getattr(st, "st_file_attributes", 0)
            if stat.S_ISLNK(st.st_mode) or (attrs & reparse_attr):
                excluded.append({"path": rel, "reason": "reparse_point"})
                continue

            if stat.S_ISDIR(st.st_mode):
                if name in SKIP_DIR_NAMES:
                    continue
                # Skip nested git repos / submodules without recursing into them
                sub_p = Path(entry.path)
                try:
                    os.lstat(sub_p / ".git")
                    excluded.append({"path": rel, "reason": "nested_git_repo"})
                    continue
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    scan_errors.append(f"{rel}/.git(lstat_error:{type(exc).__name__})")
                    continue
                stack.append((sub_p, rel))
                continue

            if not stat.S_ISREG(st.st_mode):
                excluded.append({"path": rel, "reason": "non_regular_file"})
                continue

            path_reason, redact = scan_rel_path_for_secrets(rel)
            if path_reason:
                excluded.append({
                    "path": _redact_rel_path(rel) if redact else rel,
                    "reason": path_reason,
                })
                continue

            if st.st_size > MAX_FILE_BYTES:
                excluded.append({"path": rel, "reason": "too_large"})
                continue

            raw_candidates.append((rel, Path(entry.path), int(st.st_size), int(st.st_mtime_ns)))

    if scan_errors or not raw_candidates:
        return [], excluded, scan_errors

    ignored = _check_git_ignored(toplevel, [c[0] for c in raw_candidates], timeout=timeout)
    kept: list[tuple[str, Path, int, int]] = []
    for item in raw_candidates:
        if item[0] in ignored:
            continue
        kept.append(item)
    kept.sort(key=lambda x: x[0])
    return kept, excluded, scan_errors


def _batch_check_existing_oids(
    toplevel: Path,
    oids: list[str],
    timeout: float,
) -> set[str]:
    """1 single `git cat-file --batch-check` call returning the subset of OIDs missing from ODB."""
    if not oids:
        return set()
    uniq = sorted(set(oids))
    inp = ("\n".join(uniq) + "\n").encode("ascii")
    rc, out, err = run_git_isolated(
        ["cat-file", "--batch-check"],
        toplevel,
        input_bytes=inp,
        timeout=timeout,
    )
    if rc != 0:
        raise SnapshotError(
            "cat_file_batch_check_failed",
            f"git cat-file --batch-check failed (rc={rc}): {err.decode('utf-8', 'replace').strip()}",
        )
    missing: set[str] = set()
    for line in out.decode("utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "missing":
            missing.add(parts[0])
    return missing


def _write_missing_blobs(
    toplevel: Path,
    oid_to_bytes: dict[str, bytes],
    deadline: float,
) -> int:
    if not oid_to_bytes:
        return 0
    count = len(oid_to_bytes)
    if count <= FAST_IMPORT_THRESHOLD:
        for expected_oid, raw in oid_to_bytes.items():
            rem = deadline - time.monotonic()
            if rem <= 0.05:
                raise SnapshotTimeoutError("budget_exceeded", "Snapshot budget exceeded while writing blobs")
            rc, out, err = run_git_isolated(
                ["hash-object", "-w", "--stdin", "--no-filters"],
                toplevel,
                input_bytes=raw,
                timeout=rem,
            )
            if rc != 0:
                raise SnapshotError("hash_object_failed", f"git hash-object failed: {err.decode('utf-8', 'replace').strip()}")
            got_oid = out.decode("ascii", errors="replace").strip()
            if got_oid != expected_oid:
                raise SnapshotError("oid_mismatch", f"Blob OID mismatch: expected {expected_oid}, got {got_oid}")
        return count

    # Bulk raw-byte streaming via single `git fast-import --quiet --done`
    rem = deadline - time.monotonic()
    if rem <= 0.05:
        raise SnapshotTimeoutError("budget_exceeded", "Snapshot budget exceeded before fast-import")
    chunks: list[bytes] = []
    for raw in oid_to_bytes.values():
        chunks.append(f"blob\ndata {len(raw)}\n".encode("ascii"))
        chunks.append(raw)
        chunks.append(b"\n")
    chunks.append(b"done\n")
    rc, _, err = run_git_isolated(
        ["fast-import", "--quiet", "--done"],
        toplevel,
        input_bytes=b"".join(chunks),
        timeout=rem,
    )
    if rc != 0:
        raise SnapshotError("fast_import_failed", f"git fast-import failed: {err.decode('utf-8', 'replace').strip()}")
    return count


def _read_status_file(git_dir: Path) -> dict[str, Any]:
    st_path = git_dir / "ai-snap" / "status.json"
    if not st_path.exists():
        return {}
    try:
        assert_no_reparse_point_ancestry(st_path, allow_missing_leaf=False)
        obj = json.loads(st_path.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _generate_snap_id() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:12]


def take_snapshot(
    cwd: str | Path,
    *,
    budget_sec: float = 30.0,
    debounce_sec: float = 0.0,
    host: str = "cli",
) -> dict[str, Any]:
    """Take an incremental raw-byte stealth snapshot under `refs/ai-snap/<wt_id>/<snap_id>`."""
    t0 = time.monotonic()
    deadline = t0 + max(0.2, float(budget_sec))

    try:
        repo = _discover_repo(cwd, timeout=max(0.2, deadline - time.monotonic()))
    except UntrustedPathError as exc:
        return {"status": "reparse_blocked", "ok": False, "error": str(exc), "notice": f"[ai-snap] WARN: 重解析点校验失败，已拒绝快照（{exc}）"}
    except SnapshotTimeoutError as exc:
        return {"status": "timeout", "ok": False, "error": exc.message, "notice": f"[ai-snap] WARN: 快照超时已中止（{exc.message}）"}
    except SnapshotError as exc:
        return {"status": exc.code, "ok": False, "error": exc.message, "notice": f"[ai-snap] WARN: 快照跳过（{exc.code}: {exc.message}）"}

    if repo is None:
        return {"status": "not_git_repo", "ok": True, "notice": ""}

    toplevel: Path = repo["toplevel"]
    git_dir: Path = repo["git_dir"]
    obj_format: str = repo["obj_format"]
    head_oid: str | None = repo["head_oid"]
    is_unborn: bool = bool(repo["is_unborn"])
    snap_dir = git_dir / "ai-snap"
    status_path = snap_dir / "status.json"

    tmp_idx: Path | None = None
    wt_id: str | None = None
    try:
        with _worktree_lock(git_dir, timeout_sec=min(1.0, max(0.2, deadline - time.monotonic()))):
            try:
                wt_id = _ensure_worktree_id_locked(git_dir)

                # Check debounce reuse under lock (MUST verify live ref existence + exact OID + non-symref!)
                prev_st = _read_status_file(git_dir)
                if debounce_sec > 0.0 and prev_st.get("wt_id") == wt_id and prev_st.get("state") == "ok":
                    last_ts = float(prev_st.get("ts_epoch") or 0.0)
                    sid = str(prev_st.get("snap_id") or "")
                    prev_oid = str(prev_st.get("commit_oid") or "")
                    expected_ref = f"refs/ai-snap/{wt_id}/{sid}"
                    prev_ref = str(prev_st.get("ref") or expected_ref)
                    oid_len = 64 if obj_format == "sha256" else 40
                    if (
                        last_ts > 0
                        and (time.time() - last_ts) < debounce_sec
                        and _SAFE_SNAP_ID_RE.fullmatch(sid)
                        and prev_ref == expected_ref
                        and len(prev_oid) == oid_len
                        and _OID_RE.fullmatch(prev_oid)
                    ):
                        rem_chk = deadline - time.monotonic()
                        if rem_chk > 0.1:
                            rc_sr, _, _ = run_git_isolated(
                                ["show-ref", "--verify", "--quiet", expected_ref],
                                toplevel,
                                timeout=min(1.0, rem_chk),
                            )
                            if rc_sr == 0:
                                rem_chk2 = deadline - time.monotonic()
                                if rem_chk2 > 0.1:
                                    rc_fe, out_fe, _ = run_git_isolated(
                                        ["for-each-ref", "--format=%(objectname)\t%(symref)", expected_ref],
                                        toplevel,
                                        timeout=min(1.0, rem_chk2),
                                    )
                                    fe_lines = [
                                        ln for ln in out_fe.decode("utf-8", errors="replace").splitlines() if ln.strip()
                                    ]
                                    if rc_fe == 0 and len(fe_lines) == 1:
                                        fe_parts = fe_lines[0].split("\t")
                                        live_oid = fe_parts[0] if len(fe_parts) >= 1 else ""
                                        live_sym = fe_parts[1].strip() if len(fe_parts) >= 2 else ""
                                        if live_oid == prev_oid and not live_sym:
                                            return {
                                                "status": "reused_debounce",
                                                "ok": True,
                                                "wt_id": wt_id,
                                                "snap_id": sid,
                                                "ref": expected_ref,
                                                "commit_oid": prev_oid,
                                                "elapsed_ms": int((time.monotonic() - t0) * 1000),
                                                "notice": f"[ai-snap] 复用 {int(debounce_sec)}s 内已有快照 {sid}（防抖跳过重复拍照）。",
                                            }

                rem = deadline - time.monotonic()
                if rem <= 0.05:
                    raise SnapshotTimeoutError("budget_exceeded", "Snapshot budget exceeded before file scan")

                candidates, excluded, scan_errors = _enumerate_workspace_files(toplevel, timeout=rem)
                if scan_errors:
                    sample = ", ".join(scan_errors[:3])
                    st_payload = {
                        "state": "scan_error",
                        "wt_id": wt_id,
                        "ts_epoch": time.time(),
                        "updated_at": _now_iso(),
                        "host": host,
                        "scan_errors": scan_errors[:10],
                        "inconsistent_files": scan_errors[:10],
                        "message": f"Workspace enumeration failed ({sample}); aborted publishing incomplete snapshot.",
                    }
                    _atomic_write_json(status_path, st_payload)
                    return {
                        "status": "scan_error",
                        "state": "scan_error",
                        "ok": False,
                        "wt_id": wt_id,
                        "scan_errors": scan_errors[:10],
                        "inconsistent_files": scan_errors[:10],
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        "notice": f"[ai-snap] WARN: 工作区目录/文件枚举失败（{sample}），已中止发布不完整快照。",
                    }

                files_meta: dict[str, dict[str, Any]] = {}
                oid_to_bytes_all: dict[str, bytes] = {}
                inconsistent_files: list[str] = []
                secret_excluded_count = 0
                read_records: list[tuple[str, Path, int, int]] = []

                for rel, abs_p, scan_size, scan_mtime_ns in candidates:
                    if time.monotonic() >= deadline - 0.05:
                        raise SnapshotTimeoutError("budget_exceeded", "Snapshot budget exceeded during file scan")
                    raw, err_code, (read_size, read_mtime_ns) = read_file_exclusive_no_write_share(abs_p, max_bytes=MAX_FILE_BYTES)
                    if err_code:
                        if err_code.startswith("inconsistent"):
                            inconsistent_files.append(f"{rel}({err_code})")
                        elif err_code == "too_large":
                            excluded.append({"path": rel, "reason": "too_large"})
                        elif err_code == "reparse_or_dir":
                            excluded.append({"path": rel, "reason": "reparse_point"})
                        else:
                            inconsistent_files.append(f"{rel}({err_code})")
                        continue
                    assert raw is not None
                    if read_size != scan_size or read_mtime_ns != scan_mtime_ns:
                        inconsistent_files.append(f"{rel}(changed_since_scandir)")
                        continue

                    sec_hit = scan_raw_bytes_for_secrets(raw)
                    if sec_hit:
                        secret_excluded_count += 1
                        excluded.append({"path": rel, "reason": f"secret_detected:{sec_hit}"})
                        continue

                    raw_sha256 = hashlib.sha256(raw).hexdigest()
                    blob_oid = compute_git_blob_oid(raw, obj_format=obj_format)
                    files_meta[rel] = {"sha256": raw_sha256, "oid": blob_oid, "size": len(raw)}
                    oid_to_bytes_all[blob_oid] = raw
                    read_records.append((rel, abs_p, read_size, read_mtime_ns))

                # Post-scan consistency verification (catches equal-length rewrites after close)
                if not inconsistent_files:
                    for rel, abs_p, read_size, read_mtime_ns in read_records:
                        try:
                            st_post = os.lstat(abs_p)
                        except OSError:
                            inconsistent_files.append(f"{rel}(vanished_post_read)")
                            break
                        if int(st_post.st_size) != read_size or int(st_post.st_mtime_ns) != read_mtime_ns:
                            inconsistent_files.append(f"{rel}(modified_during_snapshot)")
                            break

                if inconsistent_files:
                    sample = ", ".join(inconsistent_files[:3])
                    st_payload = {
                        "state": "inconsistent",
                        "wt_id": wt_id,
                        "ts_epoch": time.time(),
                        "updated_at": _now_iso(),
                        "host": host,
                        "inconsistent_files": inconsistent_files[:10],
                        "message": f"Concurrent write detected ({sample}); skipped publishing mixed snapshot.",
                    }
                    _atomic_write_json(status_path, st_payload)
                    return {
                        "status": "inconsistent",
                        "ok": False,
                        "wt_id": wt_id,
                        "inconsistent_files": inconsistent_files[:10],
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        "notice": f"[ai-snap] WARN: 检测到并发写入（{sample}），已跳过本次快照以防混合状态。",
                    }

                # 1x batch-check to find ONLY new/changed blobs
                rem = deadline - time.monotonic()
                if rem <= 0.05:
                    raise SnapshotTimeoutError("budget_exceeded", "Snapshot budget exceeded before batch-check")
                missing_oids = _batch_check_existing_oids(toplevel, list(oid_to_bytes_all.keys()), timeout=rem)
                missing_map = {oid: oid_to_bytes_all[oid] for oid in missing_oids}
                new_blobs = _write_missing_blobs(toplevel, missing_map, deadline=deadline)

                # Build exclusive temp GIT_INDEX_FILE (NEVER touches `.git/index`!)
                tmp_idx = snap_dir / f".idx-{os.getpid()}-{uuid.uuid4().hex[:8]}"
                assert_no_reparse_point_ancestry(tmp_idx, allow_missing_leaf=True)
                idx_entries = b"".join(
                    f"100644 {meta['oid']}\t{rel}\0".encode("utf-8", errors="surrogateescape")
                    for rel, meta in sorted(files_meta.items())
                )
                rem = deadline - time.monotonic()
                if rem <= 0.05:
                    raise SnapshotTimeoutError("budget_exceeded", "Snapshot budget exceeded before update-index")
                if idx_entries:
                    rc_ui, _, err_ui = run_git_isolated(
                        ["update-index", "-z", "--index-info"],
                        toplevel,
                        input_bytes=idx_entries,
                        timeout=rem,
                        index_file=tmp_idx,
                    )
                    if rc_ui != 0:
                        raise SnapshotError("update_index_failed", f"git update-index failed: {err_ui.decode('utf-8', 'replace').strip()}")

                rem = deadline - time.monotonic()
                if rem <= 0.05:
                    raise SnapshotTimeoutError("budget_exceeded", "Snapshot budget exceeded before write-tree")
                rc_wt, out_wt, err_wt = run_git_isolated(["write-tree"], toplevel, timeout=rem, index_file=tmp_idx)
                if rc_wt != 0:
                    raise SnapshotError("write_tree_failed", f"git write-tree failed: {err_wt.decode('utf-8', 'replace').strip()}")
                tree_oid = out_wt.decode("ascii", errors="replace").strip()

                # Atomic ref creation (`old_oid = zero_oid`): retry up to 3 times on collision, NEVER overwrite!
                zero_oid = "0" * (64 if obj_format == "sha256" else 40)
                snap_id = ""
                commit_oid = ""
                ref_name = ""
                max_ref_retries = 3
                for attempt in range(max_ref_retries + 1):
                    snap_id = _generate_snap_id()
                    commit_meta = {
                        "schema_version": SNAPSHOT_SCHEMA_VERSION,
                        "snap_id": snap_id,
                        "wt_id": wt_id,
                        "created_at": _now_iso(),
                        "host": host,
                        "head_oid": head_oid,
                        "is_unborn": is_unborn,
                        "obj_format": obj_format,
                        "tree_oid": tree_oid,
                        "file_count": len(files_meta),
                        "new_blobs": new_blobs,
                        "excluded_count": len(excluded),
                        "excluded_manifest": excluded[:200],
                        "files": files_meta,
                    }
                    meta_bytes = (json.dumps(commit_meta, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
                    meta_sec = scan_raw_bytes_for_secrets(meta_bytes)
                    if meta_sec:
                        raise SnapshotError("metadata_secret_blocked", f"Metadata failed secret scan ({meta_sec}); aborted commit")

                    ct_args = ["commit-tree", tree_oid]
                    if head_oid:
                        ct_args.extend(["-p", head_oid])
                    rem = deadline - time.monotonic()
                    if rem <= 0.05:
                        raise SnapshotTimeoutError("budget_exceeded", "Snapshot budget exceeded before commit-tree")
                    rc_ct, out_ct, err_ct = run_git_isolated(
                        ct_args,
                        toplevel,
                        input_bytes=meta_bytes,
                        timeout=rem,
                        for_commit=True,
                    )
                    if rc_ct != 0:
                        raise SnapshotError("commit_tree_failed", f"git commit-tree failed: {err_ct.decode('utf-8', 'replace').strip()}")
                    commit_oid = out_ct.decode("ascii", errors="replace").strip()

                    ref_name = f"refs/ai-snap/{wt_id}/{snap_id}"
                    rem = deadline - time.monotonic()
                    if rem <= 0.05:
                        raise SnapshotTimeoutError("budget_exceeded", "Snapshot budget exceeded before update-ref")
                    rc_ur, _, err_ur = run_git_isolated(
                        ["update-ref", "--no-deref", ref_name, commit_oid, zero_oid],
                        toplevel,
                        timeout=rem,
                    )
                    if rc_ur == 0:
                        break
                    err_txt = err_ur.decode("utf-8", "replace").strip()
                    err_low = err_txt.lower()
                    is_collision = ("already exists" in err_low) or (zero_oid in err_low)
                    if not is_collision:
                        rem_chk = deadline - time.monotonic()
                        if rem_chk > 0.1:
                            rc_ex, _, _ = run_git_isolated(
                                ["show-ref", "--exists", ref_name],
                                toplevel,
                                timeout=min(1.0, rem_chk),
                            )
                            is_collision = (rc_ex == 0)
                    if is_collision:
                        if attempt < max_ref_retries:
                            continue
                        raise SnapshotError(
                            "snap_id_collision",
                            f"Snapshot ref collision persisted after {max_ref_retries} retries: {ref_name}",
                        )
                    raise SnapshotError("update_ref_failed", f"git update-ref failed: {err_txt}")

                # Cleanup temp index BEFORE persisting status & releasing lock
                if tmp_idx is not None:
                    try:
                        tmp_idx.unlink(missing_ok=True)
                    except OSError:
                        pass
                    tmp_idx = None

                elapsed_ms = int((time.monotonic() - t0) * 1000)
                st_ok = {
                    "state": "ok",
                    "wt_id": wt_id,
                    "snap_id": snap_id,
                    "ref": ref_name,
                    "commit_oid": commit_oid,
                    "tree_oid": tree_oid,
                    "file_count": len(files_meta),
                    "new_blobs": new_blobs,
                    "excluded_count": len(excluded),
                    "secret_excluded_count": secret_excluded_count,
                    "elapsed_ms": elapsed_ms,
                    "ts_epoch": time.time(),
                    "updated_at": _now_iso(),
                    "host": host,
                }
                _atomic_write_json(status_path, st_ok)

                notice = ""
                if secret_excluded_count > 0:
                    notice = f"[ai-snap] 快照 {snap_id} 已完成（排除 {secret_excluded_count} 个含敏感特征文件未入对象库）。"
                return {
                    "status": "created",
                    "ok": True,
                    "wt_id": wt_id,
                    "snap_id": snap_id,
                    "ref": ref_name,
                    "commit_oid": commit_oid,
                    "tree_oid": tree_oid,
                    "file_count": len(files_meta),
                    "new_blobs": new_blobs,
                    "excluded_count": len(excluded),
                    "secret_excluded_count": secret_excluded_count,
                    "elapsed_ms": elapsed_ms,
                    "notice": notice,
                }
            except SnapshotTimeoutError as exc:
                # Strict atomic order INSIDE the original worktree lock (never release & re-acquire!):
                # (1) Job already terminated/closed in run_git_isolated
                # (2) Delete temp index
                # (3) Write status.json BEFORE releasing `_worktree_lock`
                cleanup_err = ""
                if tmp_idx is not None:
                    try:
                        tmp_idx.unlink(missing_ok=True)
                    except OSError as ce:
                        cleanup_err = str(ce)
                    tmp_idx = None
                status_write_error = ""
                status_persisted = False
                stale_status_removed = False
                try:
                    timeout_payload: dict[str, Any] = {
                        "state": "timeout",
                        "ts_epoch": time.time(),
                        "updated_at": _now_iso(),
                        "host": host,
                        "error": exc.message,
                        "cleanup_error": cleanup_err,
                    }
                    if wt_id is not None:
                        timeout_payload["wt_id"] = wt_id
                    _atomic_write_json(status_path, timeout_payload)
                    status_persisted = True
                except Exception as we:
                    status_write_error = f"{type(we).__name__}: {we}"
                    try:
                        if status_path.exists():
                            assert_no_reparse_point_ancestry(status_path, allow_missing_leaf=False)
                            status_path.unlink(missing_ok=True)
                            stale_status_removed = True
                    except Exception as ue:
                        status_write_error += f"; stale_status_unlink_failed: {type(ue).__name__}: {ue}"
                    try:
                        sys.stderr.write(
                            f"[ai-snap] WARN: failed to persist timeout status.json ({status_write_error})\n"
                        )
                        sys.stderr.flush()
                    except Exception:
                        pass
                notice_msg = f"[ai-snap] WARN: 本轮快照超过 {budget_sec:.1f}s 预算已终止子进程（{exc.message}）。"
                if status_write_error:
                    notice_msg += f" 状态文件持久化失败（{status_write_error}）。"
                timeout_res: dict[str, Any] = {
                    "status": "timeout",
                    "ok": False,
                    "error": exc.message,
                    "status_persisted": status_persisted,
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "notice": notice_msg,
                }
                if status_write_error:
                    timeout_res["status_write_error"] = status_write_error
                    timeout_res["stale_status_removed"] = stale_status_removed
                return timeout_res
            except (SnapshotError, UntrustedPathError):
                if tmp_idx is not None:
                    try:
                        tmp_idx.unlink(missing_ok=True)
                    except OSError:
                        pass
                    tmp_idx = None
                raise
    except (SnapshotError, UntrustedPathError) as exc:
        if tmp_idx is not None:
            try:
                tmp_idx.unlink(missing_ok=True)
            except OSError:
                pass
        code = exc.code if isinstance(exc, SnapshotError) else "reparse_blocked"
        msg = exc.message if isinstance(exc, SnapshotError) else str(exc)
        return {
            "status": code,
            "ok": False,
            "error": msg,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "notice": f"[ai-snap] WARN: 快照中止（{code}: {msg}）。",
        }


def take_turn_snapshot(
    cwd: str | Path,
    *,
    host: str = "antigravity",
    budget_sec: float = 1.5,
    debounce_sec: float = 10.0,
) -> dict[str, Any]:
    """Synchronous per-turn entry point called from `hooks/anti_drift_hook.py`.

    Returns `{status, ok, notice, user_visible_notice, agent_relay_notice, ...}`.
    """
    res = take_snapshot(cwd, budget_sec=budget_sec, debounce_sec=debounce_sec, host=host)
    notice = str(res.get("notice") or "").strip()
    is_warn = (not res.get("ok")) or notice.startswith("[ai-snap] WARN")
    res["user_visible_notice"] = notice
    if host == "antigravity" and notice and is_warn:
        res["agent_relay_notice"] = (
            f"[ai-snap 代理首行必转告] 请在回复首行原样向用户转告以下快照告警：{notice}"
        )
    else:
        res["agent_relay_notice"] = notice
    return res


# ---------------------------------------------------------------------------
# Strictly Read-Only Status, List & Diff
# ---------------------------------------------------------------------------
def _load_snapshot_commit_meta(toplevel: Path, ref_or_oid: str, timeout: float = 10.0) -> dict[str, Any]:
    rc, out, err = run_git_isolated(["cat-file", "-p", ref_or_oid], toplevel, timeout=timeout)
    if rc != 0:
        raise SnapshotError("snap_not_found", f"Could not read snapshot {ref_or_oid}: {err.decode('utf-8', 'replace').strip()}")
    raw_txt = out.decode("utf-8", errors="replace")
    sep = raw_txt.find("\n\n")
    if sep < 0:
        raise SnapshotError("snap_meta_corrupt", f"Snapshot commit {ref_or_oid} missing metadata body")
    body = raw_txt[sep + 2 :].strip()
    try:
        meta = json.loads(body)
    except Exception as exc:
        raise SnapshotError("snap_meta_corrupt", f"Snapshot metadata JSON corrupt: {exc}") from exc
    if not isinstance(meta, dict) or not isinstance(meta.get("files"), dict):
        raise SnapshotError("snap_meta_corrupt", "Snapshot metadata schema invalid")
    return meta


def _list_snapshot_refs(
    toplevel: Path,
    wt_id: str,
    *,
    limit: int | None = None,
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """Enumerate direct snapshot refs for `wt_id`, rejecting any symbolic refs."""
    prefix = f"refs/ai-snap/{wt_id}/"
    rc, out, err = run_git_isolated(
        [
            "for-each-ref",
            "--sort=-committerdate",
            "--format=%(refname)\t%(objectname)\t%(symref)\t%(committerdate:iso8601)",
            prefix,
        ],
        toplevel,
        timeout=10.0,
    )
    if rc != 0:
        raise SnapshotError("list_failed", f"git for-each-ref failed: {err.decode('utf-8', 'replace').strip()}")
    snaps: list[dict[str, str]] = []
    skipped_symrefs: list[dict[str, str]] = []
    for line in out.decode("utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        refname = parts[0]
        oid = parts[1]
        symref = parts[2].strip()
        date_iso = parts[3] if len(parts) >= 4 else ""
        if not refname.startswith(prefix):
            continue
        if symref:
            skipped_symrefs.append({"ref": refname, "symref": symref, "commit_oid": oid})
            continue
        sid = refname[len(prefix) :]
        if not sid or "/" in sid:
            continue
        if limit is None or len(snaps) < limit:
            snaps.append({"snap_id": sid, "ref": refname, "commit_oid": oid, "date": date_iso})
    return snaps, skipped_symrefs


def list_snapshots(cwd: str | Path, *, limit: int = 20) -> dict[str, Any]:
    repo = _discover_repo(cwd)
    if repo is None:
        return {"status": "not_git_repo", "snapshots": []}
    wt_id = _read_worktree_id_readonly(repo["git_dir"])
    if not wt_id:
        return {"status": "ok", "wt_id": None, "snapshots": []}
    snaps, skipped_symrefs = _list_snapshot_refs(repo["toplevel"], wt_id, limit=limit)
    res: dict[str, Any] = {"status": "ok", "wt_id": wt_id, "snapshots": snaps}
    if skipped_symrefs:
        res["skipped_symrefs"] = skipped_symrefs
        res["warnings"] = [
            f"Skipped anomalous symbolic ref in snapshot namespace: {s['ref']} -> {s['symref']}"
            for s in skipped_symrefs
        ]
    return res


def get_status(cwd: str | Path) -> dict[str, Any]:
    """100% STRICTLY READ-ONLY status inspection (never writes/creates/locks anything)."""
    try:
        repo = _discover_repo(cwd)
    except (SnapshotError, UntrustedPathError) as exc:
        return {"status": "error", "ok": False, "error": str(exc)}
    if repo is None:
        return {"status": "not_git_repo", "ok": True}

    git_dir: Path = repo["git_dir"]
    wt_id = _read_worktree_id_readonly(git_dir)
    last_st = _read_status_file(git_dir)
    tx_dir = git_dir / "ai-snap" / "tx"
    journal_path = tx_dir / "journal.json"

    tx_state = "none"
    tx_warning = ""
    if journal_path.exists():
        try:
            assert_no_reparse_point_ancestry(journal_path, allow_missing_leaf=False)
            j = json.loads(journal_path.read_text(encoding="utf-8"))
            if isinstance(j, dict) and isinstance(j.get("state"), str):
                tx_state = j["state"]
                if tx_state not in ("COMMITTED", "ROLLED_BACK"):
                    tx_warning = f"Unfinished restore transaction (state={tx_state}); run `ai-snap recover`."
            else:
                tx_state = "CORRUPT"
                tx_warning = "Corrupt journal.json detected; manual recovery required."
        except Exception as exc:
            tx_state = "CORRUPT"
            tx_warning = f"Unreadable/corrupt journal.json ({exc}); manual recovery required."

    snaps = list_snapshots(cwd, limit=5).get("snapshots", []) if wt_id else []
    return {
        "status": "ok",
        "ok": True,
        "readonly": True,
        "toplevel": str(repo["toplevel"]),
        "wt_id": wt_id,
        "obj_format": repo["obj_format"],
        "is_unborn": repo["is_unborn"],
        "last_snapshot_status": last_st,
        "tx_state": tx_state,
        "tx_warning": tx_warning,
        "recent_snapshots": snaps,
    }


def diff_snapshot(cwd: str | Path, snap_id: str) -> dict[str, Any]:
    if not _SAFE_SNAP_ID_RE.fullmatch(snap_id):
        raise SnapshotError("invalid_snap_id", f"Invalid snap_id: {snap_id!r}")
    repo = _discover_repo(cwd)
    if repo is None:
        raise SnapshotError("not_git_repo", "Not inside a Git repository")
    wt_id = _read_worktree_id_readonly(repo["git_dir"])
    if not wt_id:
        raise SnapshotError("snap_not_found", "No snapshots initialized for this worktree")
    ref = f"refs/ai-snap/{wt_id}/{snap_id}"
    meta = _load_snapshot_commit_meta(repo["toplevel"], ref)
    snap_files: dict[str, dict[str, Any]] = meta["files"]
    toplevel: Path = repo["toplevel"]

    modified: list[str] = []
    missing_in_ws: list[str] = []
    unchanged: int = 0
    for rel, finfo in sorted(snap_files.items()):
        p = toplevel / rel
        if not p.exists():
            missing_in_ws.append(rel)
            continue
        try:
            assert_no_reparse_point_ancestry(p, allow_missing_leaf=False)
            cur_sha = hashlib.sha256(p.read_bytes()).hexdigest()
        except Exception:
            modified.append(rel)
            continue
        if cur_sha != finfo.get("sha256"):
            modified.append(rel)
        else:
            unchanged += 1

    return {
        "status": "ok",
        "snap_id": snap_id,
        "unchanged": unchanged,
        "modified": modified,
        "missing_in_workspace": missing_in_ws,
    }


# ---------------------------------------------------------------------------
# Reconciled Transactional Restore & Idempotent Recovery (12+3 States)
# ---------------------------------------------------------------------------
def _file_sha256_checked(path: Path) -> str | None:
    """Return sha256 hex if `path` exists as a non-reparse regular file, None if missing.

    Raises `SnapshotError` if `path` is a reparse point, directory, or unreadable.
    """
    assert_no_reparse_point_ancestry(path, allow_missing_leaf=True)
    if not path.exists():
        return None
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise SnapshotError("non_regular_target", f"Target is not a regular file: {path}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _validate_rel_path_safe(rel: str) -> None:
    if not rel or "\x00" in rel or rel.startswith(("/", "\\")):
        raise SnapshotError("unsafe_rel_path", f"Unsafe relative path in snapshot: {rel!r}")
    parts = rel.replace("\\", "/").split("/")
    if any(seg in ("", ".", "..") for seg in parts):
        raise SnapshotError("unsafe_rel_path", f"Traversal segment in snapshot path: {rel!r}")
    bad = has_unsafe_lexical_path(rel)
    if bad:
        raise SnapshotError("unsafe_rel_path", f"Unsafe lexical snapshot path ({bad}): {rel!r}")


def _resolve_tx_root(repo: dict[str, Any], tx_root_override: Path | None = None) -> Path:
    toplevel: Path = repo["toplevel"]
    tx_root = tx_root_override if tx_root_override is not None else (repo["git_dir"] / "ai-snap" / "tx")
    assert_no_reparse_point_ancestry(tx_root, allow_missing_leaf=True)
    vol_ws = get_volume_guid(toplevel)
    vol_tx = get_volume_guid(tx_root)
    if vol_ws != vol_tx:
        raise SnapshotError(
            "cross_volume_tx",
            f"Transaction root {tx_root} (vol {vol_tx}) is not on same volume as workspace {toplevel} (vol {vol_ws})",
        )
    return tx_root


def _norm_abs_path(p: Path | str) -> str:
    return os.path.normcase(os.path.normpath(os.path.abspath(str(p))))


def _rel_key(rel: str) -> str:
    s = norm_slash(rel)
    return s.casefold() if os.name == "nt" else s


def _publish_temp_no_overwrite(tmp_target: Path, target_p: Path, rel: str) -> None:
    """Atomically publish `tmp_target` to `target_p` WITHOUT overwriting an existing file."""
    if os.name == "nt":
        try:
            os.rename(tmp_target, target_p)
        except FileExistsError as exc:
            raise SnapshotError(
                "target_reappeared_concurrently",
                f"Target path reappeared before publish (refusing silent overwrite): {rel}",
            ) from exc
    else:  # pragma: no cover
        try:
            os.link(tmp_target, target_p)
        except FileExistsError as exc:
            raise SnapshotError(
                "target_reappeared_concurrently",
                f"Target path reappeared before publish (refusing silent overwrite): {rel}",
            ) from exc
        tmp_target.unlink()


def _enumerate_backup_dir_files_checked(backup_dir: Path) -> tuple[list[str], list[Path]]:
    """Non-following scan of `backup_dir` returning `(rel_files_posix, dirs_bottom_up)`.

    Raises on any reparse point, symlink, non-regular entry, or directory scan error.
    """
    assert_no_reparse_point_ancestry(backup_dir, allow_missing_leaf=False)
    st_root = os.lstat(backup_dir)
    reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    if (
        stat.S_ISLNK(st_root.st_mode)
        or (getattr(st_root, "st_file_attributes", 0) & reparse_attr)
        or not stat.S_ISDIR(st_root.st_mode)
    ):
        raise SnapshotError("invalid_backup_dir", f"Backup dir is not a real non-reparse directory: {backup_dir}")

    rel_files: list[str] = []
    dirs_preorder: list[Path] = []
    stack: list[tuple[Path, str]] = [(backup_dir, "")]
    while stack:
        cur_dir, rel_prefix = stack.pop()
        dirs_preorder.append(cur_dir)
        with os.scandir(cur_dir) as it:
            items = sorted(it, key=lambda e: e.name)
        for entry in items:
            rel = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
            if entry.is_symlink():
                raise ReparsePointError(f"Symlink detected inside backup_dir: {entry.path}")
            st = entry.stat(follow_symlinks=False)
            attrs = getattr(st, "st_file_attributes", 0)
            if stat.S_ISLNK(st.st_mode) or (attrs & reparse_attr):
                raise ReparsePointError(f"Reparse point detected inside backup_dir: {entry.path}")
            if stat.S_ISDIR(st.st_mode):
                stack.append((Path(entry.path), rel))
            elif stat.S_ISREG(st.st_mode):
                rel_files.append(rel)
            else:
                raise SnapshotError("backup_non_regular_entry", f"Non-regular file inside backup_dir: {entry.path}")

    dirs_bottom_up = sorted(dirs_preorder, key=lambda p: len(p.parts), reverse=True)
    return rel_files, dirs_bottom_up


def _safe_cleanup_verified_backup_dir(
    backup_dir: Path,
    tx_root: Path,
    tx_id: str,
    registered_orig_rels: set[str],
    *,
    expect_empty: bool,
    toplevel: Path | None = None,
    entries: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Delete ONLY dual-hash-verified registered backup files and empty dirs; NEVER blind `shutil.rmtree`.

    Returns list of unexpected/orphan/mismatch diagnostics if cleanup was aborted to preserve them.
    """
    expected_backup_dir = tx_root / f"bak-{tx_id}"
    if _norm_abs_path(backup_dir) != _norm_abs_path(expected_backup_dir):
        raise SnapshotError("backup_dir_mismatch", f"Refusing cleanup outside trusted tx backup dir: {backup_dir}")
    if not backup_dir.exists():
        return []

    rel_files, dirs_bottom_up = _enumerate_backup_dir_files_checked(backup_dir)
    if expect_empty:
        if rel_files:
            return rel_files
    else:
        if toplevel is None or entries is None:
            raise SnapshotError(
                "missing_commit_verify_context",
                "COMMITTED backup cleanup requires toplevel and journal entries for dual-hash verification",
            )
        entry_by_rel: dict[str, dict[str, Any]] = {}
        for entry in entries:
            if entry.get("orig_existed"):
                entry_by_rel[_rel_key(str(entry["rel_path"]))] = entry

        orphans = [
            r for r in rel_files
            if _rel_key(r) not in registered_orig_rels or _rel_key(r) not in entry_by_rel
        ]
        if orphans:
            return [f"orphan_backup_file:{r}" for r in orphans]

        # Pass 1 (all-or-nothing pre-flight): verify EVERY target & backup dual-hash BEFORE unlinking ANY file!
        issues: list[str] = []
        verified_targets: list[tuple[str, Path, Path, str, str]] = []
        checked_entry_keys: set[str] = set()
        for rel in rel_files:
            rk = _rel_key(rel)
            entry = entry_by_rel[rk]
            checked_entry_keys.add(rk)
            target_p = toplevel / str(entry["rel_path"])
            fp = backup_dir / rel
            expected_target_sha = str(entry.get("target_raw_sha256") or "")
            expected_orig_sha = str(entry.get("orig_sha256") or "")
            assert_no_reparse_point_ancestry(target_p, allow_missing_leaf=True)
            assert_no_reparse_point_ancestry(fp, allow_missing_leaf=False)
            t_sha = _file_sha256_checked(target_p)
            if t_sha is None or not expected_target_sha or t_sha != expected_target_sha:
                issues.append(f"target_not_published_or_mismatch:{rel}")
                continue
            b_sha = _file_sha256_checked(fp)
            if b_sha is None or not expected_orig_sha or b_sha != expected_orig_sha:
                issues.append(f"backup_hash_mismatch:{rel}")
                continue
            verified_targets.append((rel, target_p, fp, expected_target_sha, expected_orig_sha))

        # When backup files still exist, also confirm remaining entries (e.g. newly created targets) were published.
        if rel_files:
            for entry in entries:
                erel = str(entry["rel_path"])
                rk = _rel_key(erel)
                if rk in checked_entry_keys:
                    continue
                target_p = toplevel / erel
                expected_target_sha = str(entry.get("target_raw_sha256") or "")
                assert_no_reparse_point_ancestry(target_p, allow_missing_leaf=True)
                t_sha = _file_sha256_checked(target_p)
                if t_sha is None or not expected_target_sha or t_sha != expected_target_sha:
                    issues.append(f"target_not_published_or_mismatch:{erel}")

        if issues:
            return issues

        # Pass 2: Re-verify dual hashes immediately before each unlink; stop immediately on any concurrent drift!
        for rel, target_p, fp, expected_target_sha, expected_orig_sha in verified_targets:
            assert_no_reparse_point_ancestry(target_p, allow_missing_leaf=True)
            assert_no_reparse_point_ancestry(fp, allow_missing_leaf=False)
            if _file_sha256_checked(target_p) != expected_target_sha:
                return [f"target_drifted_before_unlink:{rel}"]
            if _file_sha256_checked(fp) != expected_orig_sha:
                return [f"backup_drifted_before_unlink:{rel}"]
            fp.unlink()

    for d in dirs_bottom_up:
        assert_no_reparse_point_ancestry(d, allow_missing_leaf=False)
        os.rmdir(d)
    return []


def _validate_journal_and_backup_ownership(
    journal: Any,
    repo: dict[str, Any],
    tx_root: Path,
    current_wt_id: str | None,
) -> tuple[str, Path, set[str], list[dict[str, Any]], list[dict[str, Any]]]:
    """Strictly validate journal schema, ownership, entries, backup_dir containment, and orphan files.

    Returns `(tx_id, expected_backup_dir, registered_orig_rels, normalized_entries, validation_conflicts)`.
    """
    conflicts: list[dict[str, Any]] = []
    if not isinstance(journal, dict):
        return "unknown", tx_root / "bak-invalid", set(), [], [{"reason": "journal_not_dict"}]

    schema_ver = journal.get("schema_version")
    if isinstance(schema_ver, bool) or schema_ver != SNAPSHOT_SCHEMA_VERSION:
        conflicts.append({"reason": f"invalid_schema_version:{schema_ver!r}"})

    tx_id_raw = journal.get("tx_id")
    if not isinstance(tx_id_raw, str) or not _SAFE_TX_ID_RE.fullmatch(tx_id_raw):
        conflicts.append({"reason": f"invalid_tx_id:{tx_id_raw!r}"})
        tx_id = "invalid"
    else:
        tx_id = tx_id_raw

    j_wt_id = journal.get("wt_id")
    if not isinstance(j_wt_id, str) or not _WT_ID_RE.fullmatch(j_wt_id):
        conflicts.append({"reason": f"invalid_wt_id:{j_wt_id!r}"})
    elif current_wt_id is None or j_wt_id != current_wt_id:
        conflicts.append({
            "reason": "wt_id_mismatch",
            "journal_wt_id": j_wt_id,
            "current_wt_id": current_wt_id,
        })

    snap_id_raw = journal.get("snap_id")
    if not isinstance(snap_id_raw, str) or not _SAFE_SNAP_ID_RE.fullmatch(snap_id_raw):
        conflicts.append({"reason": f"invalid_snap_id:{snap_id_raw!r}"})

    expected_backup_dir = tx_root / f"bak-{tx_id}"
    backup_dir_raw = journal.get("backup_dir")
    backup_dir_ok = False
    if not isinstance(backup_dir_raw, str) or not backup_dir_raw.strip():
        conflicts.append({"reason": "missing_backup_dir"})
    elif tx_id != "invalid":
        bpath = Path(backup_dir_raw)
        if (
            bpath.name != f"bak-{tx_id}"
            or _norm_abs_path(bpath) != _norm_abs_path(expected_backup_dir)
            or _norm_abs_path(expected_backup_dir.parent) != _norm_abs_path(tx_root)
        ):
            conflicts.append({
                "reason": "backup_dir_outside_trusted_tx_root",
                "backup_dir": backup_dir_raw,
                "expected_backup_dir": str(expected_backup_dir),
            })
        else:
            try:
                assert_no_reparse_point_ancestry(expected_backup_dir, allow_missing_leaf=True)
                backup_dir_ok = True
            except Exception as exc:
                conflicts.append({"reason": f"backup_dir_reparse_or_untrusted:{exc}"})

    entries_raw = journal.get("entries")
    registered_orig_rels: set[str] = set()
    validated_entries: list[dict[str, Any]] = []
    oid_len = 64 if repo["obj_format"] == "sha256" else 40

    if not isinstance(entries_raw, list) or len(entries_raw) == 0:
        conflicts.append({"reason": "entries_missing_or_empty"})
    else:
        seen_rels: set[str] = set()
        for idx, entry in enumerate(entries_raw):
            if not isinstance(entry, dict):
                conflicts.append({"entry_index": idx, "reason": "entry_not_dict"})
                continue
            rel = entry.get("rel_path")
            if not isinstance(rel, str) or not rel:
                conflicts.append({"entry_index": idx, "reason": "invalid_rel_path"})
                continue
            try:
                _validate_rel_path_safe(rel)
            except Exception as exc:
                conflicts.append({"entry_index": idx, "rel_path": rel, "reason": f"unsafe_rel_path:{exc}"})
                continue
            rk = _rel_key(rel)
            if rk in seen_rels:
                conflicts.append({"entry_index": idx, "rel_path": rel, "reason": "duplicate_rel_path"})
                continue
            seen_rels.add(rk)

            orig_existed = entry.get("orig_existed")
            if not isinstance(orig_existed, bool):
                conflicts.append({"entry_index": idx, "rel_path": rel, "reason": "invalid_orig_existed_type"})
                continue

            orig_sha = entry.get("orig_sha256")
            if orig_existed:
                if not isinstance(orig_sha, str) or not _SHA256_RE.fullmatch(orig_sha):
                    conflicts.append({"entry_index": idx, "rel_path": rel, "reason": "invalid_orig_sha256"})
                    continue
            else:
                if orig_sha is not None:
                    conflicts.append({"entry_index": idx, "rel_path": rel, "reason": "unexpected_orig_sha256"})
                    continue

            target_oid = entry.get("target_blob_oid")
            if not isinstance(target_oid, str) or len(target_oid) != oid_len or not _OID_RE.fullmatch(target_oid):
                conflicts.append({"entry_index": idx, "rel_path": rel, "reason": "invalid_target_blob_oid"})
                continue

            target_sha = entry.get("target_raw_sha256")
            if not isinstance(target_sha, str) or not _SHA256_RE.fullmatch(target_sha):
                conflicts.append({"entry_index": idx, "rel_path": rel, "reason": "invalid_target_raw_sha256"})
                continue

            bak_str = entry.get("backup_path")
            if not isinstance(bak_str, str) or not bak_str.strip():
                conflicts.append({"entry_index": idx, "rel_path": rel, "reason": "missing_backup_path"})
                continue
            expected_bak_p = expected_backup_dir / rel
            if tx_id != "invalid" and _norm_abs_path(bak_str) != _norm_abs_path(expected_bak_p):
                conflicts.append({
                    "entry_index": idx,
                    "rel_path": rel,
                    "reason": "backup_path_outside_trusted_backup_dir",
                    "backup_path": bak_str,
                    "expected_backup_path": str(expected_bak_p),
                })
                continue

            if orig_existed:
                registered_orig_rels.add(rk)
            validated_entries.append(entry)

    # Enumerate actual files in `expected_backup_dir` to detect ANY unregistered orphan backup files!
    if backup_dir_ok and expected_backup_dir.exists():
        try:
            actual_files, _ = _enumerate_backup_dir_files_checked(expected_backup_dir)
            orphans = [r for r in actual_files if _rel_key(r) not in registered_orig_rels]
            if orphans:
                conflicts.append({
                    "reason": "orphan_backup_files_present",
                    "orphan_files": orphans[:50],
                })
        except Exception as exc:
            conflicts.append({"reason": f"backup_dir_scan_failed:{exc}"})

    return tx_id, expected_backup_dir, registered_orig_rels, validated_entries, conflicts


def _reconcile_journal_locked(
    repo: dict[str, Any],
    tx_root: Path,
    *,
    fault_hook: Callable[[str, dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Idempotent disk-truth reconciliation covering ALL 12+3 state combinations."""
    toplevel: Path = repo["toplevel"]
    journal_path = tx_root / "journal.json"
    assert_no_reparse_point_ancestry(journal_path, allow_missing_leaf=True)

    if not journal_path.exists():
        return {"status": "no_transaction", "ok": True, "state": "NONE"}

    try:
        assert_no_reparse_point_ancestry(journal_path, allow_missing_leaf=False)
        journal = json.loads(journal_path.read_text(encoding="utf-8"))
        if not isinstance(journal, dict):
            raise ValueError("journal root is not an object")
    except Exception as exc:
        return {
            "status": "NEEDS_MANUAL_RECOVERY",
            "ok": False,
            "state": "NEEDS_MANUAL_RECOVERY",
            "error": f"Corrupt or unreadable journal.json: {exc}",
        }

    current_wt_id = _read_worktree_id_readonly(repo["git_dir"])
    state = journal.get("state")
    tx_id, backup_dir, registered_orig_rels, validated_entries, val_conflicts = _validate_journal_and_backup_ownership(
        journal, repo, tx_root, current_wt_id
    )

    if val_conflicts:
        journal["state"] = "NEEDS_MANUAL_RECOVERY"
        journal["conflicts"] = val_conflicts
        journal["updated_at"] = _now_iso()
        try:
            _atomic_write_json(journal_path, journal)
        except Exception:
            pass
        return {
            "status": "NEEDS_MANUAL_RECOVERY",
            "ok": False,
            "state": "NEEDS_MANUAL_RECOVERY",
            "tx_id": tx_id,
            "conflicts": val_conflicts,
        }

    if state == "COMMITTED":
        # Safe cleanup of ONLY dual-hash-verified registered backup files after COMMITTED (ZERO blind rmtree!)
        if backup_dir.exists():
            try:
                orphans = _safe_cleanup_verified_backup_dir(
                    backup_dir,
                    tx_root,
                    tx_id,
                    registered_orig_rels,
                    expect_empty=False,
                    toplevel=toplevel,
                    entries=validated_entries,
                )
            except Exception as exc:
                orphans = [f"cleanup_error:{type(exc).__name__}:{exc}"]
            if orphans:
                c_list = [{"reason": "committed_backup_cleanup_blocked", "details": orphans[:50]}]
                journal["state"] = "NEEDS_MANUAL_RECOVERY"
                journal["conflicts"] = c_list
                journal["updated_at"] = _now_iso()
                _atomic_write_json(journal_path, journal)
                return {
                    "status": "NEEDS_MANUAL_RECOVERY",
                    "ok": False,
                    "state": "NEEDS_MANUAL_RECOVERY",
                    "tx_id": tx_id,
                    "conflicts": c_list,
                }
        return {"status": "already_committed", "ok": True, "state": "COMMITTED", "tx_id": tx_id}

    if state == "ROLLED_BACK":
        if backup_dir.exists():
            try:
                leftover = _safe_cleanup_verified_backup_dir(
                    backup_dir, tx_root, tx_id, registered_orig_rels, expect_empty=True
                )
            except Exception as exc:
                leftover = [f"cleanup_error:{exc}"]
            if leftover:
                c_list = [{"reason": "rolled_back_leftover_backup_files", "details": leftover[:50]}]
                journal["state"] = "NEEDS_MANUAL_RECOVERY"
                journal["conflicts"] = c_list
                journal["updated_at"] = _now_iso()
                _atomic_write_json(journal_path, journal)
                return {
                    "status": "NEEDS_MANUAL_RECOVERY",
                    "ok": False,
                    "state": "NEEDS_MANUAL_RECOVERY",
                    "tx_id": tx_id,
                    "conflicts": c_list,
                }
        return {"status": "already_rolled_back", "ok": True, "state": "ROLLED_BACK", "tx_id": tx_id}

    if state == "NEEDS_MANUAL_RECOVERY":
        return {
            "status": "NEEDS_MANUAL_RECOVERY",
            "ok": False,
            "state": "NEEDS_MANUAL_RECOVERY",
            "tx_id": tx_id,
            "conflicts": journal.get("conflicts", []),
        }

    if state != "PREPARED":
        journal["state"] = "NEEDS_MANUAL_RECOVERY"
        journal["conflicts"] = [{"reason": f"unknown_journal_state:{state!r}"}]
        journal["updated_at"] = _now_iso()
        _atomic_write_json(journal_path, journal)
        return {"status": "NEEDS_MANUAL_RECOVERY", "ok": False, "state": "NEEDS_MANUAL_RECOVERY", "tx_id": tx_id}

    # Verify volume GUID match before touching disk
    vol_ws = get_volume_guid(toplevel)
    if get_volume_guid(tx_root) != vol_ws:
        journal["state"] = "NEEDS_MANUAL_RECOVERY"
        journal["conflicts"] = [{"reason": "volume_guid_mismatch"}]
        journal["updated_at"] = _now_iso()
        _atomic_write_json(journal_path, journal)
        return {"status": "NEEDS_MANUAL_RECOVERY", "ok": False, "state": "NEEDS_MANUAL_RECOVERY", "tx_id": tx_id}

    # Phase 1: Pure read-only audit pass across ALL validated entries (explicitly enumerates all 12 + 3 states)
    actions: list[tuple[str, dict[str, Any], Path, Path]] = []
    conflicts: list[dict[str, Any]] = []

    for entry in validated_entries:
        rel = str(entry["rel_path"])
        orig_existed = bool(entry["orig_existed"])
        orig_sha = entry["orig_sha256"]
        target_sha = str(entry["target_raw_sha256"])
        try:
            target_p = toplevel / rel
            # Derive backup file path from trusted `backup_dir` + validated `rel`
            bak_p = backup_dir / rel
            assert_no_reparse_point_ancestry(target_p, allow_missing_leaf=True)
            if orig_existed:
                assert_no_reparse_point_ancestry(bak_p, allow_missing_leaf=True)
                if get_volume_guid(bak_p) != vol_ws:
                    raise SnapshotError("cross_volume_backup", f"Backup {bak_p} volume mismatch")
            t_sha = _file_sha256_checked(target_p)
            b_sha = _file_sha256_checked(bak_p) if orig_existed else None
        except Exception as exc:
            conflicts.append({"rel_path": rel, "reason": f"path_or_reparse_error:{exc}"})
            continue

        if orig_existed:
            # 12-state matrix: Backup in {missing, valid(==orig), corrupt(!=orig)} x Target in {missing, orig, tx_target, unknown}
            if b_sha is not None and b_sha != orig_sha:
                # ALL 4 target states with corrupt/drifted backup -> NEEDS_MANUAL_RECOVERY!
                conflicts.append({"rel_path": rel, "reason": "corrupt_or_drifted_backup", "backup_sha": b_sha, "expected_orig_sha": orig_sha})
            elif b_sha is not None and b_sha == orig_sha:
                if t_sha is None or t_sha == target_sha:
                    actions.append(("restore_backup", entry, target_p, bak_p))
                elif t_sha == orig_sha:
                    actions.append(("drop_redundant_backup", entry, target_p, bak_p))
                else:
                    # Target has unknown new hash (user edited after crash!) -> NEVER overwrite!
                    conflicts.append({"rel_path": rel, "reason": "user_modified_target_after_crash", "target_sha": t_sha})
            else:
                # Backup is missing
                if t_sha == orig_sha:
                    actions.append(("noop", entry, target_p, bak_p))
                else:
                    conflicts.append({"rel_path": rel, "reason": "backup_missing_and_target_not_orig", "target_sha": t_sha})
        else:
            # Newly created file (orig_existed == False): 3 target states
            if t_sha is None:
                actions.append(("noop", entry, target_p, bak_p))
            elif t_sha == target_sha:
                actions.append(("recycle_created_target", entry, target_p, bak_p))
            else:
                conflicts.append({"rel_path": rel, "reason": "user_modified_created_target_after_crash", "target_sha": t_sha})

    if conflicts:
        journal["state"] = "NEEDS_MANUAL_RECOVERY"
        journal["conflicts"] = conflicts
        journal["updated_at"] = _now_iso()
        _atomic_write_json(journal_path, journal)
        return {
            "status": "NEEDS_MANUAL_RECOVERY",
            "ok": False,
            "state": "NEEDS_MANUAL_RECOVERY",
            "tx_id": tx_id,
            "conflicts": conflicts,
        }

    # Phase 2: Execute verified rollback actions with pre-action re-verification and no-overwrite publish
    recycle_dir = tx_root / "recycle" / tx_id
    reclaimed_dir = tx_root / "reclaimed" / tx_id
    for act, entry, target_p, bak_p in actions:
        if act == "noop":
            continue
        rel = str(entry["rel_path"])
        orig_sha = entry.get("orig_sha256")
        target_sha = str(entry.get("target_raw_sha256") or "")
        try:
            if fault_hook is not None:
                fault_hook(f"recover_before_{act}", entry)

            if act == "restore_backup":
                # Re-verify immediately before restore; NEVER use unconditional os.replace onto target_p!
                assert_no_reparse_point_ancestry(target_p, allow_missing_leaf=True)
                assert_no_reparse_point_ancestry(bak_p, allow_missing_leaf=False)
                t_now = _file_sha256_checked(target_p)
                b_now = _file_sha256_checked(bak_p)
                if b_now != orig_sha:
                    raise SnapshotError("backup_drifted", f"Backup drifted before rollback restore: {rel}")

                if t_now is None:
                    target_p.parent.mkdir(parents=True, exist_ok=True)
                    assert_no_reparse_point_ancestry(target_p.parent, allow_missing_leaf=False)
                    assert_no_reparse_point_ancestry(target_p, allow_missing_leaf=True)
                    if fault_hook is not None:
                        fault_hook("recover_before_restore_publish", entry)
                    _publish_temp_no_overwrite(bak_p, target_p, rel)
                elif t_now == target_sha:
                    # Atomically reclaim snapshot target into tx_root/reclaimed/<tx_id>/, re-verify its hash,
                    # then publish backup with no-overwrite semantics so concurrent user edits are NEVER lost.
                    reclaimed_dst = reclaimed_dir / rel
                    if reclaimed_dst.exists():
                        reclaimed_dst = reclaimed_dir / f"attempt-{uuid.uuid4().hex[:8]}" / rel
                    assert_no_reparse_point_ancestry(reclaimed_dst, allow_missing_leaf=True)
                    reclaimed_dst.parent.mkdir(parents=True, exist_ok=True)
                    assert_no_reparse_point_ancestry(reclaimed_dst.parent, allow_missing_leaf=False)
                    if fault_hook is not None:
                        fault_hook("recover_before_reclaim_target", entry)
                    assert_no_reparse_point_ancestry(target_p, allow_missing_leaf=False)
                    _publish_temp_no_overwrite(target_p, reclaimed_dst, rel)

                    assert_no_reparse_point_ancestry(reclaimed_dst, allow_missing_leaf=False)
                    reclaimed_sha = _file_sha256_checked(reclaimed_dst)
                    if reclaimed_sha != target_sha:
                        # Concurrent user edit occurred right before reclaim: preserve it without overwriting!
                        try:
                            assert_no_reparse_point_ancestry(target_p, allow_missing_leaf=True)
                            _publish_temp_no_overwrite(reclaimed_dst, target_p, rel)
                        except Exception:
                            pass
                        raise SnapshotError(
                            "concurrent_user_edit_reclaimed",
                            f"Target {rel} changed concurrently before reclaim (preserved safely; refusing overwrite)",
                        )

                    assert_no_reparse_point_ancestry(target_p.parent, allow_missing_leaf=False)
                    assert_no_reparse_point_ancestry(target_p, allow_missing_leaf=True)
                    assert_no_reparse_point_ancestry(bak_p, allow_missing_leaf=False)
                    if _file_sha256_checked(bak_p) != orig_sha:
                        raise SnapshotError("backup_drifted", f"Backup drifted before rollback publish: {rel}")
                    if fault_hook is not None:
                        fault_hook("recover_before_restore_publish", entry)
                    _publish_temp_no_overwrite(bak_p, target_p, rel)
                else:
                    raise SnapshotError("concurrent_user_edit", f"User modified {rel} before rollback restore")
            elif act == "drop_redundant_backup":
                # Re-verify BOTH target_p and bak_p match orig_sha256 (and zero reparse points) BEFORE deleting!
                assert_no_reparse_point_ancestry(target_p, allow_missing_leaf=True)
                assert_no_reparse_point_ancestry(bak_p, allow_missing_leaf=False)
                t_now = _file_sha256_checked(target_p)
                b_now = _file_sha256_checked(bak_p)
                if t_now is None or t_now != orig_sha:
                    raise SnapshotError(
                        "target_changed_before_drop_backup",
                        f"Target missing or modified before dropping redundant backup: {rel}",
                    )
                if b_now is None or b_now != orig_sha:
                    raise SnapshotError(
                        "backup_drifted_before_drop",
                        f"Backup missing or drifted before dropping redundant backup: {rel}",
                    )
                bak_p.unlink()
            elif act == "recycle_created_target":
                assert_no_reparse_point_ancestry(target_p, allow_missing_leaf=False)
                t_now = _file_sha256_checked(target_p)
                if t_now != target_sha:
                    raise SnapshotError("concurrent_user_edit", f"User modified created file {rel} before recycle")
                dst = recycle_dir / rel
                assert_no_reparse_point_ancestry(dst, allow_missing_leaf=True)
                dst.parent.mkdir(parents=True, exist_ok=True)
                assert_no_reparse_point_ancestry(dst.parent, allow_missing_leaf=False)
                os.replace(target_p, dst)
        except Exception as exc:
            journal["state"] = "NEEDS_MANUAL_RECOVERY"
            journal["conflicts"] = [{"rel_path": rel, "action": act, "reason": f"rollback_io_or_conflict:{exc}"}]
            journal["updated_at"] = _now_iso()
            _atomic_write_json(journal_path, journal)
            return {
                "status": "NEEDS_MANUAL_RECOVERY",
                "ok": False,
                "state": "NEEDS_MANUAL_RECOVERY",
                "tx_id": tx_id,
                "conflicts": journal["conflicts"],
            }

    # Verify backup_dir has ZERO remaining/orphan files before marking ROLLED_BACK and removing empty dirs!
    if backup_dir.exists():
        try:
            leftover = _safe_cleanup_verified_backup_dir(
                backup_dir, tx_root, tx_id, registered_orig_rels, expect_empty=True
            )
        except Exception as exc:
            leftover = [f"cleanup_error:{exc}"]
        if leftover:
            journal["state"] = "NEEDS_MANUAL_RECOVERY"
            journal["conflicts"] = [{"reason": "orphan_backup_files_remaining_after_rollback", "details": leftover[:50]}]
            journal["updated_at"] = _now_iso()
            _atomic_write_json(journal_path, journal)
            return {
                "status": "NEEDS_MANUAL_RECOVERY",
                "ok": False,
                "state": "NEEDS_MANUAL_RECOVERY",
                "tx_id": tx_id,
                "conflicts": journal["conflicts"],
            }

    journal["state"] = "ROLLED_BACK"
    journal["updated_at"] = _now_iso()
    _atomic_write_json(journal_path, journal)
    return {"status": "rolled_back", "ok": True, "state": "ROLLED_BACK", "tx_id": tx_id}


def recover_transaction(
    cwd: str | Path,
    *,
    tx_root_override: Path | None = None,
    fault_hook: Callable[[str, dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    repo = _discover_repo(cwd)
    if repo is None:
        raise SnapshotError("not_git_repo", "Not inside a Git repository")
    tx_root = _resolve_tx_root(repo, tx_root_override)
    with _worktree_lock(repo["git_dir"], timeout_sec=5.0):
        return _reconcile_journal_locked(repo, tx_root, fault_hook=fault_hook)


def restore_snapshot(
    cwd: str | Path,
    snap_id: str,
    *,
    tx_root_override: Path | None = None,
    fault_hook: Callable[[str, dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Transactionally restore files from `snap_id` with atomic journal, backup, temp-verify-replace, and COMMITTED."""
    if not _SAFE_SNAP_ID_RE.fullmatch(snap_id):
        raise SnapshotError("invalid_snap_id", f"Invalid snap_id: {snap_id!r}")
    repo = _discover_repo(cwd)
    if repo is None:
        raise SnapshotError("not_git_repo", "Not inside a Git repository")

    toplevel: Path = repo["toplevel"]
    git_dir: Path = repo["git_dir"]
    obj_format: str = repo["obj_format"]
    tx_root = _resolve_tx_root(repo, tx_root_override)
    journal_path = tx_root / "journal.json"
    policy_cfg = load_policy_config()

    with _worktree_lock(git_dir, timeout_sec=5.0):
        wt_id = _ensure_worktree_id_locked(git_dir)

        # Refuse new restore if an unfinished/manual-recovery journal exists!
        if journal_path.exists():
            try:
                assert_no_reparse_point_ancestry(journal_path, allow_missing_leaf=False)
                prev_j = json.loads(journal_path.read_text(encoding="utf-8"))
                prev_state = str(prev_j.get("state") or "") if isinstance(prev_j, dict) else "CORRUPT"
            except Exception:
                prev_state = "CORRUPT"
            if prev_state not in ("COMMITTED", "ROLLED_BACK"):
                raise SnapshotError(
                    "unfinished_transaction",
                    f"Existing restore transaction in state={prev_state}; run `ai-snap recover` first.",
                )

        ref = f"refs/ai-snap/{wt_id}/{snap_id}"
        meta = _load_snapshot_commit_meta(toplevel, ref)
        snap_files: dict[str, dict[str, Any]] = meta["files"]

        # Respect CURRENT `.gitignore` rules (files newly added to `.gitignore` are preserved untouched!)
        all_rels = sorted(snap_files.keys())
        currently_ignored = _check_git_ignored(toplevel, all_rels, timeout=10.0) if all_rels else set()

        tx_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
        backup_dir = tx_root / f"bak-{tx_id}"
        assert_no_reparse_point_ancestry(backup_dir, allow_missing_leaf=True)

        plan_entries: list[dict[str, Any]] = []
        skipped: list[dict[str, str]] = []

        for rel in all_rels:
            _validate_rel_path_safe(rel)
            if rel in currently_ignored:
                skipped.append({"path": rel, "reason": "gitignored"})
                continue
            path_reason, _ = scan_rel_path_for_secrets(rel)
            if path_reason:
                skipped.append({"path": rel, "reason": path_reason})
                continue
            target_p = toplevel / rel
            nu_hit = is_never_unlockable_path(str(target_p), str(toplevel), policy_cfg, check_ancestors=False)
            if nu_hit:
                skipped.append({"path": rel, "reason": f"never_unlock:{nu_hit}"})
                continue

            assert_no_reparse_point_ancestry(target_p, allow_missing_leaf=True)
            finfo = snap_files[rel]
            target_oid = str(finfo["oid"])
            target_raw_sha = str(finfo["sha256"])

            orig_sha = _file_sha256_checked(target_p)
            if orig_sha is not None and orig_sha == target_raw_sha:
                continue  # Already identical

            bak_p = backup_dir / rel
            assert_no_reparse_point_ancestry(bak_p, allow_missing_leaf=True)
            plan_entries.append({
                "rel_path": rel,
                "orig_existed": orig_sha is not None,
                "orig_sha256": orig_sha,
                "backup_path": str(bak_p),
                "target_blob_oid": target_oid,
                "target_raw_sha256": target_raw_sha,
            })

        if not plan_entries:
            return {"status": "no_changes", "ok": True, "snap_id": snap_id, "restored": 0, "skipped": skipped}

        # Step 1: Atomically persist PREPARED journal BEFORE any workspace file mutation
        tx_root.mkdir(parents=True, exist_ok=True)
        journal = {
            "schema_version": SNAPSHOT_SCHEMA_VERSION,
            "tx_id": tx_id,
            "wt_id": wt_id,
            "snap_id": snap_id,
            "state": "PREPARED",
            "backup_dir": str(backup_dir),
            "created_at": _now_iso(),
            "entries": plan_entries,
        }
        _atomic_write_json(journal_path, journal)
        if fault_hook is not None:
            fault_hook("after_journal_prepared", journal)

        try:
            # Step 2: Move existing originals to backup_dir (same-volume atomic os.replace)
            for entry in plan_entries:
                if not entry["orig_existed"]:
                    continue
                target_p = toplevel / entry["rel_path"]
                bak_p = Path(entry["backup_path"])
                assert_no_reparse_point_ancestry(target_p, allow_missing_leaf=False)
                assert_no_reparse_point_ancestry(bak_p, allow_missing_leaf=True)
                bak_p.parent.mkdir(parents=True, exist_ok=True)
                assert_no_reparse_point_ancestry(bak_p.parent, allow_missing_leaf=False)
                os.replace(target_p, bak_p)
                if _file_sha256_checked(bak_p) != entry["orig_sha256"]:
                    raise SnapshotError("backup_hash_mismatch", f"Backup hash mismatch for {entry['rel_path']}")
                if fault_hook is not None:
                    fault_hook("after_backup_entry", entry)

            # Step 3: Write each target via same-dir temp file + dual-hash verify + atomic os.replace
            for idx, entry in enumerate(plan_entries):
                rel = entry["rel_path"]
                target_p = toplevel / rel
                target_oid = entry["target_blob_oid"]
                target_raw_sha = entry["target_raw_sha256"]

                rc_cat, blob_bytes, err_cat = run_git_isolated(["cat-file", "-p", target_oid], toplevel, timeout=10.0)
                if rc_cat != 0:
                    raise SnapshotError("cat_file_failed", f"git cat-file -p {target_oid} failed: {err_cat.decode('utf-8', 'replace').strip()}")
                if hashlib.sha256(blob_bytes).hexdigest() != target_raw_sha:
                    raise SnapshotError("blob_sha256_mismatch", f"Restored blob sha256 mismatch for {rel}")
                if compute_git_blob_oid(blob_bytes, obj_format=obj_format) != target_oid:
                    raise SnapshotError("blob_oid_mismatch", f"Restored blob OID mismatch for {rel}")

                assert_no_reparse_point_ancestry(target_p, allow_missing_leaf=True)
                target_p.parent.mkdir(parents=True, exist_ok=True)
                assert_no_reparse_point_ancestry(target_p.parent, allow_missing_leaf=False)

                tmp_target = target_p.parent / f".ai-snap-restore-{tx_id}-{idx}.tmp"
                assert_no_reparse_point_ancestry(tmp_target, allow_missing_leaf=True)
                fd = os.open(str(tmp_target), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                try:
                    with os.fdopen(fd, "wb") as f:
                        f.write(blob_bytes)
                        f.flush()
                        os.fsync(f.fileno())
                    # Verify written temp file BEFORE atomic publish
                    written_bytes = tmp_target.read_bytes()
                    if (
                        hashlib.sha256(written_bytes).hexdigest() != target_raw_sha
                        or compute_git_blob_oid(written_bytes, obj_format=obj_format) != target_oid
                    ):
                        raise SnapshotError("temp_verify_failed", f"Temp file dual-hash check failed for {rel}")
                    assert_no_reparse_point_ancestry(target_p, allow_missing_leaf=True)
                    _publish_temp_no_overwrite(tmp_target, target_p, rel)
                finally:
                    try:
                        tmp_target.unlink(missing_ok=True)
                    except OSError:
                        pass

                if fault_hook is not None:
                    fault_hook("after_write_entry", entry)

            # Step 4: Persist COMMITTED BEFORE deleting verified backup_dir!
            journal["state"] = "COMMITTED"
            journal["committed_at"] = _now_iso()
            _atomic_write_json(journal_path, journal)
            if fault_hook is not None:
                fault_hook("after_committed", journal)

            cleanup_issues: list[str] = []
            if backup_dir.exists():
                registered_orig_rels = {_rel_key(e["rel_path"]) for e in plan_entries if e["orig_existed"]}
                try:
                    cleanup_issues = _safe_cleanup_verified_backup_dir(
                        backup_dir,
                        tx_root,
                        tx_id,
                        registered_orig_rels,
                        expect_empty=False,
                        toplevel=toplevel,
                        entries=plan_entries,
                    )
                except Exception as exc:
                    cleanup_issues = [f"cleanup_error:{type(exc).__name__}:{exc}"]

            if cleanup_issues:
                c_list = [{"reason": "committed_backup_cleanup_blocked", "details": cleanup_issues[:50]}]
                journal["state"] = "NEEDS_MANUAL_RECOVERY"
                journal["conflicts"] = c_list
                journal["updated_at"] = _now_iso()
                journal_write_err = ""
                try:
                    _atomic_write_json(journal_path, journal)
                except Exception as j_exc:
                    journal_write_err = str(j_exc)
                warn_msg = (
                    f"[ai-snap] WARN: restore committed for tx={tx_id}, but backup cleanup was blocked "
                    f"and preserved for manual recovery: {'; '.join(cleanup_issues[:5])}"
                )
                try:
                    sys.stderr.write(warn_msg + "\n")
                    sys.stderr.flush()
                except Exception:
                    pass
                res_blocked: dict[str, Any] = {
                    "status": "committed_cleanup_failed",
                    "ok": False,
                    "state": "NEEDS_MANUAL_RECOVERY",
                    "cleanup_ok": False,
                    "cleanup_issues": cleanup_issues[:50],
                    "conflicts": c_list,
                    "warning": warn_msg,
                    "backup_dir": str(backup_dir),
                    "tx_id": tx_id,
                    "snap_id": snap_id,
                    "restored": len(plan_entries),
                    "skipped": skipped,
                }
                if journal_write_err:
                    res_blocked["journal_write_error"] = journal_write_err
                return res_blocked

            return {
                "status": "committed",
                "ok": True,
                "state": "COMMITTED",
                "cleanup_ok": True,
                "tx_id": tx_id,
                "snap_id": snap_id,
                "restored": len(plan_entries),
                "skipped": skipped,
            }
        except Exception as exc:
            # Attempt automatic reconciled rollback on runtime failure (unless simulated hard crash!)
            if isinstance(exc, KeyboardInterrupt) or getattr(exc, "_simulate_hard_crash", False):
                raise
            rec = _reconcile_journal_locked(repo, tx_root)
            return {
                "status": "failed_and_reconciled",
                "ok": False,
                "error": str(exc),
                "recovery": rec,
            }


def prune_snapshots(
    cwd: str | Path,
    *,
    keep: int = 20,
    max_age_days: int = 14,
) -> dict[str, Any]:
    repo = _discover_repo(cwd)
    if repo is None:
        return {"status": "not_git_repo", "ok": True, "pruned": 0}
    git_dir: Path = repo["git_dir"]
    status_path = git_dir / "ai-snap" / "status.json"
    with _worktree_lock(git_dir, timeout_sec=5.0):
        wt_id = _read_worktree_id_readonly(git_dir)
        if not wt_id:
            return {"status": "ok", "ok": True, "pruned": 0}
        snaps, skipped_symrefs = _list_snapshot_refs(repo["toplevel"], wt_id, limit=5000)
        warnings: list[str] = []
        for sym in skipped_symrefs:
            w = f"[ai-snap] WARN: refusing to prune symbolic ref {sym['ref']} -> {sym['symref']}"
            warnings.append(w)
            try:
                sys.stderr.write(w + "\n")
                sys.stderr.flush()
            except Exception:
                pass

        now_utc = dt.datetime.now(dt.timezone.utc)
        pruned: list[str] = []
        pruned_refs: set[str] = set()
        delete_errors: list[dict[str, str]] = []
        for idx, s in enumerate(snaps):
            should_prune = idx >= max(0, keep)
            if not should_prune and max_age_days > 0:
                try:
                    d = dt.datetime.fromisoformat(s["date"])
                    if (now_utc - d).total_seconds() > max_age_days * 86400:
                        should_prune = True
                except Exception:
                    pass
            if should_prune:
                rc, _, err = run_git_isolated(
                    ["update-ref", "--no-deref", "-d", s["ref"], s["commit_oid"]],
                    repo["toplevel"],
                    timeout=5.0,
                )
                if rc == 0:
                    pruned.append(s["snap_id"])
                    pruned_refs.add(s["ref"])
                else:
                    delete_errors.append({
                        "snap_id": s["snap_id"],
                        "ref": s["ref"],
                        "expected_oid": s["commit_oid"],
                        "error": err.decode("utf-8", errors="replace").strip(),
                    })

        # Sync/invalidate status.json if its recorded snapshot was pruned!
        status_invalidated = False
        if pruned:
            pruned_set = set(pruned)
            cur_st = _read_status_file(git_dir)
            if (
                cur_st.get("wt_id") == wt_id
                and cur_st.get("state") == "ok"
                and (
                    str(cur_st.get("ref") or "") in pruned_refs
                    or str(cur_st.get("snap_id") or "") in pruned_set
                    or str(cur_st.get("last_ok_snap") or "") in pruned_set
                )
            ):
                inv_payload = {
                    "state": "pruned",
                    "wt_id": wt_id,
                    "pruned_snap_id": cur_st.get("snap_id"),
                    "pruned_ref": cur_st.get("ref"),
                    "ts_epoch": time.time(),
                    "updated_at": _now_iso(),
                }
                try:
                    _atomic_write_json(status_path, inv_payload)
                    status_invalidated = True
                except Exception as exc:
                    w = f"[ai-snap] WARN: failed to invalidate status.json after prune ({type(exc).__name__}: {exc})"
                    warnings.append(w)
                    try:
                        if status_path.exists():
                            assert_no_reparse_point_ancestry(status_path, allow_missing_leaf=False)
                            status_path.unlink(missing_ok=True)
                            status_invalidated = True
                    except Exception:
                        pass

        res: dict[str, Any] = {
            "status": "partial_error" if delete_errors else "ok",
            "ok": not bool(delete_errors),
            "wt_id": wt_id,
            "pruned": len(pruned),
            "pruned_ids": pruned,
            "status_invalidated": status_invalidated,
        }
        if skipped_symrefs:
            res["skipped_symrefs"] = skipped_symrefs
        if warnings:
            res["warnings"] = warnings
        if delete_errors:
            res["delete_errors"] = delete_errors
        return res


# ---------------------------------------------------------------------------
# Human CLI (`ai-snap`)
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(prog="ai-snap", description="Incremental raw-byte stealth snapshot CLI (Option A).")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_take = sub.add_parser("take", help="Take an incremental raw-byte snapshot.")
    p_take.add_argument("--repo", default=".", help="Repository working directory.")
    p_take.add_argument("--budget", type=float, default=30.0, help="Timeout budget in seconds.")
    p_take.add_argument("--debounce", type=float, default=0.0, help="Debounce window in seconds.")
    p_take.add_argument("--json", action="store_true", help="Output JSON.")

    p_list = sub.add_parser("list", help="List snapshots for current worktree.")
    p_list.add_argument("--repo", default=".")
    p_list.add_argument("--limit", type=int, default=20)
    p_list.add_argument("--json", action="store_true")

    p_diff = sub.add_parser("diff", help="Compare workspace against a snapshot.")
    p_diff.add_argument("snap_id")
    p_diff.add_argument("--repo", default=".")
    p_diff.add_argument("--json", action="store_true")

    p_st = sub.add_parser("status", help="Read-only snapshot & transaction status.")
    p_st.add_argument("--repo", default=".")
    p_st.add_argument("--json", action="store_true")

    p_res = sub.add_parser("restore", help="Transactionally restore files from a snapshot.")
    p_res.add_argument("snap_id")
    p_res.add_argument("--repo", default=".")
    p_res.add_argument("--json", action="store_true")

    p_rec = sub.add_parser("recover", help="Reconcile and recover an unfinished restore transaction.")
    p_rec.add_argument("--repo", default=".")
    p_rec.add_argument("--json", action="store_true")

    p_pr = sub.add_parser("prune", help="Delete old snapshot refs for current worktree.")
    p_pr.add_argument("--repo", default=".")
    p_pr.add_argument("--keep", type=int, default=20)
    p_pr.add_argument("--max-age-days", type=int, default=14)
    p_pr.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "take":
            res = take_snapshot(args.repo, budget_sec=args.budget, debounce_sec=args.debounce)
        elif args.cmd == "list":
            res = list_snapshots(args.repo, limit=args.limit)
        elif args.cmd == "diff":
            res = diff_snapshot(args.repo, args.snap_id)
        elif args.cmd == "status":
            res = get_status(args.repo)
        elif args.cmd == "restore":
            res = restore_snapshot(args.repo, args.snap_id)
        elif args.cmd == "recover":
            res = recover_transaction(args.repo)
        elif args.cmd == "prune":
            res = prune_snapshots(args.repo, keep=args.keep, max_age_days=args.max_age_days)
        else:  # pragma: no cover
            return 2
    except (SnapshotError, UntrustedPathError) as exc:
        err_obj = {"status": "error", "ok": False, "error": str(exc)}
        print(json.dumps(err_obj, ensure_ascii=False, indent=2))
        return 2

    if getattr(args, "json", False):
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok", True) else 2


if __name__ == "__main__":
    raise SystemExit(main())
