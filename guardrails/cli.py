#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Zero-dependency CLI & PyPI Installer-Shell for Rottie (formerly Agent Guardrails Kit) v3.4.2.

Subcommands:
  install [--client NAME]... [--append-rules-only] [--home <dir>] [--codex-home <dir>] [--python <cmd>]
  uninstall [--client NAME]... [--home <dir>] [--codex-home <dir>] [--remove-skills]
  status [--home <dir>] [--codex-home <dir>] [--json]
  explain ...
  doctor [--repo <dir>] [--home <dir>]
  version

Design invariants:
  - Pure Python 3.10+ stdlib (`python -I -S -X utf8` safe, ZERO runtime dependencies).
  - Resolves kit assets cleanly from both installed wheel (`guardrails/_kit_data/`)
    and local git checkout (repo root).
  - NEVER writes an ephemeral `uvx` / `pipx` / temporary venv interpreter path into
    Antigravity `hooks.json`; always registers a persistent system Python command
    (`python` on Windows, `python3`/`python` on POSIX, or explicit `--python`) with
    `-I -S -X utf8` isolated launch flags.
  - Full-chain reparse/symlink rejection (`assert_no_reparse_point_ancestry`) and
    manifest-backed atomic file operations (`os.replace`) with unique `.bak-*` backups.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shlex
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
if str(_HERE.parent) not in sys.path:
    sys.path.insert(0, str(_HERE.parent))

VERSION = "3.4.2"

HOOK_FILES = (
    "anti_drift_hook.py",
    "self_protect_hook.py",
    "post_tool_ledger.py",
    "stop_verify_gate.py",
    "dual_guard_evolve.py",
    "audit_ai_bypasses.py",
)

BIN_FILES = (
    "guardrails-lease",
    "guardrails-lease.cmd",
    "ai-snap",
    "ai-snap.cmd",
    "guardrails-explain",
    "guardrails-explain.cmd",
)

POSIX_EXEC_BINS = (
    "guardrails-lease",
    "ai-snap",
    "guardrails-explain",
)

GLOBAL_SKILLS = ("clean-handoff", "deep-research", "verify-harness", "blast-radius", "rule-hygiene")

START_MARKER = "<!-- AGENT-GUARDRAILS-KIT:GLOBAL-RULES:START -->"
END_MARKER = "<!-- AGENT-GUARDRAILS-KIT:GLOBAL-RULES:END -->"
LEGACY_MARKER = "## 5. 社区最新高星铁律与 Prompt/Skill 深度跨构查杀"
V33_MARKER = "## 6. 社区最新高星铁律、先广后深调研与跨构闭环"

HOOKS_JSON_KEY = "agent-guardrails-kit"
KIT_MANIFEST_NAME = ".install_manifest.json"
SKILLS_MANIFEST_NAME = ".guardrails_kit_manifest.json"

RULE_ANCHORS = ("去谄媚", "禁脑补", "手术刀范围", "先验后报")
RULE_ANCHORS_V342 = ("先弄清要解决什么", "只动获准的地方", "先验后报", "deep-research")

_BARE_PYTHON_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SHELL_META_RE = re.compile(r'[;&|`$()<>\r\n"\'\x00]')
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_PY_SENTINEL_RE = re.compile(r"^AGK_PY_OK:(\d+)\.(\d+)$")
_RULE_MARKER_RE = re.compile(rf"({re.escape(START_MARKER)}|{re.escape(END_MARKER)})")
_ALLOWED_GUARDRAIL_MODULES: frozenset[str] = frozenset(
    {
        "__init__.py",
        "cli.py",
        "cmd_classifier.py",
        "complexity_gate.py",
        "dashboard.py",
        "db.py",
        "doctor.py",
        "client_doctor.py",
        "explain_cli.py",
        "lease.py",
        "lease_cli.py",
        "ledger.py",
        "path_guard.py",
        "policy.py",
        "protocol.py",
        "real_e2e_gate.py",
        "research_freshness_gate.py",
        "sanitizer.py",
        "secrets_scanner.py",
        "skill_regression_gate.py",
        "snapshot.py",
    }
)
_EPHEMERAL_PYTHON_MARKERS = (
    "/uv/archive",
    "/uv/cache",
    "/pipx/venvs",
    "/appdata/local/temp/",
    "/tmp/",
    "/var/tmp/",
    "/private/tmp/",
    "/.venv/",
    "/venv/",
    "/virtualenv/",
    "uvx",
)

_ANTIGRAVITY_EXPECTED_HOOKS = (
    ("PreInvocation", "anti_drift_hook.py"),
    ("PreToolUse", "self_protect_hook.py"),
    ("PostToolUse", "post_tool_ledger.py"),
    ("Stop", "stop_verify_gate.py"),
)
_CODEX_EXPECTED_HOOKS = (
    ("UserPromptSubmit", "anti_drift_hook.py"),
    ("PreToolUse", "self_protect_hook.py"),
    ("PostToolUse", "post_tool_ledger.py"),
    ("Stop", "stop_verify_gate.py"),
)
_CLAUDE_EXPECTED_HOOKS = (
    ("UserPromptSubmit", "anti_drift_hook.py"),
    ("PreToolUse", "self_protect_hook.py"),
    ("PostToolUse", "post_tool_ledger.py"),
    ("Stop", "stop_verify_gate.py"),
)
_CURSOR_EXPECTED_HOOKS = (
    ("beforeSubmitPrompt", "anti_drift_hook.py"),
    ("preToolUse", "self_protect_hook.py"),
    ("postToolUse", "post_tool_ledger.py"),
    ("stop", "stop_verify_gate.py"),
)


def _normalize_input_path(raw: Path | str) -> Path:
    """Normalize a user/env path to absolute without prematurely calling `.resolve()`.

    Preserves raw symlink/junction segments so `assert_no_reparse_point_ancestry`
    inspects and rejects them rather than silently following them.
    """
    return Path(os.path.abspath(os.path.expanduser(str(raw).strip())))


def _resolve_codex_home(home_dir: Path, codex_home: Path | None, *, home_overridden: bool) -> Path:
    """Resolve Codex home with strict priority:
    1. explicit `--codex-home`
    2. `os.environ.get("CODEX_HOME")` ONLY when `--home` was NOT explicitly overridden
    3. `<home>/.codex`
    """
    if codex_home is not None:
        return _normalize_input_path(codex_home)
    if not home_overridden:
        env_ch = os.environ.get("CODEX_HOME", "").strip()
        if env_ch:
            return _normalize_input_path(env_ch)
    return home_dir / ".codex"


def _assert_safe_target(path: Path, *, allow_missing_leaf: bool = True) -> Path:
    """Verify full ancestry from volume root to target contains zero symlinks/reparse points."""
    from guardrails.path_guard import assert_no_reparse_point_ancestry

    return assert_no_reparse_point_ancestry(path, allow_missing_leaf=allow_missing_leaf)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_symlink_or_reparse(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(getattr(st, "st_file_attributes", 0) & reparse_attr)


def _is_safe_manifest_relpath(rel_str: str) -> bool:
    if not rel_str or "\\" in rel_str or rel_str.startswith("/") or ":" in rel_str:
        return False
    parts = rel_str.split("/")
    return all(part and part not in (".", "..") for part in parts)


def _is_allowed_kit_relpath(rel_str: str) -> bool:
    if not _is_safe_manifest_relpath(rel_str):
        return False
    if rel_str in HOOK_FILES or rel_str in ("dual_guard_rules.json", "probes/probe_hosts.py", "blind-review.py"):
        return True
    if rel_str.startswith("bin/"):
        return rel_str[4:] in BIN_FILES
    if rel_str.startswith("guardrails/"):
        mod = rel_str[len("guardrails/") :]
        return "/" not in mod and mod in _ALLOWED_GUARDRAIL_MODULES
    return False


def _is_allowed_skill_relpath(rel_str: str) -> bool:
    if not _is_safe_manifest_relpath(rel_str):
        return False
    return rel_str in {f"{name}/SKILL.md" for name in GLOBAL_SKILLS}


def _is_valid_sha256(val: Any) -> bool:
    return isinstance(val, str) and bool(_SHA256_HEX_RE.fullmatch(val))


def _load_manifest_strict(manifest_path: Path, *, kind: str) -> tuple[str, dict[str, str], str]:
    """Strictly load and validate a kit or skills manifest.

    Returns `(state, files, detail)` where `state` is `'missing'`, `'ok'`, or `'invalid'`.
    """
    from guardrails.path_guard import UntrustedPathError

    if not os.path.lexists(manifest_path):
        return "missing", {}, ""
    try:
        _assert_safe_target(manifest_path, allow_missing_leaf=False)
        st = os.lstat(manifest_path)
    except (UntrustedPathError, OSError) as exc:
        return "invalid", {}, f"untrusted manifest path ({exc})"
    if not stat.S_ISREG(st.st_mode):
        return "invalid", {}, "manifest is not a regular file"
    try:
        parsed = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        return "invalid", {}, f"manifest JSON parse error: {exc}"
    if not isinstance(parsed, dict) or not isinstance(parsed.get("files"), dict):
        return "invalid", {}, "manifest root must be an object with a 'files' dict"

    validator = _is_allowed_kit_relpath if kind == "kit" else _is_allowed_skill_relpath
    out: dict[str, str] = {}
    for k, v in parsed["files"].items():
        if not isinstance(k, str) or not validator(k):
            return "invalid", {}, f"disallowed manifest path entry: {k!r}"
        if not _is_valid_sha256(v):
            return "invalid", {}, f"invalid sha256 digest for {k!r}: {v!r}"
        out[k] = v
    return "ok", out, ""


def _write_manifest(manifest_path: Path, files: dict[str, str]) -> None:
    payload = {
        "schema_version": 1,
        "kit_version": VERSION,
        "files": {k: files[k] for k in sorted(files)},
    }
    _atomic_write_text(manifest_path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def _all_commands_in_event(event_obj: Any) -> list[str]:
    cmds: list[str] = []
    if isinstance(event_obj, list):
        for item in event_obj:
            if isinstance(item, dict):
                if isinstance(item.get("command"), str):
                    cmds.append(item["command"])
                if isinstance(item.get("hooks"), list):
                    for h in item["hooks"]:
                        if isinstance(h, dict) and isinstance(h.get("command"), str):
                            cmds.append(h["command"])
    return cmds


def _expand_hook_path_vars(raw_text: str, *, home_dir: Path | None = None, codex_dir: Path | None = None) -> str:
    s = raw_text
    h_str = str(home_dir) if home_dir is not None else str(Path.home())
    c_str = str(codex_dir) if codex_dir is not None else str(Path(h_str) / ".codex")
    for tok in ("%USERPROFILE%", "$env:USERPROFILE", "${HOME}", "$HOME", "$USERPROFILE"):
        s = re.sub(re.escape(tok), lambda _: h_str, s, flags=re.I)
    for tok in ("%CODEX_HOME%", "$env:CODEX_HOME", "${CODEX_HOME}", "$CODEX_HOME"):
        s = re.sub(re.escape(tok), lambda _: c_str, s, flags=re.I)
    if s == "~" or s.startswith(("~/", "~\\")):
        s = h_str + s[1:]
    return s


def _collect_host_hook_commands(config_path: Path) -> tuple[list[str], bool]:
    """Return `(commands, parse_failed)` from a Codex `hooks.json` or Claude `settings.json`."""
    if not os.path.lexists(config_path):
        return [], False
    try:
        _assert_safe_target(config_path, allow_missing_leaf=False)
        if not config_path.is_file():
            return [], True
        parsed = json.loads(config_path.read_text(encoding="utf-8-sig"))
    except Exception:
        return [], True
    if not isinstance(parsed, dict):
        return [], True
    hooks_obj = parsed.get("hooks", {})
    if not isinstance(hooks_obj, dict):
        return [], True
    cmds: list[str] = []
    for event_val in hooks_obj.values():
        cmds.extend(_all_commands_in_event(event_val))
    return cmds, False


def _commands_reference_kit_dir(
    commands: list[str],
    kit_dir: Path,
    *,
    home_dir: Path,
    codex_dir: Path,
    same_host: bool,
) -> bool:
    norm_kit = str(kit_dir).replace("\\", "/").rstrip("/")
    if os.name == "nt":
        norm_kit = norm_kit.lower()

    for cmd in commands:
        expanded_cmd = _expand_hook_path_vars(cmd, home_dir=home_dir, codex_dir=codex_dir)
        cmd_norm = expanded_cmd.replace("\\", "/")
        cmp_cmd = cmd_norm.lower() if os.name == "nt" else cmd_norm
        if norm_kit in cmp_cmd:
            return True
        try:
            tokens = shlex.split(cmd, posix=(os.name != "nt"))
        except ValueError:
            tokens = cmd.split()
        for raw_tok in tokens:
            tok = _expand_hook_path_vars(
                raw_tok.strip().strip("\"'"),
                home_dir=home_dir,
                codex_dir=codex_dir,
            )
            tok_norm = tok.replace("\\", "/")
            tok_cmp = tok_norm.lower() if os.name == "nt" else tok_norm
            cand = Path(tok)
            if cand.is_absolute() or bool(cand.root) or tok_norm.startswith("/"):
                if tok_cmp == norm_kit or tok_cmp.startswith(norm_kit + "/"):
                    return True
            elif same_host and "guardrails-kit/" in tok_cmp:
                return True
    return False


def _command_matches_wired_hook(
    cmd: str,
    script: str,
    *,
    kit_dir: Path | None = None,
    host_dir: Path | None = None,
    home_dir: Path | None = None,
    codex_dir: Path | None = None,
) -> bool:
    if script not in cmd:
        return False
    try:
        tokens = shlex.split(cmd, posix=(os.name != "nt"))
    except ValueError:
        return False

    matched_tok = ""
    for raw_tok in tokens:
        tok = raw_tok.strip().strip("\"'")
        tok_norm = tok.replace("\\", "/")
        if tok_norm == script or tok_norm.endswith("/" + script):
            matched_tok = tok
            break
    if not matched_tok:
        return False

    expanded = _expand_hook_path_vars(matched_tok, home_dir=home_dir, codex_dir=codex_dir)
    exp_norm = expanded.replace("\\", "/")
    cand = Path(expanded)
    if cand.is_absolute() or bool(cand.root) or exp_norm.startswith("/"):
        return cand.is_file()
    if "/" not in exp_norm:
        return (kit_dir / expanded).is_file() if kit_dir is not None else False
    return (host_dir / expanded).is_file() if host_dir is not None else False


def _count_wired_hooks(
    events_obj: Any,
    expected: tuple[tuple[str, str], ...],
    *,
    kit_dir: Path | None = None,
    host_dir: Path | None = None,
    home_dir: Path | None = None,
    codex_dir: Path | None = None,
) -> int:
    if not isinstance(events_obj, dict):
        return 0
    wired = 0
    for ev, script in expected:
        cmds = _all_commands_in_event(events_obj.get(ev))
        if any(
            _command_matches_wired_hook(
                c,
                script,
                kit_dir=kit_dir,
                host_dir=host_dir,
                home_dir=home_dir,
                codex_dir=codex_dir,
            )
            for c in cmds
        ):
            wired += 1
    return wired


def _inspect_rule_markers(text: str) -> str:
    """Classify global rule markers via sequential depth state machine."""
    matches = list(_RULE_MARKER_RE.finditer(text))
    if matches:
        depth = 0
        for m in matches:
            if m.group(1) == START_MARKER:
                depth += 1
                if depth != 1:
                    return "incomplete"
            else:
                depth -= 1
                if depth != 0:
                    return "incomplete"
        if depth != 0:
            return "incomplete"
        return "complete"
    if LEGACY_MARKER in text or V33_MARKER in text:
        return "legacy"
    if all(anchor in text for anchor in RULE_ANCHORS) or all(anchor in text for anchor in RULE_ANCHORS_V342):
        return "anchors"
    return "absent"


def _check_rules_present(rule_path: Path) -> bool:
    if not rule_path.is_file():
        return False
    try:
        text = rule_path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return False
    return _inspect_rule_markers(text) in ("complete", "legacy", "anchors")


def _safe_remove_kit_dir(target_dir: Path) -> tuple[str, str, list[str], list[str]]:
    """Strict hash-verified, manifest-owned removal of `.../hooks/guardrails-kit`.

    Deletes ONLY files recorded in `.install_manifest.json` whose current SHA256
    still matches the deployed hash. Preserves modified or untracked files and keeps
    `.install_manifest.json` accurate when any manifest entries remain.

    Returns `(status, detail, warnings, errors)` where status is `'removed'`,
    `'partial'`, `'missing'`, `'skipped'`, or `'error'`.
    """
    from guardrails.path_guard import UntrustedPathError

    if not os.path.lexists(target_dir):
        return "missing", "", [], []
    if target_dir.name != "guardrails-kit" or target_dir.parent.name != "hooks":
        return "error", f"unexpected path: {target_dir}", [], [f"unexpected kit path: {target_dir}"]
    try:
        _assert_safe_target(target_dir, allow_missing_leaf=False)
        st = os.lstat(target_dir)
    except (UntrustedPathError, OSError) as exc:
        msg = f"untrusted/reparse kit dir ({exc}): {target_dir}"
        return "error", msg, [], [msg]
    if not stat.S_ISDIR(st.st_mode):
        msg = f"not a directory: {target_dir}"
        return "error", msg, [], [msg]

    manifest_path = target_dir / KIT_MANIFEST_NAME
    m_state, manifest_files, m_detail = _load_manifest_strict(manifest_path, kind="kit")
    if m_state == "missing":
        return (
            "skipped",
            f"missing {KIT_MANIFEST_NAME}; preserved without blind rmtree: {target_dir}",
            [],
            [],
        )
    if m_state == "invalid":
        msg = f"invalid {KIT_MANIFEST_NAME} ({m_detail}); refusing deletion: {manifest_path}"
        return "error", msg, [], [msg]

    warnings: list[str] = []
    errors: list[str] = []
    remaining_manifest = dict(manifest_files)
    removed_any = False
    removed_py_stems: set[str] = set()

    for rel_str, expected_sha in sorted(manifest_files.items()):
        fpath = target_dir.joinpath(*rel_str.split("/"))
        if not os.path.lexists(fpath):
            remaining_manifest.pop(rel_str, None)
            continue
        try:
            _assert_safe_target(fpath, allow_missing_leaf=False)
            fst = os.lstat(fpath)
        except (UntrustedPathError, OSError) as exc:
            errors.append(f"Unsafe or unreadable manifest file {fpath}: {exc}")
            continue
        if not stat.S_ISREG(fst.st_mode):
            errors.append(f"Manifest target is not a regular file: {fpath}")
            continue
        try:
            actual_sha = _sha256_file(fpath)
        except OSError as exc:
            errors.append(f"Failed to hash {fpath}: {exc}")
            continue
        if actual_sha != expected_sha:
            warnings.append(f"Preserved user-modified file (SHA256 mismatch): {fpath}")
            continue
        try:
            fpath.unlink()
        except OSError as exc:
            errors.append(f"Failed to remove {fpath}: {exc}")
            continue
        remaining_manifest.pop(rel_str, None)
        removed_any = True
        if rel_str.startswith("guardrails/") and rel_str.endswith(".py"):
            removed_py_stems.add(Path(rel_str).stem)

    # Clean __pycache__ bytecode ONLY for guardrails/*.py modules verified-and-deleted above
    if removed_py_stems:
        pycache_dir = target_dir / "guardrails" / "__pycache__"
        if os.path.lexists(pycache_dir):
            try:
                _assert_safe_target(pycache_dir, allow_missing_leaf=False)
                if stat.S_ISDIR(os.lstat(pycache_dir).st_mode):
                    for entry in list(pycache_dir.iterdir()):
                        if entry.suffix != ".pyc" or _is_symlink_or_reparse(entry):
                            continue
                        stem_prefix = entry.name.split(".", 1)[0]
                        if stem_prefix in removed_py_stems and entry.is_file():
                            try:
                                entry.unlink()
                            except OSError as exc:
                                errors.append(f"Failed to remove bytecode {entry}: {exc}")
            except (UntrustedPathError, OSError) as exc:
                errors.append(f"Unsafe __pycache__ directory {pycache_dir}: {exc}")

    # Remove manifest ONLY when zero manifest entries remain; otherwise atomically rewrite it
    try:
        _assert_safe_target(manifest_path, allow_missing_leaf=False)
        if remaining_manifest:
            _write_manifest(manifest_path, remaining_manifest)
        elif os.path.lexists(manifest_path) and stat.S_ISREG(os.lstat(manifest_path).st_mode):
            manifest_path.unlink()
            removed_any = True
    except (UntrustedPathError, OSError) as exc:
        errors.append(f"Manifest update/cleanup failed for {manifest_path}: {exc}")

    # Bottom-up empty directory cleanup via rmdir() only
    subdirs: list[Path] = []
    for root_str, dirnames, _ in os.walk(target_dir, topdown=True, followlinks=False):
        root_p = Path(root_str)
        safe_next: list[str] = []
        for dname in dirnames:
            dp = root_p / dname
            if not _is_symlink_or_reparse(dp):
                subdirs.append(dp)
                safe_next.append(dname)
        dirnames[:] = safe_next
    for dp in sorted(subdirs, key=lambda p: len(p.parts), reverse=True):
        try:
            dp.rmdir()
        except OSError:
            pass
    try:
        target_dir.rmdir()
    except OSError:
        pass

    if not os.path.lexists(target_dir):
        return ("error" if errors else "removed"), str(target_dir), warnings, errors

    leftover: list[str] = []
    for root_str, _, filenames in os.walk(target_dir, followlinks=False):
        for fn in filenames:
            if fn == KIT_MANIFEST_NAME:
                continue
            leftover.append(str(Path(root_str) / fn))
    if leftover:
        warnings.append(
            f"Preserved file(s) in {target_dir}: {', '.join(leftover[:5])}"
        )
    if errors:
        return "error", f"encountered errors cleaning {target_dir}", warnings, errors
    if removed_any:
        return "partial", f"removed unmodified kit files from {target_dir} (modified/extra files preserved)", warnings, errors
    return "skipped", f"no unmodified manifest files removed in {target_dir}", warnings, errors


def _safe_remove_skills_manifest_owned(home_dir: Path) -> tuple[list[str], list[str], list[str]]:
    """Remove global skills ONLY when recorded in `.guardrails_kit_manifest.json` AND SHA256 matches."""
    from guardrails.path_guard import UntrustedPathError

    removed: list[str] = []
    skipped: list[str] = []
    errors: list[str] = []
    skills_root = home_dir / ".agents" / "skills"
    manifest_path = skills_root / SKILLS_MANIFEST_NAME

    m_state, manifest_files, m_detail = _load_manifest_strict(manifest_path, kind="skills")
    if m_state == "missing":
        for skill_name in GLOBAL_SKILLS:
            skill_md = skills_root / skill_name / "SKILL.md"
            if os.path.lexists(skill_md):
                skipped.append(
                    f"Skill {skill_name} (no {SKILLS_MANIFEST_NAME}; user-owned file preserved): {skill_md}"
                )
        return removed, skipped, errors
    if m_state == "invalid":
        errors.append(f"Invalid skills manifest ({m_detail}); refusing skill deletion: {manifest_path}")
        return removed, skipped, errors

    remaining_manifest = dict(manifest_files)
    for skill_name in GLOBAL_SKILLS:
        rel_key = f"{skill_name}/SKILL.md"
        skill_dir = skills_root / skill_name
        skill_md = skill_dir / "SKILL.md"
        expected_sha = remaining_manifest.get(rel_key)
        if not expected_sha:
            if os.path.lexists(skill_md):
                skipped.append(f"Skill {skill_name} (not in kit manifest; preserved): {skill_md}")
            continue
        if not os.path.lexists(skill_md):
            remaining_manifest.pop(rel_key, None)
            continue
        try:
            _assert_safe_target(skill_md, allow_missing_leaf=False)
            st = os.lstat(skill_md)
        except (UntrustedPathError, OSError) as exc:
            errors.append(f"Skill {skill_name} untrusted/stat error ({exc}): {skill_md}")
            continue
        if not stat.S_ISREG(st.st_mode):
            errors.append(f"Skill {skill_name} is not a regular file: {skill_md}")
            continue
        try:
            actual_sha = _sha256_file(skill_md)
        except OSError as exc:
            errors.append(f"Failed to hash skill {skill_md}: {exc}")
            continue
        if actual_sha != expected_sha:
            skipped.append(f"Skill {skill_name} (modified since install; preserved): {skill_md}")
            continue
        try:
            skill_md.unlink()
        except OSError as exc:
            errors.append(f"Failed to remove skill {skill_md}: {exc}")
            continue
        remaining_manifest.pop(rel_key, None)
        try:
            _assert_safe_target(skill_dir, allow_missing_leaf=False)
            skill_dir.rmdir()
        except (UntrustedPathError, OSError):
            pass
        removed.append(f"Global skill: {skill_md}")

    try:
        _assert_safe_target(manifest_path, allow_missing_leaf=False)
        if remaining_manifest:
            _write_manifest(manifest_path, remaining_manifest)
        elif os.path.lexists(manifest_path):
            manifest_path.unlink()
    except (UntrustedPathError, OSError) as exc:
        errors.append(f"Skills manifest update failed ({exc}): {manifest_path}")

    return removed, skipped, errors


def _resolve_asset_root() -> tuple[Path, Path]:
    """Return `(asset_root, core_src)` for either installed wheel or repo checkout."""
    pkg_dir = Path(__file__).resolve().parent
    kit_data = pkg_dir / "_kit_data"
    if (kit_data / "templates" / "GLOBAL_RULES.md").is_file():
        return kit_data, pkg_dir
    return pkg_dir.parent, pkg_dir


def _is_ephemeral_python_path(path_text: str) -> bool:
    norm = path_text.replace("\\", "/").lower()
    if any(marker in norm for marker in _EPHEMERAL_PYTHON_MARKERS):
        return True
    try:
        tmp_norm = str(Path(tempfile.gettempdir()).resolve()).replace("\\", "/").rstrip("/").lower()
        cand_norm = os.path.abspath(os.path.expanduser(path_text)).replace("\\", "/").lower()
        if tmp_norm and (cand_norm == tmp_norm or cand_norm.startswith(tmp_norm + "/")):
            return True
    except OSError:
        pass
    return False


def _verify_python_310(executable: str) -> bool:
    """Return True ONLY if `executable` runs Python 3.10+ and prints our exact sentinel."""
    try:
        proc = subprocess.run(
            [
                executable,
                "-I",
                "-S",
                "-c",
                "import sys; print(f'AGK_PY_OK:{sys.version_info[0]}.{sys.version_info[1]}')",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if proc.returncode != 0:
        return False
    m = _PY_SENTINEL_RE.fullmatch(proc.stdout.strip())
    if not m:
        return False
    return (int(m.group(1)), int(m.group(2))) >= (3, 10)


def _resolve_persistent_python(explicit: str | None = None) -> str:
    """Resolve and strictly validate a persistent system Python command.

    Distinguishes `explicit is None` (default) from explicit `""` (error).
    Accepts ONLY clean bare interpreter names matching `^[A-Za-z0-9._-]+$` that
    resolve via PATH to a non-ephemeral Python 3.10+, OR an existing regular
    executable file outside temp/ephemeral cache dirs verified as Python 3.10+.
    """
    if explicit is not None:
        val = explicit.strip()
        if not val:
            raise ValueError("--python must not be empty.")
        if _SHELL_META_RE.search(val):
            raise ValueError(f"Unsafe shell metacharacters in --python: {val!r}")
        if _BARE_PYTHON_RE.fullmatch(val) and val not in (".", ".."):
            if "uvx" in val.lower():
                raise ValueError(f"Refusing ephemeral interpreter in --python: {val!r}")
            found = shutil.which(val)
            if not found:
                raise ValueError(f"--python interpreter not found in PATH: {val!r}")
            if _is_ephemeral_python_path(found):
                raise ValueError(f"Refusing ephemeral/temporary --python target on PATH: {found!r}")
            try:
                resolved_found = str(Path(found).resolve())
            except OSError as exc:
                raise ValueError(f"Unable to resolve --python target {found!r}: {exc}") from exc
            if _is_ephemeral_python_path(resolved_found):
                raise ValueError(f"Refusing ephemeral resolved --python target: {resolved_found!r}")
            if not _verify_python_310(found):
                raise ValueError(f"--python executable {val!r} ({found}) failed Python 3.10+ verification")
            return val
        if _is_ephemeral_python_path(val):
            raise ValueError(f"Refusing ephemeral/temporary virtualenv or cache path in --python: {val!r}")
        cand = Path(os.path.expanduser(val))
        if not cand.is_file():
            raise ValueError(
                f"Invalid --python value (must be a clean interpreter name or existing executable path): {val!r}"
            )
        try:
            resolved_str = str(cand.resolve())
        except OSError as exc:
            raise ValueError(f"Unable to resolve --python path {val!r}: {exc}") from exc
        if _is_ephemeral_python_path(resolved_str):
            raise ValueError(f"Refusing ephemeral resolved --python target: {resolved_str!r}")
        if os.name == "nt":
            if cand.suffix.lower() not in (".exe", ".cmd", ".bat"):
                raise ValueError(f"--python file on Windows must be an executable (.exe/.cmd/.bat): {val!r}")
        elif not os.access(cand, os.X_OK):
            raise ValueError(f"--python file is not executable: {val!r}")
        norm_cand = str(_normalize_input_path(cand))
        if not _verify_python_310(norm_cand):
            raise ValueError(f"--python executable {norm_cand!r} failed Python 3.10+ verification")
        return norm_cand

    if os.name == "nt":
        return "python"
    if shutil.which("python3"):
        return "python3"
    if shutil.which("python"):
        return "python"
    return "python3"


def _format_python_token(py_cmd: str) -> str:
    if any(ch.isspace() for ch in py_cmd) and not (py_cmd.startswith('"') and py_cmd.endswith('"')):
        return f'"{py_cmd}"'
    return py_cmd


def _new_run_tag() -> str:
    return dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]


def _atomic_write_text(raw_target: Path, content: str) -> None:
    """Reparse-safe atomic UTF-8 LF write via `tempfile.mkstemp` + `os.replace`.

    NEVER follows symlinks or reparse points on target or any ancestor.
    """
    _assert_safe_target(raw_target, allow_missing_leaf=True)
    raw_target.parent.mkdir(parents=True, exist_ok=True)
    _assert_safe_target(raw_target, allow_missing_leaf=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(raw_target.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        os.replace(tmp_name, raw_target)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def _atomic_copy_file(src: Path, dst: Path) -> str:
    """Reparse-safe atomic file copy via same-dir temp file + `os.replace`. Returns SHA256."""
    _assert_safe_target(dst, allow_missing_leaf=True)
    dst.parent.mkdir(parents=True, exist_ok=True)
    _assert_safe_target(dst, allow_missing_leaf=True)
    data = src.read_bytes()
    digest = _sha256_bytes(data)
    fd, tmp_name = tempfile.mkstemp(dir=str(dst.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        try:
            shutil.copystat(src, tmp_name)
        except OSError:
            pass
        os.replace(tmp_name, dst)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
    return digest


def _backup_unique(raw_target: Path, run_tag: str) -> Path | None:
    _assert_safe_target(raw_target, allow_missing_leaf=True)
    if not raw_target.is_file():
        return None
    bak = Path(f"{raw_target}.bak-{run_tag}")
    _atomic_copy_file(raw_target, bak)
    print(f"  [Backup] {bak}")
    return bak


def _chmod_exec_if_posix(path: Path) -> None:
    if os.name == "nt" or not path.is_file():
        return
    try:
        mode = path.stat().st_mode
        path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass


def _validate_kit_assets(asset_root: Path, core_src: Path) -> list[str]:
    missing: list[str] = []
    req_paths: list[Path] = [
        asset_root / "templates" / "GLOBAL_RULES.md",
        core_src / "__init__.py",
        core_src / "policy.py",
        core_src / "path_guard.py",
        core_src / "protocol.py",
        core_src / "real_e2e_gate.py",
        core_src / "research_freshness_gate.py",
        core_src / "skill_regression_gate.py",
        core_src / "snapshot.py",
        core_src / "explain_cli.py",
        core_src / "dashboard.py",
        asset_root / "hooks" / "dual_guard_rules.json",
        asset_root / "probes" / "probe_hosts.py",
    ]
    for h in HOOK_FILES:
        req_paths.append(asset_root / "hooks" / h)
    for b in BIN_FILES:
        req_paths.append(asset_root / "bin" / b)
    for name in GLOBAL_SKILLS:
        req_paths.append(asset_root / "skills" / name / "SKILL.md")
    for p in req_paths:
        if not p.is_file():
            missing.append(str(p))
    return missing


def _plan_kit_core_files(asset_root: Path, core_src: Path) -> list[tuple[str, Path, bool]]:
    """Return ordered `(rel_posix_path, src_path, posix_exec)` plan for kit core deployment."""
    plan: list[tuple[str, Path, bool]] = []
    for mod in sorted(core_src.iterdir()):
        if mod.is_file() and mod.name in _ALLOWED_GUARDRAIL_MODULES:
            plan.append((f"guardrails/{mod.name}", mod, False))

    hooks_src = asset_root / "hooks"
    for h in HOOK_FILES:
        plan.append((h, hooks_src / h, True))

    bin_src = asset_root / "bin"
    for b in BIN_FILES:
        src_b = bin_src / b
        if src_b.is_file():
            plan.append((f"bin/{b}", src_b, b in POSIX_EXEC_BINS))

    plan.append(("probes/probe_hosts.py", asset_root / "probes" / "probe_hosts.py", True))

    blind_src = asset_root / "scripts" / "blind-review.py"
    if blind_src.is_file():
        plan.append(("blind-review.py", blind_src, True))
    return plan


def _copy_kit_core(target_dir: Path, asset_root: Path, core_src: Path, run_tag: str) -> None:
    _assert_safe_target(target_dir, allow_missing_leaf=True)
    m_state, prev_manifest, m_detail = _load_manifest_strict(target_dir / KIT_MANIFEST_NAME, kind="kit")
    if m_state == "invalid":
        raise ValueError(f"Refusing to overwrite with corrupt manifest ({m_detail}): {target_dir / KIT_MANIFEST_NAME}")
    manifest_files: dict[str, str] = {}

    core_dst = target_dir / "guardrails"
    bin_dst = target_dir / "bin"
    probes_dst = target_dir / "probes"
    for d in (core_dst, bin_dst, probes_dst):
        _assert_safe_target(d, allow_missing_leaf=True)
        d.mkdir(parents=True, exist_ok=True)

    for rel_str, src_p, make_exec in _plan_kit_core_files(asset_root, core_src):
        dst_p = target_dir.joinpath(*rel_str.split("/"))
        _assert_safe_target(dst_p, allow_missing_leaf=True)
        if dst_p.is_file():
            owned_sha = prev_manifest.get(rel_str)
            cur_sha = _sha256_file(dst_p)
            if owned_sha is not None and cur_sha == owned_sha:
                manifest_files[rel_str] = _atomic_copy_file(src_p, dst_p)
                if make_exec:
                    _chmod_exec_if_posix(dst_p)
            else:
                if owned_sha is not None:
                    manifest_files[rel_str] = owned_sha
                    print(
                        f"  [Preserved] {dst_p} has local modifications; left untouched.",
                        file=sys.stderr,
                    )
                else:
                    print(
                        f"  [Preserved] {dst_p} already exists outside kit manifest; left untouched and not claimed.",
                        file=sys.stderr,
                    )
            continue
        manifest_files[rel_str] = _atomic_copy_file(src_p, dst_p)
        if make_exec:
            _chmod_exec_if_posix(dst_p)

    rules_src = asset_root / "hooks" / "dual_guard_rules.json"
    rules_dst = target_dir / "dual_guard_rules.json"
    _assert_safe_target(rules_dst, allow_missing_leaf=True)
    if not rules_dst.exists():
        manifest_files["dual_guard_rules.json"] = _atomic_copy_file(rules_src, rules_dst)
    elif "dual_guard_rules.json" in prev_manifest:
        manifest_files["dual_guard_rules.json"] = prev_manifest["dual_guard_rules.json"]

    if manifest_files or m_state == "ok":
        _write_manifest(target_dir / KIT_MANIFEST_NAME, manifest_files)


def _merge_global_rule(raw_target: Path, rule_template: Path, run_tag: str) -> bool:
    _assert_safe_target(raw_target, allow_missing_leaf=True)
    tpl_text = rule_template.read_text(encoding="utf-8-sig").strip()
    wrapped = f"{START_MARKER}\n{tpl_text}\n{END_MARKER}\n"

    if not raw_target.is_file():
        _atomic_write_text(raw_target, wrapped)
        print(f"  [Created rules] {raw_target}")
        return True

    try:
        existing = raw_target.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        print(f"  [Skipped] {raw_target} is not valid UTF-8; left untouched.", file=sys.stderr)
        return True

    marker_state = _inspect_rule_markers(existing)
    if marker_state == "incomplete":
        print(
            f"ERROR: {raw_target} contains incomplete/truncated rule markers "
            "(missing matching START/END marker); refusing to silently skip or double-append. "
            "Repair the marker block manually.",
            file=sys.stderr,
        )
        return False
    if marker_state in ("complete", "legacy"):
        print(f"  [Skipped] {raw_target} already contains this ruleset (idempotent)")
        return True

    _backup_unique(raw_target, run_tag)
    merged = existing.rstrip() + "\n\n---\n\n" + wrapped
    _atomic_write_text(raw_target, merged)
    print(f"  [Appended rules] {raw_target} (all existing content preserved)")
    return True


def _build_antigravity_entry(py_cmd: str, kit_dir: Path) -> dict[str, Any]:
    py_tok = _format_python_token(py_cmd)
    return {
        "enabled": True,
        "PreInvocation": [
            {
                "type": "command",
                "command": f'{py_tok} -I -S -X utf8 "{kit_dir / "anti_drift_hook.py"}" --host antigravity',
                "timeout": 5,
            }
        ],
        "PreToolUse": [
            {
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": f'{py_tok} -I -S -X utf8 "{kit_dir / "self_protect_hook.py"}" --host antigravity',
                        "timeout": 5,
                    }
                ],
            }
        ],
        "PostToolUse": [
            {
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": f'{py_tok} -I -S -X utf8 "{kit_dir / "post_tool_ledger.py"}" --host antigravity',
                        "timeout": 5,
                    }
                ],
            }
        ],
        "Stop": [
            {
                "type": "command",
                "command": f'{py_tok} -I -S -X utf8 "{kit_dir / "stop_verify_gate.py"}" --host antigravity',
                "timeout": 10,
            }
        ],
    }


def _check_hook_root_no_reparse(kit_dir: Path) -> tuple[bool, str]:
    """Pre-flight check that `kit_dir` has no reparse-point or symlink ancestry.

    Uses `guardrails.path_guard.assert_no_reparse_point_ancestry(..., allow_missing_leaf=True)`,
    which mirrors `self_protect_hook.py` (including macOS SSV `/var`, `/tmp`, `/etc` allowances)
    so installing under a Windows Junction or symlink never bricks Antigravity with
    `[UNTRUSTED_HOOK_ROOT]`.
    """
    from guardrails.path_guard import UntrustedPathError, assert_no_reparse_point_ancestry

    try:
        assert_no_reparse_point_ancestry(kit_dir, allow_missing_leaf=True)
    except UntrustedPathError as exc:
        return False, str(exc)
    return True, ""


def _update_hooks_json(raw_hooks_json: Path, py_cmd: str, kit_dir: Path, run_tag: str) -> None:
    _assert_safe_target(raw_hooks_json, allow_missing_leaf=True)
    if raw_hooks_json.is_file():
        data = json.loads(raw_hooks_json.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            raise ValueError(f"{raw_hooks_json} root must be a JSON object")
        _backup_unique(raw_hooks_json, run_tag)
    else:
        data = {}

    data[HOOKS_JSON_KEY] = _build_antigravity_entry(py_cmd, kit_dir)
    serialized = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    _atomic_write_text(raw_hooks_json, serialized)


CLIENT_NAMES = {
    "antigravity": "antigravity", "codex": "codex", "claude": "claude_code",
    "claude-code": "claude_code", "claude_code": "claude_code", "cursor": "cursor",
}


def _select_clients(clients: list[str] | None, agy: Path, codex: Path, claude: Path, cursor: Path) -> set[str]:
    roots = {"antigravity": agy, "codex": codex, "claude_code": claude, "cursor": cursor}
    if clients is None:
        return {key for key, root in roots.items() if root.is_dir()}
    if not clients or any(name not in CLIENT_NAMES for name in clients):
        raise ValueError("Unknown client. Choose antigravity, codex, claude or cursor.")
    selected = {CLIENT_NAMES[name] for name in clients}
    for key in selected:
        root = roots[key]
        if not root.is_dir():
            raise ValueError(f"{key} not detected at {root}. Start the client once or check the home path.")
        for other in roots.keys() - selected:
            if root.is_relative_to(roots[other]) or roots[other].is_relative_to(root):
                raise ValueError(f"Overlapping client directories: {key} and {other}")
    return selected


def cmd_install(
    *,
    append_rules_only: bool = False,
    home: Path | None = None,
    codex_home: Path | None = None,
    clients: list[str] | None = None,
    python_cmd: str | None = None,
) -> int:
    from guardrails.path_guard import UntrustedPathError

    asset_root, core_src = _resolve_asset_root()
    missing = _validate_kit_assets(asset_root, core_src)
    if missing:
        print("ERROR: Missing required kit assets:", file=sys.stderr)
        for m in missing:
            print(f"  - {m}", file=sys.stderr)
        return 2

    try:
        py_cmd = _resolve_persistent_python(python_cmd)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    home_dir = _normalize_input_path(home if home is not None else Path.home())
    codex_dir = _resolve_codex_home(home_dir, codex_home, home_overridden=(home is not None))
    agy_cfg = home_dir / ".gemini" / "config"
    claude_dir = home_dir / ".claude"
    cursor_dir = home_dir / ".cursor"
    try:
        selected = _select_clients(clients, agy_cfg, codex_dir, claude_dir, cursor_dir)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    run_tag = _new_run_tag()
    rule_template = asset_root / "templates" / "GLOBAL_RULES.md"
    kit_plan = _plan_kit_core_files(asset_root, core_src)

    # Complete pre-flight validation across EVERY subdir, file, manifest, hooks.json, and rule file BEFORE any write
    preflight_targets: list[tuple[str, Path, bool]] = []
    kit_dirs_detected: list[tuple[str, Path]] = []
    if "antigravity" in selected:
        preflight_targets.append(("Antigravity rules", agy_cfg / "AGENTS.md", False))
        if not append_rules_only:
            agy_kit_dir = agy_cfg / "hooks" / "guardrails-kit"
            kit_dirs_detected.append(("Antigravity", agy_kit_dir))
            preflight_targets.append(("Antigravity hooks.json", agy_cfg / "hooks.json", False))
    if "codex" in selected:
        preflight_targets.append(("Codex rules", codex_dir / "AGENTS.md", False))
        if not append_rules_only:
            kit_dirs_detected.append(("Codex", codex_dir / "hooks" / "guardrails-kit"))
    if "claude_code" in selected:
        preflight_targets.append(("Claude Code rules", claude_dir / "CLAUDE.md", False))
        if not append_rules_only:
            kit_dirs_detected.append(("Claude Code", claude_dir / "hooks" / "guardrails-kit"))
    if "cursor" in selected:
        preflight_targets.append(("Cursor rules dir", cursor_dir / "rules", True))
        preflight_targets.append(("Cursor rules", cursor_dir / "rules" / "rottie-guardrails.md", False))
        if not append_rules_only:
            kit_dirs_detected.append(("Cursor", cursor_dir / "hooks" / "guardrails-kit"))

    for host_label, kdir in kit_dirs_detected:
        preflight_targets.append((f"{host_label} kit root", kdir, True))
        for sub in ("guardrails", "bin", "probes"):
            preflight_targets.append((f"{host_label} {sub} dir", kdir / sub, True))
        preflight_targets.append((f"{host_label} manifest", kdir / KIT_MANIFEST_NAME, False))
        preflight_targets.append((f"{host_label} dual_guard_rules.json", kdir / "dual_guard_rules.json", False))
        for rel_str, _, _ in kit_plan:
            preflight_targets.append((f"{host_label} file {rel_str}", kdir.joinpath(*rel_str.split("/")), False))

    if not append_rules_only:
        skills_root = home_dir / ".agents" / "skills"
        preflight_targets.append(("Global skills dir", skills_root, True))
        preflight_targets.append(("Global skills manifest", skills_root / SKILLS_MANIFEST_NAME, False))
        for skill_name in GLOBAL_SKILLS:
            if (asset_root / "skills" / skill_name / "SKILL.md").is_file():
                preflight_targets.append((f"Global skill dir ({skill_name})", skills_root / skill_name, True))
                preflight_targets.append((f"Global skill ({skill_name})", skills_root / skill_name / "SKILL.md", False))

    for label, target_p, expect_dir in preflight_targets:
        ok_target, detail = _check_hook_root_no_reparse(target_p)
        if not ok_target:
            print(
                f"ERROR: Refused install because {label} contains a symlink, Windows Junction, or reparse point:\n"
                f"  Path:   {target_p}\n"
                f"  Detail: {detail}\n"
                "  Fix:    Install under a real non-reparse directory (remove symlinks/junctions on ancestry).",
                file=sys.stderr,
            )
            return 2
        if os.path.lexists(target_p):
            if expect_dir and not target_p.is_dir():
                print(
                    f"ERROR: Refused install because {label} exists as a non-directory: {target_p}",
                    file=sys.stderr,
                )
                return 2
            if not expect_dir and not target_p.is_file():
                print(
                    f"ERROR: Refused install because {label} exists as a directory or non-regular file: {target_p}",
                    file=sys.stderr,
                )
                return 2

    if not append_rules_only:
        for host_label, kdir in kit_dirs_detected:
            m_state, _, m_detail = _load_manifest_strict(kdir / KIT_MANIFEST_NAME, kind="kit")
            if m_state == "invalid":
                print(
                    f"ERROR: Existing {host_label} manifest is invalid ({m_detail}); aborted before mutating files: "
                    f"{kdir / KIT_MANIFEST_NAME}",
                    file=sys.stderr,
                )
                return 2
        sm_state, _, sm_detail = _load_manifest_strict(home_dir / ".agents" / "skills" / SKILLS_MANIFEST_NAME, kind="skills")
        if sm_state == "invalid":
            print(
                f"ERROR: Existing global skills manifest is invalid ({sm_detail}); aborted before mutating files.",
                file=sys.stderr,
            )
            return 2

    if "antigravity" in selected and not append_rules_only:
        hooks_json = agy_cfg / "hooks.json"
        if hooks_json.is_file():
            try:
                parsed_hooks = json.loads(hooks_json.read_text(encoding="utf-8-sig"))
                if not isinstance(parsed_hooks, dict):
                    raise ValueError("hooks.json root must be a JSON object")
            except Exception as exc:
                print(
                    f"ERROR: Existing {hooks_json} is not a valid JSON object; aborted before mutating files: {exc}",
                    file=sys.stderr,
                )
                return 2

    # Pre-flight rule marker integrity check before mutating any files
    rule_preflight_paths: list[Path] = []
    if "antigravity" in selected:
        rule_preflight_paths.append(agy_cfg / "AGENTS.md")
    if "codex" in selected:
        rule_preflight_paths.append(codex_dir / "AGENTS.md")
    if "claude_code" in selected:
        rule_preflight_paths.append(claude_dir / "CLAUDE.md")
    if "cursor" in selected:
        rule_preflight_paths.append(cursor_dir / "rules" / "rottie-guardrails.md")
    for rp in rule_preflight_paths:
        if rp.is_file():
            try:
                existing_txt = rp.read_text(encoding="utf-8-sig")
            except UnicodeDecodeError:
                continue
            if _inspect_rule_markers(existing_txt) == "incomplete":
                print(
                    f"ERROR: {rp} contains incomplete/truncated rule markers "
                    "(missing matching START/END marker); aborted before mutating files. "
                    "Repair the marker block manually.",
                    file=sys.stderr,
                )
                return 2

    print(f"=== Rottie v{VERSION} Installer ===")
    print("Platform: Windows 11 / macOS / Linux. Use Python 3.10 or later.")
    print("Scope: selected clients." if clients else "Scope: all detected clients.")
    print(f"Hook interpreter: {py_cmd} -I -S -X utf8")

    had_error = False

    # 1. Antigravity
    if "antigravity" in selected:
        print(f"\n[1/4] Detected Antigravity ({agy_cfg})")
        agy_kit_dir = agy_cfg / "hooks" / "guardrails-kit"
        if not append_rules_only:
            hooks_json = agy_cfg / "hooks.json"
            try:
                _copy_kit_core(agy_kit_dir, asset_root, core_src, run_tag)
                _update_hooks_json(hooks_json, py_cmd, agy_kit_dir, run_tag)
            except (UntrustedPathError, Exception) as exc:
                print(f"ERROR: Failed to update Antigravity installation: {exc}", file=sys.stderr)
                return 2
            print(f"  [Enabled hooks] {hooks_json} (key: {HOOKS_JSON_KEY}, isolated -I -S -X utf8)")
        if not _merge_global_rule(agy_cfg / "AGENTS.md", rule_template, run_tag):
            had_error = True
    else:
        print("\n[1/4] Antigravity not selected or not detected; skipped.")

    # 2. Codex
    if "codex" in selected:
        print(f"\n[2/4] Detected Codex ({codex_dir})")
        codex_kit_dir = codex_dir / "hooks" / "guardrails-kit"
        if not append_rules_only:
            try:
                _copy_kit_core(codex_kit_dir, asset_root, core_src, run_tag)
            except (UntrustedPathError, Exception) as exc:
                print(f"ERROR: Failed to install Codex kit files: {exc}", file=sys.stderr)
                return 2
            print(f"  [Installed Codex hooks & core] {codex_kit_dir}")
        if not _merge_global_rule(codex_dir / "AGENTS.md", rule_template, run_tag):
            had_error = True
    else:
        print("\n[2/4] Codex not selected or not detected; skipped.")

    # 3. Claude Code
    if "claude_code" in selected:
        print(f"\n[3/4] Detected Claude Code ({claude_dir})")
        claude_kit_dir = claude_dir / "hooks" / "guardrails-kit"
        if not append_rules_only:
            try:
                _copy_kit_core(claude_kit_dir, asset_root, core_src, run_tag)
            except (UntrustedPathError, Exception) as exc:
                print(f"ERROR: Failed to install Claude Code kit files: {exc}", file=sys.stderr)
                return 2
            print(f"  [Installed Claude Code hooks & core] {claude_kit_dir}")
        if not _merge_global_rule(claude_dir / "CLAUDE.md", rule_template, run_tag):
            had_error = True
    else:
        print("\n[3/4] Claude Code not selected or not detected; skipped.")

    # 4. Cursor
    if "cursor" in selected:
        print(f"\n[4/4] Detected Cursor ({cursor_dir})")
        cursor_kit_dir = cursor_dir / "hooks" / "guardrails-kit"
        if not append_rules_only:
            try:
                _copy_kit_core(cursor_kit_dir, asset_root, core_src, run_tag)
            except (UntrustedPathError, Exception) as exc:
                print(f"ERROR: Failed to install Cursor kit files: {exc}", file=sys.stderr)
                return 2
            print(f"  [Installed Cursor hooks & core] {cursor_kit_dir}")
        if not _merge_global_rule(cursor_dir / "rules" / "rottie-guardrails.md", rule_template, run_tag):
            had_error = True
    else:
        print("\n[4/4] Cursor not selected or not detected; skipped.")

    # Shared skills with strict ownership preservation
    if not append_rules_only:
        skills_src = asset_root / "skills"
        skills_root = home_dir / ".agents" / "skills"
        skills_manifest_path = skills_root / SKILLS_MANIFEST_NAME
        sm_state, existing_sm, _ = _load_manifest_strict(skills_manifest_path, kind="skills")
        skills_manifest_files: dict[str, str] = dict(existing_sm) if sm_state == "ok" else {}

        manifest_changed = False
        for skill_name in GLOBAL_SKILLS:
            src_md = skills_src / skill_name / "SKILL.md"
            if not src_md.is_file():
                continue
            rel_key = f"{skill_name}/SKILL.md"
            dst_md = skills_root / skill_name / "SKILL.md"
            try:
                _assert_safe_target(dst_md, allow_missing_leaf=True)
                src_sha = _sha256_file(src_md)
                if dst_md.is_file():
                    cur_sha = _sha256_file(dst_md)
                    owned_sha = skills_manifest_files.get(rel_key)
                    if owned_sha is not None and cur_sha == owned_sha:
                        if cur_sha == src_sha:
                            print(f"\n[Skill] Up-to-date {skill_name} -> {dst_md}")
                            continue
                        _backup_unique(dst_md, run_tag)
                        digest = _atomic_copy_file(src_md, dst_md)
                        skills_manifest_files[rel_key] = digest
                        manifest_changed = True
                        print(f"\n[Skill] Updated {skill_name} -> {dst_md}")
                        continue
                    if owned_sha is not None:
                        print(
                            f"\n[Skill/Preserved] {dst_md} has local modifications; left untouched.",
                            file=sys.stderr,
                        )
                    else:
                        print(
                            f"\n[Skill/Preserved] {dst_md} already exists outside kit manifest; "
                            "left untouched and not claimed in kit manifest.",
                            file=sys.stderr,
                        )
                    continue
                digest = _atomic_copy_file(src_md, dst_md)
                skills_manifest_files[rel_key] = digest
                manifest_changed = True
            except (UntrustedPathError, Exception) as exc:
                print(f"ERROR: Failed to install global skill {skill_name}: {exc}", file=sys.stderr)
                return 2
            print(f"\n[Skill] Installed {skill_name} -> {dst_md}")

        if skills_manifest_files and (manifest_changed or not skills_manifest_path.is_file()):
            try:
                _write_manifest(skills_manifest_path, skills_manifest_files)
            except (UntrustedPathError, Exception) as exc:
                print(f"ERROR: Failed to write skills manifest {skills_manifest_path}: {exc}", file=sys.stderr)
                return 2

    if had_error:
        print("\nInstallation finished with rule-marker errors; see stderr above.", file=sys.stderr)
        return 2

    if not append_rules_only:
        print("Shared skills: ~/.agents/skills (all clients).")
        if selected - {"antigravity"}:
            print("Codex, Claude Code and Cursor require manual hook wiring. See docs/setup.md.")
    print("\nInstallation complete. Check wiring with rottie doctor.")
    return 0


def cmd_uninstall(
    *,
    home: Path | None = None,
    codex_home: Path | None = None,
    remove_skills: bool = False,
    clients: list[str] | None = None,
) -> int:
    from guardrails.path_guard import UntrustedPathError

    home_dir = _normalize_input_path(home if home is not None else Path.home())
    codex_dir = _resolve_codex_home(home_dir, codex_home, home_overridden=(home is not None))
    claude_dir = home_dir / ".claude"
    cursor_dir = home_dir / ".cursor"
    raw_hooks = home_dir / ".gemini" / "config" / "hooks.json"
    run_tag = _new_run_tag()

    try:
        selected = _select_clients(clients, raw_hooks.parent, codex_dir, claude_dir, cursor_dir)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    # Collect active hook commands from ALL remaining host configs BEFORE touching anything
    host_configs: list[tuple[str, str, Path, list[str], bool]] = []
    for host_key, host_label, cfg_p in (
        ("codex", "Codex", codex_dir / "hooks.json"),
        ("claude_code", "Claude Code", claude_dir / "settings.json"),
        ("cursor", "Cursor", cursor_dir / "hooks.json"),
    ):
        cmds, parse_failed = _collect_host_hook_commands(cfg_p)
        host_configs.append((host_key, host_label, cfg_p, cmds, parse_failed))

    # Deduplicate candidate kit directories AFTER collecting host config references
    raw_kit_targets: tuple[tuple[str, str, Path], ...] = (
        ("antigravity", "Antigravity", home_dir / ".gemini" / "config" / "hooks" / "guardrails-kit"),
        ("codex", "Codex", codex_dir / "hooks" / "guardrails-kit"),
        ("claude_code", "Claude Code", claude_dir / "hooks" / "guardrails-kit"),
        ("cursor", "Cursor", cursor_dir / "hooks" / "guardrails-kit"),
    )
    kit_targets: list[tuple[str, str, Path]] = []
    seen_dirs: set[str] = set()
    for host_key, label, target_dir in raw_kit_targets:
        if clients is not None and host_key not in selected:
            continue
        norm_key = os.path.normcase(os.path.abspath(str(target_dir)))
        if norm_key in seen_dirs:
            continue
        seen_dirs.add(norm_key)
        kit_targets.append((host_key, label, target_dir))

    # Global pre-flight BEFORE mutating hooks.json (reparse ancestry + hooks.json JSON + manifests)
    parsed_hooks_data: dict[str, Any] | None = None
    if os.path.lexists(raw_hooks):
        try:
            _assert_safe_target(raw_hooks, allow_missing_leaf=False)
        except UntrustedPathError as exc:
            print(f"ERROR: Refusing uninstall; untrusted hooks.json path ({exc}): {raw_hooks}", file=sys.stderr)
            return 2
        if raw_hooks.is_file():
            try:
                loaded_hooks = json.loads(raw_hooks.read_text(encoding="utf-8-sig"))
            except Exception as exc:
                print(f"ERROR: Failed to parse {raw_hooks}: {exc}", file=sys.stderr)
                return 2
            if not isinstance(loaded_hooks, dict):
                print(f"ERROR: {raw_hooks} root must be a JSON object.", file=sys.stderr)
                return 2
            parsed_hooks_data = loaded_hooks

            agy_remaining_cmds: list[str] = []
            for grp_key, grp_val in parsed_hooks_data.items():
                if (grp_key == HOOKS_JSON_KEY and "antigravity" in selected) or not isinstance(grp_val, dict):
                    continue
                for ev_val in grp_val.values():
                    agy_remaining_cmds.extend(_all_commands_in_event(ev_val))
            if agy_remaining_cmds:
                host_configs.append(("antigravity", "Antigravity (other hooks)", raw_hooks, agy_remaining_cmds, False))

    preflight_errors: list[str] = []
    for _, label, target_dir in kit_targets:
        if not os.path.lexists(target_dir):
            continue
        try:
            _assert_safe_target(target_dir, allow_missing_leaf=False)
        except UntrustedPathError as exc:
            preflight_errors.append(f"{label} kit dir has untrusted symlink/reparse ancestry ({exc}): {target_dir}")
            continue
        m_state, m_files, m_detail = _load_manifest_strict(target_dir / KIT_MANIFEST_NAME, kind="kit")
        if m_state == "invalid":
            preflight_errors.append(f"{label} kit manifest invalid ({m_detail}): {target_dir / KIT_MANIFEST_NAME}")
        elif m_state == "ok":
            for rel_str in sorted(m_files):
                mf_path = target_dir.joinpath(*rel_str.split("/"))
                try:
                    _assert_safe_target(mf_path, allow_missing_leaf=True)
                except UntrustedPathError as exc:
                    preflight_errors.append(
                        f"{label} manifest target has untrusted symlink/reparse ancestry ({exc}): {mf_path}"
                    )
                    continue
                if os.path.lexists(mf_path) and not mf_path.is_file():
                    preflight_errors.append(
                        f"{label} manifest target is not a regular file: {mf_path}"
                    )

    if remove_skills:
        skills_root = home_dir / ".agents" / "skills"
        sm_path = skills_root / SKILLS_MANIFEST_NAME
        if os.path.lexists(sm_path):
            sm_state, sm_files, sm_detail = _load_manifest_strict(sm_path, kind="skills")
            if sm_state == "invalid":
                preflight_errors.append(f"Skills manifest invalid ({sm_detail}): {sm_path}")
            elif sm_state == "ok":
                for rel_str in sorted(sm_files):
                    sf_path = skills_root.joinpath(*rel_str.split("/"))
                    try:
                        _assert_safe_target(sf_path, allow_missing_leaf=True)
                    except UntrustedPathError as exc:
                        preflight_errors.append(
                            f"Skills manifest target has untrusted symlink/reparse ancestry ({exc}): {sf_path}"
                        )
                        continue
                    if os.path.lexists(sf_path) and not sf_path.is_file():
                        preflight_errors.append(
                            f"Skills manifest target is not a regular file: {sf_path}"
                        )
        for skill_name in GLOBAL_SKILLS:
            smd = skills_root / skill_name / "SKILL.md"
            if os.path.lexists(smd):
                try:
                    _assert_safe_target(smd, allow_missing_leaf=False)
                except UntrustedPathError as exc:
                    preflight_errors.append(f"Skill {skill_name} has untrusted symlink/reparse ancestry ({exc}): {smd}")

    if preflight_errors:
        print("ERROR: Uninstall aborted during pre-flight validation (no files were modified):", file=sys.stderr)
        for err in preflight_errors:
            print(f"  - {err}", file=sys.stderr)
        return 2

    removed: list[str] = []
    skipped: list[str] = []
    preserved_warnings: list[str] = []
    errors: list[str] = []

    # Fail-closed on unparseable Codex / Claude hook configs: record error & protect ALL kit dirs
    unparseable_host_configs: list[str] = []
    for _, cfg_label, cfg_path, _, cfg_parse_failed in host_configs:
        if cfg_parse_failed:
            desc = f"{cfg_label} ({cfg_path}, unreadable/invalid JSON)"
            unparseable_host_configs.append(desc)
            errors.append(f"Failed to parse {desc}; protecting all kit directories from deletion")

    # 1. Atomically unregister agent-guardrails-kit from Antigravity hooks.json (with backup)
    agy_unregister_failed = False
    if "antigravity" not in selected:
        skipped.append("Antigravity registration outside selection.")
    elif parsed_hooks_data is not None:
        if HOOKS_JSON_KEY in parsed_hooks_data:
            try:
                _backup_unique(raw_hooks, run_tag)
                del parsed_hooks_data[HOOKS_JSON_KEY]
                serialized = json.dumps(parsed_hooks_data, ensure_ascii=False, indent=2) + "\n"
                _atomic_write_text(raw_hooks, serialized)
                removed.append(f"Antigravity hooks.json registration ({HOOKS_JSON_KEY}) in {raw_hooks}")
            except (UntrustedPathError, OSError) as exc:
                agy_unregister_failed = True
                errors.append(f"Failed to update {raw_hooks}: {exc}")
        else:
            skipped.append(f"{HOOKS_JSON_KEY} was not registered in {raw_hooks}")
    elif os.path.lexists(raw_hooks):
        skipped.append(f"{raw_hooks} is not a regular file")
    else:
        skipped.append(f"{raw_hooks} does not exist")

    # 2. Unified cross-host dangling-hook check + strict hash-verified kit directory cleanup
    for host_key, label, target_dir in kit_targets:
        if not os.path.lexists(target_dir):
            continue

        if host_key == "antigravity" and agy_unregister_failed:
            msg = (
                f"Antigravity hooks.json unregister failed; skipped deleting {target_dir} "
                "to avoid broken tool hooks"
            )
            skipped.append(msg)
            preserved_warnings.append(msg)
            continue

        referencing: list[str] = list(unparseable_host_configs)
        for cfg_host_key, cfg_label, cfg_path, cfg_cmds, cfg_parse_failed in host_configs:
            if cfg_parse_failed:
                continue
            same_host = cfg_host_key == host_key
            if _commands_reference_kit_dir(
                cfg_cmds,
                target_dir,
                home_dir=home_dir,
                codex_dir=codex_dir,
                same_host=same_host,
            ):
                referencing.append(f"{cfg_label} ({cfg_path})")

        if referencing:
            ref_list = ", ".join(referencing)
            msg = (
                f"{ref_list} still references scripts in {target_dir}; "
                "skipped deleting those scripts to avoid broken tool hooks (remove those hook entries first)"
            )
            skipped.append(msg)
            preserved_warnings.append(msg)
            continue

        status, detail, warnings, dir_errors = _safe_remove_kit_dir(target_dir)
        if status == "removed":
            removed.append(f"{label} kit directory: {detail}")
        elif status == "partial":
            removed.append(f"{label} kit files: {detail}")
        elif status == "skipped":
            skipped.append(f"{label} kit directory ({detail})")
        elif status == "error":
            errors.append(f"{label} kit directory ({detail})")
        for w in warnings:
            preserved_warnings.append(f"{label}: {w}")
        errors.extend(dir_errors)

    # 3. Optional manifest-owned + SHA256-verified global skills purge
    if remove_skills:
        sk_removed, sk_skipped, sk_errors = _safe_remove_skills_manifest_owned(home_dir)
        removed.extend(sk_removed)
        skipped.extend(sk_skipped)
        errors.extend(sk_errors)

    # 4. Crisp summary clearly separating Removed vs Preserved (and Errors if any)
    print("=== Rottie Uninstall Summary ===")
    print("Removed:")
    if removed:
        for item in removed:
            print(f"  - {item}")
    else:
        print("  - (nothing to remove)")

    if skipped:
        print("Skipped:")
        for item in skipped:
            print(f"  - {item}")

    if errors:
        print("Errors:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)

    print("Preserved (manual review if you want full removal):")
    for pw in preserved_warnings:
        print(f"  - [WARNING] {pw}")
    print("  - User-editable rules, backups and manual hook entries are preserved.")
    if not remove_skills:
        print(f"  - Global skills (pass --remove-skills to purge): {', '.join(GLOBAL_SKILLS)}")
    return 2 if errors else 0


def collect_status(
    *,
    home: Path | None = None,
    codex_home: Path | None = None,
) -> dict[str, Any]:
    """Strictly read-only status snapshot across all 4 hosts and guardrails.db.

    NEVER creates directories or opens/writes `guardrails.db` in write mode.
    Uses percent-encoded RFC 3986 `file:` URI (`?mode=ro`) and isolates per-table
    SQLite query errors into `database.db_errors` (setting failed metrics to `None`
    instead of masking errors as `0`).
    """
    from guardrails.db import is_sqlite_wal_safe

    home_dir = _normalize_input_path(home if home is not None else Path.home())
    codex_dir = _resolve_codex_home(home_dir, codex_home, home_overridden=(home is not None))
    agy_cfg = home_dir / ".gemini" / "config"
    claude_dir = home_dir / ".claude"
    cursor_dir = home_dir / ".cursor"

    agy_kit_dir = agy_cfg / "hooks" / "guardrails-kit"
    codex_kit_dir = codex_dir / "hooks" / "guardrails-kit"
    claude_kit_dir = claude_dir / "hooks" / "guardrails-kit"
    cursor_kit_dir = cursor_dir / "hooks" / "guardrails-kit"

    # Per-host hook wiring (0..4, verifying script files exist when pointing into guardrails-kit)
    agy_hooks_wired = 0
    agy_hooks_json = agy_cfg / "hooks.json"
    if agy_hooks_json.is_file():
        try:
            hd = json.loads(agy_hooks_json.read_text(encoding="utf-8-sig"))
            if isinstance(hd, dict):
                grp = hd.get(HOOKS_JSON_KEY)
                if not isinstance(grp, dict):
                    grp = hd.get("global-anti-drift-guard")
                if isinstance(grp, dict) and grp.get("enabled") is not False:
                    agy_hooks_wired = _count_wired_hooks(
                        grp,
                        _ANTIGRAVITY_EXPECTED_HOOKS,
                        kit_dir=agy_kit_dir,
                        host_dir=agy_cfg,
                        home_dir=home_dir,
                        codex_dir=codex_dir,
                    )
        except Exception:
            pass

    codex_hooks_wired = 0
    codex_hooks_json = codex_dir / "hooks.json"
    if codex_hooks_json.is_file():
        try:
            cd = json.loads(codex_hooks_json.read_text(encoding="utf-8-sig"))
            if isinstance(cd, dict):
                codex_hooks_wired = _count_wired_hooks(
                    cd.get("hooks"),
                    _CODEX_EXPECTED_HOOKS,
                    kit_dir=codex_kit_dir,
                    host_dir=codex_dir,
                    home_dir=home_dir,
                    codex_dir=codex_dir,
                )
        except Exception:
            pass

    claude_hooks_wired = 0
    claude_settings_json = claude_dir / "settings.json"
    if claude_settings_json.is_file():
        try:
            cl = json.loads(claude_settings_json.read_text(encoding="utf-8-sig"))
            if isinstance(cl, dict):
                claude_hooks_wired = _count_wired_hooks(
                    cl.get("hooks"),
                    _CLAUDE_EXPECTED_HOOKS,
                    kit_dir=claude_kit_dir,
                    host_dir=claude_dir,
                    home_dir=home_dir,
                    codex_dir=codex_dir,
                )
        except Exception:
            pass

    cursor_hooks_wired = 0
    cursor_hooks_json = cursor_dir / "hooks.json"
    if cursor_hooks_json.is_file():
        try:
            cu = json.loads(cursor_hooks_json.read_text(encoding="utf-8-sig"))
            if isinstance(cu, dict):
                cursor_hooks_wired = _count_wired_hooks(
                    cu.get("hooks"),
                    _CURSOR_EXPECTED_HOOKS,
                    kit_dir=cursor_kit_dir,
                    host_dir=cursor_dir,
                    home_dir=home_dir,
                    codex_dir=codex_dir,
                )
        except Exception:
            pass

    # Strictly read-only SQLite inspection (never creates state dir or guardrails.db)
    env_state = os.environ.get("AI_HOOK_STATE_DIR", "").strip()
    state_dir = _normalize_input_path(env_state) if env_state else (home_dir / ".cache" / "ai-guardrails-state")
    from guardrails.protocol import quality_mode
    observed = {"prompts": 0, "stops": 0}
    db_file = state_dir / "guardrails.db"
    db_exists = db_file.is_file()
    sqlite_version = sqlite3.sqlite_version
    wal_safe = is_sqlite_wal_safe()

    from datetime import datetime, timedelta
    import math
    from guardrails.dashboard import explain_rule_human

    def _safe_ts_and_local(raw_ts: Any) -> tuple[int, str]:
        try:
            if isinstance(raw_ts, bool):
                return 0, ""
            if isinstance(raw_ts, float) and not math.isfinite(raw_ts):
                return 0, ""
            ts_int = int(raw_ts)
            if ts_int <= 0:
                return 0, ""
            return ts_int, time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts_int / 1000.0))
        except (TypeError, ValueError, OverflowError, OSError):
            return 0, ""

    def _safe_db_int(val: Any) -> int | None:
        if val is None:
            return 0
        if isinstance(val, bool):
            return None
        if isinstance(val, float) and not math.isfinite(val):
            return None
        try:
            iv = int(val)
            return iv if iv >= 0 else None
        except (TypeError, ValueError, OverflowError):
            return None

    now_local = datetime.now()
    today_dt = now_local.replace(hour=0, minute=0, second=0, microsecond=0)
    tomorrow_dt = today_dt + timedelta(days=1)
    today_str = today_dt.strftime("%Y-%m-%d")
    today_start_ms = int(today_dt.timestamp() * 1000)
    tomorrow_start_ms = int(tomorrow_dt.timestamp() * 1000)

    db_errors: list[str] = []
    raw_today_rows: list[tuple[Any, ...]] | None = None
    if not db_exists:
        journal_mode: str | None = ""
        active_leases: int | None = 0
        total_turns: int | None = 0
        total_audit_events: int | None = 0
        recent_interventions: list[dict[str, str]] | None = []
        turns_by_host: dict[str, int | None] = {"antigravity": 0, "codex": 0, "claude_code": 0, "cursor": 0}
        audits_by_host: dict[str, int | None] = {"antigravity": 0, "codex": 0, "claude_code": 0, "cursor": 0}
        today_checks: int | None = 0
        today_unverified_stops: int | None = 0
        today_dangerous_blocks: int | None = 0
        today_dangerous_asks: int | None = 0
        today_elapsed_ms: int | None = 0
        today_recent_plain: list[dict[str, Any]] | None = []
    else:
        journal_mode = None
        active_leases = None
        total_turns = None
        total_audit_events = None
        recent_interventions = None
        turns_by_host = {"antigravity": None, "codex": None, "claude_code": None, "cursor": None}
        audits_by_host = {"antigravity": None, "codex": None, "claude_code": None, "cursor": None}
        today_checks = None
        today_unverified_stops = None
        today_dangerous_blocks = None
        today_dangerous_asks = None
        today_elapsed_ms = None
        today_recent_plain = None

        conn: sqlite3.Connection | None = None
        try:
            db_uri = f"{db_file.resolve().as_uri()}?mode=ro"
            conn = sqlite3.connect(db_uri, uri=True, timeout=1.5, isolation_level=None)
        except (sqlite3.Error, OSError, ValueError) as exc:
            db_errors.append(f"connect: {exc}")

        if conn is not None:
            in_read_tx = False
            try:
                try:
                    jrow = conn.execute("PRAGMA journal_mode;").fetchone()
                    journal_mode = str(jrow[0] if jrow else "").strip().lower()
                except sqlite3.Error as exc:
                    db_errors.append(f"journal_mode: {exc}")

                # Single short read-only snapshot transaction across all SELECTs for cross-query consistency
                try:
                    conn.execute("BEGIN")
                    in_read_tx = True
                except sqlite3.Error as exc:
                    db_errors.append(f"begin_snapshot: {exc}")

                try:
                    if any(r[1] == "quality_json" for r in conn.execute("PRAGMA table_info(turn_ledgers)")):
                        for row in conn.execute("SELECT quality_json FROM turn_ledgers"):
                            try:
                                facts = json.loads(row[0])
                                observed["prompts"] += int("observed" in facts.get("feedback", {}))
                                observed["stops"] += int("observed_stop" in facts)
                            except (ValueError, AttributeError, TypeError):
                                continue
                    t_map: dict[str, int] = {}
                    t_bad = False
                    for row in conn.execute(
                        "SELECT host, COALESCE(SUM(CASE WHEN turn_seq > 0 THEN turn_seq ELSE 1 END), 0) "
                        "FROM turn_ledgers GROUP BY host"
                    ).fetchall():
                        v = _safe_db_int(row[1])
                        if v is None:
                            t_bad = True
                        else:
                            t_map[str(row[0] or "")] = v
                    tot_row = conn.execute(
                        "SELECT COALESCE(SUM(CASE WHEN turn_seq > 0 THEN turn_seq ELSE 1 END), 0) "
                        "FROM turn_ledgers"
                    ).fetchone()
                    tot_v = _safe_db_int(tot_row[0] if tot_row else 0)
                    if t_bad or tot_v is None:
                        db_errors.append("turn_ledgers: non-finite or invalid numeric sum")
                    else:
                        total_turns = tot_v
                        for h_key in ("antigravity", "codex", "claude_code", "cursor"):
                            turns_by_host[h_key] = t_map.get(h_key, 0)
                except sqlite3.Error as exc:
                    db_errors.append(f"turn_ledgers: {exc}")

                try:
                    tot_aud = conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()
                    a_map: dict[str, int] = {}
                    for row in conn.execute(
                        "SELECT host, COUNT(*) FROM audit_events GROUP BY host"
                    ).fetchall():
                        v_a = _safe_db_int(row[1])
                        if v_a is not None:
                            a_map[str(row[0] or "")] = v_a
                    audit_cols = {
                        str(r[1])
                        for r in conn.execute("PRAGMA table_info(audit_events)").fetchall()
                    }
                    rule_col = "rule_id" if "rule_id" in audit_cols else "event_type"
                    has_detail = "detail_json" in audit_cols
                    has_ts = "ts_ms" in audit_cols
                    sel_detail = ", detail_json" if has_detail else ", '{}'"
                    sel_ts = ", ts_ms" if has_ts else ", 0"

                    # Preserve exact backward-compatible full-history last 5 non-allow interventions
                    interventions_list: list[dict[str, str]] = []
                    for row in conn.execute(
                        f"SELECT decision, {rule_col}, host FROM audit_events "
                        "WHERE UPPER(COALESCE(decision, '')) != 'ALLOW' "
                        "ORDER BY event_id DESC LIMIT 5"
                    ).fetchall():
                        interventions_list.append(
                            {
                                "decision": str(row[0] or ""),
                                "rule_id": str(row[1] or ""),
                                "host": str(row[2] or ""),
                            }
                        )

                    total_audit_events = _safe_db_int(tot_aud[0] if tot_aud else 0)
                    recent_interventions = interventions_list
                    for h_key in ("antigravity", "codex", "claude_code", "cursor"):
                        audits_by_host[h_key] = a_map.get(h_key, 0)

                    # Strictly today-bounded [today_start_ms, tomorrow_start_ms) queries;
                    # if `ts_ms` column is absent on legacy DB, keep today stats as None!
                    if not has_ts:
                        db_errors.append("audit_events: missing ts_ms column")
                    else:
                        raw_today_rows = list(
                            conn.execute(
                                f"SELECT decision, {rule_col}, host{sel_ts}{sel_detail} FROM audit_events "
                                "WHERE UPPER(COALESCE(decision, '')) != 'ALLOW' "
                                "AND typeof(ts_ms) IN ('integer', 'real') AND ts_ms >= ? AND ts_ms < ? "
                                "ORDER BY event_id DESC LIMIT 8",
                                (today_start_ms, tomorrow_start_ms),
                            ).fetchall()
                        )
                        unverified_cnt = 0
                        deny_cnt = 0
                        ask_cnt = 0
                        for row in conn.execute(
                            f"SELECT decision, {rule_col} FROM audit_events "
                            "WHERE typeof(ts_ms) IN ('integer', 'real') AND ts_ms >= ? AND ts_ms < ?",
                            (today_start_ms, tomorrow_start_ms),
                        ).fetchall():
                            d_up = str(row[0] or "").strip().upper()
                            r_up = str(row[1] or "").strip().upper()
                            if r_up == "STOP_GATE_BLOCK" or d_up == "BLOCK":
                                unverified_cnt += 1
                            elif d_up == "DENY":
                                deny_cnt += 1
                            elif d_up == "ASK":
                                ask_cnt += 1
                        today_unverified_stops = unverified_cnt
                        today_dangerous_blocks = deny_cnt
                        today_dangerous_asks = ask_cnt
                except sqlite3.Error as exc:
                    db_errors.append(f"audit_events: {exc}")

                # Atomic (checks, total_elapsed_ms) pair strictly from hook_daily_metrics;
                # validate each row BEFORE summing so strings/floats/negatives/inf never slip past SQLite SUM().
                try:
                    m_tbl = conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='hook_daily_metrics'"
                    ).fetchone()
                    if m_tbl:
                        c_sum = 0
                        ms_sum = 0
                        m_bad = False
                        for r_c, r_ms in conn.execute(
                            "SELECT checks_count, total_ms FROM hook_daily_metrics WHERE day_key = ?",
                            (today_str,),
                        ).fetchall():
                            if (
                                type(r_c) is not int
                                or type(r_ms) is not int
                                or r_c < 0
                                or r_ms < 0
                            ):
                                m_bad = True
                                break
                            c_sum += r_c
                            ms_sum += r_ms
                        if m_bad:
                            db_errors.append("hook_daily_metrics: non-integer or negative row value")
                            today_checks = None
                            today_elapsed_ms = None
                        else:
                            today_checks = c_sum
                            today_elapsed_ms = ms_sum
                except sqlite3.Error as exc:
                    db_errors.append(f"hook_daily_metrics: {exc}")
                    today_checks = None
                    today_elapsed_ms = None

                try:
                    now_ts = int(time.time() * 1000)
                    lrow = conn.execute(
                        "SELECT COUNT(*) FROM leases "
                        "WHERE status = 'ACTIVE' AND expires_at_ms > ? AND used_count < max_uses",
                        (now_ts,),
                    ).fetchone()
                    active_leases = _safe_db_int(lrow[0] if lrow else 0)
                except sqlite3.Error as exc:
                    db_errors.append(f"leases: {exc}")
            finally:
                if in_read_tx:
                    try:
                        conn.execute("ROLLBACK")
                    except Exception:
                        pass
                try:
                    conn.close()
                except Exception:
                    pass

        # Decode JSON & translate plain-language messages OUTSIDE the SQLite read transaction
        if raw_today_rows is not None:
            plain_list: list[dict[str, Any]] = []
            for row in raw_today_rows:
                dec_s = str(row[0] or "")
                rid_s = str(row[1] or "")
                host_s = str(row[2] or "")
                ts_v, time_local = _safe_ts_and_local(row[3])
                det_obj: dict[str, Any] | None = None
                if isinstance(row[4], str) and row[4].strip():
                    try:
                        parsed = json.loads(row[4])
                        if isinstance(parsed, dict):
                            det_obj = parsed
                    except Exception:
                        det_obj = None
                plain_zh, plain_en = explain_rule_human(rid_s, dec_s, det_obj)
                plain_list.append(
                    {
                        "ts_ms": ts_v,
                        "time_local": time_local,
                        "decision": dec_s,
                        "rule_id": rid_s,
                        "host": host_s,
                        "plain_zh": plain_zh,
                        "plain_en": plain_en,
                    }
                )
            today_recent_plain = plain_list

    avg_elapsed_ms: float | None
    if today_checks is None or today_elapsed_ms is None:
        avg_elapsed_ms = None
    elif today_checks > 0:
        avg_elapsed_ms = round(today_elapsed_ms / today_checks, 1)
    else:
        avg_elapsed_ms = 0.0

    last_intervention = today_recent_plain[0] if (today_recent_plain and len(today_recent_plain) > 0) else None

    return {
        "version": VERSION,
        "quality_mode": quality_mode(),
        "observed_latest_turns": observed,
        "home": str(home_dir),
        "codex_home": str(codex_dir),
        "today": {
            "date": today_str,
            "checks": today_checks,
            "unverified_stops": today_unverified_stops,
            "dangerous_blocks": today_dangerous_blocks,
            "dangerous_asks": today_dangerous_asks,
            "total_elapsed_ms": today_elapsed_ms,
            "avg_elapsed_ms": avg_elapsed_ms,
            "last_intervention": last_intervention,
            "recent_plain": today_recent_plain,
        },
        "hosts": {
            "antigravity": {
                "detected": agy_cfg.is_dir(),
                "kit_dir_present": agy_kit_dir.is_dir(),
                "hooks_wired": agy_hooks_wired,
                "rules_present": _check_rules_present(agy_cfg / "AGENTS.md"),
                "turns_recorded": turns_by_host["antigravity"],
                "audit_events": audits_by_host["antigravity"],
            },
            "codex": {
                "detected": codex_dir.is_dir(),
                "kit_dir_present": codex_kit_dir.is_dir(),
                "hooks_wired": codex_hooks_wired,
                "rules_present": _check_rules_present(codex_dir / "AGENTS.md"),
                "turns_recorded": turns_by_host["codex"],
                "audit_events": audits_by_host["codex"],
            },
            "claude_code": {
                "detected": claude_dir.is_dir(),
                "kit_dir_present": claude_kit_dir.is_dir(),
                "hooks_wired": claude_hooks_wired,
                "rules_present": _check_rules_present(claude_dir / "CLAUDE.md"),
                "turns_recorded": turns_by_host["claude_code"],
                "audit_events": audits_by_host["claude_code"],
            },
            "cursor": {
                "detected": cursor_dir.is_dir(),
                "kit_dir_present": cursor_kit_dir.is_dir(),
                "hooks_wired": cursor_hooks_wired,
                "rules_present": _check_rules_present(cursor_dir / "rules" / "rottie-guardrails.md"),
                "turns_recorded": turns_by_host["cursor"],
                "audit_events": audits_by_host["cursor"],
            },
        },
        "database": {
            "path": str(db_file),
            "db_exists": db_exists,
            "sqlite_version": sqlite_version,
            "wal_safe": wal_safe,
            "journal_mode": journal_mode,
            "active_leases": active_leases,
            "total_turns": total_turns,
            "total_audit_events": total_audit_events,
            "recent_interventions": recent_interventions,
            "db_errors": db_errors,
        },
    }


def _render_status_card(status: dict[str, Any]) -> str:
    def _yn(val: bool) -> str:
        return "yes" if val else "no"

    def _fmt(val: Any) -> str:
        return "unknown" if val is None else str(val)

    hosts = status["hosts"]
    db = status["database"]
    today = status.get("today") or {}

    active_hosts = [
        lbl for key, lbl in (
            ("antigravity", "Antigravity"),
            ("codex", "Codex"),
            ("claude_code", "Claude Code"),
            ("cursor", "Cursor"),
        )
        if (hosts.get(key, {}).get("hooks_wired") or 0) >= 4
    ]
    duty_summary = (
        f"在岗守护 {len(active_hosts)}/4 端（{' · '.join(active_hosts)}）"
        if active_hosts
        else "当前暂无已接通 4 道门禁的客户端（运行 uvx rottie install 领养）"
    )

    lines = [
        f"=== Rottie v{status['version']} Status (Read-Only) ===",
        f"看门狗状态: {duty_summary}",
        f"今日战绩 ({today.get('date', '')}): "
        f"检查 {_fmt(today.get('checks'))} 次 | "
        f"拦下假完工 {_fmt(today.get('unverified_stops'))} 次 | "
        f"危险硬拦截 {_fmt(today.get('dangerous_blocks'))} 次 | "
        f"危险确认提醒 {_fmt(today.get('dangerous_asks'))} 次 | "
        f"累计额外耗时 {_fmt(today.get('total_elapsed_ms'))} ms（均 {_fmt(today.get('avg_elapsed_ms'))} ms/次）",
    ]
    recent_plain = today.get("recent_plain")
    last_iv = today.get("last_intervention")
    if recent_plain is None:
        lines.append("最近一次出手: 审计数据暂不可用（数据库读取失败或缺少时间戳）。")
    elif isinstance(last_iv, dict):
        lines.append(
            f"最近一次出手: {last_iv.get('plain_zh') or last_iv.get('plain_en') or ''} "
            f"[{last_iv.get('decision', '')} {last_iv.get('rule_id', '')} · {last_iv.get('host', 'unknown')}]"
        )
    else:
        lines.append("最近一次出手: 今日风平浪静，Rottie 正在门口打盹。")

    lines.extend(
        [
            "",
            f"Home:       {status['home']}",
            f"Codex Home: {status['codex_home']}",
            "",
            "Hosts:",
        ]
    )
    labels = (
        ("antigravity", "Antigravity"),
        ("codex", "Codex      "),
        ("claude_code", "Claude Code"),
        ("cursor", "Cursor     "),
    )
    for key, label in labels:
        h = hosts[key]
        lines.append(
            f"  - {label}: detected={_yn(h['detected'])} | kit_dir={_yn(h['kit_dir_present'])} | "
            f"hooks={h['hooks_wired']}/4 | rules={_yn(h['rules_present'])} | "
            f"turns={_fmt(h['turns_recorded'])} | audit={_fmt(h['audit_events'])}"
        )

    jmode_disp = "unknown" if db["journal_mode"] is None else (db["journal_mode"] or "uninitialized")
    lines.extend(
        [
            "",
            "Database:",
            f"  - File:          {db['path']} (exists={_yn(db['db_exists'])})",
            f"  - SQLite:        {db['sqlite_version']} (wal_safe={_yn(db['wal_safe'])}, journal_mode={jmode_disp})",
            f"  - Active Leases: {_fmt(db['active_leases'])}",
            f"  - Totals:        turns={_fmt(db['total_turns'])} | audit_events={_fmt(db['total_audit_events'])}",
            "  - Recent Interventions (last 5 non-allow):",
        ]
    )
    interventions = db["recent_interventions"]
    if interventions is None:
        lines.append("      * (unknown)")
    elif interventions:
        from guardrails.dashboard import explain_rule_human

        for ev in interventions:
            rule = ev["rule_id"] or "UNSPECIFIED"
            host = ev["host"] or "unknown"
            plain_zh, _ = explain_rule_human(rule, ev["decision"])
            lines.append(f"      * [{ev['decision']}] {rule} ({host}) — {plain_zh}")
    else:
        lines.append("      * (none)")
    if db.get("db_errors"):
        lines.append("  - DB Errors:")
        for err in db["db_errors"]:
            lines.append(f"      * {err}")
    lines.append("")
    lines.append("Tip: 运行 `rottie dashboard` 可在浏览器打开本地只读可视化看板。")
    return "\n".join(lines)


def cmd_status(
    *,
    home: Path | None = None,
    codex_home: Path | None = None,
    as_json: bool = False,
) -> int:
    status = collect_status(home=home, codex_home=codex_home)
    if as_json:
        print(json.dumps(status, ensure_ascii=False, indent=2))
    else:
        print(_render_status_card(status))
    return 0


def cmd_dashboard(
    *,
    home: Path | None = None,
    codex_home: Path | None = None,
    port: int = 0,
    open_browser: bool = True,
    lang: str = "zh",
) -> int:
    from guardrails.dashboard import serve_dashboard

    return serve_dashboard(
        collect_fn=lambda: collect_status(home=home, codex_home=codex_home),
        port=port,
        open_browser=open_browser,
        lang=lang,
    )


def cmd_doctor(*, repo: Path | None = None, home: Path | None = None, codex_home: Path | None = None) -> int:
    from guardrails.client_doctor import run_doctor

    asset_root, _ = _resolve_asset_root()
    repo_root = _normalize_input_path(repo) if repo is not None else asset_root
    user_home = _normalize_input_path(home) if home is not None else None
    return run_doctor(repo_root, home=user_home, codex_home=codex_home)


def cmd_version() -> int:
    print(f"rottie {VERSION}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rottie",
        description=f"Rottie v{VERSION} — local watchdog CLI & zero-dependency installer for AI coding agents.",
    )
    sub = parser.add_subparsers(dest="subcommand")

    p_inst = sub.add_parser("install", help="Install guardrails hooks, core modules, CLIs, rules, and skills.")
    p_inst.add_argument(
        "--append-rules-only",
        action="store_true",
        help="Only merge global rules into AGENTS.md / CLAUDE.md without installing hooks or skills.",
    )
    p_inst.add_argument("--home", type=Path, default=None, help="Override target user home directory.")
    p_inst.add_argument("--codex-home", type=Path, default=None, help="Override Codex config directory (default: $CODEX_HOME or <home>/.codex).")
    p_inst.add_argument(
        "--python",
        default=None,
        help="Persistent system Python command to embed in hooks.json (default: python on Windows, python3 on POSIX).",
    )

    p_uninst = sub.add_parser(
        "uninstall",
        help="Safely unregister Antigravity hooks and remove selected guardrails-kit deployment directories.",
    )
    p_uninst.add_argument("--home", type=Path, default=None, help="Override target user home directory.")
    p_uninst.add_argument("--codex-home", type=Path, default=None, help="Override Codex config directory (default: $CODEX_HOME or <home>/.codex).")
    p_uninst.add_argument(
        "--remove-skills",
        action="store_true",
        help="Remove unchanged, installer-owned skills globally, even with --client.",
    )

    for command in (p_inst, p_uninst):
        command.add_argument(
            "--client", action="append", dest="clients", type=str.lower,
            choices=tuple(CLIENT_NAMES),
            help="Repeat to select clients. Default: all detected clients. Skills are shared.",
        )

    p_status = sub.add_parser("status", help="Show strictly read-only 4-host & SQLite guardrails status dashboard.")
    p_status.add_argument("--home", type=Path, default=None, help="Override target user home directory.")
    p_status.add_argument("--codex-home", type=Path, default=None, help="Override Codex config directory (default: $CODEX_HOME or <home>/.codex).")
    p_status.add_argument("--json", action="store_true", help="Output deterministic JSON instead of terminal card.")

    p_dash = sub.add_parser(
        "dashboard",
        help="Start a local loopback-only (127.0.0.1) read-only browser status dashboard.",
    )
    p_dash.add_argument("--home", type=Path, default=None, help="Override target user home directory.")
    p_dash.add_argument("--codex-home", type=Path, default=None, help="Override Codex config directory (default: $CODEX_HOME or <home>/.codex).")
    p_dash.add_argument("--port", type=int, default=0, help="Local 127.0.0.1 port (default: 0 for auto free port).")
    p_dash.add_argument("--no-open", action="store_true", help="Do not automatically open the browser.")
    p_dash.add_argument("--lang", choices=("zh", "en"), default="zh", help="Initial dashboard language (default: zh).")

    sub.add_parser("explain", help="Strictly read-only policy explainer (forwards all arguments to guardrails-explain).")

    p_doc = sub.add_parser("doctor", help="Run behavioral and structural health checks.")
    p_doc.add_argument("--codex-home", type=Path, help="Override the Codex config directory.")
    p_doc.add_argument("--repo", type=Path, default=None, help="Override kit/repository root path.")
    p_doc.add_argument("--home", type=Path, default=None, help="Override target user home directory.")

    sub.add_parser("version", help="Print kit version.")
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    raw_args = list(sys.argv[1:] if argv is None else argv)
    if raw_args and raw_args[0] == "explain":
        from guardrails.explain_cli import main as explain_main

        return explain_main(raw_args[1:])

    parser = build_parser()
    try:
        args = parser.parse_args(raw_args)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2

    if args.subcommand == "install":
        return cmd_install(
            append_rules_only=args.append_rules_only,
            home=args.home,
            codex_home=args.codex_home,
            python_cmd=args.python,
            clients=args.clients,
        )
    if args.subcommand == "uninstall":
        return cmd_uninstall(
            home=args.home,
            codex_home=args.codex_home,
            remove_skills=args.remove_skills,
            clients=args.clients,
        )
    if args.subcommand == "status":
        return cmd_status(
            home=args.home,
            codex_home=args.codex_home,
            as_json=args.json,
        )
    if args.subcommand == "dashboard":
        return cmd_dashboard(
            home=args.home,
            codex_home=args.codex_home,
            port=args.port,
            open_browser=not args.no_open,
            lang=args.lang,
        )
    if args.subcommand == "doctor":
        return cmd_doctor(repo=args.repo, home=args.home, codex_home=args.codex_home)
    if args.subcommand == "version":
        return cmd_version()

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
