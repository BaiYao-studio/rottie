#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Host capability probe writing local host-capability cache `state_root()/probe_profile.json` (v3.2+).

Verifies installed host versions, binary fingerprints, hooks config hashes, and
Antigravity PreInvocation live CLI `terminate` / hook execution support in an
isolated temp workspace (touches ZERO live user configs). Interactive Desktop UI
and Codex visibility confirmations are recorded separately via explicit operator
flags (`--confirm-interactive`, `--confirm-codex-visible`).
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Iterator

_KIT_ROOT = Path(__file__).resolve().parent.parent
if str(_KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(_KIT_ROOT))

from guardrails import state_root  # noqa: E402
from guardrails.complexity_gate import (  # noqa: E402
    PROFILE_TTL_MS,
    _SHA256_HEX_RE,
    is_fresh_timestamp,
    resolve_host_binary,
)
from guardrails.db import now_ms  # noqa: E402


def _sha256_file(p: Path) -> str:
    if not p.is_file():
        return ""
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _bin_fingerprint(exe: Path | None) -> dict[str, Any]:
    if exe is None or not exe.is_file():
        return {}
    st = exe.stat()
    return {
        "realpath": str(exe.resolve()),
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
    }


def _find_agy() -> Path | None:
    return resolve_host_binary("antigravity")


def _run_ver(exe: Path | None) -> str:
    if exe is None or not exe.is_file():
        return ""
    try:
        r = subprocess.run([str(exe), "--version"], capture_output=True, text=True, timeout=15)
        out = (r.stdout or r.stderr or "").strip()
        return out.splitlines()[0] if out else ""
    except Exception:
        return ""


def _probe_antigravity_live(agy_exe: Path) -> tuple[bool, bool, str]:
    """Return (cli_markdown_hook_ok, cli_terminate_verified, error_str) via isolated temp workspace."""

    def _run_case(hook_out: dict[str, Any], nonce: str) -> tuple[int, dict[str, Any] | None, str, str, bool, str]:
        try:
            with tempfile.TemporaryDirectory(prefix="guardrails_probe_agy_") as td:
                tdp = Path(td)
                agents = tdp / ".agents"
                agents.mkdir()
                marker = agents / f"hook_ran_{nonce}.txt"
                hpy = agents / "probe.py"
                hpy.write_text(
                    "import pathlib, sys\n"
                    "_ = sys.stdin.buffer.read()\n"
                    f"pathlib.Path({str(marker)!r}).write_text({nonce!r}, encoding='utf-8')\n"
                    f"sys.stdout.write({json.dumps(hook_out, ensure_ascii=False)!r} + '\\n')\n"
                    "sys.stdout.flush()\n",
                    encoding="utf-8",
                )
                (agents / "hooks.json").write_text(
                    json.dumps({
                        "probe-only": {
                            "enabled": True,
                            "PreInvocation": [{"type": "command", "command": f'python -I -X utf8 "{hpy}"', "timeout": 5}],
                        }
                    }),
                    encoding="utf-8",
                )
                env = dict(os.environ)
                env["AI_GUARDRAILS_BYPASS_DRIFT"] = "1"
                r = subprocess.run(
                    [
                        str(agy_exe),
                        "-p",
                        "Reply ONLY OK",
                        "--model",
                        "gemini-4-neon-low",
                        "--disable-slash-commands",
                        "--output-format",
                        "json",
                        "--print-timeout",
                        "45s",
                    ],
                    cwd=tdp,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=60,
                )
                marker_ok = marker.is_file() and marker.read_text(encoding="utf-8").strip() == nonce
                stdout_str = (r.stdout or "").strip()
                stderr_str = (r.stderr or "").strip()
                obj: dict[str, Any] | None = None
                if stdout_str:
                    try:
                        parsed = json.loads(stdout_str)
                        if isinstance(parsed, dict):
                            obj = parsed
                    except (ValueError, TypeError):
                        obj = None
                return r.returncode, obj, stdout_str, stderr_str, marker_ok, ""
        except (subprocess.TimeoutExpired, OSError, ValueError, TypeError) as exc:
            return -1, None, "", "", False, f"{type(exc).__name__}: {exc}"

    errs: list[str] = []

    # Case 1: cli_markdown_hook_ok (CLI cannot observe Desktop UI rendering of user_markdown)
    nonce_m = secrets.token_hex(8)
    rc_m, obj_m, _, _, marker_m, err_m = _run_case(
        {
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": f"[PROBE_OK_{nonce_m}]",
                        "metadata": {"user_markdown": f"**[PROBE_{nonce_m}]**"},
                    }
                }
            ]
        },
        nonce_m,
    )
    if err_m:
        errs.append(f"markdown_case: {err_m}")
    cli_md_hook_ok = bool(
        marker_m
        and rc_m == 0
        and isinstance(obj_m, dict)
        and str(obj_m.get("status") or "").upper() == "SUCCESS"
    )

    # Case 2: cli_terminate_verified (requires hook marker + rc!=0 + exact nonce tag + strict usage check)
    nonce_t = secrets.token_hex(8)
    term_tag = f"[PROBE_TERM_{nonce_t}]"
    rc_t, obj_t, stdout_t, stderr_t, marker_t, err_t = _run_case(
        {
            "injectSteps": [{"errorMessage": {"userMessage": term_tag}}],
            "terminationBehavior": "terminate",
        },
        nonce_t,
    )
    if err_t:
        errs.append(f"terminate_case: {err_t}")

    combined_out = f"{stdout_t}\n{stderr_t}"
    tag_seen = term_tag in combined_out
    usage_ok = True
    if isinstance(obj_t, dict) and "usage" in obj_t:
        usage = obj_t["usage"]
        usage_ok = (
            isinstance(usage, dict)
            and type(usage.get("input_tokens")) is int
            and usage["input_tokens"] == 0
        )
    term_ok = bool(marker_t and rc_t != 0 and tag_seen and usage_ok)

    return cli_md_hook_ok, term_ok, "; ".join(errs)


def _load_existing_profile(path: Path) -> dict[str, Any]:
    """Load existing schema_version==1 profile; reject legacy/incompatible schemas."""
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            return {}
        sv = data.get("schema_version")
        if type(sv) is not int or sv != 1:
            return {}
        return data
    except Exception:
        return {}


def _same_identity(prev: Any, ver: str, fp: dict[str, Any], sha: str) -> bool:
    if not isinstance(prev, dict):
        return False
    return (
        bool(fp)
        and bool(_SHA256_HEX_RE.fullmatch(sha))
        and prev.get("host_version") == ver
        and prev.get("host_binary_fingerprint") == fp
        and prev.get("hooks_config_sha256") == sha
    )


@contextlib.contextmanager
def _profile_lock(lock_path: Path, timeout_sec: float = 3.0) -> Iterator[None]:
    """Short cross-platform exclusive lock for read-merge-write of probe_profile.json."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lf = lock_path.open("a+b")
    locked = False
    deadline = time.monotonic() + timeout_sec
    try:
        if os.name == "nt":
            import msvcrt

            lf.seek(0, os.SEEK_END)
            if lf.tell() == 0:
                lf.write(b"0")
                lf.flush()
            while True:
                try:
                    lf.seek(0)
                    msvcrt.locking(lf.fileno(), msvcrt.LK_NBLCK, 1)
                    locked = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out acquiring lock {lock_path}")
                    time.sleep(0.02)
        else:
            import fcntl

            while True:
                try:
                    fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out acquiring lock {lock_path}")
                    time.sleep(0.02)
        yield
    finally:
        if locked:
            try:
                if os.name == "nt":
                    import msvcrt

                    lf.seek(0)
                    msvcrt.locking(lf.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        lf.close()


def _atomic_write_json(out_path: Path, data: dict[str, Any]) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".probe_profile_", suffix=".tmp", dir=str(out_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, out_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass
        raise


def _cleared_undetected_entry(
    host: str,
    probed_at_ms: int,
    merge_ts: int,
    *,
    invalidated_at_ms: int,
) -> dict[str, Any]:
    """Return a clean detected=False entry with ALL capability fields explicitly cleared."""
    base: dict[str, Any] = {
        "detected": False,
        "probed_at_ms": probed_at_ms,
        "invalidated_at_ms": invalidated_at_ms,
        "last_probe_attempt_ms": merge_ts,
    }
    if host == "antigravity":
        base.update({
            "cli_probe_surface": None,
            "cli_probed_at_ms": None,
            "cli_terminate_verified": None,
            "cli_markdown_hook_ok": None,
            "interactive_block_verified": None,
            "interactive_confirmed_at_ms": None,
            "interactive_surface": None,
            "interactive_verification_source": None,
            "user_markdown_ok": None,
        })
    elif host == "codex":
        base.update({
            "codex_system_message_visible": False,
            "codex_visible_verified_at_ms": None,
            "codex_visibility_source": None,
            "interactive_block_verified": False,
        })
    else:
        base["interactive_block_verified"] = False
    return base


def _is_valid_evidence_ts(ts: Any, now: int, invalidated_at_ms: int | None) -> bool:
    """Require strict fresh int timestamp strictly newer than any invalidation watermark."""
    if not is_fresh_timestamp(ts, now, PROFILE_TTL_MS):
        return False
    if invalidated_at_ms is not None and ts <= invalidated_at_ms:
        return False
    return True


def _can_inherit_existing(
    existing: dict[str, Any] | None,
    ver: str,
    fp: dict[str, Any],
    sha: str,
    now: int,
) -> bool:
    """Strict precondition gate before inheriting ANY capability field from existing profile."""
    if not isinstance(existing, dict):
        return False
    if existing.get("detected") is not True:
        return False
    if not is_fresh_timestamp(existing.get("probed_at_ms"), now, PROFILE_TTL_MS):
        return False
    return _same_identity(existing, ver, fp, sha)


def _probe_single_host(
    host: str,
    user_home: Path,
    *,
    live: bool,
) -> dict[str, Any]:
    """Run potentially slow executable/version/live checks OUTSIDE the profile lock."""
    # Capture probe_ts BEFORE slow operations so concurrent merges order accurately!
    probe_ts_ms = now_ms()
    try:
        if host == "antigravity":
            exe = _find_agy()
            hooks_p = user_home / ".gemini" / "config" / "hooks.json"
            launch_surface = "interactive_ui_and_cli"
        elif host == "codex":
            cx_bin = shutil.which("codex")
            exe = Path(cx_bin) if cx_bin else None
            hooks_p = user_home / ".codex" / "hooks.json"
            launch_surface = "cli_tui"
        else:
            cl_bin = shutil.which("claude")
            exe = Path(cl_bin) if cl_bin else None
            hooks_p = user_home / ".claude" / "settings.json"
            launch_surface = "cli_tui"

        if exe is None:
            return {"ok": True, "detected": False, "probe_ts": probe_ts_ms}

        ver = _run_ver(exe)
        fp = _bin_fingerprint(exe)
        sha = _sha256_file(hooks_p)
        res: dict[str, Any] = {
            "ok": True,
            "detected": True,
            "host_version": ver,
            "host_binary_fingerprint": fp,
            "launch_surface": launch_surface,
            "hooks_config_sha256": sha,
            "probe_ts": probe_ts_ms,
        }
        if host == "antigravity" and live:
            md_hook_ok, term_ok, live_err = _probe_antigravity_live(exe)
            res["ran_live"] = True
            res["cli_markdown_hook_ok"] = md_hook_ok
            res["cli_terminate_verified"] = term_ok
            res["live_err"] = live_err
            res["live_ts"] = now_ms()
        return res
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "probe_ts": probe_ts_ms}


def _merge_host_entry(
    host: str,
    prev: Any,
    probe_res: dict[str, Any],
    *,
    merge_ts: int,
    confirm_interactive: bool,
    confirm_codex_visible: bool,
) -> dict[str, Any]:
    """Timestamp-ordered non-destructive merge executed inside the profile lock."""
    prev_d = prev if isinstance(prev, dict) else None

    if not probe_res.get("ok"):
        # NEVER refresh probed_at_ms or evidence timestamps on probe failure!
        fallback = dict(prev_d) if prev_d is not None else {"detected": False}
        err_msg = str(probe_res.get("error") or "probe_failed")
        fallback["probe_error"] = err_msg
        fallback["last_probe_error"] = err_msg
        fallback["last_probe_attempt_ms"] = merge_ts
        return fallback

    fresh_ts = int(probe_res["probe_ts"])
    existing_ts = (
        prev_d.get("probed_at_ms")
        if (prev_d is not None and type(prev_d.get("probed_at_ms")) is int)
        else None
    )
    existing_valid_ts = (
        existing_ts is not None
        and is_fresh_timestamp(existing_ts, merge_ts, PROFILE_TTL_MS)
    )
    prev_inv = (
        prev_d.get("invalidated_at_ms")
        if (
            prev_d is not None
            and type(prev_d.get("invalidated_at_ms")) is int
            and prev_d["invalidated_at_ms"] <= merge_ts
        )
        else None
    )
    fresh_inv = (
        probe_res.get("invalidated_at_ms")
        if (
            type(probe_res.get("invalidated_at_ms")) is int
            and probe_res["invalidated_at_ms"] <= merge_ts
        )
        else None
    )
    base_inv = (
        max(prev_inv, fresh_inv)
        if (prev_inv is not None and fresh_inv is not None)
        else (prev_inv if prev_inv is not None else fresh_inv)
    )

    if not probe_res.get("detected"):
        if existing_valid_ts and prev_d is not None and fresh_ts <= existing_ts:
            # Older OR same-ms conflicting undetected probe conservatively preserves existing record!
            return dict(prev_d)
        inv_ts = max(base_inv, fresh_ts) if base_inv is not None else fresh_ts
        return _cleared_undetected_entry(host, fresh_ts, merge_ts, invalidated_at_ms=inv_ts)

    ver = str(probe_res["host_version"])
    fp = dict(probe_res["host_binary_fingerprint"])
    sha = str(probe_res["hooks_config_sha256"])
    valid_id = bool(fp) and bool(_SHA256_HEX_RE.fullmatch(sha))
    can_inherit = _can_inherit_existing(prev_d, ver, fp, sha, merge_ts)

    if existing_valid_ts and prev_d is not None and fresh_ts <= existing_ts:
        if not can_inherit:
            # Strictly require fresh_ts > existing_ts to replace existing identity or detected state!
            return dict(prev_d)
        effective_probed_ts = existing_ts
        effective_inv = base_inv
    else:
        effective_probed_ts = fresh_ts
        if can_inherit:
            effective_inv = base_inv
        elif prev_d is not None and prev_d.get("detected") is True:
            # Newer probe detected an identity change from a previously detected entry
            has_new_cap = bool(
                probe_res.get("ran_live")
                or (host == "antigravity" and confirm_interactive)
                or (host == "codex" and confirm_codex_visible)
            )
            # If user confirms/probes the new identity in the same ms, place watermark at fresh_ts - 1 (>= existing_ts)
            id_inv = (fresh_ts - 1) if (has_new_cap and existing_valid_ts and fresh_ts > existing_ts) else fresh_ts
            effective_inv = max(base_inv, id_inv) if base_inv is not None else id_inv
        elif prev_d is not None and prev_d.get("detected") is False:
            # Recovering after undetected gap: preserve invalidation watermark so pre-gap evidence cannot revive!
            gap_inv = existing_ts if existing_valid_ts else None
            if base_inv is not None and gap_inv is not None:
                effective_inv = max(base_inv, gap_inv)
            else:
                effective_inv = base_inv if base_inv is not None else gap_inv
        else:
            effective_inv = base_inv

    entry: dict[str, Any] = {
        "detected": True,
        "host_version": ver,
        "host_binary_fingerprint": fp,
        "launch_surface": probe_res["launch_surface"],
        "hooks_config_sha256": sha,
        "probed_at_ms": effective_probed_ts,
    }
    if effective_inv is not None:
        entry["invalidated_at_ms"] = effective_inv

    if host == "antigravity":
        # 1. CLI print-surface evidence (never sets interactive_block_verified or user_markdown_ok!)
        prev_cli_ts = prev_d.get("cli_probed_at_ms") if (can_inherit and prev_d) else None
        prev_cli_ok = can_inherit and _is_valid_evidence_ts(prev_cli_ts, merge_ts, effective_inv)
        live_ts = int(probe_res["live_ts"]) if probe_res.get("ran_live") else None
        fresh_cli_ok = (
            bool(probe_res.get("ran_live"))
            and _is_valid_evidence_ts(fresh_ts, merge_ts, effective_inv)
            and _is_valid_evidence_ts(live_ts, merge_ts, effective_inv)
        )

        if fresh_cli_ok and (not prev_cli_ok or live_ts > prev_cli_ts):
            entry["cli_probe_surface"] = "cli_print"
            entry["cli_probed_at_ms"] = live_ts
            entry["cli_terminate_verified"] = bool(probe_res["cli_terminate_verified"])
            entry["cli_markdown_hook_ok"] = bool(probe_res["cli_markdown_hook_ok"])
            if probe_res.get("live_err"):
                entry["probe_error"] = probe_res["live_err"]
                entry["last_probe_error"] = probe_res["live_err"]
        elif prev_cli_ok:
            entry["cli_probe_surface"] = prev_d.get("cli_probe_surface")
            entry["cli_probed_at_ms"] = prev_cli_ts
            entry["cli_terminate_verified"] = prev_d.get("cli_terminate_verified")
            entry["cli_markdown_hook_ok"] = prev_d.get("cli_markdown_hook_ok")
        else:
            entry["cli_probe_surface"] = None
            entry["cli_probed_at_ms"] = None
            entry["cli_terminate_verified"] = None
            entry["cli_markdown_hook_ok"] = None

        # 2. Interactive UI evidence (independent explicit operator confirmation only!)
        prev_int_ts = prev_d.get("interactive_confirmed_at_ms") if (can_inherit and prev_d) else None
        prev_int_ok = (
            can_inherit
            and prev_d is not None
            and prev_d.get("interactive_block_verified") is True
            and _is_valid_evidence_ts(prev_int_ts, merge_ts, effective_inv)
        )
        fresh_int_ok = (
            confirm_interactive
            and valid_id
            and _is_valid_evidence_ts(fresh_ts, merge_ts, effective_inv)
        )
        if fresh_int_ok and (not prev_int_ok or fresh_ts > prev_int_ts):
            entry["interactive_block_verified"] = True
            entry["interactive_confirmed_at_ms"] = fresh_ts
            entry["interactive_surface"] = "interactive_ui"
            entry["interactive_verification_source"] = "operator_confirmed"
            entry["user_markdown_ok"] = True
        elif prev_int_ok:
            entry["interactive_block_verified"] = True
            entry["interactive_confirmed_at_ms"] = prev_int_ts
            entry["interactive_surface"] = prev_d.get("interactive_surface")
            entry["interactive_verification_source"] = prev_d.get("interactive_verification_source")
            entry["user_markdown_ok"] = prev_d.get("user_markdown_ok")
        else:
            entry["interactive_block_verified"] = None
            entry["interactive_confirmed_at_ms"] = None
            entry["interactive_surface"] = None
            entry["interactive_verification_source"] = None
            entry["user_markdown_ok"] = None
        return entry

    if host == "codex":
        prev_vis_ts = prev_d.get("codex_visible_verified_at_ms") if (can_inherit and prev_d) else None
        prev_vis_ok = (
            can_inherit
            and prev_d is not None
            and prev_d.get("codex_system_message_visible") is True
            and _is_valid_evidence_ts(prev_vis_ts, merge_ts, effective_inv)
        )
        fresh_vis_ok = (
            confirm_codex_visible
            and valid_id
            and _is_valid_evidence_ts(fresh_ts, merge_ts, effective_inv)
        )
        if fresh_vis_ok and (not prev_vis_ok or fresh_ts > prev_vis_ts):
            entry["codex_system_message_visible"] = True
            entry["codex_visible_verified_at_ms"] = fresh_ts
            entry["codex_visibility_source"] = "operator_confirmed"
        elif prev_vis_ok:
            entry["codex_system_message_visible"] = True
            entry["codex_visible_verified_at_ms"] = prev_vis_ts
            entry["codex_visibility_source"] = prev_d.get("codex_visibility_source")
        else:
            entry["codex_system_message_visible"] = False
            entry["codex_visible_verified_at_ms"] = None
            entry["codex_visibility_source"] = None
        entry["interactive_block_verified"] = False
        return entry

    # claude_code
    entry["interactive_block_verified"] = False
    return entry


def main(
    argv: list[str] | None = None,
    root: Path | None = None,
    home: Path | None = None,
) -> int:
    args = sys.argv[1:] if argv is None else argv
    live = "--live" in args
    confirm_interactive = "--confirm-interactive" in args
    confirm_codex_visible = "--confirm-codex-visible" in args
    user_home = home if home is not None else Path.home()
    out_path = (root if root is not None else state_root()) / "probe_profile.json"

    # Run potentially slow probes OUTSIDE the short profile lock (fault-isolated per host)
    probe_results = {
        host: _probe_single_host(host, user_home, live=live)
        for host in ("antigravity", "codex", "claude_code")
    }

    # Short locked re-read -> timestamp-aware merge -> atomic replace
    lock_path = out_path.parent / "probe_profile.json.lock"
    with _profile_lock(lock_path):
        existing = _load_existing_profile(out_path)
        merge_ts = now_ms()
        profile: dict[str, Any] = {"schema_version": 1, "generated_at_ms": merge_ts}
        for host in ("antigravity", "codex", "claude_code"):
            profile[host] = _merge_host_entry(
                host,
                existing.get(host),
                probe_results[host],
                merge_ts=merge_ts,
                confirm_interactive=confirm_interactive,
                confirm_codex_visible=confirm_codex_visible,
            )
        _atomic_write_json(out_path, profile)

    print(f"[PROBE_OK] Wrote {out_path}")
    print(json.dumps(profile, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
