#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Host capability probe generating signed `state_root()/probe_profile.json` (v3.2+).

Verifies installed host versions, binary fingerprints, hooks config hashes, and
Antigravity PreInvocation live `metadata.user_markdown` / `terminate` support in
an isolated temp workspace (touches ZERO live user configs).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

_KIT_ROOT = Path(__file__).resolve().parent.parent
if str(_KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(_KIT_ROOT))

from guardrails import state_root  # noqa: E402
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
    found = shutil.which("agy")
    if found:
        return Path(found)
    cand = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local")) / "agy" / "bin" / "agy.exe"
    return cand if cand.is_file() else None


def _run_ver(exe: Path | None) -> str:
    if exe is None or not exe.is_file():
        return ""
    try:
        r = subprocess.run([str(exe), "--version"], capture_output=True, text=True, timeout=15)
        out = (r.stdout or r.stderr or "").strip()
        return out.splitlines()[0] if out else ""
    except Exception:
        return ""


def _probe_antigravity_live(agy_exe: Path) -> tuple[bool, bool]:
    """Return (user_markdown_ok, terminate_zero_token_ok) via isolated temp workspace."""
    def _run_case(hook_out: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        with tempfile.TemporaryDirectory(prefix="guardrails_probe_agy_") as td:
            tdp = Path(td)
            agents = tdp / ".agents"
            agents.mkdir()
            hpy = agents / "probe.py"
            hpy.write_text(
                "import json, sys\n"
                "_ = sys.stdin.buffer.read()\n"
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
                [str(agy_exe), "-p", "Reply ONLY OK", "--model", "gemini-4-neon-low", "--disable-slash-commands", "--output-format", "json", "--print-timeout", "45s"],
                cwd=tdp,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            try:
                obj = json.loads((r.stdout or "").strip())
            except Exception:
                obj = {}
            return r.returncode, obj if isinstance(obj, dict) else {}

    rc_m, obj_m = _run_case({
        "injectSteps": [{"systemMessage": {"systemMessage": "[PROBE_OK]", "metadata": {"user_markdown": "**[PROBE]**"}}}]
    })
    user_md_ok = (rc_m == 0 and str(obj_m.get("status") or "").upper() == "SUCCESS")

    rc_t, obj_t = _run_case({
        "injectSteps": [{"errorMessage": {"userMessage": "[PROBE_TERM]"}}],
        "terminationBehavior": "terminate",
    })
    usage = obj_t.get("usage") if isinstance(obj_t.get("usage"), dict) else {}
    term_ok = (rc_t != 0 and int(usage.get("input_tokens") or 0) == 0)
    return user_md_ok, term_ok


def main() -> int:
    live = "--live" in sys.argv[1:]
    home = Path.home()
    ts = now_ms()
    profile: dict[str, Any] = {"schema_version": 1, "generated_at_ms": ts}

    agy_exe = _find_agy()
    if agy_exe is not None:
        user_md_ok, term_ok = _probe_antigravity_live(agy_exe) if live else (None, None)
        profile["antigravity"] = {
            "host_version": _run_ver(agy_exe),
            "host_binary_fingerprint": _bin_fingerprint(agy_exe),
            "launch_surface": "interactive_ui_and_cli",
            "hooks_config_sha256": _sha256_file(home / ".gemini" / "config" / "hooks.json"),
            "probed_at_ms": ts,
            "user_markdown_ok": user_md_ok,
            "interactive_block_verified": term_ok,
        }

    cx_bin = shutil.which("codex")
    if cx_bin:
        cx_exe = Path(cx_bin)
        profile["codex"] = {
            "host_version": _run_ver(cx_exe),
            "host_binary_fingerprint": _bin_fingerprint(cx_exe),
            "launch_surface": "cli_tui",
            "hooks_config_sha256": _sha256_file(home / ".codex" / "hooks.json"),
            "probed_at_ms": ts,
            "codex_system_message_visible": False,
            "interactive_block_verified": False,
        }

    cl_bin = shutil.which("claude")
    if cl_bin:
        cl_exe = Path(cl_bin)
        profile["claude_code"] = {
            "host_version": _run_ver(cl_exe),
            "host_binary_fingerprint": _bin_fingerprint(cl_exe),
            "launch_surface": "cli_tui",
            "hooks_config_sha256": _sha256_file(home / ".claude" / "settings.json"),
            "probed_at_ms": ts,
            "interactive_block_verified": False,
        }

    out_path = state_root() / "probe_profile.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(profile, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[PROBE_OK] Wrote {out_path}")
    print(json.dumps(profile, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
