#!/usr/bin/env bash
# Safely removes the `agent-guardrails-kit` entry from Antigravity hooks.json
# without breaking symlinks, touching other hooks, or overwriting AGENTS.md / CLAUDE.md.

set -euo pipefail

HOME_DIR="${HOME:?HOME environment variable is required}"
HOOKS_JSON="$HOME_DIR/.gemini/config/hooks.json"

if command -v python3 >/dev/null 2>&1; then
  PY_BIN="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then
  PY_BIN="$(command -v python)"
else
  echo "ERROR: python3 not found in PATH." >&2
  exit 2
fi

if [ -f "$HOOKS_JSON" ]; then
  RES="$("$PY_BIN" -X utf8 - "$HOOKS_JSON" <<'PYEOF'
import json, os, sys, tempfile
from pathlib import Path

raw_p = Path(sys.argv[1])
p = raw_p.resolve() if raw_p.is_symlink() else raw_p
data = json.loads(p.read_text(encoding="utf-8-sig"))
if not isinstance(data, dict):
    print("ERROR: hooks.json root must be a JSON object", file=sys.stderr)
    raise SystemExit(2)

if "agent-guardrails-kit" in data:
    del data["agent-guardrails-kit"]
    fd, tmp_name = tempfile.mkstemp(dir=str(p.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp_name, p)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
    print("REMOVED")
else:
    print("NOT_FOUND")
PYEOF
)"
  if [ "$RES" = "REMOVED" ]; then
    echo "[Removed] agent-guardrails-kit unregistered from $HOOKS_JSON (other hooks preserved)."
  else
    echo "[Skipped] agent-guardrails-kit was not registered in $HOOKS_JSON."
  fi
else
  echo "[Skipped] $HOOKS_JSON does not exist."
fi

echo "Note: AGENTS.md / CLAUDE.md were left untouched to preserve your edits; remove the rules section manually or restore a .bak-* file if desired."
