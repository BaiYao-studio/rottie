#!/usr/bin/env bash
# macOS / Linux installer for Agent Guardrails Kit v3.3 (Antigravity / Codex / Claude Code).
# Platform support notice: POSIX compatibility support for macOS / Linux
# (Windows 11 is the fully machine-verified reference platform).
# Unified guardrails/ core + 4 thin hooks, `python3 -I -S -X utf8` isolated launch,
# idempotent rule merge marker, symlink-safe atomic writes.

set -euo pipefail

APPEND_RULES_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --append-rules-only) APPEND_RULES_ONLY=1 ;;
    -h|--help)
      echo "Usage: ./install.sh [--append-rules-only]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

KIT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOOKS_SRC="$KIT_ROOT/hooks"
CORE_SRC="$KIT_ROOT/guardrails"
BIN_SRC="$KIT_ROOT/bin"
PROBES_SRC="$KIT_ROOT/probes"
SCRIPTS_SRC="$KIT_ROOT/scripts"
SKILLS_SRC="$KIT_ROOT/skills"
RULE_TEMPLATE="$KIT_ROOT/templates/GLOBAL_RULES.md"
HOME_DIR="${HOME:?HOME environment variable is required}"

echo "=== Agent Guardrails Kit v3.3 (macOS / Linux POSIX Installer | Reference verified platform: Windows 11) ==="

if command -v python3 >/dev/null 2>&1; then
  PY_BIN="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then
  PY_BIN="$(command -v python)"
else
  echo "ERROR: python3 (3.10+) not found in PATH." >&2
  exit 2
fi

if ! "$PY_BIN" -I -S -X utf8 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
  echo "ERROR: Python 3.10+ is required." >&2
  exit 2
fi

for req in \
  "$RULE_TEMPLATE" \
  "$CORE_SRC/__init__.py" \
  "$CORE_SRC/protocol.py" \
  "$CORE_SRC/policy.py" \
  "$CORE_SRC/cmd_classifier.py" \
  "$CORE_SRC/path_guard.py" \
  "$CORE_SRC/db.py" \
  "$CORE_SRC/ledger.py" \
  "$CORE_SRC/lease.py" \
  "$CORE_SRC/lease_cli.py" \
  "$CORE_SRC/complexity_gate.py" \
  "$CORE_SRC/sanitizer.py" \
  "$CORE_SRC/secrets_scanner.py" \
  "$CORE_SRC/doctor.py" \
  "$CORE_SRC/snapshot.py" \
  "$CORE_SRC/explain_cli.py" \
  "$HOOKS_SRC/anti_drift_hook.py" \
  "$HOOKS_SRC/self_protect_hook.py" \
  "$HOOKS_SRC/post_tool_ledger.py" \
  "$HOOKS_SRC/stop_verify_gate.py" \
  "$HOOKS_SRC/dual_guard_evolve.py" \
  "$HOOKS_SRC/dual_guard_rules.json" \
  "$HOOKS_SRC/audit_ai_bypasses.py" \
  "$BIN_SRC/guardrails-lease" \
  "$BIN_SRC/guardrails-lease.cmd" \
  "$BIN_SRC/ai-snap" \
  "$BIN_SRC/ai-snap.cmd" \
  "$BIN_SRC/guardrails-explain" \
  "$BIN_SRC/guardrails-explain.cmd" \
  "$PROBES_SRC/probe_hosts.py" \
  "$SKILLS_SRC/deep-research/SKILL.md"; do
  if [ ! -f "$req" ]; then
    echo "ERROR: Required source file missing: $req" >&2
    exit 2
  fi
done

RUN_TAG="$("$PY_BIN" -I -S -X utf8 -c 'import datetime, uuid; print(datetime.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6])')"

backup_unique() {
  local target="$1"
  if [ -f "$target" ]; then
    local bak="${target}.bak-${RUN_TAG}"
    cp -p "$target" "$bak"
    echo "  [Backup] $bak"
  fi
}

copy_kit_core() {
  local target_dir="$1"
  mkdir -p "$target_dir/guardrails" "$target_dir/bin" "$target_dir/probes"
  cp "$CORE_SRC"/*.py "$target_dir/guardrails/"
  for h in anti_drift_hook.py self_protect_hook.py post_tool_ledger.py stop_verify_gate.py dual_guard_evolve.py audit_ai_bypasses.py; do
    cp "$HOOKS_SRC/$h" "$target_dir/$h"
  done
  if [ ! -f "$target_dir/dual_guard_rules.json" ]; then
    cp "$HOOKS_SRC/dual_guard_rules.json" "$target_dir/dual_guard_rules.json"
  fi
  cp "$BIN_SRC/guardrails-lease" "$BIN_SRC/guardrails-lease.cmd" "$BIN_SRC/ai-snap" "$BIN_SRC/ai-snap.cmd" "$BIN_SRC/guardrails-explain" "$BIN_SRC/guardrails-explain.cmd" "$target_dir/bin/"
  cp "$PROBES_SRC/probe_hosts.py" "$target_dir/probes/probe_hosts.py"
  if [ -f "$SCRIPTS_SRC/blind-review.py" ]; then
    cp "$SCRIPTS_SRC/blind-review.py" "$target_dir/blind-review.py"
  fi
  chmod +x "$target_dir"/*.py "$target_dir/bin/guardrails-lease" "$target_dir/bin/ai-snap" "$target_dir/bin/guardrails-explain" "$target_dir/probes/probe_hosts.py"
}

merge_global_rule() {
  local target_file="$1"
  "$PY_BIN" -I -S -X utf8 - "$target_file" "$RULE_TEMPLATE" "$RUN_TAG" <<'PYEOF'
import os, shutil, sys, tempfile
from pathlib import Path

raw_target = Path(sys.argv[1])
target = raw_target.resolve() if raw_target.is_symlink() else raw_target
tpl = Path(sys.argv[2])
run_tag = sys.argv[3]
start_marker = "<!-- AGENT-GUARDRAILS-KIT:GLOBAL-RULES:START -->"
end_marker = "<!-- AGENT-GUARDRAILS-KIT:GLOBAL-RULES:END -->"
legacy_marker = "## 5. 社区最新高星铁律与 Prompt/Skill 深度跨构查杀"
v33_marker = "## 6. 社区最新高星铁律、先广后深调研与跨构闭环"

tpl_text = tpl.read_text(encoding="utf-8").strip()
wrapped = f"{start_marker}\n{tpl_text}\n{end_marker}\n"
target.parent.mkdir(parents=True, exist_ok=True)

if not target.is_file():
    target.write_text(wrapped, encoding="utf-8", newline="\n")
    print(f"  [Created rules] {raw_target}")
    raise SystemExit(0)

try:
    existing = target.read_text(encoding="utf-8-sig")
except UnicodeDecodeError:
    print(f"  [Skipped] {raw_target} is not valid UTF-8; left untouched.", file=sys.stderr)
    raise SystemExit(0)

if start_marker in existing or legacy_marker in existing or v33_marker in existing:
    print(f"  [Skipped] {raw_target} already contains this ruleset (idempotent)")
    raise SystemExit(0)

bak = Path(f"{target}.bak-{run_tag}")
shutil.copy2(target, bak)
print(f"  [Backup] {bak}")

merged = existing.rstrip() + "\n\n---\n\n" + wrapped
fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), suffix=".tmp")
try:
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write(merged)
    os.replace(tmp_name, target)
finally:
    if os.path.exists(tmp_name):
        os.unlink(tmp_name)
print(f"  [Appended rules] {raw_target} (all existing content preserved)")
PYEOF
}

# 1. Antigravity
AGY_CFG="$HOME_DIR/.gemini/config"
if [ -d "$AGY_CFG" ]; then
  echo ""
  echo "[1/3] Detected Antigravity ($AGY_CFG)"
  AGY_KIT_DIR="$AGY_CFG/hooks/guardrails-kit"
  if [ "$APPEND_RULES_ONLY" -eq 0 ]; then
    REPARSE_ERR=""
    if ! REPARSE_ERR="$("$PY_BIN" -I -S -X utf8 - "$KIT_ROOT" "$AGY_KIT_DIR" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
from guardrails.path_guard import assert_no_reparse_point_ancestry
try:
    assert_no_reparse_point_ancestry(sys.argv[2], allow_missing_leaf=True)
except Exception as exc:
    print(exc)
    raise SystemExit(2)
PYEOF
    )"; then
      echo "WARNING: Refused to wire Antigravity hooks.json because the hook install path contains an unsafe symlink / reparse point." >&2
      echo "  Path:   $AGY_KIT_DIR" >&2
      if [ -n "$REPARSE_ERR" ]; then
        echo "  Detail: $REPARSE_ERR" >&2
      fi
      echo "  Why:    self_protect_hook.py fails closed with [UNTRUSTED_HOOK_ROOT] on symlinked paths, which would block all AI tool calls." >&2
      echo "  Fix:    Install under a real non-symlinked directory (remove symlinks on ~/.gemini/config/hooks ancestry), or run ./install.sh --append-rules-only." >&2
      exit 2
    fi
    HOOKS_JSON="$AGY_CFG/hooks.json"
    if [ -f "$HOOKS_JSON" ]; then
      if ! "$PY_BIN" -I -S -X utf8 -c 'import json, sys; d = json.loads(open(sys.argv[1], encoding="utf-8-sig").read()); assert isinstance(d, dict)' "$HOOKS_JSON"; then
        echo "ERROR: Existing $HOOKS_JSON is not a valid JSON object; aborted." >&2
        exit 2
      fi
    fi
    backup_unique "$HOOKS_JSON"
    copy_kit_core "$AGY_KIT_DIR"

    "$PY_BIN" -I -S -X utf8 - "$HOOKS_JSON" "$PY_BIN" "$AGY_KIT_DIR" <<'PYEOF'
import json, os, sys, tempfile
from pathlib import Path

raw_hooks = Path(sys.argv[1])
hooks_path = raw_hooks.resolve() if raw_hooks.is_symlink() else raw_hooks
py_bin = sys.argv[2]
kit_dir = Path(sys.argv[3])
key = "agent-guardrails-kit"

data = json.loads(hooks_path.read_text(encoding="utf-8-sig")) if hooks_path.is_file() else {}
if not isinstance(data, dict):
    raise ValueError("hooks.json root must be a JSON object")

data[key] = {
    "enabled": True,
    "PreInvocation": [
        {"type": "command", "command": f'"{py_bin}" -I -S -X utf8 "{kit_dir / "anti_drift_hook.py"}" --host antigravity', "timeout": 5}
    ],
    "PreToolUse": [
        {
            "matcher": "*",
            "hooks": [
                {"type": "command", "command": f'"{py_bin}" -I -S -X utf8 "{kit_dir / "self_protect_hook.py"}" --host antigravity', "timeout": 5}
            ]
        }
    ],
    "PostToolUse": [
        {
            "matcher": "*",
            "hooks": [
                {"type": "command", "command": f'"{py_bin}" -I -S -X utf8 "{kit_dir / "post_tool_ledger.py"}" --host antigravity', "timeout": 5}
            ]
        }
    ],
    "Stop": [
        {"type": "command", "command": f'"{py_bin}" -I -S -X utf8 "{kit_dir / "stop_verify_gate.py"}" --host antigravity', "timeout": 10}
    ]
}

hooks_path.parent.mkdir(parents=True, exist_ok=True)
fd, tmp_name = tempfile.mkstemp(dir=str(hooks_path.parent), suffix=".tmp")
try:
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp_name, hooks_path)
finally:
    if os.path.exists(tmp_name):
        os.unlink(tmp_name)
PYEOF
    echo "  [Enabled hooks] $HOOKS_JSON (key: agent-guardrails-kit, isolated -I -S -X utf8 mode)"
  fi
  merge_global_rule "$AGY_CFG/AGENTS.md"
fi

# 2. Codex
CODEX_DIR="${CODEX_HOME:-$HOME_DIR/.codex}"
if [ -d "$CODEX_DIR" ]; then
  echo ""
  echo "[2/3] Detected Codex ($CODEX_DIR)"
  if [ "$APPEND_RULES_ONLY" -eq 0 ]; then
    copy_kit_core "$CODEX_DIR/hooks/guardrails-kit"
    echo "  [Installed Codex hooks & core] $CODEX_DIR/hooks/guardrails-kit"
  fi
  merge_global_rule "$CODEX_DIR/AGENTS.md"
fi

# 3. Claude Code
CLAUDE_DIR="$HOME_DIR/.claude"
if [ -d "$CLAUDE_DIR" ]; then
  echo ""
  echo "[3/3] Detected Claude Code ($CLAUDE_DIR)"
  if [ "$APPEND_RULES_ONLY" -eq 0 ]; then
    copy_kit_core "$CLAUDE_DIR/hooks/guardrails-kit"
    echo "  [Installed Claude Code hooks & core] $CLAUDE_DIR/hooks/guardrails-kit"
  fi
  merge_global_rule "$CLAUDE_DIR/CLAUDE.md"
fi

# 4. Global skills (clean-handoff & deep-research)
if [ "$APPEND_RULES_ONLY" -eq 0 ]; then
  for skill_name in clean-handoff deep-research; do
    SKILL_SRC="$SKILLS_SRC/$skill_name/SKILL.md"
    if [ -f "$SKILL_SRC" ]; then
      SKILL_DIR="$HOME_DIR/.agents/skills/$skill_name"
      mkdir -p "$SKILL_DIR"
      backup_unique "$SKILL_DIR/SKILL.md"
      cp "$SKILL_SRC" "$SKILL_DIR/SKILL.md"
      echo ""
      echo "[Skill] Installed $skill_name -> $SKILL_DIR/SKILL.md"
    fi
  done
fi

echo ""
echo "Installation complete (all hooks use isolated python3 -I -S -X utf8)."
