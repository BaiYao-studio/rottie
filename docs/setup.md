# Client Setup & Uninstall Guide (Rottie v3.4.2)

English | [简体中文](setup_zh.md) · [Back to Home](../README.md) · [Architecture Docs](architecture.md)

Requires **Git** and **Python 3.10+** on `PATH` (zero `pip install` needed).

## 1. Install & Clean Uninstall

```bash
# One-liner via uvx from PyPI (zero runtime deps)
uvx rottie install
```

```powershell
# Windows (PowerShell)
git clone https://github.com/BaiYao-studio/rottie.git
cd rottie
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

```bash
# macOS / Linux
git clone https://github.com/BaiYao-studio/rottie.git
cd rottie
chmod +x install.sh uninstall.sh
./install.sh
```

The installer pre-checks Python 3.10+, existing `hooks.json`, and symlink/reparse-point ancestry (aborting cleanly before writing `hooks.json` if your hook root sits under a Windows Junction or unsafe symlink, preventing `[UNTRUSTED_HOOK_ROOT]` lockouts), honors custom `$CODEX_HOME`, creates unique timestamped `.bak-*` backups, merges rules idempotently using explicit markers, and deploys `guardrails/` + all 4 hooks + `bin/guardrails-explain(.cmd)` + `bin/ai-snap(.cmd)` + `skills/deep-research/SKILL.md` under `python -I -S -X utf8` (skipping `site-packages` startup).

Inspect installation state anytime via `rottie status` (100% read-only), and run ownership-safe 3-host clean uninstall via `.\uninstall.ps1`, `./uninstall.sh`, or `rottie uninstall` (add `--remove-skills` to also remove bundled global skills).

---

## 2. Per-Client Deployment Matrix

| Client | What the Installer Deploys | Config Wiring |
| :--- | :--- | :--- |
| **Antigravity** | `guardrails/` core + 4 hooks + `bin/guardrails-lease(.cmd)` + `bin/guardrails-explain(.cmd)` + `bin/ai-snap(.cmd)` + `probes/` + `blind-review.py` + `clean-handoff` & `deep-research` skills + `~/.gemini/config/hooks.json` registration (`python -I -S -X utf8`) + idempotent rules | Auto-wired (with pre-flight reparse-point safety check); restart client to activate all 4 hooks, 7-table SQLite ledger, leases, snapshots, and rules. |
| **Codex** | `guardrails/` core + 4 hooks + `bin/` (`guardrails-lease`, `guardrails-explain`, `ai-snap`) + `probes/` in `$CODEX_HOME/hooks/guardrails-kit/` (default `~/.codex`) + `clean-handoff` & `deep-research` skills in `~/.agents/skills/` + idempotent `AGENTS.md` rules | Loaded in new sessions; merge the 4 events into `$CODEX_HOME/hooks.json`, restart Codex, **review & trust the hooks in `/hooks`**, and run a smoke check (`ask` is explicitly translated to `deny` by the kit's Codex adapter). |
| **Claude Code** | `guardrails/` core + 4 hooks + `bin/` (`guardrails-lease`, `guardrails-explain`, `ai-snap`) + `probes/` in `~/.claude/hooks/guardrails-kit/` + `clean-handoff` & `deep-research` skills in `~/.agents/skills/` + idempotent `~/.claude/CLAUDE.md` rules | Loaded in new sessions; merge the 4 events into `~/.claude/settings.json` (example below includes Windows `PowerShell` and `"onFailure": "block"`). |

---

## 3. Manual Hook Wiring Examples for Codex & Claude Code

> Replace `<HOME>` with your home directory path using **forward slashes** (on Windows use e.g. `C:/Users/Alice` — never raw backslashes `\U`, which break JSON escaping; keep the escaped double quotes `\"` so paths with spaces work) and replace `<PYTHON>` with `python` on Windows or `python3` on macOS/Linux.

For Codex running PowerShell on Windows, if you specify an absolute interpreter path, replace the entire `<PYTHON>` token with `& 'C:/Program Files/Python312/python.exe'` using your actual path. Keep the `&` before the quoted path. Recheck trust in `/hooks` after editing.

### Codex (`$CODEX_HOME/hooks.json`, default `~/.codex/hooks.json`)

After saving, restart Codex and trust the 4 hooks via `/hooks`. If you use a custom `CODEX_HOME`, replace every `<HOME>/.codex` below with its actual absolute path using forward slashes:

```json
{
  "hooks": {
    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/anti_drift_hook.py\" --host codex" }] }],
    "PreCompact": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/anti_drift_hook.py\" --host codex" }] }],
    "PostCompact": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/anti_drift_hook.py\" --host codex" }] }],
    "PreToolUse": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/self_protect_hook.py\" --host codex" }] }],
    "PostToolUse": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/post_tool_ledger.py\" --host codex" }] }],
    "Stop": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/stop_verify_gate.py\" --host codex" }] }]
  }
}
```

### Claude Code (`~/.claude/settings.json`)

Merge into the top-level `"hooks"` object (`"onFailure": "block"` supported on Claude Code v2.1.295+):

```json
{
  "hooks": {
    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/anti_drift_hook.py\" --host claude_code" }] }],
    "PreCompact": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/anti_drift_hook.py\" --host claude_code" }] }],
    "PostCompact": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/anti_drift_hook.py\" --host claude_code" }] }],
    "PreToolUse": [{ "matcher": "^(Bash|PowerShell|Write|Edit|MultiEdit|NotebookEdit|mcp__.*)$", "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/self_protect_hook.py\" --host claude_code", "onFailure": "block" }] }],
    "PostToolUse": [{ "matcher": ".*", "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/post_tool_ledger.py\" --host claude_code" }] }],
    "PostToolUseFailure": [{ "matcher": ".*", "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/post_tool_ledger.py\" --host claude_code" }] }],
    "Stop": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/stop_verify_gate.py\" --host claude_code" }] }]
  }
}
```

### Cursor (`~/.cursor/hooks.json`)

Save to global `~/.cursor/hooks.json` (or project `.cursor/hooks.json`) and restart Cursor:

```json
{
  "version": 1,
  "hooks": {
    "beforeSubmitPrompt": [{ "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.cursor/hooks/guardrails-kit/anti_drift_hook.py\" --host cursor" }],
    "preToolUse": [{ "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.cursor/hooks/guardrails-kit/self_protect_hook.py\" --host cursor", "failClosed": true }],
    "postToolUse": [{ "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.cursor/hooks/guardrails-kit/post_tool_ledger.py\" --host cursor" }],
    "stop": [{ "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.cursor/hooks/guardrails-kit/stop_verify_gate.py\" --host cursor" }]
  }
}
```
