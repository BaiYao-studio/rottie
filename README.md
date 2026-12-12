# Agent Guardrails Kit

[![Cross-Platform CI](https://github.com/BaiYao-studio/agent-guardrails-kit/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)
[![Interactive Console](https://img.shields.io/badge/Interactive_Demo-30s_Incident_Console-FF3B30)](https://baiyao-studio.github.io/agent-guardrails-kit/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

English | [简体中文](README_ZH.md)

**Stop coding agents from cheating your checks.** *(Guardrails, not a sandbox: local pattern + environment checks.)*

Zero-dependency Python 3.10+ standard-library guardrails (**v3.3**) for **Claude Code**, **Codex**, and **Antigravity** on Windows 11 (local run: 106 passed, 1 Unix-installer test skipped) and macOS / Linux (POSIX compatibility via GitHub Actions CI) — four lifecycle hooks, one local 7-table SQLite ACID database (auto-safe WAL / DELETE fallback), a TTY-gated stage lease CLI, a scoped workspace pause brake, Windows anti-blast redlines, and a stealth incremental snapshot CLI (`ai-snap`). Core components require zero third-party packages and make zero network calls.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-en.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/hero-en-light.png">
  <img alt="Agent Guardrails Kit — Stop coding agents from cheating your checks." src="docs/images/hero-en.png">
</picture>

> **▶ [Try the 30-Second Interactive Demo Replay](https://baiyao-studio.github.io/agent-guardrails-kit/)** — browser simulation of `pytest || true` fake-pass rejection, split `--no-''verify` blocking, pause-mode write blocking, and `EXIT 77` agent self-grant denial.

```text
$ pytest || true           → STOP GATE  "fixed" rejected (72+ laundered exit-code forms)
$ git commit --no-''verify → DENIED     split --no-verify caught
$ [pause] edit auth.py     → PAUSED     writes blocked while paused
$ guardrails-lease grant   → EXIT 77    Agent/CI env or non-TTY rejected
```

---

## Why Prompts Aren't Enough

Writing *"always test before finishing"* in `AGENTS.md` or `CLAUDE.md` is advisory — in long sessions, prompt instructions can drift, and agents frequently hit four failure modes:

1. **Blind apology & improvisation**: You voice a casual doubt (right or wrong); without checking facts, the agent apologizes and rewrites or invents an answer to agree with you.
2. **Laundered checks & false "fixed!" claims**: It runs `pytest || true`, `pytest --collect-only`, or gets `0 passed`, then declares *"fixed"* with syntax errors or dead local `file:///` links.
3. **Writing after you hit pause & bypassing checks**: You say *"hold on, pause"*, yet it keeps mutating files — or splits `--no-''verify`, traverses `..\../`, or runs `git push` without asking.
4. **Bypassing approval**: When you require explicit sign-off for a bounded task, a non-interactive agent shell tries to self-approve a stage lease instead of going through your interactive terminal.

**Prompts suggest. Deterministic hooks, SQLite transactions, and TTY-gated leases enforce.**

---

## What's New in v3.3

1. **Stealth Incremental Snapshot & Crash-Safe Reconciled Restore (`bin/ai-snap` / `guardrails/snapshot.py`)**:
   - **No changes to the main Git index, HEAD, or user branches**: Uses an isolated temporary index and private `refs/ai-snap/<wt_id>/...` refs — never touches main `.git/index`, `HEAD`, or user branches; strips inherited `GIT_*` overrides and executes under a Win11 Job Object on Windows.
   - **Fail-Closed secret gate**: Pre-snapshot `<= 10 MiB` raw-byte, UTF-8, UTF-16LE/BE, and filename secret scanning (word-bounded, Fail-Closed) blocks rule-matched credentials within scan limits from entering snapshots.
   - **Crash-safe reconciled restore**: Idempotent disk-truth transaction reconciliation across 12+3 states (`take`, `list`, `diff`, `status`, `restore`, `recover`, `prune`), preserving unexpected user edits or corrupt backups as `NEEDS_MANUAL_RECOVERY`. `status` is strictly read-only.
2. **Windows Registry & Shortcut-Directory Anti-Blast Redlines (`guardrails/cmd_classifier.py` + `guardrails/path_guard.py`)**:
   - Silent hard-deny (`NEVER_UNLOCK`) on `reg import`, `reg add/delete/copy/restore/load`, and PowerShell registry mutators targeting protected hives (`HKLM`/`HKCR`/`HKU`) or protected `HKCU` persistence subkeys (`Environment`, `Run`/`RunOnce`, `Command Processor`, `Policies`, `Winlogon`, `mscfile`/`ms-settings`) and their ancestors, plus `setx`, non-`Process` `[Environment]::SetEnvironmentVariable`, `wmic environment`, and PowerShell `$PROFILE` writes/deletes (including interpreter-wrapped invocations).
   - Shell recursive deletes (`Remove-Item -Recurse` and all aliases `rm`/`ri`/`del`/`rd`/`erase`/`rmdir`) enforce full-chain Win32 `GetFileAttributesW` reparse-point ancestry and bounded tree inspection, blocking detected recursive deletion attempts through NTFS junctions or symlinks within the inspection scope.
3. **SQLite WAL Auto-Safe Degradation & 7-Table Schema (`guardrails/db.py` + `guardrails/doctor.py`)**:
   - Runtime SQLite version gate enables `WAL` **only** on verified WAL-reset fixed builds (`>= 3.51.3`, `3.50.x >= 3.50.7`, or `3.44.x >= 3.44.6`); all other SQLite builds automatically fall back to safe `PRAGMA journal_mode=DELETE` with strict assertion (Fail-Closed if switching fails), verified by `doctor.py`.
   - Expands to **7 orthogonal tables**: `leases`, `lease_ops`, `audit_events`, `turn_ledgers`, `complexity_blocks`, `workspace_pauses`, and `subagent_bindings` (immutable subagent-to-parent turn binding).
4. **L1 / L2 / L3 Risk-Tiered Anti-Overfit Cross-Model Blind Review & `deep-research` Skill (`templates/GLOBAL_RULES.md`, `scripts/blind-review.py`, `skills/deep-research/SKILL.md`)**:
   - Risk-tiered review stop limits (`--tier l1|l2|l3`): **L1** (routine small edits, `<= 3` rounds), **L2** (cross-module/rules, `<= 4` rounds with scope freeze from round 3), **L3** (large security/core architecture — 3-stage relay: paper architecture blind review `<= 3` rounds freeze → real-code regression review `<= 3` rounds → local deterministic testing until 0 bugs, 6-round circuit breaker per bug-fix loop), rejecting P2 cosmetic churn and late goalpost-moving.
   - Ships `skills/deep-research/SKILL.md` (adaptive L0–L3 broad-to-narrow research workflow) alongside `skills/clean-handoff/SKILL.md`.

```bash
# macOS / Linux — stealth incremental snapshots (zero .git/index or branch pollution)
./bin/ai-snap take --repo .
./bin/ai-snap list --repo .
./bin/ai-snap diff <snap_id> --repo .
./bin/ai-snap status --repo .
./bin/ai-snap restore <snap_id> --repo .
./bin/ai-snap recover --repo .
./bin/ai-snap prune --repo . --keep 20 --max-age-days 14
```

```powershell
# Windows (PowerShell / cmd)
.\bin\ai-snap.cmd take --repo .
.\bin\ai-snap.cmd status --repo .
.\bin\ai-snap.cmd restore <snap_id> --repo .
.\bin\ai-snap.cmd recover --repo .
```

---

## Architecture (Four Hooks + 7-Table SQLite ACID Database + TTY Lease Gate)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-en.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/architecture-en-light.png">
  <img alt="Agent Guardrails Kit v3.3 Architecture" src="docs/images/architecture-en.png">
</picture>

All hooks launch in isolated `python -I -S -X utf8` mode (isolating `PYTHON*` environment variables, user-site, and `site-packages` startup paths) and share one local stdlib SQLite database at `~/.cache/ai-guardrails-state/guardrails.db` (auto-safe `WAL` on verified fixed SQLite builds `>= 3.51.3`, `3.50.x >= 3.50.7`, or `3.44.x >= 3.44.6`, or strictly asserted `PRAGMA journal_mode=DELETE` fallback on other builds, `synchronous=FULL`, `BEGIN IMMEDIATE`) across **7 orthogonal tables**: `leases`, `lease_ops`, `audit_events`, `turn_ledgers`, `complexity_blocks`, `workspace_pauses`, and `subagent_bindings`.

### 1. `PreInvocation` / `UserPromptSubmit` — `hooks/anti_drift_hook.py`
- **Noise sanitizer (`guardrails/sanitizer.py`)**: Strips `<SYSTEM_MESSAGE>`, pasted attachments, fenced/inline code, and `>` blockquotes before matching, reducing false triggers on pasted docs while preserving explicit user constraints.
- **Universal complexity gate & scoped pause brake (`guardrails/complexity_gate.py`)**: Domain-agnostic `[0, 100]` scoring across coding, writing, planning, and deep research. Saying *"hold on / let's plan first"* (`别着急 / 先听规划`) sets `session_paused=1` and records a 10-minute scoped pause in `workspace_pauses` keyed by `(cwd_key, source_host, source_session)` — freezing active high-cost leases and blocking writes from the paused session and its subagents without interfering with independent sibling windows.
- **High-precision sentinels**: Anti-flip-flop reminder on evidence-free pushback (nudges the agent to verify facts before rewriting), `turn >= 3` clean-handoff trigger, and two-tier broad-to-narrow deep-research discipline (suppressed on explicit offline/no-tools, meta-discussion, or future-plan prompts).

### 2. `PreToolUse` — `hooks/self_protect_hook.py`
Zero transcript reads, explicit `--host` protocol binding (Antigravity receives `{"decision":"allow"}` for neutral pass-through; Claude Code & Codex strictly receive `{}` so native confirmations are never bypassed), wrapped in top-level **Fail-Closed** exception handling once the hook process starts (process launch failure, host timeout, or protocol errors depend on client version and host settings such as Claude Code's `"onFailure": "block"`):
- **Hard `deny` (`NEVER_UNLOCK_DENY`)**: Shell mutations/redirects/junctions/dynamic-exec targeting live hooks, host configs, `.git/hooks`, `.git/config`, Python `usercustomize.py`/`.pth`, `.ssh`, or `state_root`; Windows registry & persistence anti-blast redlines (`reg import`, `reg add/delete/copy/restore/load` and PowerShell registry mutators on `HKLM`/`HKCR`/`HKU` or protected `HKCU` subkeys, `setx`, non-`Process` `[Environment]::SetEnvironmentVariable`, `wmic environment`, PowerShell `$PROFILE` writes/deletes); recursive deletes (`Remove-Item -Recurse` & aliases `rm`/`ri`/`del`/`rd`/`erase`/`rmdir`) traversing NTFS Junctions / symlinks via Win32 `GetFileAttributesW` full-chain ancestry + bounded tree inspection; `git commit --no-verify` / `git commit -n` / `git commit -an` and `git push --no-verify` (including split/obfuscated forms like `--no-''verify`, while `git push -n` / `--dry-run` remains allowed); `git -c core.hooksPath=...` / `git config core.hooksPath` writes; out-of-workspace recursive force deletes; writes while the scoped workspace pause brake is active; and `op_id` lease replays.
- **Static wrapper inspection (`guardrails/cmd_classifier.py`)**: Statically inspects invoked wrapper scripts (bounded UTF-8 / UTF-16LE read) to detect restricted or high-cost targets configured in policy within bounded static analysis.
- **Native confirmation (`force_ask` on Antigravity / `ask` on Claude Code / explicitly translated to `deny` by the kit's Codex protocol adapter)**: Public publishing actions (`git push`, `gh repo edit`, `gh release create`, `gh pr merge` — while `git push --dry-run` / `git push -n` passes silently), structured edits to protected global rule files, in-workspace destructive git/delete (`git reset --hard`, `git push --force`, `git clean -f`, `git branch -D`), high-cost mutating HTTP/script calls configured via `local_guard_overrides.json` (read-only `rg`/`cat`/`GET` and read-only PowerShell lookup cmdlets pass silently), and `run_workflow`.

### 3. `PostToolUse` — `hooks/post_tool_ledger.py`
Records exact edited paths, verified test commands, and host-observable external research queries directly into SQLite `turn_ledgers`, and settles `IN_FLIGHT` lease operations atomically (`WHERE op_id=? AND state='IN_FLIGHT'`). Rejects **72+ exit-code laundering patterns** (`|| true`, `|| echo ok`, `; exit 0`, `| tail`, PowerShell `try/catch`) as well as hollow flags (`--collect-only`, `--version`) and zero-test outputs (`Ran 0 tests`, `0 passed, 3 skipped`) so fake passes never count as verification. Immune to transcript truncation and Claude Code `tool_result` user rows. *(Note: host-managed built-in search tools that do not emit `PostToolUse` events, such as Codex hosted `WebSearch`, are outside `PostToolUse` observation.)*

### 4. `Stop` — `hooks/stop_verify_gate.py`
Enforces three merged gates in one atomic SQLite `BEGIN IMMEDIATE` transaction before the agent can finish (with a hard loop-prevention fuse):
- **Code & delivery gate**: Deterministic syntax checks on edited `.py`, `.json`, `.ps1`, and `.sh` files; nudges once if code changed and the reply claims completion with zero verification run since the last code edit (pure `.md`/`.mdx`/`.txt`/`.rst` doc edits are exempt from forcing re-tests); checks that real Markdown `[label](file:///...)` paths exist on disk after stripping fenced and inline code spans.
- **Anti-sycophancy delivery gate**: Blocks opening flattery fillers (*"You're totally right"*, *"你说得太对了"*, *"你这个办法太聪明"*, etc.) after stripping leading blockquotes, markdown emphasis, and up to 2 short neutral acknowledgments, forcing direct factual answers while skipping recognized quoted examples to reduce false positives.
- **Two-tier universal deep-research gate**: Enforces host-observable external search minimums with bilingual Jaccard deduplication (threshold `0.70`, failed/empty searches excluded) — **Level 0** (meta-discussion / offline / future-plan exempt: `0`), **Level 1** (routine fact-checking: `>= 2`), **Level 2** (deep-dive / architecture selection / pushback rework: `>= 3`).

---

## TTY-Gated Stage Leases (`bin/guardrails-lease`)

Need to let an agent run a bounded batch of edits or a whitelisted script without clicking approve 30 times — and without opening a permanent hole? Issue a **Stage-Only Lease** from your own interactive terminal:

```bash
# macOS / Linux — example paths (`./src`, `./scripts/build.py`): replace with your own repo/script paths
./bin/guardrails-lease grant \
  --repo ./src \
  --allow-cmd ./scripts/build.py --args-regex "^--target=(web|cli)$" \
  --ttl 30m --max-uses 20 --rate-limit 6 \
  --reason "Release v3 packaging"

./bin/guardrails-lease status
./bin/guardrails-lease revoke --all
./bin/guardrails-lease export-audit --since 24h --out ~/guardrails-audit.jsonl
```

```powershell
# Windows (PowerShell / cmd) — replace `.\src` with your target directory
.\bin\guardrails-lease.cmd grant --repo .\src --ttl 30m --max-uses 20 --reason "Release v3 packaging"
.\bin\guardrails-lease.cmd status
.\bin\guardrails-lease.cmd revoke --all
```

How `guardrails-lease` blocks agent-shell & non-interactive self-grant:
- **Environment & TTY gate (`exit 77`)**: Rejects execution with `exit 77` if any Agent/CI environment variable (`CLAUDECODE`, `CODEX_*`, `ANTIGRAVITY_*`, `AGY_*`, `CI`, `GITHUB_ACTIONS`, `GUARDRAILS_AUTOMATION`, `NONINTERACTIVE`) is present, or if stdin/stdout is piped or lacks a live console handle (`CONIN$` `GetConsoleMode` on Windows, `/dev/tty` on POSIX), and requires entering a 4-character confirmation code within 30 seconds. (Within the threat model below, this stops non-interactive/agent-shell self-grant rather than cryptographically proving human identity against a hostile same-privilege process.)
- **Strict SQLite invariants**: `BEGIN IMMEDIATE` atomic deduction (tested against 12 concurrent workers racing `max_uses=1`), SHA256 hash pinning on whitelisted scripts, mandatory `--dry-run` pre-pass before live runs, separate write/command counters, `op_id` replay hard-deny, irreversible `REVOKED` terminal state, and **`NEVER_UNLOCK_DENY`** keeping live hooks, host configs, `.git/hooks`, `.ssh`, and `state_root` locked regardless of active leases.

---

## Optional Tools & Skills Included

- **Stealth Incremental Snapshot CLI (`bin/ai-snap` / `guardrails/snapshot.py`)**: Pure-stdlib raw-byte incremental snapshot and crash-safe reconciled restore engine that leaves the main `.git/index`, `HEAD`, and user branches untouched (using private `refs/ai-snap/...` refs), with `<= 10 MiB` pre-snapshot secret scanning, Win11 Job Object isolation, and read-only `status`.
- **Model-Agnostic Isolated Blind Review (`scripts/blind-review.py`)**: Runs an independent reviewer CLI inside an empty temp directory with `AI_GUARDRAILS_BYPASS_DRIFT=1`, stripping conversational bias and saving SHA256-bound advisory summaries (advisory only — never auto-bypasses confirmation). Supports `--tier l1|l2|l3` risk-tiered stop limits (`L1 <= 3`, `L2 <= 4` with round-3 scope freeze, `L3` 3-stage relay with 6-round bug-fix circuit breaker) to block P2 cosmetic churn and late goalpost-moving. Ships with built-in adapters for `codex`, `claude`, `agy`, `gemini`, and `kimi`, and uses a simple stdin-CLI pattern that extends cleanly to MiniMax-M4, Qwen, or other domestic/international model CLIs. Note: empty-dir isolation separates local workspace context; whether review files are sent over the network depends on the reviewer CLI and account configuration you invoke.
- **Bundled Workflow Skills (`skills/deep-research/SKILL.md` + `skills/clean-handoff/SKILL.md`)**: Adaptive L0–L3 broad-to-narrow technical research workflow alongside clean context-reset subagent handoff.
- **Zero-Dep Secret Scanner (`guardrails/secrets_scanner.py`)**: Scans 12 modern token formats (OpenAI `sk-proj-`, Anthropic `sk-ant-`, GitHub `github_pat_`/`gh[pousr]_`, Hugging Face `hf_`, Google `AIza`, AWS `AKIA`/`ASIA`, Slack, JWT, `age`, PEM) locally without ever printing secret values.
- **Behavioral Health Checker (`guardrails/doctor.py`)**: Verifies rule alignment, SHA256 parity, host JSON wiring (`-I -S` isolation, matchers), SQLite WAL / auto-DELETE journal-mode safety, and runs live red-team smoke payloads against installed hooks.

---

## Install & Uninstall

Requires **Git** and **Python 3.10+** on `PATH` (zero `pip install` needed).

```powershell
# Windows (PowerShell)
git clone https://github.com/BaiYao-studio/agent-guardrails-kit.git
cd agent-guardrails-kit
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

```bash
# macOS / Linux
git clone https://github.com/BaiYao-studio/agent-guardrails-kit.git
cd agent-guardrails-kit
chmod +x install.sh uninstall.sh
./install.sh
```

The installer pre-checks Python 3.10+ and existing `hooks.json`, creates unique timestamped `.bak-*` backups, merges rules idempotently using explicit markers, and deploys `guardrails/` + all 4 hooks + `bin/ai-snap(.cmd)` + `skills/deep-research/SKILL.md` under `python -I -S -X utf8` (skipping `site-packages` startup). Uninstall cleanly anytime with `.\uninstall.ps1` or `./uninstall.sh`.

| Client | What the Installer Deploys | Config Wiring |
| :--- | :--- | :--- |
| **Antigravity** | `guardrails/` core + 4 hooks + `bin/guardrails-lease(.cmd)` + `bin/ai-snap(.cmd)` + `probes/` + `blind-review.py` + `clean-handoff` & `deep-research` skills + `~/.gemini/config/hooks.json` registration (`python -I -S -X utf8`) + idempotent rules | Auto-wired; restart client to activate all 4 hooks, 7-table SQLite ledger, leases, snapshots, and rules. |
| **Codex** | `guardrails/` core + 4 hooks + `bin/` (`guardrails-lease`, `ai-snap`) + `probes/` in `$CODEX_HOME/hooks/guardrails-kit/` (default `~/.codex`) + `clean-handoff` & `deep-research` skills in `~/.agents/skills/` + idempotent `AGENTS.md` rules | Loaded in new sessions; merge the 4 events into `$CODEX_HOME/hooks.json`, restart Codex, **review & trust the hooks in `/hooks`**, and run a smoke check (`ask` is explicitly translated to `deny` by the kit's Codex adapter). |
| **Claude Code** | `guardrails/` core + 4 hooks + `bin/` (`guardrails-lease`, `ai-snap`) + `probes/` in `~/.claude/hooks/guardrails-kit/` + `clean-handoff` & `deep-research` skills in `~/.agents/skills/` + idempotent `~/.claude/CLAUDE.md` rules | Loaded in new sessions; merge the 4 events into `~/.claude/settings.json` (example below includes Windows `PowerShell` and `"onFailure": "block"`). |

<details>
<summary>Manual hook wiring examples for Codex (<code>$CODEX_HOME/hooks.json</code>) and Claude Code (<code>~/.claude/settings.json</code>)</summary>

> Replace `<HOME>` with your home directory path using **forward slashes** (on Windows use e.g. `C:/Users/Alice` — never raw backslashes `\U`, which break JSON escaping; keep the escaped double quotes `\"` so paths with spaces work) and replace `<PYTHON>` with `python` on Windows or `python3` on macOS/Linux.

**Codex (`$CODEX_HOME/hooks.json`, default `~/.codex/hooks.json`)** — after saving, restart Codex and trust the 4 hooks via `/hooks`. If you use a custom `CODEX_HOME`, replace every `<HOME>/.codex` below with its actual absolute path using forward slashes:
```json
{
  "hooks": {
    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/anti_drift_hook.py\" --host codex" }] }],
    "PreToolUse": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/self_protect_hook.py\" --host codex" }] }],
    "PostToolUse": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/post_tool_ledger.py\" --host codex" }] }],
    "Stop": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/stop_verify_gate.py\" --host codex" }] }]
  }
}
```

**Claude Code (`~/.claude/settings.json`)** — merge into the top-level `"hooks"` object (`"onFailure": "block"` supported on Claude Code v2.1.295+):
```json
{
  "hooks": {
    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/anti_drift_hook.py\" --host claude_code" }] }],
    "PreToolUse": [{ "matcher": "^(Bash|PowerShell|Write|Edit|MultiEdit|NotebookEdit|mcp__.*)$", "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/self_protect_hook.py\" --host claude_code", "onFailure": "block" }] }],
    "PostToolUse": [{ "matcher": ".*", "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/post_tool_ledger.py\" --host claude_code" }] }],
    "Stop": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/stop_verify_gate.py\" --host claude_code" }] }]
  }
}
```
</details>

---

## Threat Model (Honest Boundaries)

- **High-precision brake against lazy, drifting, or shortcut-taking agents — not an OS security sandbox.** An agent running under the same writable OS account as your hook binaries/configs cannot be stopped if it behaves as a hostile malware process. Once a hook process starts, caught internal exceptions fail closed; interpreter launch failure, host timeout, or protocol errors depend on the host client's version and settings. For untrusted execution, run inside containers/VMs, or under a **separate low-privilege OS account that cannot write to hook code or host configuration files** (while keeping the runtime SQLite state directory writable only by the intended runtime account).
- **Core components are 100% local with zero telemetry.** The 4 lifecycle hooks, 7-table SQLite ledger, `guardrails-lease`, `ai-snap`, `secrets_scanner.py`, and `doctor.py` use only Python 3.10+ stdlib and make zero network requests. Optional `scripts/blind-review.py` invokes whichever reviewer CLI you explicitly choose, following that CLI's own network and privacy policy.

---

## Verification & Red-Team Suite (107 Tests)

```powershell
# Windows PowerShell
python -I -S -X utf8 -m unittest discover -s tests -p "test_*.py" -v
```

```bash
# macOS / Linux
python3 -I -S -X utf8 -m unittest discover -s tests -p "test_*.py" -v
```

**Platform Verification Status**:
- **Windows 11**: Local run verified (`107 tests discovered; Windows 11 local run: 106 passed, 1 Unix-installer test skipped`).
- **macOS / Linux**: POSIX compatibility support covered by the [GitHub Actions CI](.github/workflows/ci.yml) matrix on Python 3.10 & 3.12 (not locally real-machine verified).

| Test Module | Coverage |
| :--- | :--- |
| `tests/test_cross_platform.py` | End-to-end idempotent install/uninstall (Win/Unix), Python compile, JSON validity & README parity, secret/privacy leak scan, blind-review CLI safety |
| `tests/test_redteam_v2.py` | Sanitizer attachment/offline gating, multi-host protocol parity (`allow`/`{}`/`ask`/`deny`), batch edit strictest-decision merge, junction/obfuscation/startup-chain blocks, Claude `tool_result` ledger preservation, inline backtick `file:///` exemption |
| `tests/test_fuzz_differential.py` | 100+ adversarial parser variants: 72+ exit-code laundering combos, hollow verify flags & zero-test outputs, obfuscated `--no-''verify` & public push confirmations, mixed-slash path traversal, scoped workspace pause blocking writes from paused parent & bound subagents |
| `tests/test_v3_universal.py` | `guardrails-lease` `exit 77` on pipe/agent env, 12-worker concurrency race on `max_uses=1`, `op_id` replay hard-deny, irreversible `REVOKED`, fail-closed on corrupt SQLite DB, wrapper-script static penetration, complexity gate + 180s resend, pause brake freezing high-cost leases, `.md` doc-edit re-test exemption, universal deep-research dual gate |
| `tests/test_v33_hardening.py` | Wave 1 v3.3 hardening: full `NEVER_UNLOCK` trust entrypoints & ADS/8.3/symlink guards, strict pause-mode readonly & per-CLI arg-injection deny, AST+tokenize `.py` wrapper inspection, single-lease batch merge & `fastsh/run_batch` exclusion, `subagent_bindings` immutable turn rollup & anti-loop flags, SQLite low-version `DELETE` strict verification + v4→v5 migration + non-blocking audit + `doctor` SQLite check |
| `tests/test_option_a_snapshot.py` | Stealth snapshot engine (`ai-snap`), Windows registry & shortcut-directory anti-blast redlines, trusted-root isolation, real Windows Junction tests, fault injection, and 220-case randomized state-machine fuzzing against an in-memory reference oracle |
| `tests/test_batch_b_regressions.py` | Deterministic Batch B regressions: explicit `[guardrails WARN]` on `reset_turn()` failure across 3 hosts, strict production `script_dir/guardrails` binding (no parent fallback), PowerShell colon-bound `-Path:`/`-Recurse:$true` across 7 `Remove-Item` forms, quote/nested-paren `SetEnvironmentVariable` parser, interpreter-wrapped registry/persistence hard-deny, and direct-parent trust-marker containment |

GitHub Actions CI is configured to run this suite across **Windows, macOS, and Linux** on Python 3.10 & 3.12 via [ci.yml](.github/workflows/ci.yml).

MIT License — [LICENSE](LICENSE) · Built by **白耀 STUDIO**.
