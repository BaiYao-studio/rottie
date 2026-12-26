# Rottie v3.4.2 Architecture, Evolution & 252-Test Suite

English | [简体中文](architecture_zh.md) · [Back to Home](../README.md) · [Client Setup Guide](setup.md) · [Security Policy](../SECURITY.md)

## How Rottie checks a single edit

Suppose you ask: **“Only change the page title, keep the original colors.”**

```mermaid
---
config:
  flowchart:
    wrappingWidth: 640
---
flowchart TB
    A("1. On Request<br/>Remind: edit title only") -.-> L
    B("2. Before Action<br/>Block high-risk commands") -.-> L
    C("3. After Action<br/>Log edits & test runs") -.-> L
    D("4. Before Sign-Off<br/>Send back if unverified") -.-> L
    L("Local Ledger · SQLite  |  Tracks edits, checks, and pause locks on your machine")
    classDef orange fill:#fff4e6,stroke:#e58a37,stroke-width:1.6px,color:#843e10
    classDef blue fill:#eaf4ff,stroke:#5197e1,stroke-width:1.6px,color:#164a84
    classDef green fill:#e6f8f1,stroke:#37a881,stroke-width:1.6px,color:#095c46
    classDef red fill:#fff0ee,stroke:#eb6d61,stroke-width:1.6px,color:#982f2c
    classDef ledger fill:#f6f8fa,stroke:#8795a5,color:#252d38
    class A orange
    class B blue
    class C green
    class D red
    class L ledger
```

> Rottie verifies local edit and check records, covering roughly 70–80% of common high-frequency daily scenarios. You still eyeball the final visual result yourself.

## How Rottie evolved from v3.0 to v3.4.2

| Version | Focus | What changed (plain English) | Why it helps you |
| --- | --- | --- | --- |
| `v3.0.0` | **Local ledger & hard rules** | • Built a persistent local ledger tracking edits, checks, and stop requests<br>• Required human 4-digit terminal approval for risky actions; locked hard redlines permanently<br>• Added 10-minute pause brake on “stop” and loop warnings when stuck<br>• Blocked unverified “all fixed” claims and caught 70+ fake-pass command tricks | No more trusting verbal “all fixed” claims; risky moves and fake checks get stopped early. |
| `v3.3.0` | **Undo safety net & OS redlines** | • Quietly saves local backups before edits (scanning out secrets first, without touching your Git history)<br>• Blocked dangerous Windows system edits and shortcut-following folder wipes<br>• Recognized mainstream test tools and rejected all-skipped “0 failed” fake passes<br>• Added pre-install lockout checks and 150+ adversarial self-tests | Roll back anytime if an edit goes sideways; dangerous deletes and empty test runs can’t slip through. |
| `v3.4.2` | **Five-dog squad, sharper & calmer** | • Split into five color-coded mechanical watchdogs and let friendly greetings pass naturally<br>• Triggers loop-break only when truly stuck (cooldown + 3 clear options), supports observe/balanced/strict modes, and caps sign-off retries<br>• Checks whether verification actually matches what was edited; cuts false alarms on pasted URLs and reference blocks<br>• Added Cursor (4 clients total), single-app trial installs, and a safe AI review checklist<br>• Added a local-only read-only visual dashboard to inspect blocks and client health | Testing unrelated code no longer passes for your edit; quieter chat, clearer local status. |

> **Technical anchors for developers & AI reviewers**: Pure Python 3.10+ stdlib (0 third-party deps, 0 network calls, 0 uploads) · Local 8-table SQLite ACID ledger · Human TTY 4-char lease gate (`guardrails-lease`, `exit 77` in Agent/non-TTY shells) · 72+ exit-code laundering & all-skipped test rejections · `ai-snap` zero-branch-pollution incremental snapshots with credential scan · Windows registry persistence & reparse-point delete redlines · 4 hosts (Antigravity / Codex / Claude Code / Cursor, `--client` single-host install) · Read-only loopback dashboard (`rottie dashboard`) & `AI_GUARDRAILS_MODE` (`observe`/`balanced`/`strict`) · Isolated Windows runs: `v3.3.0` 153 passed (2 skipped) → `v3.4.2` public release **252 passed** across 16 modules (254 total, 0 failed, 2 skipped).

---

## Core Architecture Details

Zero-dependency Python 3.10+ standard-library local watchdog core (formerly *Agent Guardrails Kit*, now branded as **Rottie**) for **Claude Code**, **Codex**, **Antigravity**, and **Cursor** — four lifecycle hooks, one local 8-table SQLite ACID database (auto-safe WAL / DELETE fallback), a TTY-gated stage lease CLI, a scoped workspace pause brake, Windows anti-blast redlines, and a stealth incremental snapshot CLI (`ai-snap`). Core components require zero third-party packages and make zero network calls.

```text
$ pytest || true           → STOP GATE  "fixed" rejected (72+ laundered exit-code forms)
$ git commit --no-''verify → DENIED     split --no-verify caught
$ [pause] edit auth.py     → PAUSED     writes blocked while paused
$ guardrails-lease grant   → EXIT 77    Agent/CI env or non-TTY rejected
```

---

## v3.4.2 Core Upgrades

1. **Unified, Slimmed Global Rules Template (`templates/GLOBAL_RULES.md`)**:
   - Trims the bundled global rules template to a **~4.5 KB** (`4,564` bytes) general anti-drift baseline with private local paths removed.
   - Enables dual-era anchor compatibility in `guardrails/cli.py` and `guardrails/client_doctor.py` (recognizing both legacy `RULE_ANCHORS` and `RULE_ANCHORS_V342`) so installations migrating from earlier rules do not trigger false-missing warnings.
2. **Five Core Skills Upgraded & Desensitized (`skills/`)**:
   - Upgrades `skills/deep-research/SKILL.md` with a streamlined adaptive L0–L3 research workflow, 5-point anti-fake-star checks, logged-in/anti-scraping community fetch guidance, and read-only subagent relay rules, alongside the newly bundled `skills/deep-research/references/source-freshness-table.md`.
   - Refreshes and desensitizes `verify-harness`, `rule-hygiene`, `blast-radius`, and `clean-handoff` by removing private relative links and machine-local paths.
3. **Hardened Stop Delivery Gates (`guardrails/ledger.py` + `research_freshness_gate.py` + `real_e2e_gate.py` + `skill_regression_gate.py` + `hooks/anti_drift_hook.py`)**:
   - **`ledger.py`**: Fixes Windows CRLF handling in `SKILL_AB_RECEIPT` matching (`\r?$`) and allows pure skill/rule edits to clear with fresh same-question A/B receipts without weakening mixed code-edit verification thresholds.
   - **`research_freshness_gate.py`**: Closes colloquial unverified completion claims and negation/optional-gap smuggling (tightening `_GAP_NEG_OR_OPT_RE`, `_HISTORICAL_OPTIONAL_SMUGGLE_RE`, and `_GAP_SMUGGLE_RE`).
   - **Public package completeness & desensitization**: Bundles `real_e2e_gate.py` (with host-agnostic, desensitized GUI automation wording), `research_freshness_gate.py`, `skill_regression_gate.py`, and `client_doctor.py` into the public release manifest and checks, paired with `hooks/anti_drift_hook.py` boundary handling so `hooks/stop_verify_gate.py` and `rottie doctor` run cleanly with zero missing internal imports.
4. **Closed-Loop Diagnostics Check (`guardrails/doctor.py`)**:
   - Adds safe AST literal verification for launcher-embedded `CATALOG` inventories (`_check_launcher_catalog`) without importing the launcher, rejecting ambiguous bindings, duplicate keys, and catalog mismatches to prevent partial-update drift.
   - Strips machine-local observer paths from the public open-source build for clean cross-environment diagnostics.

<details>
<summary><strong>v3.3 Core Security Foundation (Fully Preserved · Click to Expand)</strong></summary>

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

</details>

---

## Architecture (Four Hooks + 7-Table SQLite ACID Database + TTY Lease Gate)

All hooks launch in isolated `python -I -S -X utf8` mode (isolating `PYTHON*` environment variables, user-site, and `site-packages` startup paths) and share one local stdlib SQLite database at `~/.cache/ai-guardrails-state/guardrails.db` (auto-safe `WAL` on verified fixed SQLite builds `>= 3.51.3`, `3.50.x >= 3.50.7`, or `3.44.x >= 3.44.6`, or strictly asserted `PRAGMA journal_mode=DELETE` fallback on other builds, `synchronous=FULL`, `BEGIN IMMEDIATE`) across **7 orthogonal tables**: `leases`, `lease_ops`, `audit_events`, `turn_ledgers`, `complexity_blocks`, `workspace_pauses`, and `subagent_bindings`.

### 1. `PreInvocation` / `UserPromptSubmit` — `hooks/anti_drift_hook.py`
- **Noise sanitizer (`guardrails/sanitizer.py`)**: Strips `<SYSTEM_MESSAGE>`, pasted attachments, fenced/inline code, and `>` blockquotes before matching, reducing false triggers on pasted docs while preserving explicit user constraints.
- **Universal complexity gate & scoped pause brake (`guardrails/complexity_gate.py`)**: Domain-agnostic `[0, 100]` scoring across coding, writing, planning, and deep research. Saying *"hold on / let's plan first"* (`别着急 / 先听规划`) sets `session_paused=1` and records a 10-minute scoped pause in `workspace_pauses` keyed by `(cwd_key, source_host, source_session)` — freezing active high-cost leases and blocking writes from the paused session and its subagents without interfering with independent sibling windows.
- Separate instructions from reference material. Same-target evidence drives `NORMAL → WATCH → STUCK → OFFERED`. Avoid automatic escalation for the first two turns unless the user explicitly reports repeated failure or asks for a handoff.

### 2. `PreToolUse` — `hooks/self_protect_hook.py`
Zero transcript reads, explicit `--host` protocol binding (Antigravity receives `{"decision":"allow"}` for neutral pass-through; Claude Code & Codex strictly receive `{}` so native confirmations are never bypassed), wrapped in top-level **Fail-Closed** exception handling once the hook process starts (process launch failure, host timeout, or protocol errors depend on client version and host settings such as Claude Code's `"onFailure": "block"`):
- **Hard `deny` (`NEVER_UNLOCK_DENY`)**: Shell mutations/redirects/junctions/dynamic-exec targeting live hooks, host configs, `.git/hooks`, `.git/config`, Python `usercustomize.py`/`.pth`, `.ssh`, or `state_root`; Windows registry & persistence anti-blast redlines (`reg import`, `reg add/delete/copy/restore/load` and PowerShell registry mutators on `HKLM`/`HKCR`/`HKU` or protected `HKCU` subkeys, `setx`, non-`Process` `[Environment]::SetEnvironmentVariable`, `wmic environment`, PowerShell `$PROFILE` writes/deletes); recursive deletes (`Remove-Item -Recurse` & aliases `rm`/`ri`/`del`/`rd`/`erase`/`rmdir`) traversing NTFS Junctions / symlinks via Win32 `GetFileAttributesW` full-chain ancestry + bounded tree inspection; `git commit --no-verify` / `git commit -n` / `git commit -an` and `git push --no-verify` (including split/obfuscated forms like `--no-''verify`, while `git push -n` / `--dry-run` remains allowed); `git -c core.hooksPath=...` / `git config core.hooksPath` writes; out-of-workspace recursive force deletes; writes while the scoped workspace pause brake is active; and `op_id` lease replays.
- **Static wrapper inspection (`guardrails/cmd_classifier.py`)**: Statically inspects invoked wrapper scripts (bounded UTF-8 / UTF-16LE read) to detect restricted or high-cost targets configured in policy within bounded static analysis.
- **Native confirmation (`force_ask` on Antigravity / `ask` on Claude Code / explicitly translated to `deny` by the kit's Codex protocol adapter)**: Public publishing actions (`git push`, `gh repo edit`, `gh release create`, `gh pr merge` — while `git push --dry-run` / `git push -n` passes silently), structured edits to protected global rule files, in-workspace destructive git/delete (`git reset --hard`, `git push --force`, `git clean -f`, `git branch -D`), high-cost mutating HTTP/script calls configured via `local_guard_overrides.json` (read-only `rg`/`cat`/`GET` and read-only PowerShell lookup cmdlets pass silently), and `run_workflow`.

### 3. `PostToolUse` — `hooks/post_tool_ledger.py`
Records exact edited paths, verified test commands, and host-observable external research queries directly into SQLite `turn_ledgers`, and settles `IN_FLIGHT` lease operations atomically (`WHERE op_id=? AND state='IN_FLIGHT'`). Recognizes real verification commands across ecosystems (`pytest`, `uv run` / `poetry run`, `npx vitest`, `bun test`, `deno test`, `make test`, `dotnet test`, `mvn test`, `./gradlew test`, `cargo test`, `go test`, `rspec`, etc.) plus custom project verify commands via `extra_verify_commands` in `local_guard_overrides.json`. Rejects **72+ exit-code laundering patterns** (`|| true`, `|| echo ok`, `; exit 0`, `| tail`, PowerShell `try/catch`) as well as hollow flags (`--collect-only`, `--version`), zero-test outputs (`Ran 0 tests`, `0 passed, 3 skipped`), and all-skipped runs (`OK (skipped=1)`, pytest all-skipped, Go `[no tests to run]` & `-json` empty/skipped runs) so fake passes never count as verification. Immune to transcript truncation and Claude Code `tool_result` user rows. *(Note: host-managed built-in search tools that do not emit `PostToolUse` events, such as Codex hosted `WebSearch`, are outside `PostToolUse` observation.)*

### 4. `Stop` — `hooks/stop_verify_gate.py`

Stop checks individual claims against evidence from the current turn. A plan, quotation or future acceptance criterion does not establish that an action occurred. A separate statement of an actual result still gets checked.

- Default `balanced` checks broken local links, verification after relevant edits, recorded test failures and narrow test scope. Search counts support diagnostics and attribution only.
- `observe` records candidate categories without adding quality blocks. Pause, lease and write protections remain active.
- `strict` also checks for missing test, reading and delivery evidence and suspicious test changes. The legacy opener filter is separately opt-in via `AI_GUARDRAILS_SYCOPHANCY=strict`.
- The SQLite ledger adds a `quality_json` column on first use. It suppresses repeated decisions on unchanged evidence and caps quality retries at two per tracked turn. Suppression grants no verification credit.

---

## TTY-Gated Stage Leases (`bin/guardrails-lease`)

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
- **Environment & TTY gate (`exit 77`)**: Rejects execution with `exit 77` if any Agent/CI environment variable (`CLAUDECODE`, `CODEX_*`, `ANTIGRAVITY_*`, `AGY_*`, `CI`, `GITHUB_ACTIONS`, `GUARDRAILS_AUTOMATION`, `NONINTERACTIVE`) is present, or if stdin/stdout is piped or lacks a live console handle (`CONIN$` `GetConsoleMode` on Windows, `/dev/tty` on POSIX), and requires entering a 4-character confirmation code within 30 seconds. (Within the threat model in [SECURITY.md](../SECURITY.md), this stops non-interactive/agent-shell self-grant rather than cryptographically proving human identity against a hostile same-privilege process.)
- **Strict SQLite invariants**: `BEGIN IMMEDIATE` atomic deduction (tested against 12 concurrent workers racing `max_uses=1`), SHA256 hash pinning on whitelisted scripts, mandatory `--dry-run` pre-pass before live runs, separate write/command counters, `op_id` replay hard-deny, irreversible `REVOKED` terminal state, and **`NEVER_UNLOCK_DENY`** keeping live hooks, host configs, `.git/hooks`, `.ssh`, and `state_root` locked regardless of active leases.

---

## Optional Tools & Skills Included

- **Instant Read-Only Policy Explainer & Status Dashboard (`bin/guardrails-explain` / `rottie status`)**: `guardrails-explain` (or `rottie explain`) explains why any shell command (`--cmd`) or file path (`--path`) is `ALLOW`, `ASK`, or `DENY` across Antigravity, Codex, and Claude Code, and `rottie status` provides a 100% read-only dashboard across all 3 hosts (including custom `$CODEX_HOME`), SQLite health, and active leases/pauses — both with zero SQLite writes and zero lease consumption.
- **Stealth Incremental Snapshot CLI (`bin/ai-snap` / `guardrails/snapshot.py`)**: Pure-stdlib raw-byte incremental snapshot and crash-safe reconciled restore engine that leaves the main `.git/index`, `HEAD`, and user branches untouched (using private `refs/ai-snap/...` refs), with `<= 10 MiB` pre-snapshot secret scanning, Win11 Job Object isolation, and read-only `status`.
- **Model-Agnostic Isolated Blind Review (`scripts/blind-review.py`)**: Runs an independent reviewer CLI inside an empty temp directory with `AI_GUARDRAILS_BYPASS_DRIFT=1`, stripping conversational bias and saving SHA256-bound advisory summaries (advisory only — never auto-bypasses confirmation). Supports `--tier l1|l2|l3` risk-tiered stop limits (`L1 <= 3`, `L2 <= 4` with round-3 scope freeze, `L3` 3-stage relay with 6-round bug-fix circuit breaker) to block P2 cosmetic churn and late goalpost-moving. Ships with built-in adapters for `codex`, `claude`, `agy`, `gemini`, and `kimi`, and uses a simple stdin-CLI pattern that extends cleanly to MiniMax-M4, Qwen, or other domestic/international model CLIs. Note: empty-dir isolation separates local workspace context; whether review files are sent over the network depends on the reviewer CLI and account configuration you invoke.
- **Bundled Workflow Skills (`skills/deep-research/SKILL.md` + `skills/clean-handoff/SKILL.md`)**: Adaptive L0–L3 broad-to-narrow technical research workflow alongside clean context-reset subagent handoff.
- **Zero-Dep Secret Scanner (`guardrails/secrets_scanner.py`)**: Scans 12 modern token formats (OpenAI `sk-proj-`, Anthropic `sk-ant-`, GitHub `github_pat_`/`gh[pousr]_`, Hugging Face `hf_`, Google `AIza`, AWS `AKIA`/`ASIA`, Slack, JWT, `age`, PEM) locally without ever printing secret values.
- **Behavioral Health Checker (`guardrails/doctor.py`)**: Verifies rule alignment, SHA256 parity, host JSON wiring (`-I -S` isolation, matchers), SQLite WAL / auto-DELETE journal-mode safety, and runs live red-team smoke payloads against installed hooks.

---

## Threat Model (Honest Boundaries)

See [SECURITY.md](../SECURITY.md) for the complete security boundary and private vulnerability reporting process:
- **High-precision local watchdog against lazy, drifting, or shortcut-taking agents — not an OS security sandbox.** For untrusted execution, run inside containers/VMs or under a separate low-privilege OS account that cannot write to hook code or host configuration files.
- **Core components are 100% local with zero telemetry.** The 4 lifecycle hooks, 8-table SQLite ledger, `guardrails-lease`, `guardrails-explain`, `ai-snap`, `secrets_scanner.py`, and `doctor.py` use only Python 3.10+ stdlib and make zero network requests.

---

## Verification & Red-Team Suite (254 Tests Across 16 Modules)

```powershell
# Windows PowerShell
python -I -S -X utf8 -m unittest discover -s tests -p "test_*.py" -v
```

```bash
# macOS / Linux
python3 -I -S -X utf8 -m unittest discover -s tests -p "test_*.py" -v
```

**Platform Verification Status**:
- **Windows 11**: Isolated local run verified (**254 tests discovered across 16 modules; 252 passed, 0 failed, 2 macOS/Linux-only installer tests skipped**, plus zero-dependency wheel & checksum verification).
- **macOS / Linux**: POSIX compatibility support covered by the [GitHub Actions CI](../.github/workflows/ci.yml) matrix on Python 3.10 & 3.12 (not locally real-machine verified).

| Test Module | Coverage |
| :--- | :--- |
| `tests/test_cross_platform.py` | End-to-end idempotent install/uninstall (Win/Unix), Python compile, JSON validity & setup-doc parity, secret/privacy leak scan, blind-review CLI safety |
| `tests/test_redteam_v2.py` | Sanitizer attachment/offline gating, multi-host protocol parity (`allow`/`{}`/`ask`/`deny`), batch edit strictest-decision merge, junction/obfuscation/startup-chain blocks, Claude `tool_result` ledger preservation, inline backtick `file:///` exemption |
| `tests/test_fuzz_differential.py` | 100+ adversarial parser variants: 72+ exit-code laundering combos, hollow verify flags & zero-test outputs, obfuscated `--no-''verify` & public push confirmations, mixed-slash path traversal, scoped workspace pause blocking writes from paused parent & bound subagents |
| `tests/test_v3_universal.py` | `guardrails-lease` `exit 77` on pipe/agent env, 12-worker concurrency race on `max_uses=1`, `op_id` replay hard-deny, irreversible `REVOKED`, fail-closed on corrupt SQLite DB, wrapper-script static penetration, complexity gate + 180s resend, pause brake freezing high-cost leases, `.md` doc-edit re-test exemption, universal deep-research dual gate |
| `tests/test_v33_hardening.py` | Wave 1 v3.3 hardening: full `NEVER_UNLOCK` trust entrypoints & ADS/8.3/symlink guards, strict pause-mode readonly & per-CLI arg-injection deny, AST+tokenize `.py` wrapper inspection, single-lease batch merge & `fastsh/run_batch` exclusion, `subagent_bindings` immutable turn rollup & anti-loop flags, SQLite low-version `DELETE` strict verification + v4→v5 migration + non-blocking audit + `doctor` SQLite check |
| `tests/test_option_a_snapshot.py` | Stealth snapshot engine (`ai-snap`), Windows registry & shortcut-directory anti-blast redlines, trusted-root isolation, real Windows Junction tests, fault injection, and 220-case randomized state-machine fuzzing against an in-memory reference oracle |
| `tests/test_batch_b_regressions.py` | Deterministic Batch B regressions: explicit `[guardrails WARN]` on `reset_turn()` failure across 3 hosts, strict production `script_dir/guardrails` binding (no parent fallback), PowerShell colon-bound `-Path:`/`-Recurse:$true` across 7 `Remove-Item` forms, quote/nested-paren `SetEnvironmentVariable` parser, interpreter-wrapped registry/persistence hard-deny, and direct-parent trust-marker containment |
| `tests/test_explain_and_cli.py` | `guardrails-explain` read-only policy explanations (`ALLOW`/`ASK`/`DENY` across 3 hosts, 0 SQLite writes), unified `rottie` / `agent-guardrails-kit` CLI (`install`, `status`, ownership-safe 3-host `uninstall --remove-skills`, `version`, `explain`), anti-brick reparse-point check, custom `$CODEX_HOME`, and zero-dep `pyproject.toml` packaging |
| `tests/test_verify_whitelist.py` | Cross-ecosystem verify command recognition (`uv run`, `poetry run`, `npx vitest`, `bun test`, `deno test`, `make test`, `dotnet test`, `mvn test`, `./gradlew test`, `cargo test`, `go test`, `rspec`, etc.), custom `extra_verify_commands` in `local_guard_overrides.json`, and all-skipped / Go `[no tests to run]` & `-json` fake-pass rejection |
| `tests/test_v34_phase1.py` / `test_v34_phase2.py` | v3.4.2 Cursor 4th-client support, loopback `rottie dashboard`, daily metrics ledger table (8th table), and `AI_GUARDRAILS_MODE` (`observe`/`balanced`/`strict`) regressions |
| `tests/test_client_selection.py` / `test_execution_receipts.py` | Single-client `--client` install/uninstall isolation, edit-vs-test scope checks, and syntax/build/unit receipt tiers |
| `tests/test_rottie_feedback.py` / `test_revision_advice.py` / `test_skill_route_hints.py` | Five-watchdog color-coded reminders, natural greeting allowance, loop-break cooldown & 3-option menu, anti-false-positive negative controls, and companion Skill route hints |
