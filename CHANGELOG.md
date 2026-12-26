# Changelog

All notable changes to **Rottie** (formerly *Agent Guardrails Kit*) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.4.2] - 2026-12-26

### Added
- Bundled `guardrails/real_e2e_gate.py`, `guardrails/research_freshness_gate.py`, `guardrails/skill_regression_gate.py`, and `guardrails/client_doctor.py` into the public release whitelist and packaging manifest so `hooks/stop_verify_gate.py` and `rottie doctor` run cleanly with zero missing internal imports.
- Added `skills/deep-research/references/source-freshness-table.md` to wheel/sdist packaging and release whitelist alongside the streamlined `deep-research` skill.

### Changed
- Upgraded `guardrails/ledger.py` with CRLF-safe verification handling and `guardrails/research_freshness_gate.py` with broadened negation/optional-gap precision fixes (matching Gate B hardening).
- Upgraded `guardrails/real_e2e_gate.py` with desensitized, host-agnostic GUI automation wording and removed private local-path comments.
- Hardened `guardrails/doctor.py` launcher-catalog verification via safe AST literal checking (`_check_launcher_catalog`) and strict launcher inventory validation; stripped machine-local observer paths from the public OSS build.
- Refreshed all five bundled public skills (`blast-radius`, `clean-handoff`, `deep-research`, `rule-hygiene`, `verify-harness`) and `templates/GLOBAL_RULES.md` to the slimmed, desensitized 2026-12-26 baseline (removing private relative links and machine-local paths).
- Fixed release whitelist filename mismatch (`docs/assets/cast/02_fish.png` → `docs/assets/cast/02_dafeiyu.png`) and desensitized test fixture paths in `tests/test_rottie_feedback.py`.

## [3.4.1] - 2026-12-24

### Changed
- Upgraded bundled `skills/deep-research/SKILL.md` (`doc_checked_at: 2026-12-23`) to the latest hardened broad-to-narrow research discipline: vertical domain pools first + 30–60d primary / 61–90d supplemental freshness window, cross-domain GitHub high-star & anti-fake-star verification (account age, commit dumps, suspicious `.exe`/`.zip` attachments & README links), read-only anti-poisoning rules (never execute `curl|sh` / `irm|iex`, verify official ownership & read-only source audit before recommending any install command), mandatory concrete firsthand examples with direct page URLs (homepage-only marked unverified), and anti-oscillation stop-and-simplify closure rules.

## [3.4.0] - 2026-12-24

### Added
- Five-watchdog mechanical squad visual refresh (`docs/images/hero-{zh,en}-{light,dark}.png`, five transparent mechanical dog stickers in `docs/images/`, updated `rottie-logo.jpg`), bilingual README showcase covering all five watchdogs with clear default colored-dot + `🐶` badge vs. author's customized Crossnode UI sticker disclosure, companion [Crossnode](https://github.com/ATtacK030130/CrossNode) highlight, and honest ~70–80% daily high-frequency coverage boundaries.
- Upgraded offline interactive demo (`docs/index.html`) featuring all five mechanical watchdogs, catch-and-reject interactive replay, and a live Crossnode-sticker vs. native-badge preview toggle.
- Native GitHub Mermaid flow diagram and dual-audience `v3.0 → v3.4.0` evolution guide in `docs/architecture_zh.md` and `docs/architecture.md` (replacing legacy static `v3.3` PNG diagrams).
- Same-target feedback tracking, three quality modes (`observe`, `balanced`, `strict`) and bounded Stop retries. Research counts no longer block delivery.
- Single-client install and removal with repeatable `--client`, bilingual safety checklists, five shared skills and an offline demo.
- Color-coded Rottie reminders, compatibility with earlier dictionaries and stronger checks for test receipts and Bash availability.
- Immediate revision reminders preserve earlier requirements without changing handoff counts. Natural greetings are allowed by default. Set `AI_GUARDRAILS_SYCOPHANCY=strict` to keep the previous opener filter.
- [Safe installation instructions for AI assistants](INSTALL_FOR_AI.md).
- Cursor support in the Python CLI, including deployment, status, policy explanations and uninstall. The setup guides cover manual wiring for all four hook events.
- A local `rottie dashboard` with loopback-only `GET /health` and `GET /api/status`. The dashboard and `rottie status --json` share the read-only `guardrails.cli.collect_status` interface for host configuration, database health, daily check counts, latency and recent interventions.
- Daily hook metrics, verification scope and tier tracking, and optional skill hints based on the current host and workspace.

### Changed
- Stop checks distinguish syntax, build, unit and related regression evidence. Bare Python test scripts and unrelated narrow runs no longer substantiate a test-pass claim.
- Improved handling of URLs, host ports, Python slices and pytest node selectors while retaining checks for NTFS alternate data streams.
- Removed project-specific bridges, diagnostics, installer dependencies and their private tests from public builds. The [source whitelist](docs/release-whitelist-v3.4.md) defines the public files and package boundaries.

## [3.3.0] - 2026-12-12

### Added
- **Unified Zero-Dependency CLI, Read-Only Dashboard & Policy Explainer (`guardrails/cli.py`, `bin/guardrails-explain`, `guardrails/explain_cli.py`, `pyproject.toml`)**:
  - Rebrands the public package and CLI to **`rottie`** (`install`, `status`, `uninstall`, `explain`, `doctor`, `version`; preserving `agent-guardrails-kit` as a backwards-compatible CLI alias) with zero runtime dependencies and persistent system Python (`-I -S -X utf8`) wiring.
  - Adds `rottie status` (100% read-only dashboard across Antigravity, Codex including custom `$CODEX_HOME`, Claude Code, SQLite health, and active leases/pauses) and `rottie explain` / `guardrails-explain` (100% read-only policy explainer with zero SQLite writes or lease consumption).
  - Adds pre-flight anti-brick reparse-point / symlink ancestry checks across `cli.py`, `install.ps1`, and `install.sh` (preventing `[UNTRUSTED_HOOK_ROOT]` lockouts), custom `$CODEX_HOME` support, and ownership-safe 3-host clean uninstall (with optional `--remove-skills`).
- **Cross-Ecosystem Verify Recognition & All-Skipped Rejection (`guardrails/ledger.py`)**:
  - Expands `PostToolUse` verification recognition across ecosystems (`pytest`, `uv run` / `poetry run`, `npx vitest`, `bun test`, `deno test`, `make test`, `dotnet test`, `mvn test`, `./gradlew test`, `cargo test`, `go test`, `rspec`, etc.) plus custom `extra_verify_commands` in `local_guard_overrides.json`.
  - Rejects all-skipped verification runs (`OK (skipped=1)`, pytest all-skipped, Go `[no tests to run]` and `-json` empty/skipped runs) alongside zero-test and exit-code laundering patterns.
- **Stealth Incremental Snapshot & Crash-Safe Reconciled Restore (`bin/ai-snap`, `guardrails/snapshot.py`)**:
  - Uses an isolated temporary Git index and private `refs/ai-snap/<wt_id>/...` refs with zero `.git/index`, `HEAD`, or user-branch pollution; strips inherited `GIT_*` overrides and runs under a Windows 11 Job Object on Windows.
  - Enforces a pre-snapshot `<= 10 MiB` Fail-Closed secret scan across raw bytes, UTF-8, UTF-16LE/BE, and filenames to block matched credentials within scan limits from entering snapshots.
  - Implements idempotent 12+3 state transaction reconciliation (`take`, `list`, `diff`, `status`, `restore`, `recover`, `prune`), preserving unexpected user edits or corrupt backups as `NEEDS_MANUAL_RECOVERY`, with strictly read-only `status`.
- **Windows Registry & Shortcut-Directory Anti-Blast Redlines (`guardrails/cmd_classifier.py`, `guardrails/path_guard.py`)**:
  - Adds silent `NEVER_UNLOCK` hard-deny for `reg import`, `reg add/delete/copy/restore/load`, and PowerShell registry mutators targeting protected hives (`HKLM`, `HKCR`, `HKU`) or protected `HKCU` persistence subkeys (`Environment`, `Run`/`RunOnce`, `Command Processor`, `Policies`, `Winlogon`, `mscfile`/`ms-settings`) and their ancestors, plus `setx`, non-`Process` `[Environment]::SetEnvironmentVariable`, `wmic environment`, and PowerShell `$PROFILE` writes/deletes (including interpreter-wrapped invocations).
  - Enforces Win32 `GetFileAttributesW` full-chain reparse-point ancestry and bounded tree inspection on shell recursive deletes (`Remove-Item -Recurse` and aliases `rm`/`ri`/`del`/`rd`/`erase`/`rmdir`) to block recursive deletion through NTFS junctions or symlinks within inspection scope.
- **SQLite WAL Version Gate & 7-Table Schema (`guardrails/db.py`, `guardrails/doctor.py`)**:
  - Enables `WAL` mode only on verified WAL-reset fixed SQLite builds (`>= 3.51.3`, `3.50.x >= 3.50.7`, or `3.44.x >= 3.44.6`); all older/other builds fall back to strictly asserted `PRAGMA journal_mode=DELETE` (Fail-Closed if switching fails), verified by `doctor.py`.
  - Expands the local ACID database to **7 orthogonal tables** by adding immutable `subagent_bindings` alongside `leases`, `lease_ops`, `audit_events`, `turn_ledgers`, `complexity_blocks`, and `workspace_pauses`.
- **Risk-Tiered Anti-Overfit Cross-Model Blind Review & `deep-research` Skill (`scripts/blind-review.py`, `templates/GLOBAL_RULES.md`, `skills/deep-research/SKILL.md`)**:
  - Adds `--tier l1|l2|l3` review stop limits (`L1 <= 3` rounds, `L2 <= 4` rounds with round-3 scope freeze, `L3` 3-stage relay with a 6-round bug-fix circuit breaker) to block P2 cosmetic churn and late goalpost-moving.
  - Bundles `skills/deep-research/SKILL.md` (adaptive L0–L3 broad-to-narrow technical research workflow) alongside `skills/clean-handoff/SKILL.md`.

### Changed
- Upgraded isolated hook execution across installers and host wiring templates to `python -I -S -X utf8` (isolating `PYTHON*` environment variables, user-site, and `site-packages` startup paths) with strict production `script_dir/guardrails` binding.

### Verified
- Expanded the cross-platform red-team test suite to **155 tests across 9 modules** (Windows 11 local run: 153 passed, 2 Unix-installer tests skipped; Windows, macOS, and Linux compatibility verified via GitHub Actions CI on Python 3.10 and 3.12), plus isolated `--no-deps` wheel end-to-end verification of `version`, `explain`, `install`, `status`, and `uninstall`.

## [3.0.0]

### Added
- Replaced fragile transcript-only tracking with a local stdlib SQLite ACID ledger (`BEGIN IMMEDIATE`, `synchronous=FULL`) spanning `leases`, `lease_ops`, `audit_events`, `turn_ledgers`, `complexity_blocks`, and `workspace_pauses`.
- Added TTY-gated stage leases (`bin/guardrails-lease`) with `exit 77` rejection in Agent/CI or non-TTY shells, 4-character interactive confirmation, SHA256 script pinning, atomic concurrent deduction, `op_id` replay hard-deny, irreversible `REVOKED` state, and `NEVER_UNLOCK_DENY` invariants.
- Added domain-agnostic complexity gating (`guardrails/complexity_gate.py`), a 10-minute scoped workspace pause brake, anti-sycophancy delivery gating, a two-tier universal deep-research gate, and 72+ exit-code laundering rejections in `PostToolUse` and `Stop`.

## [2.0.0]

### Added
- Consolidated guardrail logic into the zero-dependency Python 3.10+ stdlib `guardrails/` core module backed by 4 thin lifecycle hooks (`anti_drift_hook.py`, `self_protect_hook.py`, `post_tool_ledger.py`, `stop_verify_gate.py`).
- Added explicit multi-host protocol adaptation (`--host` for Antigravity, Claude Code, and Codex), prompt noise sanitization (`guardrails/sanitizer.py`), bounded static wrapper inspection (`guardrails/cmd_classifier.py`), zero-dep secret scanning (`guardrails/secrets_scanner.py`), health checks (`guardrails/doctor.py`), and idempotent cross-platform install/uninstall scripts.
