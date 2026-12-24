**[简体中文](README_ZH.md)** · English

# Rottie · Local Watchdog Squad for AI · 3.4.1

[![Latest release](https://img.shields.io/github/v/release/BaiYao-studio/rottie)](https://github.com/BaiYao-studio/rottie/releases)
[![GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue)](LICENSE)
[![30-second demo](https://img.shields.io/badge/demo-30s-orange)](https://baiyao-studio.github.io/rottie/)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-en-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/hero-en-light.png">
  <img src="docs/images/hero-en-light.png" alt="Rottie five mechanical watchdogs: Black checks source first, Orange keeps what works, Red verifies before done, Green breaks the loop, Blue checks docs and templates first" width="100%">
</picture>

**Five local watchdogs sitting inside your AI chat** — built for the five most annoying habits in everyday AI work: backtracking without checking the original file, undoing edits you loved during a tiny tweak, claiming “all checked” without real verification, spinning in circles, or guessing from stale memory instead of reading docs and templates. Runs locally in milliseconds and sends unverified claims or broken local links back before sign-off.

**[▶ Try the 30-second interactive demo](https://baiyao-studio.github.io/rottie/)** · **[📋 Ask your AI to review and install Rottie](#ask-your-ai-to-review-and-install-rottie)** · **[🧭 Architecture & v3.0→v3.4.0 Evolution](docs/architecture.md)**

## Meet the Five Watchdogs

From left to right, here is how the same everyday request plays out **without vs. with Rottie**:

| Watchdog | Role | What you say | Without Rottie | With Rottie (first line of reply) |
| :---: | --- | --- | --- | --- |
| <img src="docs/images/rottie-black.png" width="44" alt="Black Captain"><br>**Black** | **Check Source First**<br>No blind backtracking | “Are you sure the quote sheet says $800?” | Backtracks without opening the file: “Sorry! Changing it to $600 right now.” | `⚫🐶 Rottie reminded me to check the original:` I re-opened the quote sheet — row 12 does say $800, no change needed. |
| <img src="docs/images/rottie-orange.png" width="44" alt="Orange Dog"><br>**Orange** | **Keep What Works**<br>Edit only what asked | “Keep the opening and orange theme. Just shorten the ending.” | “Done! I also rewrote the opening and switched orange to blue.” | `🟠🐶 Rottie anti-overwrite:` Kept the opening and orange palette intact, only shortened the ending. |
| <img src="docs/images/rottie-red.png" width="44" alt="Red Dog"><br>**Red** | **Verify Before Done**<br>Catch fake checks | “Check the quote against my template and verify.” | “All checked! See Review.pdf page 3.” (That file doesn’t exist.) | `🔴🐶 Rottie stopped me once before sign-off` (missing file link / no verification on record). Re-checked and found shipping was blank. |
| <img src="docs/images/rottie-green.png" width="44" alt="Green Dog"><br>**Green** | **Break the Loop**<br>Three clear ways out | “Three tries and it still reads like an ad.” | “Take four! Get ready for an unforgettable experience!” | `🟢🐶 Rottie spotted a loop. Pick one: ① look up recent advice and pitfalls, ② keep agreed conclusions and start fresh with a clean agent or chat, or ③ step back to find the root cause and simplify. Which first? (You can also ask a clean subagent or another model to weigh in.)` |
| <img src="docs/images/rottie-blue.png" width="44" alt="Blue Dog"><br>**Blue** | **Check Docs First**<br>No guessing from memory | “Pick a recent open-source tool and draft from my template.” | Guesses an outdated tool from memory and ignores your template. | `🔵🐶 Rottie reminded me to check sources & templates:` Checked recent primary docs and followed your template fields first. |

> **Icon note & companion workbench [Crossnode](https://github.com/ATtacK030130/CrossNode)**: Out of the box, native **Claude Code, Codex, Cursor, Antigravity, and stock Crossnode** interfaces show a **colored dot + 🐶 text badge** (`🟠🐶`, `🔴🐶`) on the first line (normal greetings pass freely). The **mechanical dog stickers** shown above come from the author's customized Crossnode UI — all **5 transparent PNG stickers are included in [`docs/images/`](docs/images/)** for anyone building custom themes or client integrations.
> Looking for one unified desk to run multiple coding agents together? Check out **[Crossnode](https://github.com/ATtacK030130/CrossNode)** ([42s interactive demo ↗](https://attack030130.github.io/CrossNode/?lang=en#tour)) — one desktop workbench for 8 agents (Claude Code, Codex, DeepSeek Harness, Antigravity, and more) with **local + remote SSH collaboration on the same repo**, **4-pane split view & cross-node Swarm**, and **hash-verified diff review with one-click undo**.

## What you're trusting (and honest limits)

**We'll never ask you to run a mystery one-liner, and we won't promise 100% magic.**

- **Lightweight & offline**: Pure Python 3.10+ standard library — **0 third-party dependencies, 0 network calls, 0 uploads, and 0 extra AI credits** for the checks themselves, running in milliseconds. (Your AI chat, retries, and optional external reviewers follow their own billing and privacy policies.)
- **Honest coverage limits**: Built from first principles, Rottie covers **roughly 70–80% of common high-frequency daily scenarios**. Rare phrasing, sarcasm, implicit cues, or subtle edge-case drift cannot be 100% caught by lightweight local rules.
- **Hard gates vs. reminders**: Missing relevant checks after code edits or broken local `file:///` Markdown links are blocked by Red before sign-off. The other four dogs inject pre-turn reminders that rely on the AI to follow and **cannot replace your own judgment**. Wiring and host trust are required. See [Security boundaries](SECURITY.md).

In an isolated Windows run of the public release, **252 tests passed and 0 failed** across 16 test modules (2 macOS/Linux-only tests skipped). [See the chat tests](tests/test_rottie_feedback.py)

| App | How to activate it |
| --- | --- |
| Antigravity | Automatically wired. Restart and confirm any prompts. |
| Codex | Merge `hooks.json`, restart and review trust in `/hooks` yourself. Search counts never block completion in Codex. |
| Claude Code | Merge `settings.json`, restart and personally review any trust prompts. |
| Cursor | Merge `hooks.json`, restart and personally review any trust prompts. |

## Ask your AI to review and install Rottie

Copy this into your AI chat. You pick one app to try, review every change, confirm trust yourself, and test real everyday messages in a blank chat afterward:

```text
Review https://github.com/BaiYao-studio/rottie and INSTALL_FOR_AI_EN.md read-only for network calls, uploads and backdoors in the core. Stop if anything is unclear. Show changes, backups and uninstall steps for my setup. Let me try one supported app first (stop if unsupported), wait for my approval before backing up, installing and wiring it, and guide me through trust personally. Once installed, verify all four hook wirings with me; I will test real behavior myself with everyday prompts in a blank chat.
```

- Ask “Check Rottie’s status today. Separate blocks from confirmation prompts,” or run `rottie dashboard` for a read-only local-only status page.
- Ask your AI to undo the setup anytime: remove manual wiring first, uninstall with one command, then compare retained rules and settings against your backup.

<details>
<summary>Install from the command line (Cursor example)</summary>

Review the source, confirm scope and create backups using the [safe installation checklist](INSTALL_FOR_AI_EN.md). Launch Cursor once, and verify Git and a persistent Python 3.10+ interpreter are available. Run from the reviewed source root; replace `python` at the start of each command and after `--python` with `python3` if needed.

```sh
python -I -S -B -X utf8 guardrails/cli.py version
python -I -S -B -X utf8 guardrails/cli.py install --help
```

The printed version must match the source, and help must list `--client`. Omitting `--client` selects every detected client; single-client installs also install the shared skills.

```sh
python -I -S -B -X utf8 guardrails/cli.py install --client cursor --python python
```

Merge configuration using the [setup guide](docs/setup.md), restart and confirm trust. `doctor` inspects other installed clients and may run Antigravity hooks; review scope first.

```sh
python -I -S -B -X utf8 guardrails/cli.py status --json
python -I -S -B -X utf8 guardrails/cli.py doctor
```

Verify all four hook wirings for your chosen client, then test real prompts yourself in a blank chat.

</details>

## Continuous evolution (v3.0 → v3.4.0)

Rottie is not a fragile prompt snippet — it evolved from `v3.0` local ACID ledgers and human TTY confirmation, to `v3.3` stealth snapshots and anti-blast redlines, to `v3.4.0` five-dog specialization, 4-client support, and a local dashboard.

👉 See the **[native Mermaid flow diagram, plain-language evolution table & technical anchors](docs/architecture.md)** or the full **[Changelog](CHANGELOG.md)**.

## Pair with these included Skills for best results

Rottie ships with plain-text Skills. Everyone gets the biggest immediate win by pairing the watchdogs with these **2 core Skills**:

- **[deep-research](skills/deep-research/SKILL.md) (pairs with 🔵 Blue)**: pushes the AI to check recent primary docs, verify project activity, and hunt for real pitfalls instead of guessing from stale memory.
- **[clean-handoff](skills/clean-handoff/SKILL.md) (pairs with 🟢 Green)**: strips away messy drafts when a chat goes stale and carries only locked goals and constraints into a fresh chat or subagent.

<details>
<summary>3 more included advanced Skills (for developers & rule maintainers, optional)</summary>

- **[verify-harness](skills/verify-harness/SKILL.md) (pairs with 🔴 Red)**: turns verbal “all fixed” claims into repeatable end-to-end checks with clear pass/block gates.
- **[blast-radius](skills/blast-radius/SKILL.md)**: investigates indirect regressions in isolated copies before risky code or config changes.
- **[rule-hygiene](skills/rule-hygiene/SKILL.md)**: built for heavy users maintaining multi-client AI rulebooks — finds root causes of repeat mistakes and checks that trimming rules keeps safeguards intact.

</details>

In a Git workspace, Rottie attempts a local pre-turn snapshot before edits. High-risk operations require temporary authorization from your own terminal; hard redlines cannot be unlocked.

## Reminder modes (configurable)

Defaults to `balanced`: chat normally, approvals never force a new window, and loop-break options appear only when the same issue genuinely stalls (with cooldown and self-echo protection; research counts stay informational).

Advanced users can set `AI_GUARDRAILS_MODE` in the client process environment:
- `observe`: log quality observations silently without adding quality blocks;
- `balanced` (default): everyday reminders and completion verification;
- `strict`: extra checks for missing evidence.

All three keep pause locks and write protection active. `quality_mode` in `status --json` reflects the CLI process; `observed_latest_turns` counts latest-turn observations per session.

## Further reading

[Architecture & Evolution](docs/architecture.md) · [AI Install Checklist](INSTALL_FOR_AI_EN.md) · [中文安装单](INSTALL_FOR_AI.md) · [Security](SECURITY.md) · [Setup](docs/setup.md) · [中文接线](docs/setup_zh.md) · [Changelog](CHANGELOG.md) · [GPL-3.0](LICENSE)
