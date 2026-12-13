# 🐶 Rottie — The local watchdog for your AI

[![Cross-Platform CI](https://github.com/BaiYao-studio/rottie/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)
[![Try Live Demo](https://img.shields.io/badge/Try_Live-30s_Watchdog_Demo-FF3B30)](https://baiyao-studio.github.io/rottie/)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

English | [简体中文](README_ZH.md)

> **Asking AI not to cut corners is like putting a cat in charge of the fish.**
> **Put a watchdog on duty instead — Rottie sits quietly on your computer and catches AI the second it slacks off, bluffs, or touches files it shouldn't.**

Works with **Claude Code**, **Codex**, and **Antigravity** · 100% local & free · Zero cloud calls, zero extra AI tokens.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-en.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/hero-en-light.png">
  <img alt="Rottie — The local watchdog for your AI" src="docs/images/hero-en.png">
</picture>

> **▶ [30-Second Interactive Demo (in your browser)](https://baiyao-studio.github.io/rottie/)** — Watch Rottie bust AI's favorite shortcuts in real time.

---

## 4 classic AI tricks, and how Rottie shuts them down

| What AI tries to pull | 🐶 What Rottie does |
| :--- | :--- |
| **"All fixed!" (didn't actually check)**<br>Changes your files, skips the real check (or hides the error), and smiles while calling it done. | **"Show me the receipt."**<br>Refuses to let AI clock out without a real passing check — and calls out disguised errors or made-up file paths on the spot. |
| **Flattery first, facts never**<br>You ask *"Wait, is this part wrong?"* and AI immediately gushes *"You're totally right!"* without checking a thing. | **"Drop the flattery. Open the file."**<br>Cuts off empty people-pleasing openers and pushes AI to check the real file before answering. |
| **Hands keep moving after you say stop**<br>You tell it *"hold on, don't touch anything"* — it keeps editing anyway, or tries to delete folders and publish changes on its own. | **Takes the keyboard away for 10 minutes.**<br>Locks file edits the instant you say stop. Risky deletes or publishing require your own sign-off — any permission slip AI signs for itself gets shredded. |
| **Broke what used to work**<br>Halfway through, everything is on fire and your project history is a mess. | **Already holding the undo button in its mouth.**<br>Quietly saves a clean backup before AI touches anything — one command rewinds cleanly without cluttering your history. |

---

## 3 things you never have to worry about

- **Doesn't bark at normal work:** Reading files, editing notes, or looking things up? Rottie naps by the door and stays out of your way.
- **Eats zero tokens:** Runs 100% locally using standard Python 3.10+. No internet needed, nothing uploaded, and **zero extra model costs**.
- **Easy to send home:** Not feeling it anymore? One command uninstalls cleanly and restores your original setup.

---

## Bring Rottie home in 30 seconds

### 1. Adopt (Install)

*(One-liner from GitHub today; shortens to `uvx rottie install` once published to PyPI)*

```bash
# One-liner via uvx (Python 3.10+, zero runtime deps)
uvx --from git+https://github.com/BaiYao-studio/rottie.git rottie install
```

Or clone and run the native installer:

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

> Restart your AI app after installing:
> - **Antigravity:** Wired automatically — ready on restart.
> - **Codex / Claude Code:** Files and rules are installed automatically; follow the 1-minute [Client Setup Guide](docs/setup.md) to approve the hooks.

### 2. Make it bark once (Check status & ask why something was blocked)

Don't guess whether Rottie is awake — check all 3 clients at once, or ask why any command was blocked (100% read-only, zero side effects):

```bash
# See if Rottie is awake across Antigravity / Codex / Claude Code (100% read-only)
rottie status

# Ask why Rottie barked at a command (100% read-only, never consumes a leash)
./bin/guardrails-explain --cmd "git commit --no-''verify" --json
```

### 3. Send it home (Clean uninstall)

Run `rottie uninstall` (or `.\uninstall.ps1` on Windows / `./uninstall.sh` on macOS & Linux) anytime. Every install automatically creates `.bak-*` backups before touching any config.

---

## 3 commands to walk your dog

- **"Freeze!"** — Just tell AI *"wait / hold on"* in chat. Rottie immediately locks file edits for 10 minutes for that session (and any helper sub-agents it spawned) without disturbing your other open windows.
- **"Give it some slack!"** — Want AI to breeze through edits inside one folder without asking every two seconds? Grant a 15-minute leash from your own terminal window; it snaps tight automatically when time's up, and AI can never untie it itself.
  ```powershell
  # Windows example (replace .\my-folder with your target folder)
  .\bin\guardrails-lease.cmd grant --repo .\my-folder --ttl 15m --max-uses 20 --reason "Batch cleanup"
  ```
- **"Fetch it back!"** — Broke something or changed your mind? Peek at what changed and roll straight back to the clean backup from before AI touched it.
  ```powershell
  # Save backup / inspect changes / restore clean copy
  .\bin\ai-snap.cmd take --repo .
  .\bin\ai-snap.cmd diff <snap_id> --repo .
  .\bin\ai-snap.cmd restore <snap_id> --repo .
  ```

---

## Want to see how sharp its teeth really are?

The front page stays human. If you're an engineer or security-minded user who wants the full mechanics under the hood, head upstairs:

- 👉 **[Architecture, Anti-Bypass & 156-Test Suite](docs/architecture.md)** — 4 lifecycle gates, 7-table local SQLite ACID ledger, 72+ exit-code laundering detectors, cross-ecosystem verify whitelist, Windows anti-blast redlines, and full test matrix.
- 👉 **[Client Setup Guide](docs/setup.md)** — Wiring snippets, custom `$CODEX_HOME`, and trust verification for Antigravity, Codex, and Claude Code.
- 👉 **[Security & Threat Model](SECURITY.md)** — Rottie is a local behavioral watchdog, not an OS sandbox. See exact boundaries, zero-telemetry guarantees, and private vulnerability reporting.

---

Open-sourced under the [GPL-3.0 License](LICENSE) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · Built by **白耀 STUDIO**.
