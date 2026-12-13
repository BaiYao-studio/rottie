# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `3.3.x` | Supported (active security fixes) |
| `< 3.3` | Unsupported |

## Security Boundary & Threat Model

Rottie (formerly *Agent Guardrails Kit*) is a **deterministic local watchdog system** designed to stop drifting, shortcut-taking, or over-eager coding agents from bypassing checks, laundering test results, or issuing unintended destructive commands. **It is not an OS security sandbox.**

Please understand these explicit boundaries before relying on the kit:

- **Fail-Closed Scope**: Once a hook process starts, caught internal exceptions, corrupt SQLite state, and failed SQLite journal-mode assertions fail closed. However, Python interpreter launch failures, host hook timeouts, or host-side protocol errors are governed by the host client's version and configuration (for example, Claude Code's `"onFailure": "block"`).
- **Same-Privilege OS Account Limitation**: An agent or hostile process running under the same writable OS account as your hook scripts, host configuration files, or SQLite state cannot be stopped if it behaves as malicious software. For untrusted execution, run agents inside a container, VM, or a separate low-privilege OS account that has no write access to hook code or host configuration files.
- **TTY Lease Gate Scope**: `bin/guardrails-lease` stops non-interactive and agent-shell self-grant (`exit 77` on Agent/CI env vars or missing live console handle), rather than cryptographically proving human identity against a hostile same-privilege process.
- **`NEVER_UNLOCK_DENY` Invariants**: Active stage leases can never unlock live hook files, host configs, `.git/hooks`, `.git/config`, Python `usercustomize.py`/`.pth`, `.ssh`, `state_root`, protected Windows registry/persistence redlines, or `op_id` replay denials.
- **Zero Telemetry & External CLI Boundary**: All core components (the 4 lifecycle hooks, 7-table SQLite ledger, `guardrails-lease`, `ai-snap`, `secrets_scanner.py`, and `doctor.py`) use Python 3.10+ stdlib only and make **zero network calls**. The optional `scripts/blind-review.py` helper invokes whichever external reviewer CLI you explicitly choose; any network transmission or data retention is governed by that reviewer CLI and your account configuration.

## Reporting a Vulnerability

**Do not open a public GitHub issue** for exploitable guardrail bypasses, `NEVER_UNLOCK_DENY` escapes, secret-scanner leaks, or snapshot/restore data-loss bugs.

Please submit a private report via GitHub Security Advisories (Private Vulnerability Reporting):

- **Private Advisory Form**: https://github.com/BaiYao-studio/rottie/security/advisories/new

To help us reproduce and fix the issue quickly, please include:

1. **Operating System** and version (e.g., Windows 11, macOS 15, Ubuntu 24.04).
2. **Host Client** and version (Antigravity, Claude Code, Codex, or standalone CLI).
3. **Python & SQLite versions**:
   ```bash
   python -c "import sys, sqlite3; print(sys.version.split()[0], sqlite3.sqlite_version)"
   ```
4. **Minimal Reproduction Payload**: Exact command, tool input JSON, or CLI invocation demonstrating the bypass or failure.
5. **Expected vs. Actual Decision**: Hook stdout/stderr or `guardrails-explain --json` output (redacted of any real secrets or private paths).
