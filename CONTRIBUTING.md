# Contributing to Rottie

Thank you for helping make coding-agent workflows safer, more verifiable, and less noisy.

## Core Engineering Invariants

Every pull request must uphold five non-negotiable invariants:

1. **Zero Third-Party Runtime Dependencies**: All core hooks, `guardrails/` modules, CLI tools (`bin/guardrails-lease`, `bin/ai-snap`), and tests must run on **Python 3.10+ standard library only** under `python -I -S -X utf8` (with zero network calls in core components).
2. **Deterministic & Low False-Positive Rules**: Guardrail rules must be deterministic, explainable, and paired with both adversarial bypass tests and benign developer-workflow tests so everyday read-only or safe commands stay silent.
3. **Fail-Closed Security Checks**: Unparseable structured inputs, corrupt SQLite state, failed journal-mode assertions, or boundary errors in protective paths must fail closed rather than silently allowing execution.
4. **Honest Platform Verification**: Report only the platforms you actually tested. Clearly distinguish between local real-machine runs and GitHub Actions CI matrix runs; never claim untested OS passes.
5. **Zero Private Paths or Real Secrets**: Never commit machine-local paths, usernames, personal emails, or real API keys/tokens. Use synthetic fixtures in tests and verify with the built-in secret scanner before opening a PR.

## Local Development & Verification

Run these checks from the repository root before submitting a pull request:

```bash
# 1. Cross-platform unit & red-team suite (use python3 on macOS/Linux if needed)
python -I -S -X utf8 -m unittest discover -s tests -p "test_*.py" -v

# 2. Zero-dependency secret & leak scan
python -I -S -X utf8 guardrails/secrets_scanner.py .

# 3. Shell installer syntax check (macOS / Linux)
bash -n install.sh uninstall.sh
```

CI automatically runs the test suite across Windows, macOS, and Linux on Python 3.10 and 3.12 via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

## Proposing Changes

- **Bug Fixes**: Include a minimal reproduction payload, a deterministic regression test under `tests/`, and confirmation that the full test suite passes. (For exploitable security bypasses, follow [SECURITY.md](SECURITY.md) instead of opening a public issue or PR.)
- **New Guardrail Rules**:
  1. Explain the concrete agent failure mode and why deterministic enforcement is warranted.
  2. Define narrow, well-bounded matching rules and preserve `NEVER_UNLOCK_DENY` invariants.
  3. Add unit tests covering **both** obfuscated bypass variants and benign everyday commands (false-positive check).
  4. Verify multi-host protocol output parity (`Antigravity` `allow`/`force_ask`/`deny`, `Claude Code` `{}`/`ask`/`deny`, `Codex` `{}`/`deny`, `Cursor` `allow`/`deny` with `failClosed`).
- **Host Adapters & Installers**: Preserve explicit `--host` binding, idempotent marker-based rule merging, unique timestamped `.bak-*` backups, isolated `python -I -S -X utf8` launch flags, and clean uninstall symmetry.
