#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Zero-dependency modern secret & credential scanner.

Covers modern hyphenated/prefixed tokens missed by legacy regexes:
  - OpenAI (`sk-proj-...`, `sk-...`)
  - Anthropic (`sk-ant-...`)
  - GitHub (`github_pat_...`, `ghp_...`, `gho_...`, `ghu_...`, `ghs_...`, `ghr_...`)
  - Hugging Face (`hf_...`)
  - Google API (`AIza...`)
  - AWS Access Key (`AKIA...`, `ASIA...`)
  - Slack (`xox[baprs]-...`)
  - JWT tokens (`eyJ... . eyJ... . ...`)
  - age private keys (`AGE-SECRET-KEY-1...`)
  - PEM private key headers

NEVER prints matched secret values — reports only file path, line number, and rule ID.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

SECRET_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OPENAI_PROJECT_KEY", re.compile(r"\bsk-proj-[A-Za-z0-9_-]{20,}\b")),
    ("ANTHROPIC_API_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("GENERIC_SK_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{24,}\b")),
    ("GITHUB_FINE_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{25,}\b")),
    ("HUGGINGFACE_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{25,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{15,}\b")),
    ("AGE_SECRET_KEY", re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{40,}\b")),
    ("PEM_PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\b")),
)

TEXT_EXTS = {
    ".py", ".ps1", ".sh", ".cmd", ".bat", ".md", ".txt", ".json", ".jsonl",
    ".yml", ".yaml", ".toml", ".ini", ".cfg", ".env", ".js", ".ts", ".mjs",
    ".cjs", ".html", ".css", ".xml", ".csv", ".conf", ".rules",
    ".pem", ".key", ".properties", ".tfvars", ".config",
}

SKIP_DIR_NAMES = {".git", "__pycache__", "node_modules", ".venv", "venv", "models"}


def _is_text_candidate(p: Path) -> bool:
    name = p.name.lower()
    if name.endswith(".age"):
        return False
    return p.suffix.lower() in TEXT_EXTS or p.suffix == "" or name.startswith(".env.")


def _decode_raw_text(raw: bytes) -> str | None:
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return raw.decode("utf-32", errors="replace")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8-sig", errors="replace")


def scan_text(text: str, source_label: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        for rule_id, pat in SECRET_RULES:
            if pat.search(line):
                findings.append({
                    "source": source_label,
                    "line": str(line_no),
                    "rule": rule_id,
                })
                break
    return findings


def scan_file(path: Path, display_label: str | None = None) -> list[dict[str, str]]:
    if not path.is_file() or path.name.endswith(".age"):
        return []
    # Skip large binary blobs (>2 MB)
    try:
        if path.stat().st_size > 2 * 1024 * 1024:
            return []
        raw = path.read_bytes()
        text = _decode_raw_text(raw)
        if text is None:
            return []
    except Exception:
        return []
    return scan_text(text, display_label or str(path))


def scan_paths(paths: list[Path], ignore_names: set[str] | None = None) -> list[dict[str, str]]:
    ignore = ignore_names or set()
    findings: list[dict[str, str]] = []
    for target in paths:
        if target.is_file():
            if target.name not in ignore:
                findings.extend(scan_file(target))
        elif target.is_dir():
            for p in target.rglob("*"):
                if not p.is_file():
                    continue
                if any(part in SKIP_DIR_NAMES for part in p.parts):
                    continue
                if p.name in ignore or not _is_text_candidate(p):
                    continue
                findings.extend(scan_file(p))
    return findings


def scan_staged(repo_dir: Path) -> list[dict[str, str]]:
    r = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"],
        cwd=str(repo_dir),
        capture_output=True,
        timeout=30,
    )
    if r.returncode != 0:
        raise RuntimeError(f"git diff --cached failed (rc={r.returncode})")
    findings: list[dict[str, str]] = []
    rel_paths = [p.decode("utf-8", errors="surrogateescape") for p in r.stdout.split(b"\0") if p]
    for rel in rel_paths:
        if rel.endswith(".age") or "encrypted_" in Path(rel).name:
            continue
        p_res = subprocess.run(
            ["git", "--literal-pathspecs", "diff", "--cached", "--no-color", "--no-ext-diff", "--no-textconv", "-U0", "--", rel],
            cwd=str(repo_dir),
            capture_output=True,
            timeout=30,
        )
        if p_res.returncode != 0:
            raise RuntimeError(f"git diff --cached failed for {rel} (rc={p_res.returncode})")
        diff_text = _decode_raw_text(p_res.stdout)
        if diff_text is None:
            # Handle staged UTF-16LE files that git marks as binary
            blob = subprocess.run(["git", "show", f":{rel}"], cwd=str(repo_dir), capture_output=True, timeout=30)
            if blob.returncode == 0:
                blob_txt = _decode_raw_text(blob.stdout)
                if blob_txt:
                    findings.extend(scan_text(blob_txt, rel))
            continue
        added_lines = [
            line[1:] for line in diff_text.splitlines()
            if line.startswith("+") and not line.startswith("+++")
        ]
        if added_lines:
            findings.extend(scan_text("\n".join(added_lines), rel))
    return findings


def scan_git_history(repo_dir: Path, max_commits: int = 200) -> list[dict[str, str]]:
    r = subprocess.run(
        ["git", "log", f"-n{max_commits}", "--format=%H"],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    if r.returncode != 0:
        return []
    commits = [c.strip() for c in r.stdout.splitlines() if c.strip()]
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for commit in commits:
        diff = subprocess.run(
            ["git", "show", "--format=", "-U0", "--no-color", commit],
            cwd=str(repo_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        cur_file = "<unknown>"
        for line in diff.stdout.splitlines():
            if line.startswith("+++ b/"):
                cur_file = line[6:].strip()
                continue
            if cur_file.endswith(".age") or "encrypted_" in Path(cur_file).name:
                continue
            if line.startswith("+") and not line.startswith("+++"):
                content = line[1:]
                for rule_id, pat in SECRET_RULES:
                    if pat.search(content):
                        key = (cur_file, rule_id)
                        if key not in seen:
                            seen.add(key)
                            findings.append({
                                "source": f"{commit[:8]}:{cur_file}",
                                "line": "-",
                                "rule": rule_id,
                            })
                        break
    return findings


def scan_rev_range(repo_dir: Path, rev_range: str) -> list[dict[str, str]]:
    """Fail-closed scan of all commits in a git rev-list range (e.g. origin/main..HEAD)."""
    r = subprocess.run(
        ["git", "rev-list", rev_range],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    if r.returncode != 0:
        raise RuntimeError(f"git rev-list {rev_range} failed (rc={r.returncode}): {r.stderr.strip()}")
    commits = [c.strip() for c in r.stdout.splitlines() if c.strip()]
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for commit in commits:
        diff = subprocess.run(
            ["git", "show", "--format=", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", commit],
            cwd=str(repo_dir),
            capture_output=True,
            timeout=60,
        )
        if diff.returncode != 0:
            raise RuntimeError(f"git show failed for {commit} (rc={diff.returncode})")
        diff_text = _decode_raw_text(diff.stdout) or diff.stdout.decode("utf-8", errors="replace")
        cur_file = "<unknown>"
        for line in diff_text.splitlines():
            if line.startswith("+++ b/"):
                cur_file = line[6:].strip()
                continue
            if cur_file.endswith(".age") or "encrypted_" in Path(cur_file).name:
                continue
            if line.startswith("+") and not line.startswith("+++"):
                content = line[1:]
                for rule_id, pat in SECRET_RULES:
                    if pat.search(content):
                        key = (cur_file, rule_id)
                        if key not in seen:
                            seen.add(key)
                            findings.append({
                                "source": f"{commit[:8]}:{cur_file}",
                                "line": "-",
                                "rule": rule_id,
                            })
                        break
    return findings


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Zero-dependency modern secret scanner (redacted output only).")
    parser.add_argument("--staged", action="store_true", help="Scan staged git additions in --repo.")
    parser.add_argument("--git-history", action="store_true", help="Read-only scan of recent git history in --repo.")
    parser.add_argument("--rev-range", default="", help="Fail-closed scan of commits in git rev-list range (e.g. origin/main..HEAD).")
    parser.add_argument("--repo", type=Path, default=Path.cwd(), help="Repository directory.")
    parser.add_argument("--ignore-name", action="append", default=[], help="Basename to skip (e.g., test files).")
    parser.add_argument("paths", nargs="*", help="Files or directories to scan.")
    args = parser.parse_args(argv)

    findings: list[dict[str, str]] = []
    if args.staged:
        findings.extend(scan_staged(args.repo))
    if args.rev_range:
        findings.extend(scan_rev_range(args.repo, args.rev_range))
    if args.git_history:
        findings.extend(scan_git_history(args.repo))
    if args.paths:
        findings.extend(scan_paths([Path(p) for p in args.paths], set(args.ignore_name)))

    if findings:
        for item in findings[:50]:
            print(f"[SECRET_HIT] {item['rule']} | {item['source']} (L{item['line']})")
        print(f"TOTAL_SECRET_HITS={len(findings)}")
        return 3
    print("SECRET_SCAN_OK (0 hits)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
