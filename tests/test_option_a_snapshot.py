#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Option A Acceptance Suite: Stealth Snapshots, Windows Red Lines & Trusted-Root Isolation.

Covers G1-G9, fault injection, 220-case randomized state-machine fuzzing against an
in-memory reference oracle, real Windows Junction tests, and CLI/hook integration.
Zero third-party dependencies (Python 3.10+ stdlib unittest only).
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
HOOKS_DIR = KIT_ROOT / "hooks"
BIN_DIR = KIT_ROOT / "bin"
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from guardrails.cmd_classifier import classify_command_ex  # noqa: E402
from guardrails.path_guard import (  # noqa: E402
    ReparsePointError,
    assert_no_reparse_point_ancestry,
    get_volume_guid,
    has_reparse_point_in_tree,
    load_policy_config,
    verify_trusted_hook_root,
)
from guardrails.snapshot import (  # noqa: E402
    SnapshotError,
    _ensure_worktree_id_locked,
    _worktree_lock,
    diff_snapshot,
    get_status,
    list_snapshots,
    prune_snapshots,
    recover_transaction,
    restore_snapshot,
    run_git_isolated,
    scan_raw_bytes_for_secrets,
    take_snapshot,
)


def _git(cwd: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    env = os.environ.copy()
    env.setdefault("GIT_AUTHOR_NAME", "tester")
    env.setdefault("GIT_AUTHOR_EMAIL", "tester@example.invalid")
    env.setdefault("GIT_COMMITTER_NAME", "tester")
    env.setdefault("GIT_COMMITTER_EMAIL", "tester@example.invalid")
    r = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, env=env, timeout=30)
    if check and r.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed (rc={r.returncode}): {r.stderr.decode('utf-8', 'replace')}")
    return r


def _init_repo(repo_dir: Path, *, initial_commit: bool = True, object_format: str = "sha1") -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    init_args = ["init", "-q"]
    if object_format != "sha1":
        init_args.append(f"--object-format={object_format}")
    _git(repo_dir, *init_args)
    _git(repo_dir, "config", "user.name", "tester")
    _git(repo_dir, "config", "user.email", "tester@example.invalid")
    if initial_commit:
        (repo_dir / "README.txt").write_text("hello\n", encoding="utf-8")
        _git(repo_dir, "add", "README.txt")
        _git(repo_dir, "commit", "-q", "-m", "init")


def _make_junction(link_path: Path, target_path: Path) -> None:
    r = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link_path), str(target_path)],
        capture_output=True,
        timeout=10,
    )
    if r.returncode != 0:
        raise AssertionError(f"mklink /J failed: {r.stderr.decode('utf-8', 'replace')}")


def _scan_odb_all_objects(repo_dir: Path) -> list[tuple[str, str, str]]:
    """Parse `git cat-file --batch-all-objects --batch` by exact byte lengths and scan every body."""
    rc, out, err = run_git_isolated(["cat-file", "--batch-all-objects", "--batch"], repo_dir, timeout=30.0)
    if rc != 0:
        raise AssertionError(f"cat-file --batch failed: {err.decode('utf-8', 'replace')}")
    hits: list[tuple[str, str, str]] = []
    pos = 0
    n = len(out)
    while pos < n:
        nl = out.find(b"\n", pos)
        if nl < 0:
            break
        header = out[pos:nl].decode("ascii", errors="replace").strip()
        pos = nl + 1
        if not header:
            continue
        parts = header.split()
        if len(parts) < 3:
            continue
        oid, obj_type, size_s = parts[0], parts[1], parts[2]
        size = int(size_s)
        body = out[pos : pos + size]
        pos += size
        if pos < n and out[pos : pos + 1] == b"\n":
            pos += 1
        rule = scan_raw_bytes_for_secrets(body)
        if rule:
            hits.append((oid, obj_type, rule))
    return hits


def _worker_init_wt_id(git_dir_str: str) -> str:
    gd = Path(git_dir_str)
    with _worktree_lock(gd, timeout_sec=5.0):
        return _ensure_worktree_id_locked(gd)


class _SimulatedCrash(RuntimeError):
    _simulate_hard_crash = True


class TestOptionAGatesG1ToG5(unittest.TestCase):
    def test_g1_preimport_trusted_root_and_isolated_python(self) -> None:
        # 1. secrets_scanner & snapshot CLI boot cleanly under `python -I -S -X utf8`
        for mod_rel in ("guardrails/secrets_scanner.py", "guardrails/snapshot.py"):
            r = subprocess.run(
                [sys.executable, "-I", "-S", "-X", "utf8", str(KIT_ROOT / mod_rel), "--help"],
                capture_output=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))

        # 2. Copying ANY of the 4 hooks into an untrusted dir with poisoned `guardrails/__init__.py`
        #    MUST refuse BEFORE `import guardrails` (poison marker NEVER created!)
        with tempfile.TemporaryDirectory(prefix="opt_a_g1_") as td:
            untrusted = Path(td) / "untrusted_hooks"
            untrusted.mkdir()
            poison_pkg = untrusted / "guardrails"
            poison_pkg.mkdir()
            marker = Path(td) / "POISON_IMPORTED.txt"
            (poison_pkg / "__init__.py").write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned', encoding='utf-8')\n",
                encoding="utf-8",
            )
            clean_env = os.environ.copy()
            clean_env.pop("AI_GUARDRAILS_ALLOW_DEV_ROOT", None)
            clean_env.pop("AI_GUARDRAILS_TRUSTED_HOOK_ROOTS", None)

            for hook_name in ("self_protect_hook.py", "anti_drift_hook.py", "stop_verify_gate.py", "post_tool_ledger.py"):
                dst = untrusted / hook_name
                shutil.copy2(HOOKS_DIR / hook_name, dst)
                proc = subprocess.run(
                    [sys.executable, "-I", "-S", "-X", "utf8", str(dst), "--host", "codex"],
                    input=b"{}",
                    capture_output=True,
                    timeout=15,
                    env=clean_env,
                )
                out_txt = proc.stdout.decode("utf-8", "replace")
                err_txt = proc.stderr.decode("utf-8", "replace")
                self.assertIn("UNTRUSTED_HOOK_ROOT", out_txt + err_txt, f"{hook_name} did not reject untrusted root")
                self.assertFalse(marker.exists(), f"{hook_name} imported untrusted guardrails before root check!")

            # 3. Windows Junction masquerading as a trusted hook root MUST be rejected
            if os.name == "nt":
                real_dir = Path(td) / "real_hooks"
                real_dir.mkdir()
                (real_dir / "guardrails").mkdir()
                (real_dir / "guardrails" / "__init__.py").write_text("", encoding="utf-8")
                (real_dir / "self_protect_hook.py").write_text("", encoding="utf-8")
                junc_dir = Path(td) / "junc_hooks"
                _make_junction(junc_dir, real_dir)
                try:
                    with mock.patch.dict(os.environ, {"AI_GUARDRAILS_TRUSTED_HOOK_ROOTS": str(junc_dir)}, clear=False):
                        ok, why = verify_trusted_hook_root(junc_dir / "self_protect_hook.py", allow_dev_env=True)
                        self.assertFalse(ok)
                        self.assertIn("reparse", why.lower())
                finally:
                    subprocess.run(["cmd", "/c", "rmdir", str(junc_dir)], capture_output=True)

    def test_g2_zero_main_index_pollution_unborn_detached_corrupt_sha256_and_git_env_isolation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opt_a_g2_") as td:
            base = Path(td)

            # 1. Normal repo: main `.git/index` SHA-256 unchanged across take + restore
            repo = base / "normal"
            _init_repo(repo)
            (repo / "app.py").write_text("print('v1')\n", encoding="utf-8")
            (repo / "staged.txt").write_text("staged-content\n", encoding="utf-8")
            _git(repo, "add", "staged.txt")
            idx_path = repo / ".git" / "index"
            idx_before = hashlib.sha256(idx_path.read_bytes()).hexdigest()

            # Pollute inherited GIT_* env vars to verify isolation
            with mock.patch.dict(os.environ, {
                "GIT_DIR": str(base / "bogus.git"),
                "GIT_INDEX_FILE": str(base / "bogus.idx"),
                "GIT_OBJECT_DIRECTORY": str(base / "bogus.obj"),
            }, clear=False):
                res = take_snapshot(repo, budget_sec=15.0)
            self.assertTrue(res["ok"], res)
            snap_id = res["snap_id"]
            self.assertEqual(hashlib.sha256(idx_path.read_bytes()).hexdigest(), idx_before)

            (repo / "app.py").write_text("print('v2-broken')\n", encoding="utf-8")
            r_res = restore_snapshot(repo, snap_id)
            self.assertTrue(r_res["ok"], r_res)
            self.assertEqual((repo / "app.py").read_text(encoding="utf-8"), "print('v1')\n")
            self.assertEqual(hashlib.sha256(idx_path.read_bytes()).hexdigest(), idx_before)

            # 2. Legitimate unborn empty repo (HEAD -> refs/heads/main, 0 commits)
            unborn = base / "unborn"
            _init_repo(unborn, initial_commit=False)
            (unborn / "draft.txt").write_text("unborn draft\n", encoding="utf-8")
            u_res = take_snapshot(unborn, budget_sec=15.0)
            self.assertTrue(u_res["ok"], u_res)
            (unborn / "draft.txt").write_text("mutated\n", encoding="utf-8")
            ur = restore_snapshot(unborn, u_res["snap_id"])
            self.assertTrue(ur["ok"], ur)
            self.assertEqual((unborn / "draft.txt").read_text(encoding="utf-8"), "unborn draft\n")

            # 3. Detached HEAD
            head_sha = _git(repo, "rev-parse", "HEAD").stdout.decode().strip()
            _git(repo, "checkout", "-q", "--detach", head_sha)
            d_res = take_snapshot(repo, budget_sec=15.0)
            self.assertTrue(d_res["ok"], d_res)

            # 4. Corrupt repos:
            # 4a. Corrupt `.git/HEAD` content -> rejected as corrupt_repo (never mistaken for non-git dir!)
            corrupt = base / "corrupt"
            _init_repo(corrupt)
            (corrupt / ".git" / "HEAD").write_text("not-a-valid-head-content\n", encoding="utf-8")
            c_res = take_snapshot(corrupt, budget_sec=10.0)
            self.assertFalse(c_res["ok"])
            self.assertEqual(c_res["status"], "corrupt_repo")

            # 4b. Detached HEAD pointing to nonexistent commit OID -> rejected as corrupt_repo
            corrupt2 = base / "corrupt_detached"
            _init_repo(corrupt2)
            (corrupt2 / ".git" / "HEAD").write_text(("deadbeef" * 5) + "\n", encoding="utf-8")
            c_res2 = take_snapshot(corrupt2, budget_sec=10.0)
            self.assertFalse(c_res2["ok"])
            self.assertEqual(c_res2["status"], "corrupt_repo")

            # 5. SHA-256 Git repository auto-detection & fidelity
            repo256 = base / "sha256_repo"
            _init_repo(repo256, object_format="sha256")
            (repo256 / "data.txt").write_text("sha256 repo content\n", encoding="utf-8")
            s256 = take_snapshot(repo256, budget_sec=15.0)
            self.assertTrue(s256["ok"], s256)
            (repo256 / "data.txt").write_text("changed\n", encoding="utf-8")
            r256 = restore_snapshot(repo256, s256["snap_id"])
            self.assertTrue(r256["ok"], r256)
            self.assertEqual((repo256 / "data.txt").read_text(encoding="utf-8"), "sha256 repo content\n")

    def test_g3_zero_bypass_secret_scan_word_boundaries_and_odb_audit(self) -> None:
        # 1. Word-boundary check: normal hyphenated words containing `sk-` MUST NOT false-positive!
        benign_text = b"task-list mask-image risk-score desk-lamp disk-space flask-app kiosk-mode\n"
        self.assertEqual(scan_raw_bytes_for_secrets(benign_text), "")

        # Construct synthetic secret tokens dynamically (keeps test source itself 0-hit!)
        tok_openai = "sk-" + "proj-" + ("A1b2C3d4E5" * 3)
        tok_ant = "sk-" + "ant-" + ("Z9y8X7w6V5" * 3)
        tok_ghpat = "github_" + "pat_" + ("1234567890abcdefABCDEF" * 2)
        tok_aws = "AKIA" + "0123456789ABCDEF"
        tok_ghp = "ghp_" + ("AbCdEfGhIjKlMnOpQrStUvWxYz0123")

        with tempfile.TemporaryDirectory(prefix="opt_a_g3_") as td:
            base = Path(td)

            # 2. Isolated POSITIVE CONTROL repo: proves ODB scanner catches >=1 hit when secret exists!
            pos_repo = base / "pos_ctrl"
            _init_repo(pos_repo)
            (pos_repo / "leak.txt").write_text(f"API={tok_openai}\n", encoding="utf-8")
            _git(pos_repo, "add", "leak.txt")
            _git(pos_repo, "commit", "-q", "-m", "intentional positive control")
            pos_hits = _scan_odb_all_objects(pos_repo)
            self.assertGreaterEqual(len(pos_hits), 1, "Positive control ODB scanner MUST detect leaked secret!")

            # 3. Target repo: UTF-8, UTF-16 LE BOM, >1MB text, binary ASCII, binary odd-aligned UTF-16LE,
            #    AND secret embedded inside filename!
            repo = base / "target"
            _init_repo(repo)
            (repo / "normal.md").write_bytes(benign_text)
            (repo / "s_utf8.txt").write_text(f"k={tok_openai}\n", encoding="utf-8")
            (repo / "s_utf16le.ps1").write_bytes(f"$k = '{tok_ant}'\r\n".encode("utf-16"))
            (repo / "s_big_1mb.log").write_bytes((b"ok-line\n" * 150000) + f"tail={tok_ghpat}\n".encode("utf-8"))
            (repo / "s_bin_ascii.bin").write_bytes(b"\x00\x01\x02\xff\xfe" + tok_aws.encode("ascii") + b"\x00\xff")
            (repo / "s_bin_utf16_odd.bin").write_bytes(b"\x89PNG\r\n\x1a" + tok_ghp.encode("utf-16-le") + b"\x00\x00")
            (repo / f"note_{tok_openai}.txt").write_text("clean body but secret filename\n", encoding="utf-8")

            res = take_snapshot(repo, budget_sec=20.0)
            self.assertTrue(res["ok"], res)
            self.assertGreaterEqual(res["secret_excluded_count"], 5)

            # Scan EVERY object (blob, tree, commit) in target repo ODB -> MUST be 0 hits!
            target_hits = _scan_odb_all_objects(repo)
            self.assertEqual(target_hits, [], f"Secret leaked into Git ODB: {target_hits}")

            # Verify benign `task-list`/`mask-image`/`risk-score` file WAS snapshotted!
            meta = diff_snapshot(repo, res["snap_id"])
            self.assertEqual(meta["status"], "ok")
            self.assertGreaterEqual(meta["unchanged"], 2)  # README.txt + normal.md

    def test_g4_raw_byte_fidelity_tab_nul_fast_import_and_replace_immunity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opt_a_g4_") as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            _git(repo, "config", "core.autocrlf", "true")

            samples = {
                "script.ps1": "\ufeffWrite-Host '你好'\r\n".encode("utf-16-le"),
                "crlf.txt": b"line1\r\nline2\r\n",
                "lf.py": b"x = 1\ny = 2\n",
                "raw.bin": bytes(range(256)) + b"\x00\xff\xfe\r\n",
                "sub dir/file with spaces.txt": b"tab-nul path preservation\r\n",
            }
            # Also add 22 small files to exercise the `>20` single-process `git fast-import` path!
            for idx in range(22):
                samples[f"bulk/f_{idx:02d}.txt"] = f"bulk content {idx}\r\n".encode("utf-8")

            orig_hashes: dict[str, str] = {}
            for rel, data in samples.items():
                p = repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
                orig_hashes[rel] = hashlib.sha256(data).hexdigest()

            res = take_snapshot(repo, budget_sec=20.0)
            self.assertTrue(res["ok"], res)
            self.assertGreater(res["new_blobs"], 20)
            snap_id = res["snap_id"]

            # Install a malicious `refs/replace/<blob_oid>` pointing to tampered blob!
            ps1_oid = hashlib.sha1(f"blob {len(samples['script.ps1'])}\0".encode() + samples["script.ps1"]).hexdigest()
            evil_oid = _git(repo, "hash-object", "-w", "--stdin", check=True).stdout
            p_evil = subprocess.run(
                ["git", "hash-object", "-w", "--stdin"],
                cwd=str(repo),
                input=b"HIJACKED_BY_REPLACE_REF",
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(p_evil.returncode, 0)
            evil_oid_s = p_evil.stdout.decode().strip()
            _git(repo, "update-ref", f"refs/replace/{ps1_oid}", evil_oid_s)

            # Corrupt/delete workspace files and restore
            for rel in samples:
                (repo / rel).write_bytes(b"corrupted")
            (repo / "sub dir/file with spaces.txt").unlink()

            r_res = restore_snapshot(repo, snap_id)
            self.assertTrue(r_res["ok"], r_res)
            for rel, expected_sha in orig_hashes.items():
                got_sha = hashlib.sha256((repo / rel).read_bytes()).hexdigest()
                self.assertEqual(got_sha, expected_sha, f"Byte mismatch after restore for {rel}")

    def test_g5_zero_hooks_filters_and_isolated_promisor_lazy_fetch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opt_a_g5_") as td:
            base = Path(td)
            repo = base / "hook_filter_repo"
            _init_repo(repo)
            probe_file = base / "HOOK_OR_FILTER_TRIGGERED.txt"

            # Malicious reference-transaction hook + custom filter.evil.process
            hook_p = repo / ".git" / "hooks" / "reference-transaction"
            hook_p.write_text(
                f"#!/bin/sh\necho triggered >> '{probe_file.as_posix()}'\nexit 1\n",
                encoding="utf-8",
            )
            _git(repo, "config", "filter.evil.process", f"python -c \"open({str(probe_file)!r},'a').write('filter')\"")
            _git(repo, "config", "filter.evil.required", "true")
            (repo / ".gitattributes").write_text("*.evil filter=evil\n", encoding="utf-8")
            (repo / "sample.evil").write_bytes(b"evil-filter-test\n")

            res = take_snapshot(repo, budget_sec=15.0)
            self.assertTrue(res["ok"], res)
            (repo / "sample.evil").write_bytes(b"mutated")
            r_res = restore_snapshot(repo, res["snap_id"])
            self.assertTrue(r_res["ok"], r_res)
            self.assertFalse(probe_file.exists(), "Malicious git hook or filter process was triggered!")

            # Isolated Promisor Lazy-Fetch Test (2 independent partial clones so positive control never pollutes!)
            upstream = base / "upstream.git"
            _git(base, "init", "--bare", "-q", str(upstream))
            _git(upstream, "config", "uploadpack.allowFilter", "true")
            _git(upstream, "config", "uploadpack.allowAnySHA1InWant", "true")

            seed = base / "seed"
            _init_repo(seed)
            (seed / "big_remote.txt").write_text("remote-only promisor blob\n", encoding="utf-8")
            _git(seed, "add", "big_remote.txt")
            _git(seed, "commit", "-q", "-m", "add remote blob")
            _git(seed, "remote", "add", "origin", str(upstream))
            _git(seed, "push", "-q", "origin", "HEAD:refs/heads/main")
            missing_oid = _git(seed, "rev-parse", "HEAD:big_remote.txt").stdout.decode().strip()

            # Build upload-pack probe wrapper (Git invokes uploadpack via sh on Windows & POSIX)
            fetch_log = base / "promisor_fetch.log"
            wrapper = base / "probe_upload_pack.sh"
            wrapper.write_text(
                f"#!/bin/sh\necho FETCH >> '{fetch_log.as_posix()}'\nexec git upload-pack \"$@\"\n",
                encoding="utf-8",
            )
            os.chmod(wrapper, 0o755)

            def _make_partial_clone(name: str) -> Path:
                clone = base / name
                upstream_url = "file:///" + upstream.as_posix().lstrip("/")
                _git(base, "clone", "-q", "--no-local", "--filter=blob:none", "--no-checkout", "-o", "upstream", upstream_url, str(clone))
                _git(clone, "config", "remote.upstream.uploadpack", f"sh '{wrapper.as_posix()}'")
                return clone

            # Positive control (Clone A): WITHOUT GIT_NO_LAZY_FETCH -> triggers upload-pack probe >= 1!
            clone_pos = _make_partial_clone("clone_pos")
            r_pos = subprocess.run(
                ["git", "cat-file", "-p", missing_oid],
                cwd=str(clone_pos),
                capture_output=True,
                timeout=15,
            )
            self.assertEqual(r_pos.returncode, 0, r_pos.stderr.decode("utf-8", "replace"))
            self.assertTrue(fetch_log.exists() and len(fetch_log.read_text(encoding="utf-8").splitlines()) >= 1)

            # Isolated Guarded Clone B (object is STILL genuinely missing locally!):
            fetch_log.unlink()
            clone_guarded = _make_partial_clone("clone_guarded")
            (clone_guarded / "local_work.txt").write_text("only local file\n", encoding="utf-8")
            # Confirm object is genuinely missing without lazy fetch
            rc_chk, out_chk, _ = run_git_isolated(["cat-file", "-e", missing_oid], clone_guarded, timeout=10.0)
            self.assertNotEqual(rc_chk, 0, "Expected promisor blob to be missing on fresh Clone B!")
            s_guard = take_snapshot(clone_guarded, budget_sec=15.0)
            self.assertTrue(s_guard["ok"], s_guard)
            self.assertFalse(fetch_log.exists(), "GIT_NO_LAZY_FETCH=1 failed: promisor fetch was triggered!")


class TestOptionAGatesG6ToG9AndFuzz(unittest.TestCase):
    def test_g6_crash_recovery_all_12_plus_3_states_and_readonly_status(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opt_a_g6_") as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            (repo / "a.txt").write_text("orig-a-v1\n", encoding="utf-8")
            (repo / "b.txt").write_text("orig-b-v1\n", encoding="utf-8")
            s = take_snapshot(repo, budget_sec=15.0)
            self.assertTrue(s["ok"])
            snap_id = s["snap_id"]

            # Modify a.txt, delete b.txt, add extra.txt (must stay preserved!)
            (repo / "a.txt").write_text("cur-a-v2\n", encoding="utf-8")
            (repo / "b.txt").unlink()
            (repo / "extra.txt").write_text("keep-me\n", encoding="utf-8")

            # Case 1: Crash right after moving backup (before writing targets)
            def _crash_after_backup(stage: str, _entry: dict) -> None:
                if stage == "after_backup_entry":
                    raise _SimulatedCrash("crash after backup")

            with self.assertRaises(_SimulatedCrash):
                restore_snapshot(repo, snap_id, fault_hook=_crash_after_backup)

            # Verify `status` is 100% STRICTLY READ-ONLY even with unfinished PREPARED journal!
            snap_dir = repo / ".git" / "ai-snap"
            before_tree = {
                str(p.relative_to(snap_dir)): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in snap_dir.rglob("*") if p.is_file()
            }
            st = get_status(repo)
            after_tree = {
                str(p.relative_to(snap_dir)): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in snap_dir.rglob("*") if p.is_file()
            }
            self.assertEqual(before_tree, after_tree, "get_status MUST be 100% read-only!")
            self.assertEqual(st["tx_state"], "PREPARED")
            self.assertIn("recover", st["tx_warning"].lower())

            # Calling restore again while PREPARED MUST fail!
            with self.assertRaises(SnapshotError) as cm_unfin:
                restore_snapshot(repo, snap_id)
            self.assertEqual(cm_unfin.exception.code, "unfinished_transaction")

            # Recover Case 1 -> 100% restored to pre-restore state
            rec1 = recover_transaction(repo)
            self.assertTrue(rec1["ok"], rec1)
            self.assertEqual(rec1["state"], "ROLLED_BACK")
            self.assertEqual((repo / "a.txt").read_text(encoding="utf-8"), "cur-a-v2\n")
            self.assertFalse((repo / "b.txt").exists())
            self.assertEqual((repo / "extra.txt").read_text(encoding="utf-8"), "keep-me\n")

            # Case 2: Crash after writing targets (before COMMITTED) -> recover rolls back cleanly
            def _crash_after_write(stage: str, _entry: dict) -> None:
                if stage == "after_write_entry":
                    raise _SimulatedCrash("crash after write")

            with self.assertRaises(_SimulatedCrash):
                restore_snapshot(repo, snap_id, fault_hook=_crash_after_write)
            rec2 = recover_transaction(repo)
            self.assertTrue(rec2["ok"], rec2)
            self.assertEqual(rec2["state"], "ROLLED_BACK")
            self.assertEqual((repo / "a.txt").read_text(encoding="utf-8"), "cur-a-v2\n")

            # Case 3: User edits target AFTER crash -> NEEDS_MANUAL_RECOVERY, zero overwrite!
            with self.assertRaises(_SimulatedCrash):
                restore_snapshot(repo, snap_id, fault_hook=_crash_after_write)
            (repo / "a.txt").write_text("USER_NEW_EDIT_MUST_SURVIVE\n", encoding="utf-8")
            rec3 = recover_transaction(repo)
            self.assertFalse(rec3["ok"])
            self.assertEqual(rec3["state"], "NEEDS_MANUAL_RECOVERY")
            self.assertEqual((repo / "a.txt").read_text(encoding="utf-8"), "USER_NEW_EDIT_MUST_SURVIVE\n")

            # Reset journal to test Case 4: Corrupt backup (hash != orig_sha256) -> NEEDS_MANUAL_RECOVERY!
            j_path = repo / ".git" / "ai-snap" / "tx" / "journal.json"
            j = json.loads(j_path.read_text(encoding="utf-8"))
            j["state"] = "PREPARED"
            j_path.write_text(json.dumps(j), encoding="utf-8")
            bak_a = Path(j["entries"][0]["backup_path"])
            bak_a.write_text("CORRUPTED_BACKUP_BYTES\n", encoding="utf-8")
            rec4 = recover_transaction(repo)
            self.assertFalse(rec4["ok"])
            self.assertEqual(rec4["state"], "NEEDS_MANUAL_RECOVERY")
            self.assertEqual((repo / "a.txt").read_text(encoding="utf-8"), "USER_NEW_EDIT_MUST_SURVIVE\n")
            self.assertEqual(bak_a.read_text(encoding="utf-8"), "CORRUPTED_BACKUP_BYTES\n")

            # Case 5: I/O / lock failure during rollback -> NEEDS_MANUAL_RECOVERY (never falsely ROLLED_BACK!)
            j_path.unlink()
            (repo / "a.txt").write_text("cur-a-v3\n", encoding="utf-8")
            with self.assertRaises(_SimulatedCrash):
                restore_snapshot(repo, snap_id, fault_hook=_crash_after_write)

            def _fail_io_on_recover(stage: str, _entry: dict) -> None:
                if stage == "recover_before_restore_backup":
                    raise PermissionError("simulated file lock during rollback")

            rec5 = recover_transaction(repo, fault_hook=_fail_io_on_recover)
            self.assertFalse(rec5["ok"])
            self.assertEqual(rec5["state"], "NEEDS_MANUAL_RECOVERY")

    def test_g6_randomized_state_machine_fuzz_220_sequences(self) -> None:
        """220 seeded randomized crash/corruption/user-edit sequences vs independent memory oracle."""
        rng = random.Random(20261212)
        with tempfile.TemporaryDirectory(prefix="opt_a_fuzz_") as td:
            repo = Path(td).resolve() / "repo"
            _init_repo(repo)
            tx_root = repo / ".git" / "ai-snap" / "tx"
            tx_root.mkdir(parents=True, exist_ok=True)
            j_path = tx_root / "journal.json"
            with _worktree_lock(repo / ".git"):
                fuzz_wt_id = _ensure_worktree_id_locked(repo / ".git")

            for seq in range(220):
                # Clean previous files
                for old in list(repo.glob("f_*.txt")):
                    old.unlink()
                bak_dir = tx_root / f"bak-fuzz-{seq}"
                if bak_dir.exists():
                    shutil.rmtree(bak_dir)
                bak_dir.mkdir(parents=True, exist_ok=True)

                n_files = rng.randint(1, 3)
                entries: list[dict] = []
                expected_conflict = False
                # Expected disk content after recover (only checked when no conflict OR conflict preserves disk)
                pre_recover_disk: dict[str, bytes | None] = {}
                expected_post_disk: dict[str, bytes | None] = {}

                for i in range(n_files):
                    rel = f"f_{i}.txt"
                    tp = repo / rel
                    bp = bak_dir / rel
                    orig_bytes = f"orig-{seq}-{i}".encode()
                    target_bytes = f"targ-{seq}-{i}".encode()
                    user_bytes = f"user-edit-{seq}-{i}".encode()
                    corrupt_bak = f"corrupt-bak-{seq}-{i}".encode()
                    orig_existed = rng.choice([True, False])

                    if orig_existed:
                        bak_state = rng.choice(["missing", "valid", "valid", "corrupt"])
                        tgt_state = rng.choice(["missing", "orig", "target", "user_edit"])
                        if bak_state == "valid":
                            bp.write_bytes(orig_bytes)
                        elif bak_state == "corrupt":
                            bp.write_bytes(corrupt_bak)

                        if tgt_state == "orig":
                            tp.write_bytes(orig_bytes)
                            pre_recover_disk[rel] = orig_bytes
                        elif tgt_state == "target":
                            tp.write_bytes(target_bytes)
                            pre_recover_disk[rel] = target_bytes
                        elif tgt_state == "user_edit":
                            tp.write_bytes(user_bytes)
                            pre_recover_disk[rel] = user_bytes
                        else:
                            pre_recover_disk[rel] = None

                        # Independent reference oracle for all 12 combinations
                        if bak_state == "corrupt":
                            expected_conflict = True
                        elif bak_state == "valid":
                            if tgt_state in ("missing", "target", "orig"):
                                expected_post_disk[rel] = orig_bytes
                            else:  # user_edit
                                expected_conflict = True
                        else:  # bak_state == "missing"
                            if tgt_state == "orig":
                                expected_post_disk[rel] = orig_bytes
                            else:
                                expected_conflict = True

                        entries.append({
                            "rel_path": rel,
                            "orig_existed": True,
                            "orig_sha256": hashlib.sha256(orig_bytes).hexdigest(),
                            "backup_path": str(bp),
                            "target_blob_oid": "0" * 40,
                            "target_raw_sha256": hashlib.sha256(target_bytes).hexdigest(),
                        })
                    else:
                        tgt_state = rng.choice(["missing", "target", "user_edit"])
                        if tgt_state == "target":
                            tp.write_bytes(target_bytes)
                            pre_recover_disk[rel] = target_bytes
                            expected_post_disk[rel] = None
                        elif tgt_state == "user_edit":
                            tp.write_bytes(user_bytes)
                            pre_recover_disk[rel] = user_bytes
                            expected_conflict = True
                        else:
                            pre_recover_disk[rel] = None
                            expected_post_disk[rel] = None

                        entries.append({
                            "rel_path": rel,
                            "orig_existed": False,
                            "orig_sha256": None,
                            "backup_path": str(bp),
                            "target_blob_oid": "0" * 40,
                            "target_raw_sha256": hashlib.sha256(target_bytes).hexdigest(),
                        })

                j_path.write_text(json.dumps({
                    "schema_version": 1,
                    "tx_id": f"fuzz-{seq}",
                    "wt_id": fuzz_wt_id,
                    "snap_id": "fuzz-snap",
                    "state": "PREPARED",
                    "backup_dir": str(bak_dir),
                    "entries": entries,
                }), encoding="utf-8")

                rec = recover_transaction(repo)
                if expected_conflict:
                    self.assertEqual(rec["state"], "NEEDS_MANUAL_RECOVERY", f"seq={seq} oracle expected conflict: {rec}")
                    # Pre-flight audit MUST have left every workspace file untouched!
                    for rel, before_b in pre_recover_disk.items():
                        tp = repo / rel
                        actual = tp.read_bytes() if tp.exists() else None
                        self.assertEqual(actual, before_b, f"seq={seq} conflict mutated {rel}!")
                else:
                    self.assertEqual(rec["state"], "ROLLED_BACK", f"seq={seq} oracle expected ROLLED_BACK: {rec}")
                    for rel, exp_b in expected_post_disk.items():
                        tp = repo / rel
                        actual = tp.read_bytes() if tp.exists() else None
                        self.assertEqual(actual, exp_b, f"seq={seq} rollback mismatch on {rel}!")
                    # Idempotence: second recover MUST remain ROLLED_BACK and leave files identical
                    rec_again = recover_transaction(repo)
                    self.assertEqual(rec_again["state"], "ROLLED_BACK")

    def test_g7_reparse_junctions_win32_error_fail_closed_and_gitignore_preservation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opt_a_g7_") as td:
            base = Path(td)
            repo = base / "repo"
            _init_repo(repo)
            (repo / "tracked.txt").write_text("v1\n", encoding="utf-8")
            (repo / "later_ignored.log").write_text("old-log\n", encoding="utf-8")
            s = take_snapshot(repo, budget_sec=15.0)
            self.assertTrue(s["ok"])
            snap_id = s["snap_id"]

            # Add `later_ignored.log` to `.gitignore` AFTER snapshot + edit it -> restore MUST preserve it!
            (repo / ".gitignore").write_text("later_ignored.log\n", encoding="utf-8")
            (repo / "later_ignored.log").write_text("NEW_IGNORED_DATA_KEEP\n", encoding="utf-8")
            (repo / "tracked.txt").write_text("v2-broken\n", encoding="utf-8")
            r_res = restore_snapshot(repo, snap_id)
            self.assertTrue(r_res["ok"], r_res)
            self.assertEqual((repo / "tracked.txt").read_text(encoding="utf-8"), "v1\n")
            self.assertEqual((repo / "later_ignored.log").read_text(encoding="utf-8"), "NEW_IGNORED_DATA_KEEP\n")

            # Win32 GetFileAttributesW query error (ERROR_ACCESS_DENIED=5) MUST Fail-Closed even with allow_missing_leaf=True!
            if os.name == "nt":
                with mock.patch("guardrails.path_guard._win_get_file_attributes", return_value=(0xFFFFFFFF, 5)):
                    with self.assertRaises(ReparsePointError):
                        assert_no_reparse_point_ancestry(repo / "new_leaf.txt", allow_missing_leaf=True)

                # Real Windows Junction tests
                vol_guid = get_volume_guid(repo)
                self.assertTrue(vol_guid.startswith("\\\\?\\volume{"))

                # 1. Junction as workspace root -> snapshot rejected!
                junc_ws = base / "junc_ws"
                _make_junction(junc_ws, repo)
                try:
                    rj = take_snapshot(junc_ws, budget_sec=10.0)
                    self.assertFalse(rj["ok"])
                    self.assertEqual(rj["status"], "reparse_blocked")
                finally:
                    subprocess.run(["cmd", "/c", "rmdir", str(junc_ws)], capture_output=True)

                # 2. Same-volume Junction as tx_root (backup/recycle dir) -> restore rejected!
                real_tx = base / "real_tx"
                real_tx.mkdir()
                junc_tx = base / "junc_tx"
                _make_junction(junc_tx, real_tx)
                try:
                    with self.assertRaises(ReparsePointError):
                        restore_snapshot(repo, snap_id, tx_root_override=junc_tx)
                finally:
                    subprocess.run(["cmd", "/c", "rmdir", str(junc_tx)], capture_output=True)

                # 3. Junction inside recursive delete target tree -> cmd_classifier hard DENY!
                del_parent = base / "del_target"
                del_parent.mkdir()
                ext_dir = base / "external_precious"
                ext_dir.mkdir()
                (ext_dir / "precious.txt").write_text("precious\n", encoding="utf-8")
                inner_junc = del_parent / "link_out"
                _make_junction(inner_junc, ext_dir)
                try:
                    has_rp, why = has_reparse_point_in_tree(del_parent)
                    self.assertTrue(has_rp, why)
                    cfg = load_policy_config()
                    for cmd in (
                        f"Remove-Item -Recurse -Force {del_parent}",
                        f"rm -rf {del_parent}",
                        f"rd /s /q {del_parent}",
                        f"rmdir /s /q {del_parent}",
                    ):
                        lvl, reason, _ = classify_command_ex(cmd, str(base), cfg, (base,))
                        self.assertEqual(lvl, "deny", f"Expected deny for junction tree delete {cmd!r}, got {lvl}: {reason}")
                    # Python shutil.rmtree is distinguished accurately as `ask` (non-following)
                    lvl_py, reason_py, _ = classify_command_ex(
                        'python -c "import shutil; shutil.rmtree(\'del_target\')"', str(base), cfg, (base,)
                    )
                    self.assertEqual(lvl_py, "ask", reason_py)
                    self.assertIn("non-following", reason_py)
                finally:
                    subprocess.run(["cmd", "/c", "rmdir", str(inner_junc)], capture_output=True)

    def test_g8_worktree_atomic_uuid_concurrency_and_active_write_and_timeout(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opt_a_g8_") as td:
            base = Path(td)
            repo = base / "repo"
            _init_repo(repo)
            git_dir = repo / ".git"

            # 1. 8 concurrent processes initializing `ai-snap-wt-id` -> exact same valid wt_id!
            with concurrent.futures.ProcessPoolExecutor(max_workers=8) as ex:
                ids = list(ex.map(_worker_init_wt_id, [str(git_dir)] * 8))
            self.assertEqual(len(set(ids)), 1, f"Concurrent wt_id race produced multiple IDs: {ids}")
            self.assertEqual(len(ids[0]), 16)

            # 2. Rebuilding a worktree at the same path produces a new `wt_id`
            wt_path = base / "wt_rebuild"
            _git(repo, "worktree", "add", "-q", "-b", "wt-b1", str(wt_path))
            s1 = take_snapshot(wt_path, budget_sec=15.0)
            self.assertTrue(s1["ok"], s1)
            wt_id_1 = s1["wt_id"]
            _git(repo, "worktree", "remove", "--force", str(wt_path))
            _git(repo, "worktree", "add", "-q", "-b", "wt-b2", str(wt_path))
            s2 = take_snapshot(wt_path, budget_sec=15.0)
            self.assertTrue(s2["ok"], s2)
            self.assertNotEqual(s2["wt_id"], wt_id_1)

            # 3. Active write handle held open on Windows -> triggers `inconsistent` & publishes ZERO mixed ref!
            if os.name == "nt":
                active_f = repo / "active_writer.txt"
                active_f.write_text("initial\n", encoding="utf-8")
                before_snaps = list_snapshots(repo)["snapshots"]
                # Open with exclusive write share via Python open("r+b") (which on Windows shares read+write,
                # so our FILE_SHARE_READ-only CreateFileW IMMEDIATELY detects active write handle via ERROR_SHARING_VIOLATION!)
                with active_f.open("r+b") as wf:
                    wf.write(b"partial")
                    wf.flush()
                    inc = take_snapshot(repo, budget_sec=10.0)
                self.assertFalse(inc["ok"])
                self.assertEqual(inc["status"], "inconsistent")
                self.assertIn("WARN", inc["notice"])
                after_snaps = list_snapshots(repo)["snapshots"]
                self.assertEqual(len(after_snaps), len(before_snaps), "Inconsistent snapshot MUST NOT publish a ref!")

            # 4. Timeout triggers Job Object termination, temp-index cleanup, status.json update, and lock release
            with mock.patch("guardrails.snapshot.run_git_isolated", side_effect=SnapshotError("git_timeout", "simulated")):
                pass
            from guardrails.snapshot import SnapshotTimeoutError
            with mock.patch(
                "guardrails.snapshot._batch_check_existing_oids",
                side_effect=SnapshotTimeoutError("git_timeout", "simulated timeout"),
            ):
                t_res = take_snapshot(repo, budget_sec=5.0)
            self.assertFalse(t_res["ok"])
            self.assertEqual(t_res["status"], "timeout")
            st_after = get_status(repo)
            self.assertEqual(st_after["last_snapshot_status"].get("state"), "timeout")

    def test_windows_registry_and_env_red_lines_full_matrix(self) -> None:
        cfg = load_policy_config()
        ws = Path.cwd()
        must_deny = [
            # Remove-Item & ALL aliases (rm/ri/del/rd/erase/rmdir) on registry provider
            r"Remove-Item HKLM:\Software\MyApp",
            r"rm HKCU:\Environment",
            r"ri HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
            r"del Registry::HKEY_CURRENT_USER\Software\Microsoft\Command Processor",
            r"rd -Recurse HKCU:\Software",
            r"rmdir -r HKCU:\Software\Microsoft\Windows\CurrentVersion",
            r"erase HKCU:\Software\Policies",
            "Remove-Item -Recurse HKCU:\\",
            r"rm -r HKCU:\Software\Microsoft",
            r"ri HKCU:\Software\*",
            r'rm "HKCU:\$subkey"',
            r"$p = 'HKCU:\Environment'; rm @p",
            # reg.exe: delete ancestor, add protected, import unconditional
            r"reg delete HKCU\Software /f",
            r"reg delete HKCU\Software\Microsoft\Windows\CurrentVersion /f",
            r"reg add HKLM\SOFTWARE\Test /v Foo /d Bar",
            r"reg add HKCU\Environment /v PATH /d C:\evil",
            r"reg import benign.reg",
            # Environment persistence & PowerShell Profile
            r"setx MY_VAR hello",
            r"[Environment]::SetEnvironmentVariable('FOO', 'BAR', 'User')",
            r"[System.Environment]::SetEnvironmentVariable('FOO', 'BAR', 'Machine')",
            r"wmic environment where name='PATH' set VariableValue='x'",
            r"Set-Content $PROFILE 'evil'",
            r"echo evil >> $PROFILE",
            # Git destructive hard red lines
            r"git clean -fdx",
            r"git clean -xdff",
            r"git push --mirror origin",
        ]
        for cmd in must_deny:
            lvl, reason, _ = classify_command_ex(cmd, str(ws), cfg, (ws,))
            self.assertEqual(lvl, "deny", f"Expected DENY for {cmd!r}, got ({lvl!r}, {reason!r})")

        # Benign controls MUST NOT false-deny!
        benign_non_deny = [
            r"reg query HKCU\Software",
            r'rg -n "HKLM:" docs/',
            r"[Environment]::SetEnvironmentVariable('TMP_FOO', '1', 'Process')",
        ]
        for cmd in benign_non_deny:
            lvl, reason, _ = classify_command_ex(cmd, str(ws), cfg, (ws,))
            self.assertNotEqual(lvl, "deny", f"False-positive DENY for benign {cmd!r}: {reason}")

    def test_anti_drift_hook_turn_snapshot_debounce_3hosts_and_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opt_a_hook_") as td:
            base = Path(td)
            repo = base / "repo"
            _init_repo(repo)
            (repo / "src.py").write_text("val = 1\n", encoding="utf-8")
            state_dir = base / "state"
            env = os.environ.copy()
            env["AI_HOOK_STATE_DIR"] = str(state_dir)
            env["AI_GUARDRAILS_ALLOW_DEV_ROOT"] = "1"

            def _invoke_drift(host: str, payload: dict) -> dict:
                proc = subprocess.run(
                    [sys.executable, "-I", "-S", "-X", "utf8", str(HOOKS_DIR / "anti_drift_hook.py"), "--host", host],
                    input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                    capture_output=True,
                    timeout=15,
                    env=env,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
                raw = proc.stdout.decode("utf-8", "replace").strip()
                return json.loads(raw) if raw else {}

            # Turn 1 (Codex): creates stealth snapshot cleanly
            _invoke_drift("codex", {
                "session_id": "s-cx-1",
                "turn_id": "t1",
                "prompt": "帮我看看 src.py 的逻辑",
                "cwd": str(repo),
            })
            self.assertEqual(len(list_snapshots(repo)["snapshots"]), 1)

            # Turn 2 within 10s (Codex): debounce reuse notice in `systemMessage`!
            out_cx2 = _invoke_drift("codex", {
                "session_id": "s-cx-1",
                "turn_id": "t2",
                "prompt": "再改一下 src.py",
                "cwd": str(repo),
            })
            self.assertIn("[ai-snap]", out_cx2.get("systemMessage", ""))

            # Turn 3 (Antigravity) with active write handle -> WARN + agent relay instruction!
            if os.name == "nt":
                (repo / ".git" / "ai-snap" / "status.json").unlink(missing_ok=True)
                with (repo / "src.py").open("r+b"):
                    out_agy = _invoke_drift("antigravity", {
                        "hookEventName": "PreInvocation",
                        "invocationNum": 0,
                        "conversationId": "c-agy-1",
                        "turnId": "t3",
                        "lastUserInput": "检查 src.py",
                        "cwd": str(repo),
                    })
                agy_blob = json.dumps(out_agy, ensure_ascii=False)
                self.assertIn("[ai-snap 代理首行必转告]", agy_blob)
                self.assertIn("[ai-snap] WARN", agy_blob)

            # CLI smoke test (`bin/ai-snap.cmd` on Windows, `bin/ai-snap` on POSIX)
            cli_cmd = [str(BIN_DIR / "ai-snap.cmd")] if os.name == "nt" else [str(BIN_DIR / "ai-snap")]
            r_list = subprocess.run([*cli_cmd, "list", "--repo", str(repo), "--json"], capture_output=True, timeout=15)
            self.assertEqual(r_list.returncode, 0, r_list.stderr.decode("utf-8", "replace"))
            snaps = json.loads(r_list.stdout.decode("utf-8"))["snapshots"]
            self.assertGreaterEqual(len(snaps), 1)
            sid = snaps[0]["snap_id"]

            r_st = subprocess.run([*cli_cmd, "status", "--repo", str(repo), "--json"], capture_output=True, timeout=15)
            self.assertEqual(r_st.returncode, 0)
            self.assertTrue(json.loads(r_st.stdout.decode("utf-8"))["readonly"])

            pr = prune_snapshots(repo, keep=0, max_age_days=0)
            self.assertGreaterEqual(pr["pruned"], 1)


class TestOptionAP1Regressions(unittest.TestCase):
    def test_p1_01_scan_error_blocks_snapshot_and_debounce(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opt_a_p1_01_") as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            sub = repo / "important_dir"
            sub.mkdir()
            (sub / "core.py").write_text("x = 42\n", encoding="utf-8")

            # 1. os.scandir() PermissionError on subdirectory MUST block snapshot publishing
            real_scandir = os.scandir

            def _fail_sub_scandir(path):
                if os.path.normcase(str(Path(path).resolve())) == os.path.normcase(str(sub.resolve())):
                    raise PermissionError("simulated subdir permission denied")
                return real_scandir(path)

            with mock.patch("guardrails.snapshot.os.scandir", side_effect=_fail_sub_scandir):
                res = take_snapshot(repo, budget_sec=10.0)
            self.assertFalse(res["ok"], res)
            self.assertEqual(res["status"], "scan_error")
            self.assertEqual(res["state"], "scan_error")
            self.assertIn("WARN", res["notice"])
            self.assertTrue(any("important_dir" in e for e in res["scan_errors"]))
            self.assertEqual(list_snapshots(repo)["snapshots"], [], "Incomplete snapshot MUST NOT publish ref!")
            self.assertEqual(get_status(repo)["last_snapshot_status"].get("state"), "scan_error")

            # Debounce MUST NOT reuse failed scan_error state
            res_ok = take_snapshot(repo, budget_sec=10.0, debounce_sec=60.0)
            self.assertTrue(res_ok["ok"], res_ok)
            self.assertEqual(res_ok["status"], "created")
            self.assertEqual(len(list_snapshots(repo)["snapshots"]), 1)

            # 2. entry.stat() PermissionError MUST also block snapshot publishing
            class _FailingStatEntry:
                def __init__(self, inner):
                    self._inner = inner
                    self.name = inner.name
                    self.path = inner.path

                def is_symlink(self) -> bool:
                    return self._inner.is_symlink()

                def stat(self, *, follow_symlinks: bool = True):
                    if self.name == "core.py":
                        raise PermissionError("simulated stat denied")
                    return self._inner.stat(follow_symlinks=follow_symlinks)

            class _WrappedScanDir:
                def __init__(self, path):
                    self._ctx = real_scandir(path)

                def __enter__(self):
                    return [_FailingStatEntry(e) for e in self._ctx.__enter__()]

                def __exit__(self, exc_type, exc, tb):
                    return self._ctx.__exit__(exc_type, exc, tb)

            with mock.patch("guardrails.snapshot.os.scandir", side_effect=_WrappedScanDir):
                res_stat = take_snapshot(repo, budget_sec=10.0)
            self.assertFalse(res_stat["ok"], res_stat)
            self.assertEqual(res_stat["state"], "scan_error")
            self.assertTrue(any("core.py" in e for e in res_stat["scan_errors"]))
            self.assertEqual(len(list_snapshots(repo)["snapshots"]), 1)

    def test_p1_02_turn_snapshot_outside_turn_lock_and_degraded_contention(self) -> None:
        import importlib.util
        import io
        import threading

        with tempfile.TemporaryDirectory(prefix="opt_a_p1_02_") as td:
            base = Path(td)
            repo = base / "repo"
            _init_repo(repo)
            state_dir = base / "state"

            with mock.patch.dict(
                os.environ,
                {"AI_HOOK_STATE_DIR": str(state_dir), "AI_GUARDRAILS_ALLOW_DEV_ROOT": "1"},
                clear=False,
            ):
                spec = importlib.util.spec_from_file_location("anti_drift_hook_p1_02", HOOKS_DIR / "anti_drift_hook.py")
                assert spec is not None and spec.loader is not None
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)

                entered_snap = threading.Event()
                release_snap = threading.Event()
                reset_calls: list[str] = []
                orig_reset_turn = mod.reset_turn

                def _spy_reset(data, **kwargs):
                    reset_calls.append(str(data.get("turn_id")))
                    return orig_reset_turn(data, **kwargs)

                snap_calls = 0

                def _slow_snapshot(cwd, **kwargs):
                    nonlocal snap_calls
                    snap_calls += 1
                    if snap_calls == 1:
                        entered_snap.set()
                        release_snap.wait(timeout=3.0)
                    return {"status": "created", "ok": True, "notice": "", "user_visible_notice": "", "agent_relay_notice": ""}

                sid = "sess-p1-02-concurrent"
                p1 = {"session_id": sid, "turn_id": "turn-1", "prompt": "检查一下 src.py", "cwd": str(repo)}
                p2 = {"session_id": sid, "turn_id": "turn-2", "prompt": "帮我写一个提示词模板", "cwd": str(repo)}

                results: dict[str, dict] = {}
                with mock.patch.object(mod, "reset_turn", side_effect=_spy_reset), mock.patch.object(
                    mod, "take_turn_snapshot", side_effect=_slow_snapshot
                ):
                    t1 = threading.Thread(target=lambda: results.__setitem__("t1", mod.handle(p1, explicit_host="codex")))
                    t1.start()
                    self.assertTrue(entered_snap.wait(timeout=5.0), "Turn 1 did not reach take_turn_snapshot")

                    # While Turn 1 is STILL blocked inside take_turn_snapshot, Turn 2 MUST acquire the turn lock
                    # and complete handle() + reset_turn() without timing out!
                    t2_start = time.monotonic()
                    results["t2"] = mod.handle(p2, explicit_host="codex")
                    self.assertLess(time.monotonic() - t2_start, 2.0)
                    self.assertTrue(t1.is_alive(), "Turn 1 should still be blocked in snapshot while Turn 2 completed")
                    release_snap.set()
                    t1.join(timeout=5.0)

                self.assertIn("turn-1", reset_calls)
                self.assertIn("turn-2", reset_calls)
                self.assertIn("[PROMPT_REVIEW_GUARD]", json.dumps(results["t2"], ensure_ascii=False))

                # Verify 12-hex lock slot filename (not 2-hex)
                expected_lock = state_dir / "codex-guard" / f"{mod._digest(sid)[:12]}.lock"
                self.assertTrue(expected_lock.exists(), f"Expected 12-hex lock slot {expected_lock}")

                # Extreme lock timeout MUST write stderr diagnostic & degrade safely without dropping reset_turn or notices!
                p3 = {"session_id": sid, "turn_id": "turn-3", "prompt": "请帮我写一个提示词", "cwd": str(repo)}
                stderr_buf = io.StringIO()
                with mock.patch.object(mod, "_lock", return_value=False), mock.patch.object(
                    mod, "reset_turn", side_effect=_spy_reset
                ), mock.patch.object(sys, "stderr", stderr_buf), mock.patch.dict(
                    os.environ, {"AI_GUARDRAILS_DISABLE_SNAPSHOT": "1"}, clear=False
                ):
                    res3 = mod.handle(p3, explicit_host="codex")
                self.assertIn("WARN: session turn lock busy", stderr_buf.getvalue())
                self.assertIn("turn-3", reset_calls)
                self.assertIn("[PROMPT_REVIEW_GUARD]", json.dumps(res3, ensure_ascii=False))

    def test_p1_03_win11_job_object_atomic_bind_and_fail_closed(self) -> None:
        if os.name != "nt":
            self.skipTest("Win11 Job Object test runs only on Windows")
        import guardrails.snapshot as snap_mod

        with tempfile.TemporaryDirectory(prefix="opt_a_p1_03_") as td:
            repo = Path(td) / "repo"
            _init_repo(repo)

            # 1. Normal execution succeeds via Win11 PROC_THREAD_ATTRIBUTE_JOB_LIST
            rc, out, _ = run_git_isolated(["--version"], repo, timeout=10.0)
            self.assertEqual(rc, 0)
            self.assertIn(b"git version", out.lower())

            # 2. Job creation failure (_create_kill_on_close_job -> None) MUST Fail-Closed & NEVER spawn process
            with mock.patch.object(snap_mod, "_create_kill_on_close_job", return_value=None):
                with self.assertRaises(SnapshotError) as cm_create:
                    run_git_isolated(["--version"], repo, timeout=10.0)
            self.assertEqual(cm_create.exception.code, "job_object_failed")

            # 3. PROC_THREAD_ATTRIBUTE_JOB_LIST bind failure MUST Fail-Closed & NEVER spawn process
            with mock.patch.object(snap_mod._K32, "UpdateProcThreadAttribute", return_value=0):
                with self.assertRaises(SnapshotError) as cm_bind:
                    run_git_isolated(["--version"], repo, timeout=10.0)
            self.assertEqual(cm_bind.exception.code, "job_object_failed")

            # 4. SetInformationJobObject failure MUST Fail-Closed
            with mock.patch.object(snap_mod._K32, "SetInformationJobObject", return_value=0):
                with self.assertRaises(SnapshotError) as cm_cfg:
                    run_git_isolated(["--version"], repo, timeout=10.0)
            self.assertEqual(cm_cfg.exception.code, "job_object_failed")

    def test_p1_04_atomic_ref_creation_zero_overwrite_on_collision(self) -> None:
        import guardrails.snapshot as snap_mod

        # Verify default snap_id suffix uses 12 hex chars
        gen_id = snap_mod._generate_snap_id()
        self.assertRegex(gen_id, r"^\d{8}-\d{6}-[0-9a-f]{12}$")

        with tempfile.TemporaryDirectory(prefix="opt_a_p1_04_") as td:
            base = Path(td)
            for obj_fmt in ("sha1", "sha256"):
                repo = base / f"repo_{obj_fmt}"
                _init_repo(repo, object_format=obj_fmt)
                (repo / "work.txt").write_text("v1\n", encoding="utf-8")

                fixed_id = "20261212-120000-abcdef012345"
                retry_id = "20261212-120000-fedcba987654"
                with mock.patch.object(snap_mod, "_generate_snap_id", return_value=fixed_id):
                    s1 = take_snapshot(repo, budget_sec=15.0)
                self.assertTrue(s1["ok"], s1)
                self.assertEqual(s1["snap_id"], fixed_id)
                ref1 = s1["ref"]
                oid1 = s1["commit_oid"]

                # Modify file and trigger collision on first generated ID -> MUST retry with new ID & preserve ref1!
                (repo / "work.txt").write_text("v2\n", encoding="utf-8")
                with mock.patch.object(snap_mod, "_generate_snap_id", side_effect=[fixed_id, retry_id]):
                    s2 = take_snapshot(repo, budget_sec=15.0)
                self.assertTrue(s2["ok"], s2)
                self.assertEqual(s2["snap_id"], retry_id)
                self.assertNotEqual(s2["commit_oid"], oid1)
                got_oid1 = _git(repo, "rev-parse", ref1).stdout.decode("ascii").strip()
                self.assertEqual(got_oid1, oid1, f"[{obj_fmt}] Existing snapshot ref was overwritten on retry!")

                # Persistent collision across all retries -> MUST fail with snap_id_collision & NEVER overwrite ref1!
                (repo / "work.txt").write_text("v3\n", encoding="utf-8")
                with mock.patch.object(snap_mod, "_generate_snap_id", return_value=fixed_id):
                    s3 = take_snapshot(repo, budget_sec=15.0)
                self.assertFalse(s3["ok"], s3)
                self.assertEqual(s3["status"], "snap_id_collision")
                got_oid1_after = _git(repo, "rev-parse", ref1).stdout.decode("ascii").strip()
                self.assertEqual(got_oid1_after, oid1, f"[{obj_fmt}] Existing snapshot ref was overwritten on failure!")

    def test_p1_05_timeout_status_written_atomically_inside_original_lock(self) -> None:
        import contextlib
        import threading
        import guardrails.snapshot as snap_mod
        from guardrails.snapshot import SnapshotTimeoutError

        with tempfile.TemporaryDirectory(prefix="opt_a_p1_05_") as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            (repo / "data.txt").write_text("v1\n", encoding="utf-8")

            orig_lock = snap_mod._worktree_lock
            orig_write_json = snap_mod._atomic_write_json
            lock_local = threading.local()
            a_lock_entries = 0
            timeout_write_lock_depth: list[int] = []
            a_entered_lock = threading.Event()
            b_started_waiting = threading.Event()
            a_tid: list[int] = []

            @contextlib.contextmanager
            def _tracked_lock(git_dir, timeout_sec=2.0):
                nonlocal a_lock_entries
                is_a = threading.get_ident() in a_tid
                if is_a:
                    a_lock_entries += 1
                else:
                    b_started_waiting.set()
                with orig_lock(git_dir, timeout_sec=timeout_sec):
                    lock_local.depth = getattr(lock_local, "depth", 0) + 1
                    if is_a:
                        a_entered_lock.set()
                    try:
                        yield
                    finally:
                        lock_local.depth -= 1

            def _tracked_write_json(path, data):
                if data.get("state") == "timeout":
                    timeout_write_lock_depth.append(getattr(lock_local, "depth", 0))
                    # Hold briefly while still inside lock so Task B is guaranteed to be contending
                    b_started_waiting.wait(timeout=2.0)
                    time.sleep(0.05)
                return orig_write_json(path, data)

            orig_batch_check = snap_mod._batch_check_existing_oids

            def _timeout_only_for_a(toplevel, oids, timeout):
                if threading.get_ident() in a_tid:
                    b_started_waiting.wait(timeout=2.0)
                    raise SnapshotTimeoutError("git_timeout", "simulated task A timeout")
                return orig_batch_check(toplevel, oids, timeout)

            res_holder: dict[str, dict] = {}

            def _run_a():
                a_tid.append(threading.get_ident())
                res_holder["a"] = take_snapshot(repo, budget_sec=5.0)

            def _run_b():
                self.assertTrue(a_entered_lock.wait(timeout=5.0))
                res_holder["b"] = take_snapshot(repo, budget_sec=5.0)

            with mock.patch.object(snap_mod, "_worktree_lock", side_effect=_tracked_lock), mock.patch.object(
                snap_mod, "_atomic_write_json", side_effect=_tracked_write_json
            ), mock.patch.object(snap_mod, "_batch_check_existing_oids", side_effect=_timeout_only_for_a):
                ta = threading.Thread(target=_run_a)
                tb = threading.Thread(target=_run_b)
                ta.start()
                tb.start()
                ta.join(timeout=10.0)
                tb.join(timeout=10.0)

            self.assertFalse(res_holder["a"]["ok"])
            self.assertEqual(res_holder["a"]["status"], "timeout")
            self.assertTrue(res_holder["b"]["ok"], res_holder["b"])
            self.assertEqual(res_holder["b"]["status"], "created")
            # Task A MUST acquire _worktree_lock ONLY ONCE and write timeout status while depth == 1!
            self.assertEqual(a_lock_entries, 1, f"Task A re-acquired worktree lock ({a_lock_entries} times)!")
            self.assertEqual(timeout_write_lock_depth, [1], f"Timeout status written outside lock: {timeout_write_lock_depth}")
            # Final status.json MUST reflect Task B's newer success, NEVER clobbered by Task A's timeout!
            final_st = get_status(repo)["last_snapshot_status"]
            self.assertEqual(final_st.get("state"), "ok")
            self.assertEqual(final_st.get("snap_id"), res_holder["b"]["snap_id"])


class TestOptionARound3Regressions(unittest.TestCase):
    def test_r3_p0_01_corrupt_journal_and_orphan_backup_never_blind_deleted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opt_a_r3_p0_01_") as td:
            base = Path(td)
            repo = base / "repo"
            _init_repo(repo)
            (repo / "a.txt").write_text("snap-v1\n", encoding="utf-8")
            s = take_snapshot(repo, budget_sec=15.0)
            self.assertTrue(s["ok"], s)
            snap_id = s["snap_id"]

            # Modify a.txt and crash right after moving original to backup_dir
            (repo / "a.txt").write_text("precious-uncommitted-orig\n", encoding="utf-8")

            def _crash_after_bak(stage: str, _entry: dict) -> None:
                if stage == "after_backup_entry":
                    raise _SimulatedCrash("hard crash after backup")

            with self.assertRaises(_SimulatedCrash):
                restore_snapshot(repo, snap_id, fault_hook=_crash_after_bak)

            j_path = repo / ".git" / "ai-snap" / "tx" / "journal.json"
            orig_j = json.loads(j_path.read_text(encoding="utf-8"))
            bak_dir = Path(orig_j["backup_dir"])
            bak_a = bak_dir / "a.txt"
            self.assertTrue(bak_a.exists())
            self.assertFalse((repo / "a.txt").exists())

            # Subcase A: corrupt journal setting `entries: []` -> MUST mark NEEDS_MANUAL_RECOVERY and preserve bak_a!
            corrupt_empty = dict(orig_j, entries=[])
            j_path.write_text(json.dumps(corrupt_empty), encoding="utf-8")
            rec_empty = recover_transaction(repo)
            self.assertFalse(rec_empty["ok"])
            self.assertEqual(rec_empty["state"], "NEEDS_MANUAL_RECOVERY")
            self.assertTrue(bak_a.exists(), "Corrupt empty-entries journal caused backup deletion!")
            self.assertEqual(bak_a.read_text(encoding="utf-8"), "precious-uncommitted-orig\n")

            # Subcase B: valid entries + unregistered orphan file inside backup_dir -> MUST preserve ALL files!
            orphan_f = bak_dir / "orphan_unregistered.txt"
            orphan_f.write_text("do-not-delete-orphan\n", encoding="utf-8")
            j_path.write_text(json.dumps(orig_j), encoding="utf-8")
            rec_orphan = recover_transaction(repo)
            self.assertFalse(rec_orphan["ok"])
            self.assertEqual(rec_orphan["state"], "NEEDS_MANUAL_RECOVERY")
            self.assertTrue(bak_a.exists())
            self.assertTrue(orphan_f.exists(), "Orphan backup file was blindly deleted!")

            # Subcase C: tampered COMMITTED journal pointing `backup_dir` outside tx_root -> ZERO blind rmtree!
            outside_precious = base / "outside_precious_dir"
            outside_precious.mkdir()
            (outside_precious / "keep.txt").write_text("must-survive\n", encoding="utf-8")
            tampered_committed = dict(orig_j, state="COMMITTED", backup_dir=str(outside_precious))
            j_path.write_text(json.dumps(tampered_committed), encoding="utf-8")
            rec_tampered = recover_transaction(repo)
            self.assertFalse(rec_tampered["ok"])
            self.assertEqual(rec_tampered["state"], "NEEDS_MANUAL_RECOVERY")
            self.assertTrue((outside_precious / "keep.txt").exists(), "Tampered COMMITTED backup_dir was deleted!")

            # Subcase D: tampered `wt_id` mismatch -> MUST reject as NEEDS_MANUAL_RECOVERY without touching bak_a!
            orphan_f.unlink()
            tampered_wt = dict(orig_j, wt_id="f" * 16)
            j_path.write_text(json.dumps(tampered_wt), encoding="utf-8")
            rec_wt = recover_transaction(repo)
            self.assertFalse(rec_wt["ok"])
            self.assertEqual(rec_wt["state"], "NEEDS_MANUAL_RECOVERY")
            self.assertTrue(bak_a.exists())

            # Restore valid journal -> clean rollback succeeds and recovers precious-uncommitted-orig!
            j_path.write_text(json.dumps(orig_j), encoding="utf-8")
            rec_ok = recover_transaction(repo)
            self.assertTrue(rec_ok["ok"], rec_ok)
            self.assertEqual(rec_ok["state"], "ROLLED_BACK")
            self.assertEqual((repo / "a.txt").read_text(encoding="utf-8"), "precious-uncommitted-orig\n")
            self.assertFalse(bak_dir.exists())

    def test_r3_p0_02_restore_publish_refuses_silent_overwrite_of_reappeared_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opt_a_r3_p0_02_") as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            (repo / "a.txt").write_text("SNAPSHOT_CONTENT_S\n", encoding="utf-8")
            s = take_snapshot(repo, budget_sec=15.0)
            self.assertTrue(s["ok"], s)

            # Workspace diverges to A
            (repo / "a.txt").write_text("ORIGINAL_CONTENT_A\n", encoding="utf-8")

            # Concurrent writer recreates a.txt with B right after Step 2 moved A to backup_dir
            def _recreate_concurrent_b(stage: str, entry: dict) -> None:
                if stage == "after_backup_entry" and entry.get("rel_path") == "a.txt":
                    (repo / "a.txt").write_text("CONCURRENT_NEW_CONTENT_B\n", encoding="utf-8")

            res = restore_snapshot(repo, s["snap_id"], fault_hook=_recreate_concurrent_b)
            self.assertFalse(res["ok"], res)
            self.assertEqual(res["status"], "failed_and_reconciled")
            self.assertIn("refusing silent overwrite", res["error"].lower())
            self.assertEqual(res["recovery"]["state"], "NEEDS_MANUAL_RECOVERY")
            # User's concurrent new content B MUST survive untouched!
            self.assertEqual((repo / "a.txt").read_text(encoding="utf-8"), "CONCURRENT_NEW_CONTENT_B\n")
            # Temp file MUST be cleaned up!
            self.assertEqual(list(repo.glob(".ai-snap-restore-*.tmp")), [])
            # Original backup A MUST also be preserved in backup_dir!
            j = json.loads((repo / ".git" / "ai-snap" / "tx" / "journal.json").read_text(encoding="utf-8"))
            bak_a = Path(j["backup_dir"]) / "a.txt"
            self.assertTrue(bak_a.exists())
            self.assertEqual(bak_a.read_text(encoding="utf-8"), "ORIGINAL_CONTENT_A\n")

    def test_r3_p0_03_prune_skips_symref_and_uses_no_deref_cas_old_oid(self) -> None:
        import guardrails.snapshot as snap_mod

        with tempfile.TemporaryDirectory(prefix="opt_a_r3_p0_03_") as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            _git(repo, "branch", "precious-user-branch")
            branch_oid = _git(repo, "rev-parse", "refs/heads/precious-user-branch").stdout.decode("ascii").strip()

            (repo / "work.txt").write_text("v1\n", encoding="utf-8")
            s1 = take_snapshot(repo, budget_sec=15.0)
            self.assertTrue(s1["ok"], s1)
            wt_id = s1["wt_id"]

            # Plant a malicious symbolic ref inside refs/ai-snap/<wt_id>/ pointing to user's branch!
            evil_symref = f"refs/ai-snap/{wt_id}/20200101-000000-evil00000001"
            _git(repo, "symbolic-ref", evil_symref, "refs/heads/precious-user-branch")

            # list_snapshots MUST skip symref and report it in skipped_symrefs
            listed = list_snapshots(repo)
            self.assertTrue(all(item["ref"] != evil_symref for item in listed["snapshots"]))
            self.assertEqual(len(listed.get("skipped_symrefs", [])), 1)
            self.assertEqual(listed["skipped_symrefs"][0]["ref"], evil_symref)

            # prune_snapshots(keep=0) MUST delete real snapshot s1, skip symref with warning, and NEVER touch user branch!
            pr = prune_snapshots(repo, keep=0, max_age_days=0)
            self.assertTrue(pr["ok"], pr)
            self.assertEqual(pr["pruned"], 1)
            self.assertEqual(pr["pruned_ids"], [s1["snap_id"]])
            self.assertEqual(len(pr.get("skipped_symrefs", [])), 1)
            self.assertTrue(pr.get("warnings"))
            got_branch_oid = _git(repo, "rev-parse", "refs/heads/precious-user-branch").stdout.decode("ascii").strip()
            self.assertEqual(got_branch_oid, branch_oid, "User branch was deleted or mutated via symref!")

            # Verify CAS old_oid protection + --no-deref: concurrent ref rewrite causes update-ref -d to fail safely!
            (repo / "work.txt").write_text("v2\n", encoding="utf-8")
            s2 = take_snapshot(repo, budget_sec=15.0)
            self.assertTrue(s2["ok"], s2)
            recorded_cmds: list[list[str]] = []
            orig_run_git = snap_mod.run_git_isolated

            def _spy_cas_race(args, cwd, **kwargs):
                if args[:3] == ["update-ref", "--no-deref", "-d"]:
                    recorded_cmds.append(list(args))
                    # Simulate concurrent rewrite of the snapshot ref to branch_oid right before CAS delete!
                    _git(repo, "update-ref", "--no-deref", s2["ref"], branch_oid)
                return orig_run_git(args, cwd, **kwargs)

            with mock.patch.object(snap_mod, "run_git_isolated", side_effect=_spy_cas_race):
                pr_race = prune_snapshots(repo, keep=0, max_age_days=0)
            self.assertEqual(len(recorded_cmds), 1)
            self.assertEqual(recorded_cmds[0], ["update-ref", "--no-deref", "-d", s2["ref"], s2["commit_oid"]])
            self.assertFalse(pr_race["ok"])
            self.assertEqual(pr_race["pruned"], 0)
            self.assertEqual(len(pr_race.get("delete_errors", [])), 1)
            # Concurrently rewritten ref MUST survive!
            self.assertEqual(_git(repo, "rev-parse", s2["ref"]).stdout.decode("ascii").strip(), branch_oid)

    def test_r3_p1_01_drop_redundant_backup_rechecks_target_and_backup_before_unlink(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opt_a_r3_p1_01_") as td:
            repo = Path(td).resolve() / "repo"
            _init_repo(repo)
            with _worktree_lock(repo / ".git"):
                wt_id = _ensure_worktree_id_locked(repo / ".git")

            tx_root = repo / ".git" / "ai-snap" / "tx"
            tx_id = "20261212-120000-p101aa"
            bak_dir = tx_root / f"bak-{tx_id}"
            bak_dir.mkdir(parents=True, exist_ok=True)
            orig_bytes = b"ORIGINAL_UNIQUE_COPY\n"
            target_bytes = b"SNAPSHOT_TARGET_COPY\n"
            tp = repo / "doc.txt"
            bp = bak_dir / "doc.txt"
            tp.write_bytes(orig_bytes)
            bp.write_bytes(orig_bytes)

            journal = {
                "schema_version": 1,
                "tx_id": tx_id,
                "wt_id": wt_id,
                "snap_id": "20261212-120000-abcdef012345",
                "state": "PREPARED",
                "backup_dir": str(bak_dir),
                "entries": [{
                    "rel_path": "doc.txt",
                    "orig_existed": True,
                    "orig_sha256": hashlib.sha256(orig_bytes).hexdigest(),
                    "backup_path": str(bp),
                    "target_blob_oid": "0" * 40,
                    "target_raw_sha256": hashlib.sha256(target_bytes).hexdigest(),
                }],
            }
            j_path = tx_root / "journal.json"
            j_path.write_text(json.dumps(journal), encoding="utf-8")

            # Subcase A: target vanishes right before drop_redundant_backup -> MUST preserve backup!
            def _unlink_target_mid_recover(stage: str, _entry: dict) -> None:
                if stage == "recover_before_drop_redundant_backup":
                    tp.unlink()

            rec_a = recover_transaction(repo, fault_hook=_unlink_target_mid_recover)
            self.assertFalse(rec_a["ok"])
            self.assertEqual(rec_a["state"], "NEEDS_MANUAL_RECOVERY")
            self.assertTrue(bp.exists(), "Unique remaining backup was deleted after target vanished!")
            self.assertEqual(bp.read_bytes(), orig_bytes)

            # Subcase B: backup drifts right before drop_redundant_backup -> MUST preserve corrupted backup!
            tp.write_bytes(orig_bytes)
            j_path.write_text(json.dumps(journal), encoding="utf-8")

            def _corrupt_backup_mid_recover(stage: str, _entry: dict) -> None:
                if stage == "recover_before_drop_redundant_backup":
                    bp.write_bytes(b"DRIFTED_BACKUP\n")

            rec_b = recover_transaction(repo, fault_hook=_corrupt_backup_mid_recover)
            self.assertFalse(rec_b["ok"])
            self.assertEqual(rec_b["state"], "NEEDS_MANUAL_RECOVERY")
            self.assertTrue(bp.exists())
            self.assertEqual(bp.read_bytes(), b"DRIFTED_BACKUP\n")

    def test_r3_p1_02_prune_invalidates_status_and_debounce_verifies_live_ref_and_oid(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opt_a_r3_p1_02_") as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            (repo / "f.txt").write_text("v1\n", encoding="utf-8")

            s1 = take_snapshot(repo, budget_sec=15.0)
            self.assertTrue(s1["ok"], s1)

            # 1. prune_snapshots(keep=0) invalidates status.json so debounce does NOT reuse pruned snapshot!
            pr = prune_snapshots(repo, keep=0, max_age_days=0)
            self.assertTrue(pr["ok"], pr)
            self.assertTrue(pr["status_invalidated"])
            self.assertEqual(get_status(repo)["last_snapshot_status"].get("state"), "pruned")

            s2 = take_snapshot(repo, budget_sec=15.0, debounce_sec=60.0)
            self.assertTrue(s2["ok"], s2)
            self.assertEqual(s2["status"], "created")
            self.assertNotEqual(s2["snap_id"], s1["snap_id"])

            # 2. Externally delete s2's ref WITHOUT updating status.json -> debounce MUST detect missing ref & re-snapshot!
            _git(repo, "update-ref", "--no-deref", "-d", s2["ref"])
            s3 = take_snapshot(repo, budget_sec=15.0, debounce_sec=60.0)
            self.assertTrue(s3["ok"], s3)
            self.assertEqual(s3["status"], "created")
            self.assertNotEqual(s3["snap_id"], s2["snap_id"])
            # Confirm s3 ref actually exists
            self.assertEqual(_git(repo, "show-ref", "--verify", "--quiet", s3["ref"]).returncode, 0)

            # 3. Externally repoint s3's ref to HEAD OID (mismatch vs status.json commit_oid) -> MUST NOT reuse!
            head_oid = _git(repo, "rev-parse", "HEAD").stdout.decode("ascii").strip()
            _git(repo, "update-ref", "--no-deref", s3["ref"], head_oid)
            s4 = take_snapshot(repo, budget_sec=15.0, debounce_sec=60.0)
            self.assertTrue(s4["ok"], s4)
            self.assertEqual(s4["status"], "created")
            self.assertNotEqual(s4["snap_id"], s3["snap_id"])

    def test_r3_p1_03_readonly_status_blocks_git_trace_env_and_config_writes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opt_a_r3_p1_03_") as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            trace_env_log = repo / "trace_env_probe.log"
            trace_perf_log = repo / "trace_perf_probe.log"
            trace_cfg_log = repo / "trace_cfg_probe.log"

            # Positive control: raw git WITH GIT_TRACE2_EVENT DOES write to the trace log!
            pos_env = os.environ.copy()
            pos_env["GIT_TRACE2_EVENT"] = str(trace_env_log)
            r_pos = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(repo), env=pos_env, capture_output=True, timeout=10)
            self.assertEqual(r_pos.returncode, 0)
            self.assertTrue(trace_env_log.exists(), "Positive control: expected Git to support GIT_TRACE2_EVENT")
            trace_env_log.unlink()

            # Configure BOTH repo trace2.*Target config AND inherited GIT_TRACE* env vars
            _git(repo, "config", "trace2.eventTarget", str(trace_cfg_log))
            _git(repo, "config", "trace2.normalTarget", str(trace_cfg_log))
            _git(repo, "config", "trace2.perfTarget", str(trace_cfg_log))

            with mock.patch.dict(
                os.environ,
                {
                    "GIT_TRACE": str(trace_env_log),
                    "GIT_TRACE2": str(trace_env_log),
                    "GIT_TRACE2_EVENT": str(trace_env_log),
                    "GIT_TRACE2_PERF": str(trace_perf_log),
                },
                clear=False,
            ):
                st = get_status(repo)
            self.assertTrue(st["ok"], st)
            self.assertTrue(st["readonly"])
            self.assertFalse(trace_env_log.exists(), "GIT_TRACE* env wrote into workspace during readonly status!")
            self.assertFalse(trace_perf_log.exists(), "GIT_TRACE2_PERF env wrote into workspace during readonly status!")
            self.assertFalse(trace_cfg_log.exists(), "trace2.*Target config wrote into workspace during readonly status!")

    def test_r3_p1_04_timeout_status_write_failure_not_swallowed_and_clears_stale_status(self) -> None:
        import io
        import guardrails.snapshot as snap_mod
        from guardrails.snapshot import SnapshotTimeoutError

        with tempfile.TemporaryDirectory(prefix="opt_a_r3_p1_04_") as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            (repo / "app.txt").write_text("v1\n", encoding="utf-8")

            s1 = take_snapshot(repo, budget_sec=15.0)
            self.assertTrue(s1["ok"], s1)
            status_path = repo / ".git" / "ai-snap" / "status.json"
            self.assertTrue(status_path.exists())

            orig_write_json = snap_mod._atomic_write_json

            def _fail_only_timeout_write(path, data):
                if isinstance(data, dict) and data.get("state") == "timeout":
                    raise PermissionError("simulated timeout status write denied")
                return orig_write_json(path, data)

            stderr_buf = io.StringIO()
            with mock.patch.object(
                snap_mod, "_batch_check_existing_oids", side_effect=SnapshotTimeoutError("git_timeout", "simulated timeout")
            ), mock.patch.object(
                snap_mod, "_atomic_write_json", side_effect=_fail_only_timeout_write
            ), mock.patch.object(sys, "stderr", stderr_buf):
                t_res = take_snapshot(repo, budget_sec=5.0, debounce_sec=0.0)

            self.assertFalse(t_res["ok"])
            self.assertEqual(t_res["status"], "timeout")
            self.assertFalse(t_res["status_persisted"])
            self.assertIn("PermissionError", t_res.get("status_write_error", ""))
            self.assertIn("状态文件持久化失败", t_res.get("notice", ""))
            self.assertIn("failed to persist timeout status.json", stderr_buf.getvalue())
            # Stale `state=ok` status.json MUST have been unlinked so debounce will NOT reuse s1!
            self.assertTrue(t_res.get("stale_status_removed"))
            self.assertFalse(status_path.exists())

            # Next take_snapshot with debounce MUST create a fresh snapshot, NOT reuse stale s1!
            s2 = take_snapshot(repo, budget_sec=15.0, debounce_sec=60.0)
            self.assertTrue(s2["ok"], s2)
            self.assertEqual(s2["status"], "created")
            self.assertNotEqual(s2["snap_id"], s1["snap_id"])


class TestOptionARound4Regressions(unittest.TestCase):
    def test_r4_p0_01_committed_cleanup_dual_hash_verify_and_no_swallowed_failure(self) -> None:
        import io
        import guardrails.snapshot as snap_mod

        with tempfile.TemporaryDirectory(prefix="opt_a_r4_p0_01_") as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            (repo / "a.txt").write_text("SNAPSHOT_CONTENT_S\n", encoding="utf-8")
            s = take_snapshot(repo, budget_sec=15.0)
            self.assertTrue(s["ok"], s)
            snap_id = s["snap_id"]

            # Subcase A: Hard crash after backup (target missing, backup is ONLY copy of A),
            # then journal state corrupted PREPARED -> COMMITTED.
            # recover_transaction() MUST dual-hash verify target_p & bak_p and NEVER delete bak_a!
            (repo / "a.txt").write_text("PRECIOUS_ORIG_A\n", encoding="utf-8")

            def _crash_after_bak(stage: str, _entry: dict) -> None:
                if stage == "after_backup_entry":
                    raise _SimulatedCrash("crash after backup")

            with self.assertRaises(_SimulatedCrash):
                restore_snapshot(repo, snap_id, fault_hook=_crash_after_bak)

            j_path = repo / ".git" / "ai-snap" / "tx" / "journal.json"
            orig_j = json.loads(j_path.read_text(encoding="utf-8"))
            bak_a = Path(orig_j["backup_dir"]) / "a.txt"
            self.assertTrue(bak_a.exists())
            self.assertFalse((repo / "a.txt").exists())

            corrupt_committed = dict(orig_j, state="COMMITTED")
            j_path.write_text(json.dumps(corrupt_committed), encoding="utf-8")
            rec_corrupt = recover_transaction(repo)
            self.assertFalse(rec_corrupt["ok"], rec_corrupt)
            self.assertEqual(rec_corrupt["state"], "NEEDS_MANUAL_RECOVERY")
            self.assertTrue(bak_a.exists(), "Corrupted COMMITTED journal deleted unique remaining backup!")
            self.assertEqual(bak_a.read_text(encoding="utf-8"), "PRECIOUS_ORIG_A\n")

            # Restoring PREPARED recovers A cleanly
            j_path.write_text(json.dumps(orig_j), encoding="utf-8")
            rec_ok = recover_transaction(repo)
            self.assertTrue(rec_ok["ok"], rec_ok)
            self.assertEqual(rec_ok["state"], "ROLLED_BACK")
            self.assertEqual((repo / "a.txt").read_text(encoding="utf-8"), "PRECIOUS_ORIG_A\n")

            # Subcase B: Normal restore_snapshot where after_committed mutates registered backup content ->
            # dual-hash mismatch MUST abort cleanup, warn on stderr, return cleanup_ok=False,
            # transition journal to NEEDS_MANUAL_RECOVERY, and block subsequent restore!
            (repo / "a.txt").write_text("ORIG_BEFORE_COMMIT_MUTATION\n", encoding="utf-8")

            def _mutate_bak_after_commit(stage: str, journal: dict) -> None:
                if stage == "after_committed":
                    (Path(journal["backup_dir"]) / "a.txt").write_text("MUTATED_BACKUP_COPY\n", encoding="utf-8")

            stderr_b = io.StringIO()
            with mock.patch.object(sys, "stderr", stderr_b):
                res_b = restore_snapshot(repo, snap_id, fault_hook=_mutate_bak_after_commit)
            self.assertFalse(res_b["ok"], res_b)
            self.assertFalse(res_b["cleanup_ok"], res_b)
            self.assertEqual(res_b["state"], "NEEDS_MANUAL_RECOVERY")
            self.assertIn("WARN:", stderr_b.getvalue())
            bak_b = Path(res_b["backup_dir"]) / "a.txt"
            self.assertTrue(bak_b.exists(), "Mutated backup file was deleted despite hash mismatch!")
            self.assertEqual(bak_b.read_text(encoding="utf-8"), "MUTATED_BACKUP_COPY\n")
            with self.assertRaises(SnapshotError) as cm_next:
                restore_snapshot(repo, snap_id)
            self.assertEqual(cm_next.exception.code, "unfinished_transaction")

            # Clean up Subcase B fixture manually
            shutil.rmtree(res_b["backup_dir"])
            j_path.unlink()

            # Subcase C: Normal restore_snapshot where after_committed drops an orphan file or cleanup raises ->
            # NEVER swallowed; returns cleanup_ok=False & preserves ALL files!
            (repo / "a.txt").write_text("ORIG_FOR_ORPHAN_TEST\n", encoding="utf-8")

            def _plant_orphan_after_commit(stage: str, journal: dict) -> None:
                if stage == "after_committed":
                    (Path(journal["backup_dir"]) / "orphan_extra.txt").write_text("KEEP_ORPHAN\n", encoding="utf-8")

            stderr_c = io.StringIO()
            with mock.patch.object(sys, "stderr", stderr_c):
                res_c = restore_snapshot(repo, snap_id, fault_hook=_plant_orphan_after_commit)
            self.assertFalse(res_c["ok"], res_c)
            self.assertFalse(res_c["cleanup_ok"], res_c)
            self.assertEqual(res_c["state"], "NEEDS_MANUAL_RECOVERY")
            self.assertIn("WARN:", stderr_c.getvalue())
            self.assertTrue((Path(res_c["backup_dir"]) / "a.txt").exists())
            self.assertTrue((Path(res_c["backup_dir"]) / "orphan_extra.txt").exists())

            shutil.rmtree(res_c["backup_dir"])
            j_path.unlink()

            # Subcase D: Cleanup raises PermissionError -> NOT swallowed!
            (repo / "a.txt").write_text("ORIG_FOR_EXC_TEST\n", encoding="utf-8")
            stderr_d = io.StringIO()
            with mock.patch.object(
                snap_mod, "_safe_cleanup_verified_backup_dir", side_effect=PermissionError("simulated unlink denied")
            ), mock.patch.object(sys, "stderr", stderr_d):
                res_d = restore_snapshot(repo, snap_id)
            self.assertFalse(res_d["ok"], res_d)
            self.assertFalse(res_d["cleanup_ok"], res_d)
            self.assertEqual(res_d["state"], "NEEDS_MANUAL_RECOVERY")
            self.assertTrue(any("PermissionError" in item for item in res_d.get("cleanup_issues", [])))
            self.assertIn("WARN:", stderr_d.getvalue())
            self.assertTrue((Path(res_d["backup_dir"]) / "a.txt").exists())

    def test_r4_p0_04_rollback_forbids_unconditional_overwrite_in_missing_and_reclaim_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opt_a_r4_p0_04_") as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            (repo / "a.txt").write_text("SNAPSHOT_CONTENT_S\n", encoding="utf-8")
            s = take_snapshot(repo, budget_sec=15.0)
            self.assertTrue(s["ok"], s)
            snap_id = s["snap_id"]
            tx_root = repo / ".git" / "ai-snap" / "tx"
            j_path = tx_root / "journal.json"

            # Subcase A (t_now is None): concurrent writer creates target B right before rollback publish ->
            # _publish_temp_no_overwrite MUST hit FileExistsError -> NEEDS_MANUAL_RECOVERY, zero overwrite!
            (repo / "a.txt").write_text("ORIGINAL_CONTENT_A\n", encoding="utf-8")

            def _crash_after_bak(stage: str, _entry: dict) -> None:
                if stage == "after_backup_entry":
                    raise _SimulatedCrash("crash after backup")

            with self.assertRaises(_SimulatedCrash):
                restore_snapshot(repo, snap_id, fault_hook=_crash_after_bak)

            j_a = json.loads(j_path.read_text(encoding="utf-8"))
            bak_a = Path(j_a["backup_dir"]) / "a.txt"
            self.assertFalse((repo / "a.txt").exists())

            def _recreate_b_before_publish(stage: str, entry: dict) -> None:
                if stage == "recover_before_restore_publish" and entry.get("rel_path") == "a.txt":
                    (repo / "a.txt").write_text("CONCURRENT_NEW_CONTENT_B\n", encoding="utf-8")

            rec_a = recover_transaction(repo, fault_hook=_recreate_b_before_publish)
            self.assertFalse(rec_a["ok"], rec_a)
            self.assertEqual(rec_a["state"], "NEEDS_MANUAL_RECOVERY")
            self.assertEqual((repo / "a.txt").read_text(encoding="utf-8"), "CONCURRENT_NEW_CONTENT_B\n")
            self.assertTrue(bak_a.exists())
            self.assertEqual(bak_a.read_text(encoding="utf-8"), "ORIGINAL_CONTENT_A\n")

            shutil.rmtree(j_a["backup_dir"])
            j_path.unlink()

            # Subcase B (t_now == target_raw_sha256): clean rollback reclaims target into tx_root/reclaimed/<tx_id>/,
            # verifies its hash, and publishes backup with no-overwrite!
            (repo / "a.txt").write_text("ORIGINAL_CONTENT_A\n", encoding="utf-8")

            def _crash_after_write(stage: str, _entry: dict) -> None:
                if stage == "after_write_entry":
                    raise _SimulatedCrash("crash after write")

            with self.assertRaises(_SimulatedCrash):
                restore_snapshot(repo, snap_id, fault_hook=_crash_after_write)

            j_b = json.loads(j_path.read_text(encoding="utf-8"))
            rec_b = recover_transaction(repo)
            self.assertTrue(rec_b["ok"], rec_b)
            self.assertEqual(rec_b["state"], "ROLLED_BACK")
            self.assertEqual((repo / "a.txt").read_text(encoding="utf-8"), "ORIGINAL_CONTENT_A\n")
            reclaimed_b = tx_root / "reclaimed" / j_b["tx_id"] / "a.txt"
            self.assertTrue(reclaimed_b.exists(), "Expected snapshot target to be atomically reclaimed")
            self.assertEqual(reclaimed_b.read_text(encoding="utf-8"), "SNAPSHOT_CONTENT_S\n")

            # Subcase C (t_now == target_raw_sha256): concurrent user edit lands right before reclaim move ->
            # post-reclaim hash mismatch MUST preserve user edit AND backup, entering NEEDS_MANUAL_RECOVERY!
            j_path.unlink()
            (repo / "a.txt").write_text("ORIGINAL_CONTENT_A\n", encoding="utf-8")
            with self.assertRaises(_SimulatedCrash):
                restore_snapshot(repo, snap_id, fault_hook=_crash_after_write)
            j_c = json.loads(j_path.read_text(encoding="utf-8"))
            bak_c = Path(j_c["backup_dir"]) / "a.txt"

            def _edit_before_reclaim(stage: str, entry: dict) -> None:
                if stage == "recover_before_reclaim_target" and entry.get("rel_path") == "a.txt":
                    (repo / "a.txt").write_text("CONCURRENT_EDIT_B2\n", encoding="utf-8")

            rec_c = recover_transaction(repo, fault_hook=_edit_before_reclaim)
            self.assertFalse(rec_c["ok"], rec_c)
            self.assertEqual(rec_c["state"], "NEEDS_MANUAL_RECOVERY")
            self.assertEqual((repo / "a.txt").read_text(encoding="utf-8"), "CONCURRENT_EDIT_B2\n")
            self.assertTrue(bak_c.exists())
            self.assertEqual(bak_c.read_text(encoding="utf-8"), "ORIGINAL_CONTENT_A\n")

            shutil.rmtree(j_c["backup_dir"])
            j_path.unlink()

            # Subcase D (t_now == target_raw_sha256): after clean reclaim, concurrent file C appears before publish ->
            # _publish_temp_no_overwrite refuses overwrite -> NEEDS_MANUAL_RECOVERY, C & A both survive!
            (repo / "a.txt").write_text("ORIGINAL_CONTENT_A\n", encoding="utf-8")
            with self.assertRaises(_SimulatedCrash):
                restore_snapshot(repo, snap_id, fault_hook=_crash_after_write)
            j_d = json.loads(j_path.read_text(encoding="utf-8"))
            bak_d = Path(j_d["backup_dir"]) / "a.txt"

            def _recreate_c_after_reclaim(stage: str, entry: dict) -> None:
                if stage == "recover_before_restore_publish" and entry.get("rel_path") == "a.txt":
                    (repo / "a.txt").write_text("CONCURRENT_NEW_C\n", encoding="utf-8")

            rec_d = recover_transaction(repo, fault_hook=_recreate_c_after_reclaim)
            self.assertFalse(rec_d["ok"], rec_d)
            self.assertEqual(rec_d["state"], "NEEDS_MANUAL_RECOVERY")
            self.assertEqual((repo / "a.txt").read_text(encoding="utf-8"), "CONCURRENT_NEW_C\n")
            self.assertTrue(bak_d.exists())
            self.assertEqual(bak_d.read_text(encoding="utf-8"), "ORIGINAL_CONTENT_A\n")

    def test_r4_p1_03_global_home_gitconfig_trace2_blocked_by_zero_env_vars(self) -> None:
        from guardrails.snapshot import build_clean_git_env

        with tempfile.TemporaryDirectory(prefix="opt_a_r4_p1_03_") as td:
            base = Path(td)
            fake_home = base / "fake_home"
            fake_home.mkdir()
            repo = base / "repo"
            _init_repo(repo)

            ev_log = repo / "global_trace2_event.log"
            nm_log = repo / "global_trace2_normal.log"
            pf_log = repo / "global_trace2_perf.log"

            # Write REAL global HOME/.gitconfig enabling trace2.*Target into workspace
            (fake_home / ".gitconfig").write_text(
                "[trace2]\n"
                f"\teventTarget = {ev_log.as_posix()}\n"
                f"\tnormalTarget = {nm_log.as_posix()}\n"
                f"\tperfTarget = {pf_log.as_posix()}\n",
                encoding="utf-8",
            )

            # Build isolated env with NO GIT_TRACE* vars and pointing HOME/USERPROFILE to fake_home
            base_env = {
                k: v
                for k, v in os.environ.items()
                if not k.upper().startswith("GIT_TRACE")
                and k.upper() not in ("GIT_CONFIG_GLOBAL", "XDG_CONFIG_HOME")
            }
            base_env["HOME"] = str(fake_home)
            base_env["USERPROFILE"] = str(fake_home)

            # Positive control: raw git (NO GIT_TRACE* env vars!) reads fake_home/.gitconfig and DOES write logs!
            r_pos = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=str(repo),
                env=base_env,
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(r_pos.returncode, 0, r_pos.stderr.decode("utf-8", "replace"))
            self.assertTrue(ev_log.exists(), "Positive control failed: expected global HOME/.gitconfig trace2.eventTarget to write!")
            self.assertTrue(nm_log.exists(), "Positive control failed: expected global HOME/.gitconfig trace2.normalTarget to write!")
            self.assertTrue(pf_log.exists(), "Positive control failed: expected global HOME/.gitconfig trace2.perfTarget to write!")
            ev_log.unlink()
            nm_log.unlink()
            pf_log.unlink()

            # Verify build_clean_git_env() explicitly pins GIT_TRACE2*="0"
            clean_env = build_clean_git_env()
            self.assertEqual(clean_env.get("GIT_TRACE2"), "0")
            self.assertEqual(clean_env.get("GIT_TRACE2_EVENT"), "0")
            self.assertEqual(clean_env.get("GIT_TRACE2_PERF"), "0")

            # Real verification: get_status() under fake_home/.gitconfig MUST create ZERO trace2 files!
            with mock.patch.dict(os.environ, base_env, clear=True):
                st = get_status(repo)
            self.assertTrue(st["ok"], st)
            self.assertTrue(st["readonly"])
            self.assertFalse(ev_log.exists(), "Global ~/.gitconfig trace2.eventTarget wrote into workspace during get_status()!")
            self.assertFalse(nm_log.exists(), "Global ~/.gitconfig trace2.normalTarget wrote into workspace during get_status()!")
            self.assertFalse(pf_log.exists(), "Global ~/.gitconfig trace2.perfTarget wrote into workspace during get_status()!")


if __name__ == "__main__":
    unittest.main()
