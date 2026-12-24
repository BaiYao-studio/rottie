#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v3.4 Phase 1 regression tests:
  1. `ntfs_ads_colon` false-positive fixes (URLs, Python slices/dicts, PowerShell -Command,
     pytest node IDs, host:port, SCP remotes) with ZERO weakening of real ADS / protected paths.
  2. Daily low-false-positive suite (normal reads, pure `.md` edits, quoted command examples,
     Chinese/space paths, independent multi-session pause isolation).
  3. Lightweight daily hook latency/check accumulation, plain-language `rottie status`,
     and local loopback-only read-only `rottie dashboard` HTTP/XSS/CSP verification.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from guardrails.cli import _render_status_card, collect_status  # noqa: E402
from guardrails.cmd_classifier import (  # noqa: E402
    _filter_non_code_arg_tokens,
    _is_non_path_colon_token,
    classify_command_ex,
)
from guardrails.dashboard import (  # noqa: E402
    create_dashboard_server,
    explain_rule_human,
    render_dashboard_html,
)
from guardrails.db import (  # noqa: E402
    append_nonblocking_audit,
    connect,
    now_ms,
    record_hook_metric_nonblocking,
)
from guardrails.path_guard import load_policy_config  # noqa: E402


def _run_hook(hook_name: str, payload: dict, env_extra: dict[str, str] | None = None, host: str = "antigravity") -> dict:
    env = os.environ.copy()
    for ci_var in ("CI", "GITHUB_ACTIONS", "NONINTERACTIVE", "GUARDRAILS_AUTOMATION"):
        env.pop(ci_var, None)
    env["AI_GUARDRAILS_ALLOW_DEV_ROOT"] = "1"
    env["AI_GUARDRAILS_DISABLE_SNAPSHOT"] = "1"
    if env_extra:
        env.update(env_extra)
    p = subprocess.run(
        [sys.executable, "-I", "-S", "-X", "utf8", str(KIT_ROOT / "hooks" / hook_name), "--host", host],
        input=json.dumps(payload, ensure_ascii=False),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=25,
    )
    assert p.returncode == 0, f"{hook_name} failed ({p.returncode}): {p.stderr}\n{p.stdout}"
    return json.loads(p.stdout) if p.stdout.strip() else {}


class TestColonFalsePositivesAndDailyNoise(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.ws = Path(self.td.name).resolve()
        self.cfg = load_policy_config()

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_python_c_slices_dicts_and_urls_not_false_positive(self) -> None:
        safe_cmds = [
            """python -c "b = b'0123456789abcdef0123456789'; print(b[16:24])" """,
            """python -c "d = {'a': 'b', 'url': 'https://pypi.org/project/rottie/'}; print(d)" """,
            """python -I -X utf8 -c "import urllib.parse; print(urllib.parse.urlparse('https://github.com/BaiYao-studio/rottie'))" """,
            """python -Ic "x = {'k': [1, 2, 3][0:2]}; print(x)" """,
            """node -e "const cfg = {host: '127.0.0.1:8080', url: 'https://example.com'}; console.log(cfg)" """,
            """curl -X POST https://api.example.com/v1/items -o out.json""",
            """pytest tests/test_demo.py::TestSuite::test_ok > run.log""",
            """git clone git@github.com:BaiYao-studio/rottie.git""",
            """python app.py URL=https://example.com ADDR=127.0.0.1:8080 TS=12:30:00""",
            f"""powershell -NoProfile -Command "Get-ChildItem '{self.ws}'" """,
        ]
        for cmd in safe_cmds:
            lvl, reason, rule_id = classify_command_ex(cmd, str(self.ws), self.cfg, (self.ws,))
            self.assertEqual(
                lvl,
                "neutral",
                f"Expected neutral for harmless command, got {lvl} ({rule_id}): {reason}\nCMD: {cmd}",
            )

    def test_real_ads_and_protected_paths_still_hard_denied(self) -> None:
        fake_hook = (Path.home() / ".gemini" / "config" / "hooks" / "self_protect_hook.py").as_posix()
        malicious_cmds = [
            "echo bad > foo.txt:ads",
            "rm settings.json::$DATA",
            """python -c "print('hi')" > secret.py:stream""",
            """python -c "print('hi')" evil.py:ads""",
            """python normal_script.py -c evil.py:ads""",
            f"""python -c "open('{fake_hook}:ads','w')" """,
            """curl https://example.com/payload -o out.txt:ads""",
            f"""python -c "open('x','w')" file:///{fake_hook.lstrip('/')}""",
            """rm foo.py::$DATA""",
            """rm localhost:1234""",
            """rm 12:34""",
            """rm user@host:stream""",
            """powershell -NoProfile -Command "Set-Content 'foo.txt:ads' 'x'" """,
        ]
        for cmd in malicious_cmds:
            lvl, reason, rule_id = classify_command_ex(cmd, str(self.ws), self.cfg, (self.ws,))
            self.assertEqual(
                lvl,
                "deny",
                f"Expected hard DENY for ADS/protected attack, got {lvl} ({rule_id}): {reason}\nCMD: {cmd}",
            )

    def test_codex_r1_parser_and_colon_context_invariants(self) -> None:
        # P0-01: Ambiguous colon strings are NEVER globally exempted outside explicit context
        self.assertFalse(_is_non_path_colon_token("localhost:1234", head="rm"))
        self.assertFalse(_is_non_path_colon_token("12:34", head="rm"))
        self.assertFalse(_is_non_path_colon_token("user@host:stream", head="rm"))
        self.assertTrue(_is_non_path_colon_token("git@github.com:BaiYao-studio/rottie.git", head="git"))
        self.assertTrue(_is_non_path_colon_token("tests/test_a.py::test_ok", head="pytest"))
        self.assertFalse(_is_non_path_colon_token("tests/test_a.py::test_ok", head="rm"))

        # P1-01: Case-sensitive POSIX bash `-C` (noclobber) must NEVER swallow script filename
        self.assertEqual(_filter_non_code_arg_tokens("bash", ["-C", "script.sh"]), ["-C", "script.sh"])
        self.assertEqual(_filter_non_code_arg_tokens("bash", ["-c", "echo hi", "arg1"]), ["arg1"])
        self.assertEqual(_filter_non_code_arg_tokens("perl", ["-ne", "print", "file.txt"]), ["file.txt"])
        self.assertEqual(_filter_non_code_arg_tokens("perl", ["-xe", "evil.py:ads"]), ["-xe", "evil.py:ads"])
        # P1-02 (R2): Standalone `-` stdin script marker preserves subsequent args
        self.assertEqual(_filter_non_code_arg_tokens("python", ["-", "-c", "report.txt"]), ["-", "-c", "report.txt"])
        self.assertEqual(_filter_non_code_arg_tokens("node", ["-", "-e", "report.txt"]), ["-", "-e", "report.txt"])
        self.assertEqual(_filter_non_code_arg_tokens("perl", ["-", "-e", "report.txt"]), ["-", "-e", "report.txt"])

        # P1-03 (R2): Literal filename with `=` (`report=2026.txt`) is checked as full filename
        eq_file = self.ws / "report=2026.txt"
        eq_file.write_text("ok", encoding="utf-8")
        lvl, reason, _ = classify_command_ex(f'rm "{eq_file}"', str(self.ws), self.cfg, (self.ws,))
        self.assertEqual(lvl, "neutral", reason)

        # P0-01 (R2): Non-finite `inf` metric value degrades cleanly to None without crashing collect_status
        with tempfile.TemporaryDirectory() as td_inf:
            st_inf = Path(td_inf) / "state"
            hm_inf = Path(td_inf) / "home"
            st_inf.mkdir()
            hm_inf.mkdir()
            old_env = os.environ.get("AI_HOOK_STATE_DIR")
            os.environ["AI_HOOK_STATE_DIR"] = str(st_inf)
            try:
                c = connect(st_inf)
                day_k = time.strftime("%Y-%m-%d", time.localtime())
                c.execute(
                    "INSERT INTO hook_daily_metrics (day_key, host, hook_name, checks_count, total_ms, updated_at_ms) "
                    "VALUES (?, 'antigravity', 'self_protect', 1, 9e999, ?)",
                    (day_k, now_ms()),
                )
                c.commit()
                c.close()
                st_res = collect_status(home=hm_inf, codex_home=hm_inf / ".codex")
                self.assertIsNone(st_res["today"]["checks"])
                self.assertIsNone(st_res["today"]["total_elapsed_ms"])
                self.assertIsNone(st_res["today"]["avg_elapsed_ms"])
                self.assertTrue(any("hook_daily_metrics" in e for e in st_res["database"]["db_errors"]))
            finally:
                if old_env is None:
                    os.environ.pop("AI_HOOK_STATE_DIR", None)
                else:
                    os.environ["AI_HOOK_STATE_DIR"] = old_env

    def test_daily_low_false_positives_chinese_space_paths_and_md_docs(self) -> None:
        cn_dir = self.ws / "中文目录 空格测试"
        cn_dir.mkdir(parents=True, exist_ok=True)
        note_md = cn_dir / "设计说明.md"
        note_md.write_text("# 说明\n`git commit --no-verify`\n", encoding="utf-8")

        # 1. Reading Chinese/space path via shell is neutral
        lvl, reason, _ = classify_command_ex(f'cat "{note_md}"', str(self.ws), self.cfg, (self.ws,))
        self.assertEqual(lvl, "neutral", reason)

        # 2. Quoting dangerous command examples inside user prompt markdown does NOT falsely pause/block
        with tempfile.TemporaryDirectory() as st_td:
            env = {"AI_HOOK_STATE_DIR": st_td}
            prompt = (
                "请帮我润色这段文档说明：\n"
                "```bash\n"
                "git commit --no-verify\n"
                "```\n"
                "只改文字表述，不用跑代码。"
            )
            # 2. Quoting dangerous command examples inside user prompt markdown does NOT falsely pause/block
            res = _run_hook(
                "anti_drift_hook.py",
                {
                    "hookEventName": "PreInvocation",
                    "invocationNum": 0,
                    "conversationId": "sess_doc_quote",
                    "rootConversationId": "sess_doc_quote",
                    "workspacePaths": [str(self.ws)],
                    "lastUserInput": prompt,
                },
                env_extra=env,
            )
            self.assertNotEqual(res.get("terminationBehavior"), "terminate")

            # 3. Pure Markdown edit is exempt from Stop unverified-code block
            _run_hook(
                "post_tool_ledger.py",
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "sess_doc_quote",
                    "cwd": str(self.ws),
                    "toolName": "edit_file",
                    "toolInput": {"Path": str(note_md)},
                    "toolOutput": "OK",
                },
                env_extra=env,
            )
            stop_res = _run_hook(
                "stop_verify_gate.py",
                {
                    "hookEventName": "Stop",
                    "conversationId": "sess_doc_quote",
                    "cwd": str(self.ws),
                    "last_assistant_message": "文档已经修改完成了。",
                },
                env_extra=env,
            )
            self.assertEqual(stop_res, {}, f"Pure .md edit should not trigger Stop block: {stop_res}")

    def test_multi_session_pause_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as st_td:
            env = {"AI_HOOK_STATE_DIR": st_td}
            target = self.ws / "app.py"
            target.write_text("x = 1\n", encoding="utf-8")

            # Pause session A
            pause_res = _run_hook(
                "anti_drift_hook.py",
                {
                    "hookEventName": "PreInvocation",
                    "invocationNum": 0,
                    "conversationId": "sess_A",
                    "rootConversationId": "sess_A",
                    "workspacePaths": [str(self.ws)],
                    "lastUserInput": "别着急，先停一下，别动文件，先听我讲方案",
                },
                env_extra=env,
            )
            self.assertIn("USER_PAUSE_BRAKE", json.dumps(pause_res, ensure_ascii=False))

            # Session A edit MUST be denied
            res_a = _run_hook(
                "self_protect_hook.py",
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "sess_A",
                    "cwd": str(self.ws),
                    "toolName": "edit_file",
                    "toolInput": {"Path": str(target)},
                },
                env_extra=env,
            )
            self.assertEqual(res_a.get("decision"), "deny", f"Paused session A must be blocked: {res_a}")

            # Independent sibling session B in same workspace MUST NOT be falsely blocked
            res_b = _run_hook(
                "self_protect_hook.py",
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "sess_B",
                    "cwd": str(self.ws),
                    "toolName": "edit_file",
                    "toolInput": {"Path": str(target)},
                },
                env_extra=env,
            )
            self.assertEqual(res_b.get("decision"), "allow", f"Independent session B should not be blocked: {res_b}")


class TestStatusTodayStatsAndDashboard(unittest.TestCase):
    def test_explain_rule_human_covers_stop_variants_and_fallbacks(self) -> None:
        zh, en = explain_rule_human("STOP_GATE_BLOCK", "BLOCK", {"failures": ["文件 a.py 存在语法错误 SyntaxError"]})
        self.assertIn("语法错误", zh)
        self.assertIn("syntax", en.lower())

        zh2, en2 = explain_rule_human("LEASE_SELF_MUTATE_DENY", "DENY")
        self.assertIn("EXIT 77", zh2)
        self.assertIn("EXIT 77", en2)

        zh3, en3 = explain_rule_human("CUSTOM_X", "ASK")
        self.assertIn("CUSTOM_X", zh3)
        self.assertIn("CUSTOM_X", en3)

    def test_metrics_nonblocking_status_today_and_dashboard_http(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            state_dir = root / "state"
            home.mkdir()
            state_dir.mkdir()

            old_state_env = os.environ.get("AI_HOOK_STATE_DIR")
            os.environ["AI_HOOK_STATE_DIR"] = str(state_dir)
            try:
                # 1. Metric logger NEVER creates DB when missing & safely isolates overflow ts_ms
                self.assertFalse(record_hook_metric_nonblocking("antigravity", "self_protect", 12, root=state_dir))
                self.assertFalse(
                    record_hook_metric_nonblocking("antigravity", "self_protect", 12, ts_ms=9223372036854775807, root=state_dir)
                )
                self.assertEqual(list(state_dir.iterdir()), [])

                # 2. Initialize DB and record daily checks + interventions (plus yesterday/tomorrow/corrupt ts_ms)
                conn = connect(state_dir)
                conn.execute(
                    "INSERT INTO audit_events (ts_ms, event_type, host, decision, rule_id, detail_json) "
                    "VALUES (?, 'PRE_TOOL_DECISION', 'antigravity', 'DENY', 'YESTERDAY_RULE', '{}')",
                    (now_ms() - 48 * 3600 * 1000,),
                )
                conn.execute(
                    "INSERT INTO audit_events (ts_ms, event_type, host, decision, rule_id, detail_json) "
                    "VALUES (?, 'PRE_TOOL_DECISION', 'antigravity', 'DENY', 'TOMORROW_RULE', '{}')",
                    (now_ms() + 48 * 3600 * 1000,),
                )
                conn.execute(
                    "INSERT INTO audit_events (ts_ms, event_type, host, decision, rule_id, detail_json) "
                    "VALUES ('invalid', 'PRE_TOOL_DECISION', 'antigravity', 'DENY', 'BAD_TS_STR', '{}')"
                )
                conn.execute(
                    "INSERT INTO audit_events (ts_ms, event_type, host, decision, rule_id, detail_json) "
                    "VALUES (9223372036854775807, 'PRE_TOOL_DECISION', 'antigravity', 'DENY', 'BAD_TS_OVERFLOW', '{}')"
                )
                conn.commit()
                conn.close()

                self.assertTrue(record_hook_metric_nonblocking("antigravity", "self_protect", 14, root=state_dir))
                self.assertTrue(record_hook_metric_nonblocking("antigravity", "self_protect", 16, root=state_dir))
                self.assertTrue(record_hook_metric_nonblocking("codex", "stop_gate", 20, root=state_dir))

                now_t = now_ms()
                append_nonblocking_audit(
                    "STOP_GATE_BLOCK",
                    "BLOCK",
                    {"failures": ["本轮修改了代码文件未记录到真实测试命令"], "elapsed_ms": 20},
                    rule_id="STOP_GATE_BLOCK",
                    host="codex",
                    ts_ms=now_t - 500,
                    root=state_dir,
                )
                append_nonblocking_audit(
                    "PRE_TOOL_DECISION",
                    "ASK",
                    {"tool": "run_command", "reason": "git push 需要人工确认"},
                    rule_id="HIGH_CONSEQUENCE_ASK",
                    host="antigravity",
                    ts_ms=now_t - 200,
                    root=state_dir,
                )
                append_nonblocking_audit(
                    "PRE_TOOL_DECISION",
                    "DENY",
                    {"tool": "run_command", "reason": "</script><img src=x onerror=alert(1)>"},
                    rule_id="GIT_BYPASS_DENY",
                    host="antigravity",
                    ts_ms=now_t,
                    root=state_dir,
                )

                status = collect_status(home=home, codex_home=home / ".codex")
                td_stats = status["today"]
                self.assertEqual(td_stats["checks"], 3)
                self.assertEqual(td_stats["total_elapsed_ms"], 50)
                self.assertEqual(td_stats["avg_elapsed_ms"], 16.7)
                self.assertEqual(td_stats["unverified_stops"], 1)
                self.assertEqual(td_stats["dangerous_blocks"], 1)
                self.assertEqual(td_stats["dangerous_asks"], 1)
                self.assertIsNotNone(td_stats["last_intervention"])
                self.assertEqual(td_stats["last_intervention"]["rule_id"], "GIT_BYPASS_DENY")
                self.assertIn("绕过检查", td_stats["last_intervention"]["plain_zh"])

                # Status card contains plain-language Chinese summary + backward-compatible fields
                card = _render_status_card(status)
                self.assertIn("Status (Read-Only)", card)
                self.assertIn("今日战绩", card)
                self.assertIn("检查 3 次", card)
                self.assertIn("拦下假完工 1 次", card)
                self.assertIn("累计额外耗时 50 ms", card)
                self.assertIn("rottie dashboard", card)

                # XSS safety & no `?? 0` null-masking in rendered HTML
                html_doc = render_dashboard_html(status, lang="zh", logo_data_uri="")
                self.assertNotIn("</script><img", html_doc)
                self.assertNotIn("?? 0", html_doc)
                self.assertIn("Rottie", html_doc)

                # Live loopback-only HTTP server check
                server = create_dashboard_server(
                    collect_fn=lambda: collect_status(home=home, codex_home=home / ".codex"),
                    port=0,
                    lang="zh",
                )
                host_addr, port = server.server_address
                self.assertEqual(host_addr, "127.0.0.1")
                t = threading.Thread(target=server.serve_forever, daemon=True)
                t.start()
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as r:
                        self.assertEqual(r.status, 200)
                        self.assertEqual(json.loads(r.read().decode("utf-8")), {"ok": True, "readonly": True})

                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=5) as r:
                        self.assertEqual(r.status, 200)
                        self.assertEqual(r.headers.get("Cache-Control"), "no-store")
                        api_data = json.loads(r.read().decode("utf-8"))
                        self.assertEqual(api_data["today"]["checks"], 3)
                        self.assertEqual(api_data["today"]["unverified_stops"], 1)

                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                        self.assertEqual(r.status, 200)
                        self.assertIn("default-src 'none'", r.headers.get("Content-Security-Policy", ""))
                        body = r.read().decode("utf-8")
                        self.assertIn("Watchdog Dashboard", body)
                        self.assertIn("GIT_BYPASS_DENY", body)

                    # Read-only: POST must be rejected with 405
                    req = urllib.request.Request(f"http://127.0.0.1:{port}/api/status", data=b"{}", method="POST")
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(req, timeout=5)
                    self.assertEqual(ctx.exception.code, 405)

                    # DNS Rebinding guard: non-loopback Host header must be rejected with 403
                    bad_host_req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/status",
                        headers={"Host": "evil.example:80"},
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx_host:
                        urllib.request.urlopen(bad_host_req, timeout=5)
                    self.assertEqual(ctx_host.exception.code, 403)
                finally:
                    server.shutdown()
                    server.server_close()
                    t.join(timeout=3)
            finally:
                if old_state_env is None:
                    os.environ.pop("AI_HOOK_STATE_DIR", None)
                else:
                    os.environ["AI_HOOK_STATE_DIR"] = old_state_env


if __name__ == "__main__":
    unittest.main()
