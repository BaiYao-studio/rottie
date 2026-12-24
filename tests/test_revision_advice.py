"""Public contract for revision feedback and evidence-based Stop checks."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_skill_route_hints import _load_anti_drift
from test_v3_universal import run_hook, HOOKS_DIR


class RevisionAdvice(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hook = _load_anti_drift()

    def test_immediate(self):
        for prompt in ("微调一下标题", "太极端了", "又变成一刀切了", "跑偏了",
                       "别覆盖之前做对的部分", "前面做对的别动", "纠偏", "只改最后一句",
                       "好，不过改一下颜色", "请调整语气", "微调参数", "别跑偏", "别改过头", "不要太极端", "别走极端", "Please revise the ending"):
            with self.subTest(prompt=prompt):
                _, msg, _, _ = self.hook.evaluate_prompt(prompt, {}, "1")
                self.assertEqual(msg.count("[ANTI_DRIFT_GUARD]"), 1)
                for term in ("核心", "根因", "交付前"):
                    self.assertIn(term, msg)

    def test_quiet(self):
        for p in ("确认", "好的，继续", "就这样，谢谢", "不用再改了", "不用改了", "不用再微调", "没有跑偏", "这次不极端了",
                  "这版没问题，不用调整", "不过没问题", "补充背景说明", "模型微调训练",
                  "请解释什么是微调", "不需要改一下", "请翻译：太极端了", "“跑偏”是什么意思",
                  "> 太极端了", "<ATTACHMENT>又变成</ATTACHMENT>", "可以，按这个来",
                  "你确定吗？", "重新启动电脑", "run regression tests", "please keep the logs"):
            with self.subTest(prompt=p):
                _, msg, _, _ = self.hook.evaluate_prompt(p, {"turn": 1}, "2")
                self.assertNotIn("ANTI_DRIFT_GUARD", msg)
                self.assertNotIn("CLEAN_HANDOFF_GUARD", msg)

    def test_no_handoff_for_repeated_confirmations(self):
        first = {"turn": 2, "rev_turns": [2]}
        kept, msg, _, _ = self.hook.evaluate_prompt("好的，不用再改了", first, "third")
        self.assertEqual(kept["rev_turns"], [2])
        self.assertNotIn("CLEAN_HANDOFF", msg)
        state = {}
        for i, p in enumerate(("好的", "不用再改了", "不用再改了", "没有跑偏", "不需要再调整", "继续吧")):
            state, msg, _, _ = self.hook.evaluate_prompt(p, state, str(i))
            self.assertNotIn("rev_turns", state)
            self.assertNotIn("CLEAN_HANDOFF", msg)
            self.assertNotIn("ANTI_DRIFT", msg)

    def test_one_count_and_dedup(self):
        evaluate = self.hook.evaluate_prompt
        s, msg, _, _ = evaluate("微调颜色", {}, "a")
        self.assertNotIn("rev_turns", s)
        s, msg, _, _ = evaluate("跑偏了，太极端了", s, "b")
        self.assertEqual(s["rev_turns"], [2])
        self.assertEqual(evaluate("跑偏了，太极端了", s, "b"), (s, "", "", False))
        s, msg, kind, _ = evaluate("又变成原版了", s, "c")
        self.assertEqual(kind, "clean_handoff")
        self.assertEqual(msg.count("CLEAN_HANDOFF_GUARD"), 1)
        self.assertEqual(msg.count("ANTI_DRIFT_GUARD"), 1)
        self.assertNotIn("rev_turns", s)
        s, msg, _, _ = evaluate("太极端", s, "d")
        self.assertNotIn("CLEAN_HANDOFF", msg)
        self.assertEqual(s["rev_turns"], [4])

    def test_dictionary_and_missing_legacy_install(self):
        with tempfile.TemporaryDirectory() as td, patch.object(self.hook, "_HERE", Path(td)):
            path = Path(td) / "dual_guard_rules.json"
            for raw in (None, "{", " " * 65537):
                if raw:
                    path.write_text(raw, "utf8")
                self.assertIn("ANTI_DRIFT_GUARD", self.hook.evaluate_prompt("太极端", {}, "a")[1])
            rules = json.loads((HOOKS_DIR / path.name).read_text("utf8"))
            rules["drift"].append("挪一点")
            rules["messages"]["drift"] = "custom reminder"
            path.write_text(json.dumps(rules), "utf8")
            self.assertEqual(self.hook.evaluate_prompt("挪一点", {}, "a")[1], "custom reminder")
            rules["ignore_hits"] = {"drift": ["挪一点"]}
            path.write_text(json.dumps(rules), "utf8")
            self.assertEqual(self.hook.evaluate_prompt("挪一点", {}, "b")[1], "")

    def test_hosts(self):
        for host in ("antigravity", "claude_code", "codex"):
            with self.subTest(host=host), tempfile.TemporaryDirectory() as td:
                agy = host == "antigravity"
                env = {"AI_HOOK_STATE_DIR": td, "AI_GUARDRAILS_SYCOPHANCY": "balanced",
                       "HOME": td, "USERPROFILE": td, "LOCALAPPDATA": td}
                def call(script, data):
                    return run_hook(HOOKS_DIR / (script + ".py"), data, env, ["--host", host])

                def prompt(p, turn):
                    data = ({"hookEventName": "PreInvocation", "conversationId": "adjust",
                             "lastUserInput": p, "turnId": turn} if agy else
                            {"hook_event_name": "UserPromptSubmit", "session_id": "adjust",
                             "prompt": p, "turn_id": turn})
                    result = call("anti_drift_hook", data)
                    if agy:
                        return result["injectSteps"][0]["systemMessage"]["systemMessage"]
                    self.assertEqual(result["hookSpecificOutput"]["hookEventName"], "UserPromptSubmit")
                    return result["hookSpecificOutput"]["additionalContext"]

                def stop(reply):
                    return call("stop_verify_gate", (
                        {"hookEventName": "Stop", "conversationId": "adjust", "lastAssistantMessage": reply}
                        if agy else {"hook_event_name": "Stop", "session_id": "adjust",
                                     "last_assistant_message": reply}))

                self.assertIn("ANTI_DRIFT_GUARD", prompt("微调一下", "1"))
                self.assertIn("ANTI_FLIPFLOP_GUARD", prompt("你确定吗？", "2"))
                for reply in ("你说得对，我错了，马上改。", "抱歉，我这就改口。", "Sorry, I was wrong.",
                              "抱歉，因为你质疑了我，我错了，马上改。", "抱歉，没复现也没新证据，我错了，马上改。"):
                    self.assertEqual(stop(reply), {})
                    env["AI_GUARDRAILS_SYCOPHANCY"] = "strict"
                    prompt("微调一下", "check-"+reply)
                    result = stop(reply)
                    env["AI_GUARDRAILS_SYCOPHANCY"] = "balanced"
                    self.assertEqual(result.get("decision"), "continue" if agy else "block", result)
                    self.assertIn("依据", result["reason"])
                for reply in ("好问题！我来解释。", "你太厉害了，辛苦啦！", "Great catch! Thanks.",
                              "你说得对，日志显示第 12 行返回了 0，我之前说错了。", "抱歉让你久等了。", "抱歉让你久等了，我会按你的要求整理资料。", "你说得对，我会改进沟通方式。", "抱歉，核对后我发现我说错了。"):
                    self.assertEqual(stop(reply), {})
                env["AI_GUARDRAILS_SYCOPHANCY"] = "strict"
                self.assertIn("依据", stop("抱歉，我错了，马上改。")["reason"])
                env["AI_GUARDRAILS_MODE"] = "strict"
                prompt("微调一下", "evidence")
                self.assertIn("缺本轮有效测试记录", stop("太好了，52 项测试全部通过。")["reason"])
