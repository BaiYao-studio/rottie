import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
HOOK_PATH = KIT_ROOT / "hooks" / "anti_drift_hook.py"


def _load_anti_drift():
    prev = os.environ.get("AI_GUARDRAILS_ALLOW_DEV_ROOT")
    os.environ["AI_GUARDRAILS_ALLOW_DEV_ROOT"] = "1"
    try:
        spec = importlib.util.spec_from_file_location("anti_drift_skill_route_test", HOOK_PATH)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        if prev is None:
            os.environ.pop("AI_GUARDRAILS_ALLOW_DEV_ROOT", None)
        else:
            os.environ["AI_GUARDRAILS_ALLOW_DEV_ROOT"] = prev


ALL_SKILLS = {"blast-radius", "sharpen-brief", "verify-harness", "rule-hygiene"}


class TestSkillRouteHints(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_anti_drift()

    def _eval(self, prompt: str, prev=None, installed=ALL_SKILLS, turn_key=None):
        return self.mod.evaluate_prompt(prompt, prev or {}, turn_key, installed_skills=installed)

    def test_colloquial_blast_radius_hits(self) -> None:
        cases = [
            "我改了登录逻辑，会不会把别的功能搞坏？",
            "这样改安全吗，有没有副作用？",
            "合并前帮我把把关，看看这波改动稳不稳",
            "删掉这个旧模块会影响其他地方吗",
            "查下这个 PR 的影响面",
            "不用查旧模块影响面，但请分析新模块影响面",
            "Don't use blast-radius for A. Use blast-radius for B.",
            "Skip it! blast-radius please",
        ]
        for p in cases:
            _, msg, _, _ = self._eval(p)
            self.assertIn("`blast-radius`", msg, f"Expected blast-radius hint for: {p!r}, got: {msg!r}")

    def test_colloquial_sharpen_brief_hits(self) -> None:
        cases = [
            "我不太懂这行，帮我把需求写专业点",
            "我有个做记账工具的想法，帮我把方案做深做透",
            "我说得太土了，业内这种机制专业叫法怎么说，帮我改写一下",
            "顶级高手接手这个需求会怎么干，帮我打磨下提示词",
        ]
        for p in cases:
            _, msg, _, _ = self._eval(p)
            self.assertIn("`sharpen-brief`", msg, f"Expected sharpen-brief hint for: {p!r}, got: {msg!r}")

    def test_colloquial_verify_harness_hits(self) -> None:
        cases = [
            "每次改完都要手动点好麻烦，能不能配一套自动验货",
            "怎么让 AI 自己点开网页操作并留证证明功能真能跑",
            "帮这个新项目搭一套端到端自动化验收流程",
            "以后改完想一键验货，帮我建一套验证流程",
        ]
        for p in cases:
            _, msg, _, _ = self._eval(p)
            self.assertIn("`verify-harness`", msg, f"Expected verify-harness hint for: {p!r}, got: {msg!r}")

    def test_colloquial_rule_hygiene_hits(self) -> None:
        cases = [
            "AI 怎么老是犯同一个错，说了好几遍还是忘",
            "感觉我们的 AGENTS.md 越写越长太啰嗦了，帮我精简清理一下",
            "复盘一下刚才这轮为什么老走弯路、浪费这么多 token",
            "帮我给家规做个大扫除，删掉冗余废话",
        ]
        for p in cases:
            _, msg, _, _ = self._eval(p)
            self.assertIn("`rule-hygiene`", msg, f"Expected rule-hygiene hint for: {p!r}, got: {msg!r}")

    def test_false_positives_negations_and_cross_sentence_isolation(self) -> None:
        non_hits = [
            "好的，收到",
            "帮我改一下这个按钮颜色为蓝色",
            "什么是 Docker？",
            "帮我跑一下 pytest 看报错",
            "帮我清理一下 C 盘临时垃圾文件",
            "不用查影响面，直接改就行",
            "不要分析影响面",
            "不要把需求做深",
            "不要把需求写得更专业",
            "不用一键验收",
            "不要搭一套自动验货流程",
            "不要给规则瘦身",
            "不要精简家规",
            "禁止给规则瘦身",
            "不要用blast-radius",
            "Don't use blast-radius on this change",
            "Don't check side effects of this change",
            "不用瘦身规则，帮我加个功能就行",
            "不用配自动验货，先写代码",
            "不用把需求做深，按字面意思写个脚本",
            "不要自动，改为手动验收",
            # Cross-sentence isolation (Chinese & English period): unrelated sentences must NOT combine
            "帮我写一套菜单。客户明天来验收",
            "帮我清理临时文件。项目规则保持不变",
            "Review this change. Are regressions common in general?",
            "Review PR 123. Are regressions common in general?",
        ]
        for p in non_hits:
            _, msg, _, _ = self._eval(p)
            self.assertNotIn("[SKILL_ROUTE_HINT]", msg, f"Unexpected hint for: {p!r}, got: {msg!r}")

    def test_host_scoped_skill_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_home = root / "home"
            proj = root / "project"
            custom_codex = root / "custom_codex"

            br = fake_home / ".agents" / "skills" / "blast-radius" / "SKILL.md"
            br.parent.mkdir(parents=True, exist_ok=True)
            br.write_text("---\nname: blast-radius\n---\n", encoding="utf-8")

            vh = proj / ".claude" / "skills" / "verify-harness" / "SKILL.md"
            vh.parent.mkdir(parents=True, exist_ok=True)
            vh.write_text("---\nname: verify-harness\n---\n", encoding="utf-8")

            rh = custom_codex / "skills" / "rule-hygiene" / "SKILL.md"
            rh.parent.mkdir(parents=True, exist_ok=True)
            rh.write_text("---\nname: rule-hygiene\n---\n", encoding="utf-8")

            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("CODEX_HOME", None)
                agy_found = self.mod._discover_installed_optional_skills("antigravity", str(proj), home_dir=fake_home)
                self.assertEqual(agy_found, {"blast-radius"})

                cc_found = self.mod._discover_installed_optional_skills("claude_code", str(proj), home_dir=fake_home)
                self.assertEqual(cc_found, {"verify-harness"})

                empty_found = self.mod._discover_installed_optional_skills("codex", str(proj), home_dir=root / "empty_home")
                self.assertEqual(empty_found, set())

            with mock.patch.dict(os.environ, {"CODEX_HOME": str(custom_codex)}, clear=False):
                codex_custom = self.mod._discover_installed_optional_skills("codex", str(proj), home_dir=root / "empty_home")
                self.assertEqual(codex_custom, {"rule-hygiene"})

    def test_cooldown_and_max_cap_and_uninstalled_silence(self) -> None:
        _, msg0, _, _ = self._eval("这样改安全吗？", installed=set())
        self.assertNotIn("[SKILL_ROUTE_HINT]", msg0)

        st1, msg1, _, _ = self._eval("这样改安全吗？", prev={})
        self.assertIn("`blast-radius`", msg1)
        st2, msg2, _, _ = self._eval("再删一个文件会不会搞坏别的？", prev=st1)
        self.assertNotIn("`blast-radius`", msg2)
        st3, msg3, _, _ = self._eval("合并前稳不稳？", prev=st2)
        self.assertNotIn("`blast-radius`", msg3)
        _, msg4, _, _ = self._eval("提交前帮我把把关安全吗？", prev=st3)
        self.assertIn("`blast-radius`", msg4)

        mega = (
            "这样改会不会搞坏别的地方？另外我不太懂这行帮我把需求做深点，"
            "再配一套自动验货，最后规则太啰嗦顺手大扫除。"
        )
        _, msg_cap, _, _ = self._eval(mega)
        self.assertEqual(msg_cap.count("[SKILL_ROUTE_HINT]"), 2)
        self.assertNotIn("CRITICAL", msg_cap)
        self.assertNotIn("REQUIRED", msg_cap)


if __name__ == "__main__":
    unittest.main()
