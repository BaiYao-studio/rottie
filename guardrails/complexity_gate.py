#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Universal Domain-Agnostic Task Complexity Gate & Research/Pause Detector (v3.2+).

Covers ALL domains (coding, creative writing/story, content/meme deep research,
strategy/planning) with deterministic fixed-point scoring `[0, 100]`, zero external
dependencies, and <10ms execution:
  - Strips code blocks, inline code, `>` quote lines, and long log lines BEFORE
    matching `[force]` or scoring.
  - Exact short-ack regex only (never swallows short high-impact commands like "重构整套体系").
  - Trusts ONLY current-turn `stdin` live model fields (never guesses from stale transcripts).
  - Binds 180s resend bypass strictly to a committed row in SQLite `complexity_blocks`.
  - Detects universal deep-research tasks (tech + non-tech/meme/primary-quote digging)
    and injects anti-leading-query (broad-to-narrow) rules.
  - Detects explicit user pause/plan-first signals ("别着急/先听规划") to set `session_paused=1`.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from pathlib import Path
from typing import Any

from . import state_root
from .db import connect, immediate_tx, now_ms

PROFILE_TTL_MS = 30 * 24 * 3600 * 1000
RESEND_WINDOW_MS = 180 * 1000

FENCED_BLOCK_RE = re.compile(r"(?:```|~~~)[\s\S]*?(?:```|~~~|$)")
INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
QUOTE_LINE_RE = re.compile(r"(?m)^\s*>.*$")
XML_LOG_RE = re.compile(r"<(?:error|traceback|log|stacktrace)[^>]*>[\s\S]*?</(?:error|traceback|log|stacktrace)>", re.I)

EXACT_ACK_RE = re.compile(
    r"^(?:好(?:的|呀|啊)?|嗯+|收到|明白(?:了)?|知道了|没问题|可以|行|对|是的|确认"
    r"|同意|继续(?:吧|即可)?|接着来|按这个来|就这样|谢谢|辛苦了|ok(?:ay)?|yes|sure|got it|go ahead|continue|thanks)"
    r"(?:[，,、。.!！\s]+(?:好(?:的)?|收到|继续(?:吧)?|谢谢|thanks))*[。.!！\s]*$",
    re.I,
)

FORCE_DIRECTIVES_RE = r"(?:\[force\]|就用当前档|不用换模型|强行继续|use\s+current\s+model)"
FORCE_ALLOW_RE = re.compile(
    rf"(?:^[ \t]*{FORCE_DIRECTIVES_RE}(?=$|[\s，,。！？；;:：.!])|(?:^|[\s，,。！？；;:：.!]){FORCE_DIRECTIVES_RE}[\s。.!！]*$)",
    re.I | re.M,
)

_LEADING_SLASH_CMD_RE = re.compile(r"^/[a-zA-Z0-9_-]+(?:\s+|$)")
_TIMESTAMP_LOG_RE = re.compile(
    r"^\s*\[?\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?\]?\s+(?:INFO|WARN|WARNING|ERROR|DEBUG|TRACE)\b"
)
_STACK_FRAME_RE = re.compile(
    r'^\s*(?:Traceback \(most recent call last\):|File "[^"]+", line \d+|at\s+\S+\s+\([^)]+:\d+:\d+\))'
)
_OPAQUE_BLOB_RE = re.compile(r"[A-Za-z0-9+/=_-]{120,}")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
VALID_MODEL_TIERS = frozenset({"M0", "M1", "M2", "M3"})

_CODEX_MINI_RE = re.compile(
    r"^(?:(?:gpt-(?:5(?:\.\d+)?|6(?:\.\d+)?|4o|4\.1)|o[34])-(?:mini|nano))(?:-\d{4}-\d{2}-\d{2})?$"
)
_CODEX_FLAGSHIP_RE = re.compile(
    r"^(?:(?:gpt-(?:5(?:\.\d+)?|6(?:\.\d+)?)(?:-(?:codex|astra|pro|turbo))?)|(?:o[34](?:-pro)?)|(?:codex-(?:1|2|pro|max)(?:\.\d+)?))(?:-\d{4}-\d{2}-\d{2})?$"
)
_CLAUDE_MODEL_RE_A = re.compile(
    r"^claude-(?:3(?:[.-]\d+)?|4(?:[.-]\d+)?|5(?:[.-]\d+)?)-(haiku|sonnet|opus)(?:-(?:20\d{6}|latest|low|medium|high|xhigh|max))?$"
)
_CLAUDE_MODEL_RE_B = re.compile(
    r"^claude-(haiku|sonnet|opus)-(?:3|4|5)(?:[.-]\d+){0,2}(?:-(?:20\d{6}|latest))?$"
)

PAUSE_BRAKE_RE = re.compile(
    r"(?:别着急|先别急|先停一下|先暂停|先听(?:规划|方案|意见|建议)|先别(?:跑|开卡|动手|执行|改)|拍板前别动手|等我确认再(?:跑|动手|执行))"
    r"|\b(?:hold\s+on|don't\s+run\s+yet|pause\s+first|let'?s\s+plan\s+first|wait\s+for\s+my\s+approval)\b",
    re.I,
)

OFFLINE_NO_TOOLS_RE = re.compile(
    r"(?:禁止|不要|别|不用|无需|不必|严禁|不准)(?:再)?(?:调用|使用|跑)?(?:任何)?(?:外部)?(?:工具|联网|搜索|检索|读文件|查社区|去\s*github|看社区)"
    r"|只看本地|仅基于(?:下文|附件|所给|提供)|直接基于(?:下文|附件|上面)"
    r"|\b(?:do\s+not|don't|never)\s+(?:call|use|run)\s+(?:any\s+)?(?:tools?|web\s+search|files?)\b"
    r"|\b(?:no\s+tools?|no\s+web\s+search|offline\s+only)\b",
    re.I,
)

# Universal Domain-Agnostic 4-Dimension Fixed-Point Signals
D1_HIGH_RE = re.compile(
    r"(?:从零(?:搭|建|写|设计)|从头(?:捋|理|写|做)|整体(?:重构|重做|改造|优化|设计|规划)|推倒重做|连根拔(?:掉|除)|彻底根治)"
    r"|(?:架构(?:设计|重构|迁移|改造|定稿|评审)|状态机(?:设计|重构)|多线(?:剧情|大纲|推演|反转)|人物弧光|群像冲突|战略拆解|深度(?:调研|复盘|拆解|审计))"
    r"|(?:重构(?:整套|整个|全仓|系统|体系)|体系(?:优化|重构|升级|改造|设计))"
    r"|\b(?:architect(?:ure)?\s+(?:from\s+scratch|design|redesign|overhaul)|end-to-end\s+(?:redesign|overhaul)|multi-pov\s+plot|deep\s+(?:research|audit|teardown)|build\s+from\s+scratch)\b",
    re.I,
)
D1_MID_RE = re.compile(
    r"(?:修(?:复|一下)?(?:这个)?(?:bug|报错|问题|空指针)|加个(?:参数|功能|开关)|补个(?:单测|测试)|写\s*\d+\s*个(?:标题|文案|方案)|优化一下这段)"
    r"|\b(?:fix\s+(?:this|the)\s+(?:bug|error)|add\s+(?:a\s+)?(?:flag|option|test))\b",
    re.I,
)

D2_GLOBAL_RE = re.compile(
    r"(?:三端通用|全仓(?:改造|重构|升级)?|(?:整个|整套)(?:体系|项目|系统|仓库|架构|方案)|全链路|跨平台|Windows.{0,6}macOS|全书世界观|跨模块|多模块)"
    r"|\b(?:cross-platform|all\s+3\s+hosts|repo-wide|system-wide|cross-module|entire\s+(?:repo|system))\b",
    re.I,
)
D2_MULTI_RE = re.compile(
    r"(?:上下游(?:联动|兼容)|多(?:文件|人物|角度|平台|信源|维度)(?:联动|交叉|对比|互锁)|交叉印证)"
    r"|\b(?:multi-file|multi-source|cross-verify|multiple\s+angles)\b",
    re.I,
)

D3_CRITICAL_RE = re.compile(
    r"(?:安全(?:红队|审计|护栏|防线)|威胁模型|防绕过|权限(?:鉴权|隔离|边界)|密码学|事务一致性|计费封顶|烧钱(?:拦截|封顶)|护栏(?:底座|自保护|升级))"
    r"|\b(?:red\s+team|threat\s+model|anti-bypass|security\s+audit|acid\s+transaction|guardrails?\s+upgrade)\b",
    re.I,
)
D3_CEILING_RE = re.compile(
    r"(?:最高标准|打磨到(?:天花板|最完美|极致)|一步到位|别留暗病|严丝合缝|生产级|开源级|必须(?:对味|给一手原话)|禁(?:套话|脑补|敷衍))"
    r"|\b(?:gold\s+standard|bulletproof|production-grade|zero\s+loopholes|verbatim\s+primary\s+quotes)\b",
    re.I,
)

D4_REWORK_RE = re.compile(
    r"(?:(?:还是|依然|仍然)不够好|不对味|没搜透|你搜的应该够多了|别拿套话凑数|又在(?:脑补|乱编|敷衍)|改了好几轮还在打转|修\s*A\s*坏\s*B|又(?:坏了|复发了|退回了)|一直(?:失败|不对|有问题)|再(?:优化|深搜|查)下)"
    r"|\b(?:still\s+(?:not\s+good\s+enough|broken|wrong)|going\s+in\s+circles|stop\s+generic\s+fluff|regression\s+again|dig\s+deeper)\b",
    re.I,
)

N1_NARROW_RE = re.compile(
    r"(?:随便问问|只查(?:字面|词义|一下意思)|不用深搜|不要(?:重构|大改)|别动(?:架构|其他文件)|只(?:改|看|解释)这(?:一行|一句|个字|个词|个函数)|只改标点|改个(?:错别字|拼写))"
    r"|\b(?:quick\s+literal\s+check|do\s+not\s+refactor|only\s+change\s+this\s+line|fix\s+(?:a\s+)?typo|read-only\s+explanation)\b",
    re.I,
)

# Universal Deep Research Trigger (Tech + Non-Tech Content/Meme/Primary Quotes/Case Studies)
MIN_SEARCHES_BY_LEVEL: dict[int, int] = {0: 0, 1: 2, 2: 3}

NO_RESEARCH_VETO_RE = re.compile(
    r"(?:随便问问|不用深搜|不用搜索|无需搜索|不必搜索|不用查|只查(?:字面|词义|一下意思)|只看本地"
    r"|\b(?:quick\s+literal\s+check|no\s+deep\s+research|skip\s+research)\b)",
    re.I,
)
META_GATE_CLAUSE_RE = re.compile(
    r"(?:(?:深度|浅层|通用)?调研(?:门禁|规则|阈值|次数|拦截|收紧|放宽|俩次|两次|三次|够不够|够吗)"
    r"|浅层调研拦截|UNIVERSAL_RESEARCH_GUARD|COMMUNITY_RESEARCH_GUARD|USER_PAUSE_BRAKE"
    r"|(?:护栏|门禁|钩子)[^，,。！？；;\n]{0,16}(?:深度调研|浅搜|够吗|够不够|收紧|放宽|误拦|触发|升级))",
    re.I,
)
CLAUSE_SPLIT_RE = re.compile(r"(?:[。！？；;\n]+|(?<=\S)\.(?=\s|$))")
SCORE_CLAUSE_SPLIT_RE = re.compile(r"(?:[。！？；;\n]+|(?<=\S)\.(?=\s|$)|[，,]+)")
RESEARCH_CLAUSE_SPLIT_RE = re.compile(
    r"(?:[。！？；;\n]+|(?<=\S)\.(?=\s|$)"
    r"|[，,]+(?=\s*(?:另外|同时|顺便|附带|但是?|不过|而|并且|以及|然后|第[一二三四五六七八九十\d]+[项步部分点条章节段个]|[1-9][.、)]|also|however|meanwhile|part\s+\d+|item\s+\d+)))",
    re.I,
)
_LOCAL_OFFLINE_SCOPE_RE = re.compile(
    r"(?:第[一二三四五六七八九十\d]+[项步部分点条章节段个]|(?:这|该|某|上|下|前|后|另)一?(?:部分|项|步|段|节|个|块|处)"
    r"|局部|仅针对|只针对|其中(?:一|第)"
    r"|\b(?:for\s+the\s+\w+\s+(?:part|portion|section)|part\s+\d+|section\s+\d+|item\s+\d+|for\s+this\s+part)\b)",
    re.I,
)
_GLOBAL_OFFLINE_SCOPE_RE = re.compile(
    r"(?:本轮|全程|本次|整体|所有|全部|整篇|全篇|全过程"
    r"|\b(?:entire\s+turn|this\s+turn|globally|for\s+all\s+parts|whole\s+task)\b)",
    re.I,
)
DEEP_RESEARCH_LEVEL2_RE = re.compile(
    r"(?:扒透|彻底(?:调研|深挖|查证)|深度(?:调研|对比|选型|拆解)|技术选型|方案选型|找一手原话|一手原话|最高标准"
    r"|没搜透|搜得不够|搜的应该够多了|再深挖|再搜索下|别拿套话凑数|交叉印证"
    r"|\b(?:deep\s+research|dig\s+deeper|cross-check\s+sources|exhaustive\s+research|verbatim\s+primary\s+quotes)\b)",
    re.I,
)
DEEP_RESEARCH_PUSH_RE = re.compile(
    r"(?:再(?:搜(?:索)?|查|深挖)|没搜透|搜得不够|搜的应该够多了|深(?:度)?(?:调研|搜(?:索)?|挖|扒)|扒透|查(?:一手|原话|原帖|出处|来源|实测|翻车))"
    r"|\b(?:deep\s+research|dig\s+deeper|find\s+primary\s+(?:sources|quotes)|cross-check\s+sources)\b",
    re.I,
)
DEEP_RESEARCH_TOPIC_RE = re.compile(
    r"(?:(?:搜(?:一下|索)?|调研|查(?:找|证)?|盘点|对比|找(?:一下)?|扒(?:一扒|一下)?).{0,18}"
    r"(?:梗|热梗|名场面|原话|语录|出处|来源|案例|口碑|评测|实测|翻车|踩坑|替代|对比|方案|做法|经验|社区|github|开源|B站|知乎|贴吧|小红书|reddit|论文|文档|资料|最佳实践))"
    r"|(?:(?:github|社区|开源|B站|知乎|贴吧|reddit).{0,12}(?:怎么(?:做|解决|处理|看|选)|推荐|最新|高星|实测|评价|原话|梗))",
    re.I,
)


def format_research_discipline_msg(level: int) -> str:
    min_n = MIN_SEARCHES_BY_LEVEL.get(level, 2)
    tier_lbl = "重度深度调研门禁（Level 2，换皮重复词不计数）" if level >= 2 else "通用深度调研门禁（Level 1）"
    return (
        f"[UNIVERSAL_RESEARCH_GUARD] 本轮已激活{tier_lbl}（跨领域，目标有效独立检索≥{min_n}次；不足时出门门禁将强阻断 1 次并记入账本）：\n"
        "1. 首轮必须用「纯净中性核心词」（仅用户核心实体 + 中性词如 原话/出处/梗/案例/实测/Issues），严禁把 AI 脑补猜测的细节词塞进首轮搜索框带偏结果；\n"
        "2. 后续检索必须按首轮真实一手结果换全新角度深挖原文、反查踩坑/反例与出处（近重复换皮词会被去重不计数）；\n"
        "3. 查无可靠一手出处时直说未查到，严禁拿套话凑数或编造原话。"
    )


RESEARCH_DISCIPLINE_MSG = format_research_discipline_msg(1)


FUTURE_PLAN_CLAUSE_RE = re.compile(
    r"(?:等.{0,10}(?:小时|分钟|天)后|明天再|晚点再|以后再|下一步再|到时候(?:再|看)|先等社区|如果到时候)",
    re.I,
)


def _strip_leading_slash_cmd(text: str) -> str:
    return _LEADING_SLASH_CMD_RE.sub("", text, count=1).strip()


def evaluate_research_level(clean_text: str, task_tier: str = "T0") -> int:
    """Clause-aware 5-step deterministic funnel returning 0 (exempt), 1 (>=2), or 2 (>=3)."""
    if not clean_text:
        return 0
    if clean_text.startswith("/"):
        clean_text = _strip_leading_slash_cmd(clean_text)
    if not clean_text or EXACT_ACK_RE.fullmatch(clean_text):
        return 0
    # Clause-level offline/veto, future-plan & meta-discussion filtering:
    # Global offline prohibition overrides the entire turn; scoped local offline only skips its own clause!
    kept_clauses: list[str] = []
    for clause in RESEARCH_CLAUSE_SPLIT_RE.split(clean_text):
        c = clause.strip()
        if not c:
            continue
        if OFFLINE_NO_TOOLS_RE.search(c):
            if _GLOBAL_OFFLINE_SCOPE_RE.search(c) or not _LOCAL_OFFLINE_SCOPE_RE.search(c):
                return 0
            continue
        if NO_RESEARCH_VETO_RE.search(c) or FUTURE_PLAN_CLAUSE_RE.search(c):
            continue
        if META_GATE_CLAUSE_RE.search(c):
            rem = re.sub(r"\s+", " ", META_GATE_CLAUSE_RE.sub(" ", c)).strip()
            if rem and (DEEP_RESEARCH_LEVEL2_RE.search(rem) or DEEP_RESEARCH_TOPIC_RE.search(rem)):
                kept_clauses.append(rem)
            continue
        kept_clauses.append(c)
    eval_text = " ".join(kept_clauses).strip()
    if not eval_text:
        return 0
    l2_hit = bool(DEEP_RESEARCH_LEVEL2_RE.search(eval_text))
    l1_hit = bool(DEEP_RESEARCH_PUSH_RE.search(eval_text) or DEEP_RESEARCH_TOPIC_RE.search(eval_text))
    if not (l1_hit or l2_hit):
        return 0
    if l2_hit or task_tier == "T3":
        return 2
    return 1

PAUSE_BRAKE_MSG = (
    "[USER_PAUSE_BRAKE] 检测到用户明确喊停/要求先听规划（已同步冻结本轮高成本临时通行证）："
    "仅做只读核查与大白话方案汇报，汇报完毕立即停下等待用户确认；哪怕处于 /goal 闭环中也严禁擅自启动写盘或高成本算力/脚本任务。"
)

# Fixed model tier table (trust ONLY current-turn stdin model fields)
ANTIGRAVITY_TIERS: dict[str, str] = {
    "gemini-4-neon-low": "M0",
    "gemini-4-hydrogen-low": "M0",
    "gemini-4-neon-medium": "M1",
    "gemini-4-hydrogen-medium": "M1",
    "gemini-4-carbon-low": "M1",
    "claude-sonnet-5-5-low": "M1",
    "claude-opus-5-5-low": "M1",
    "gemini-4-neon-high": "M2",
    "gemini-4-neon-xhigh": "M2",
    "gemini-4-hydrogen-high": "M2",
    "gemini-4-hydrogen-xhigh": "M2",
    "gemini-4-carbon-medium": "M2",
    "claude-sonnet-5-5-medium": "M2",
    "claude-sonnet-5-5-high": "M2",
    "claude-opus-5-5-medium": "M2",
    "gemini-4-carbon-high": "M3",
    "claude-opus-5-5-high": "M3",
    "gemini-pro-orchestrator": "M3",
    "gemini-pro-orchestrator-neon": "M3",
    "gemini-pro-orchestrator-argon": "M3",
}


def strip_noise(raw_prompt: str) -> str:
    text = FENCED_BLOCK_RE.sub(" ", raw_prompt)
    text = XML_LOG_RE.sub(" ", text)
    text = QUOTE_LINE_RE.sub(" ", text)
    text = INLINE_CODE_RE.sub(" ", text)
    kept: list[str] = []
    for ln in text.splitlines():
        if _STACK_FRAME_RE.match(ln) or _TIMESTAMP_LOG_RE.match(ln):
            continue
        cleaned = _OPAQUE_BLOB_RE.sub(" ", ln)
        collapsed = re.sub(r"[ \t]+", " ", cleaned).strip()
        if collapsed:
            kept.append(collapsed)
    return "\n".join(kept).strip()


def normalize_prompt_hash(raw_prompt: str) -> str:
    norm = raw_prompt.replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def is_subagent_call(data: dict[str, Any]) -> bool:
    if os.environ.get("AGY_SUBAGENT_CALL", "").strip() == "1":
        return True
    raw_aid = data.get("agent_id")
    if raw_aid is not None and not isinstance(raw_aid, bool) and str(raw_aid).strip():
        return True
    cid = str(data.get("conversationId") or "").strip()
    rid = str(data.get("rootConversationId") or "").strip()
    if cid and rid and cid != rid:
        return True
    return False


def is_headless_automation() -> bool:
    for k in ("GUARDRAILS_AUTOMATION", "CI", "GITHUB_ACTIONS", "CODEX_CI", "NONINTERACTIVE"):
        if os.environ.get(k, "").strip().lower() in ("1", "true", "yes"):
            return True
    return False


def _score_segment(text: str, *, apply_n1: bool) -> tuple[int, list[str]]:
    reasons: list[str] = []
    d1 = 0
    if D1_HIGH_RE.search(text):
        d1 = 32
        reasons.append("深度构建/推演/深挖")
    elif D1_MID_RE.search(text):
        d1 = 16

    d2 = 0
    numbered_steps = len(re.findall(r"(?:^|\s)[1-9][.、\-)]\s*", text))
    if D2_GLOBAL_RE.search(text):
        d2 = 25
        reasons.append("全局/跨端/体系级范围")
    elif D2_MULTI_RE.search(text) or numbered_steps >= 4:
        d2 = 16
        reasons.append("多维度/多步骤协同")

    d3 = 0
    if D3_CRITICAL_RE.search(text):
        d3 = 25
        reasons.append("安全/权限/资金高危域")
    elif D3_CEILING_RE.search(text):
        d3 = 20
        reasons.append("最高标准/一手实证要求")

    d4 = 0
    if D4_REWORK_RE.search(text):
        d4 = 22
        reasons.append("返工打回/挫败升级")

    n1 = 35 if apply_n1 else 0
    score = min(100, max(0, d1 + d2 + d3 + d4 - n1))
    if d1 >= 28 and d3 >= 20 and n1 == 0:
        score = max(score, 70)
    if n1 > 0 and d3 < 22:
        score = min(score, 44)
    return score, reasons


def score_complexity(clean_text: str) -> tuple[int, str, list[str]]:
    """Fixed-point deterministic 4-dimension domain-agnostic scoring in [0, 100]."""
    clauses = [c.strip() for c in SCORE_CLAUSE_SPLIT_RE.split(clean_text) if c.strip()]
    if not clauses:
        return 0, "T0", []
    non_narrow = [c for c in clauses if not N1_NARROW_RE.search(c)]
    narrow = [c for c in clauses if N1_NARROW_RE.search(c)]
    if non_narrow:
        score, reasons = _score_segment("\n".join(non_narrow), apply_n1=False)
        for nc in narrow:
            ns, nr = _score_segment(nc, apply_n1=True)
            if ns > score:
                score, reasons = ns, nr
    else:
        score, reasons = _score_segment(clean_text, apply_n1=True)

    if score >= 70:
        tier = "T3"
    elif score >= 45:
        tier = "T2"
    elif score >= 20:
        tier = "T1"
    else:
        tier = "T0"
    return score, tier, reasons


def _lookup_custom_tier(m: str, custom: dict[str, str]) -> str | None:
    if not custom:
        return None
    val = custom.get(m)
    if val is None:
        for k, v in custom.items():
            if str(k).strip().lower() == m:
                val = v
                break
    if isinstance(val, str):
        up = val.strip().upper()
        if up in VALID_MODEL_TIERS:
            return up
    return None


def detect_live_model_tier(host: str, data: dict[str, Any], custom_tiers: dict[str, str] | None = None) -> tuple[str, str]:
    """Return (model_name, tier_label) strictly from current-turn stdin payload."""
    custom = custom_tiers or {}
    if host == "antigravity":
        m = str(data.get("modelName") or "").strip().lower()
        if not m:
            return "", "M_UNKNOWN"
        if m == "auto":
            return "auto", "M_AUTO"
        ct = _lookup_custom_tier(m, custom)
        if ct is not None:
            return m, ct
        if m in ANTIGRAVITY_TIERS:
            return m, ANTIGRAVITY_TIERS[m]
        if any(k in m for k in ("haiku", "nano", "flash-lite")):
            return m, "M0"
        return m, "M_UNKNOWN"

    elif host == "codex":
        m = str(data.get("model") or "").strip().lower()
        if not m:
            return "", "M_UNKNOWN"
        ct = _lookup_custom_tier(m, custom)
        if ct is not None:
            return m, ct
        eff = str(data.get("reasoning_effort") or data.get("effort") or "").strip().lower()
        if _CODEX_MINI_RE.fullmatch(m):
            if eff == "low":
                return m, "M0"
            if eff == "medium":
                return m, "M1"
            if eff in ("high", "xhigh", "max"):
                return m, "M2"
            return m, "M_EFFORT_UNVERIFIED"
        if _CODEX_FLAGSHIP_RE.fullmatch(m):
            if eff in ("high", "xhigh", "max"):
                return m, "M3"
            if eff == "medium":
                return m, "M2"
            if eff == "low":
                return m, "M1"
            return m, "M_EFFORT_UNVERIFIED"
        return m, "M_UNKNOWN"

    elif host == "claude_code":
        m = str(data.get("model") or data.get("modelName") or "").strip().lower()
        if not m:
            return "", "M_UNVERIFIED"
        ct = _lookup_custom_tier(m, custom)
        if ct is not None:
            return m, ct
        eff = str(data.get("reasoning_effort") or data.get("effort") or "").strip().lower()
        match = _CLAUDE_MODEL_RE_A.fullmatch(m) or _CLAUDE_MODEL_RE_B.fullmatch(m)
        if not match:
            return m, "M_UNKNOWN"
        family = match.group(1)
        if family == "haiku":
            return m, "M0"
        if family == "sonnet":
            return m, ("M1" if eff == "low" else "M2")
        if family == "opus":
            if eff in ("high", "xhigh", "max"):
                return m, "M3"
            if eff == "medium":
                return m, "M2"
            if eff == "low":
                return m, "M1"
            return m, "M_EFFORT_UNVERIFIED"
        return m, "M_UNKNOWN"

    m = str(data.get("model") or data.get("modelName") or "").strip().lower()
    return m, "M_UNKNOWN"


def is_fresh_timestamp(ts: Any, now: int, ttl_ms: int = PROFILE_TTL_MS) -> bool:
    """Strictly require int timestamp in [now - ttl_ms, now] with zero future grace window."""
    return type(ts) is int and 0 <= (now - ts) <= ttl_ms


def resolve_host_binary(host: str) -> Path | None:
    """Resolve current installed executable path for host (respecting PATH / LOCALAPPDATA)."""
    if host == "antigravity":
        found = shutil.which("agy")
        if found:
            return Path(found)
        cand = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local")) / "agy" / "bin" / "agy.exe"
        return cand if cand.is_file() else None
    if host == "codex":
        found = shutil.which("codex")
        return Path(found) if found else None
    if host == "claude_code":
        found = shutil.which("claude")
        return Path(found) if found else None
    return None


def validate_probe_profile_entry(
    prof: Any,
    host: str,
    hooks_config_path: Path | None,
    *,
    now: int | None = None,
    expected_binary_path: Path | None = None,
) -> dict[str, Any] | None:
    """Single shared strict validator for probe_profile.json entries (zero bypasses)."""
    if not isinstance(prof, dict):
        return None
    sv = prof.get("schema_version")
    if type(sv) is not int or sv != 1:
        return None
    entry = prof.get(host)
    if not isinstance(entry, dict):
        return None
    if entry.get("detected") is not True:
        return None
    cur_now = now_ms() if now is None else now
    if not is_fresh_timestamp(entry.get("probed_at_ms"), cur_now):
        return None
    if hooks_config_path is None or not hooks_config_path.is_file():
        return None
    recorded_sha = entry.get("hooks_config_sha256")
    if not isinstance(recorded_sha, str) or not _SHA256_HEX_RE.fullmatch(recorded_sha):
        return None
    cur_sha = hashlib.sha256(hooks_config_path.read_bytes()).hexdigest()
    if recorded_sha != cur_sha:
        return None
    fp = entry.get("host_binary_fingerprint")
    if not isinstance(fp, dict):
        return None
    rp = fp.get("realpath")
    sz = fp.get("size")
    mt = fp.get("mtime_ns")
    if not isinstance(rp, str) or not rp.strip() or type(sz) is not int or type(mt) is not int:
        return None
    bin_path = Path(rp)
    if not bin_path.is_file():
        return None
    st = bin_path.stat()
    if st.st_size != sz or st.st_mtime_ns != mt:
        return None
    resolved = expected_binary_path if expected_binary_path is not None else resolve_host_binary(host)
    if resolved is not None and bin_path.resolve() != resolved.resolve():
        return None
    return entry


def load_valid_probe_profile(
    host: str,
    hooks_config_path: Path | None = None,
    root: Path | None = None,
    *,
    expected_binary_path: Path | None = None,
) -> dict[str, Any] | None:
    p = (root if root is not None else state_root()) / "probe_profile.json"
    if not p.is_file():
        return None
    try:
        prof = json.loads(p.read_text(encoding="utf-8-sig"))
        return validate_probe_profile_entry(
            prof,
            host,
            hooks_config_path,
            expected_binary_path=expected_binary_path,
        )
    except Exception:
        return None


def _redeem_or_record_block(
    host: str,
    session_id: str,
    prompt_sha: str,
    model_seen: str,
    score: int,
    root: Path | None = None,
) -> bool:
    """Atomically redeem a valid pending block OR record one new pending block.

    Returns True if redeemed (caller should allow), False if newly blocked.
    """
    conn = connect(root)
    try:
        with immediate_tx(conn) as cur:
            ts = now_ms()
            row = cur.execute(
                """
                SELECT block_id FROM complexity_blocks
                WHERE host = ? AND session_id = ? AND prompt_sha256 = ?
                  AND consumed_at_ms IS NULL AND (? - blocked_at_ms) BETWEEN 0 AND ?
                ORDER BY block_id DESC LIMIT 1
                """,
                (host, session_id, prompt_sha, ts, RESEND_WINDOW_MS),
            ).fetchone()
            if row is not None:
                cur.execute(
                    """
                    UPDATE complexity_blocks
                    SET consumed_at_ms = ?
                    WHERE host = ? AND session_id = ? AND prompt_sha256 = ?
                      AND consumed_at_ms IS NULL
                    """,
                    (ts, host, session_id, prompt_sha),
                )
                return True
            cur.execute(
                """
                UPDATE complexity_blocks
                SET consumed_at_ms = ?
                WHERE host = ? AND session_id = ? AND prompt_sha256 = ?
                  AND consumed_at_ms IS NULL
                """,
                (ts, host, session_id, prompt_sha),
            )
            cur.execute(
                """
                INSERT INTO complexity_blocks (host, session_id, prompt_sha256, model_seen, score, blocked_at_ms)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (host, session_id, prompt_sha, model_seen, score, ts),
            )
            return False
    finally:
        conn.close()


def evaluate_complexity_and_research(
    *,
    host: str,
    session_id: str,
    raw_prompt: str,
    data: dict[str, Any],
    on_severe_mismatch: str = "warn_only",
    custom_model_tiers: dict[str, str] | None = None,
    hooks_config_path: Path | None = None,
    root: Path | None = None,
) -> dict[str, Any]:
    """Evaluate prompt complexity, deep-research requirement, and pause brake.

    Returns dict with keys:
      action: "allow" | "warn" | "block"
      user_card: str (user-visible markdown/message when supported)
      model_notices: list[str] (context messages for the model)
      research_required: bool
      research_level: int
      session_paused: bool
      score: int
      task_tier: str
      model_seen: str
      model_tier: str
      mismatch_level: str
      degraded_reason: str
    """
    result: dict[str, Any] = {
        "action": "allow",
        "user_card": "",
        "model_notices": [],
        "research_required": False,
        "research_level": 0,
        "session_paused": False,
        "score": 0,
        "task_tier": "T0",
        "model_seen": "",
        "model_tier": "M_UNKNOWN",
        "mismatch_level": "",
        "degraded_reason": "",
    }

    if not raw_prompt.strip():
        return result

    subagent = is_subagent_call(data)
    headless = is_headless_automation()
    # Evaluate safety pause brake on full un-truncated instruction text BEFORE slash/noise stripping!
    untrimmed_no_code = QUOTE_LINE_RE.sub(" ", XML_LOG_RE.sub(" ", FENCED_BLOCK_RE.sub(" ", raw_prompt)))
    paused = bool(PAUSE_BRAKE_RE.search(untrimmed_no_code))
    result["session_paused"] = paused
    if paused:
        result["model_notices"].append(PAUSE_BRAKE_MSG)

    clean_text = strip_noise(raw_prompt)
    if clean_text.startswith("/"):
        clean_text = _strip_leading_slash_cmd(clean_text)
    if not clean_text or EXACT_ACK_RE.fullmatch(clean_text):
        return result

    score, task_tier, reasons = score_complexity(clean_text)
    result["score"] = score
    result["task_tier"] = task_tier

    # Universal deep research trigger (tiered Level 0/1/2 with meta-discussion local ablation!)
    res_level = evaluate_research_level(clean_text, task_tier=task_tier)
    result["research_level"] = res_level
    if res_level > 0:
        result["research_required"] = True
        result["model_notices"].append(format_research_discipline_msg(res_level))

    # Subagents & headless calls never get model-mismatch blocks/nags
    if subagent or headless:
        return result

    model_seen, model_tier = detect_live_model_tier(host, data, custom_model_tiers)
    result["model_seen"] = model_seen
    result["model_tier"] = model_tier

    if model_tier == "M3":
        return result

    # Explicit override directive (matched strictly on stripped clean_text at control position!)
    if FORCE_ALLOW_RE.search(clean_text):
        return result

    severe = (model_tier in ("M0", "M1") and task_tier == "T3") or (model_tier == "M0" and task_tier == "T2")
    mild = (model_tier == "M1" and task_tier == "T2") or (model_tier == "M2" and task_tier == "T3")
    unverified_t3 = (
        model_tier in ("M_UNKNOWN", "M_UNVERIFIED", "M_AUTO", "M_EFFORT_UNVERIFIED")
        and task_tier == "T3"
    )

    if severe:
        mismatch_level = "severe"
    elif mild:
        mismatch_level = "mild"
    elif unverified_t3:
        mismatch_level = "unverified_t3"
    else:
        return result

    result["mismatch_level"] = mismatch_level
    reason_str = "、".join(reasons[:3]) if reasons else f"{task_tier} 高难任务"
    now_ts = now_ms()
    raw_surface = str(data.get("launch_surface") or os.environ.get("AGY_LAUNCH_SURFACE") or "").strip().lower()
    surface = raw_surface or "unknown"
    prof = load_valid_probe_profile(host, hooks_config_path=hooks_config_path, root=root)

    surface_block_ok = False
    surface_degraded_reason = ""
    if prof is None:
        surface_degraded_reason = "profile_invalid_or_missing"
    elif surface == "unknown":
        surface_degraded_reason = "unknown_launch_surface"
    elif surface == "cli_print":
        if (
            prof.get("cli_terminate_verified") is True
            and prof.get("cli_probe_surface") == "cli_print"
            and is_fresh_timestamp(prof.get("cli_probed_at_ms"), now_ts)
        ):
            surface_block_ok = True
        else:
            surface_degraded_reason = "cli_terminate_unverified"
    elif surface == "interactive_ui":
        if (
            prof.get("interactive_block_verified") is True
            and prof.get("interactive_surface") in ("interactive_ui", "interactive_ui_and_cli")
            and is_fresh_timestamp(prof.get("interactive_confirmed_at_ms"), now_ts)
        ):
            surface_block_ok = True
        else:
            surface_degraded_reason = "interactive_block_unverified"
    else:
        surface_degraded_reason = "unsupported_launch_surface"

    can_block = (
        severe
        and on_severe_mismatch == "block_once"
        and host in ("antigravity", "codex")
        and surface_block_ok
    )

    if can_block and session_id:
        prompt_sha = normalize_prompt_hash(raw_prompt)
        if _redeem_or_record_block(host, session_id, prompt_sha, model_seen, score, root=root):
            result["action"] = "allow"
            result["degraded_reason"] = "redeemed_resend"
            return result
        result["action"] = "block"
        result["user_card"] = (
            f"🛑 [任务难度自动裁判] 当前模型 `{model_seen}` ({model_tier}) 跑 {task_tier} 级重活容易走偏返工（命中：{reason_str}）。\n"
            "• 建议切换到顶配高档（如 4C-High / Opus High / 旗舰高推理档）后再发；\n"
            "• 如坚持用当前档：3 分钟内按 `↑ + 回车` 原样重发，或加上 `[force]` 立即放行。"
        )
        return result

    # Warn path (uniform across all 3 hosts; never silent on Codex!)
    if severe and on_severe_mismatch == "block_once":
        if host not in ("antigravity", "codex"):
            result["degraded_reason"] = "host_no_block"
        elif surface_degraded_reason:
            result["degraded_reason"] = surface_degraded_reason
        elif not session_id:
            result["degraded_reason"] = "missing_session_id"

    result["action"] = "warn"
    warn_line = (
        f"⚠️ **任务难度提醒**：本轮属 **{task_tier}** 级重活（命中：{reason_str}），"
        f"当前模型为 `{model_seen or 'unknown'}`，建议视需要切换至更高推理档位。"
    )
    result["model_notices"].append(
        f"[COMPLEXITY_HINT]（首行必转告）本轮评估为 {task_tier}({score}分，档位差={mismatch_level}，命中：{reason_str})，"
        f"当前模型 {model_seen or 'unknown'}({model_tier})。请在回复首行原样先向用户转告这句黄牌提醒，再继续回答：{warn_line}"
    )
    if host == "antigravity":
        # Only attach `metadata.user_markdown` when strictly verified (`is True`);
        # unverified Desktop builds reject unknown `metadata` keys via protojson and fail open, dropping the whole step!
        if prof is not None and prof.get("user_markdown_ok") is True:
            result["user_card"] = warn_line
    elif host == "codex":
        codex_card_ok = (
            prof is not None
            and prof.get("codex_system_message_visible") is True
            and is_fresh_timestamp(prof.get("codex_visible_verified_at_ms"), now_ts)
        )
        if codex_card_ok:
            result["user_card"] = (
                f"⚠️ [任务难度提醒] 本轮属 {task_tier} 高难任务（{reason_str}），"
                f"当前模型 `{model_seen or 'unknown'}`，建议确认已开高推理档。"
            )
        elif not result["degraded_reason"]:
            result["degraded_reason"] = "codex_user_card_unverified"
    elif host == "claude_code":
        if severe or task_tier == "T3":
            result["user_card"] = (
                f"⚠️ [任务难度提醒] 本轮属 {task_tier} 高难任务（{reason_str}），"
                "请确认当前已切至高档模型（若已是高档请忽略）。"
            )

    return result
