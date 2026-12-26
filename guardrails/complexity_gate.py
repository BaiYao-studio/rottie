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
from typing import Any, Callable

from . import state_root
from .db import connect, immediate_tx, now_ms
from .sanitizer import OFFLINE_NO_TOOLS_RE, RESEARCH_CLAUSE_SPLIT_RE, PromptViews, prompt_views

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
# Kept for compatibility with older consumers. Never used by the gate.
MIN_SEARCHES_BY_LEVEL: dict[int, int] = {0: 0, 1: 2, 2: 3}

NO_RESEARCH_VETO_RE = re.compile(
    r"(?:随便问问|(?:你)?确定(?:要|需要)(?:去)?调研吗|不是(?:真的)?(?:让|要)你(?:去)?调研"
    r"|(?:不|不用|不要|不必|无需|不需要|别)(?:再|去)?(?:调研|深搜|查|搜)|只查(?:字面|词义|一下意思)|只看本地"
    r"|\b(?:quick\s+literal\s+check|no\s+deep\s+research|skip\s+research)\b)",
    re.I,
)
SCORE_CLAUSE_SPLIT_RE = re.compile(r"(?:[。！？；;\n]+|(?<=\S)\.(?=\s|$)|[，,]+)")
DEEP_RESEARCH_LEVEL2_RE = re.compile(
    r"(?:扒透|彻底(?:调研|深挖|查证)|深度(?:调研|对比|选型|拆解)|技术选型|方案选型|找一手原话|一手原话"
    r"|没搜透|搜得不够|搜的应该够多了|再深挖|再搜索下|别拿套话凑数|交叉印证"
    r"|\b(?:deep\s+research|dig\s+deeper|cross-check\s+sources|exhaustive\s+research|verbatim\s+primary\s+quotes)\b)",
    re.I,
)
_RESEARCH_EN_RE = re.compile(
    r"\b(?:deep\s+research|dig\s+deeper|cross-check\s+sources|exhaustive\s+research|find\s+primary\s+(?:sources|quotes)"
    r"|research\s+(?:on|about|into)|search\s+(?:the\s+)?(?:web|online|github|docs?)|look\s+up\s+(?:online|docs?|github))\b",
    re.I,
)
_RESEARCH_LOCAL_TASK_RE = re.compile(
    r"(?:枢机|(?:查|看|核对)(?:一?下)?(?:这个)?(?:文件|日志|回执|账本)(?:里|中|$)|(?:本地|本机|(?:本|当前|这个)(?:仓库|项目))(?:的)?(?:源码|代码|实现|规则|文档|配置|日志|文件|记录|目录|脚本)"
    r"|(?:本地|本机)(?:任务|回执|账本|记录|文件|目录|配置|草稿|进度|日志)"
    r"|任务(?:回执|进度|状态|列表|摘要|账本|记录)|工作台|白板(?:占用)?|做到哪(?:一步|里|儿)?|进展如何)"
)
_RESEARCH_SOURCE_RE = re.compile(r"(?:垂直站点?|专业论坛|同行社区|社区|github|开源界?|B站|知乎|贴吧|小红书|reddit)", re.I)
_RESEARCH_WEB_RE = re.compile(r"(?:上网|联网|在线)")
_EXTERNAL_TASK = re.compile(
    r"(?:对比|比较|评估).{0,48}(?:外部|开源|主流|第三方).{0,12}(?:方案|产品|服务|工具|框架|数据库)"
    r"|外部方案(?:对比|比较|选型)|(?:查|搜|找|检索|收集|整理|汇总|看看|对比|根据|基于).{0,10}近\s*\d+(?:\s*[-–—~至到]\s*\d+)?\s*天.{0,16}(?:资料|文档|实测|发布|案例|动态|资讯|社区|框架)"
)
# Identify the noun use of 调研 locally, independent of sentence openings.
# A new subject or degree adverb starts a comment. A 的-complement and
# other target nouns stay attached to the lookup verb.
RESEARCH_TOPIC_RE = re.compile(
    r"(?:把|对(?:于)?|关于)\s*调研"
    r"|调研\s*[这那]一?(?:[个块项]|部分|功能|模块)"
    r"(?=(?:功能|模块|提醒|选项)?\s*(?:[我咱你他她](?!们?的)|[很太挺更还也都](?!\w{0,6}的\w)))"
)
_ASK = re.compile(
    r"(?:请|帮我|帮忙|麻烦|另外|同时|然后|再|顺便|我想|要求|进行|先)\s*(?:做|去)?(?:深度)?调研"
    r"|^调研\s+[a-zA-Z][\w.-]*\s*$|(?:请|做|进行)(?:技术|方案)选型|(?:^|做|并)深度调研|彻底调研|再深挖|没搜透|扒透"
)
_LOOKUP = re.compile(r"核实|查证|核对|查询|查找|检索|搜|查|看看|对比|深挖|调研")
_PUBLIC = re.compile(
    r"天气|(?:热|相关的)梗|避坑[帖贴]|一手原话"
    r"|最新(?:的)?(?:小?版本?|公告|报价|新闻|资料|文档|评测|消息|行情|政策|发布)"
)
_META = re.compile(
    r"(?:调研|选型|research).{0,8}(?:提醒|提示|门禁|钩子|规则|次数|触发|误判|报告|够吗|reminder)"
    r"|(?:示例|例句|举例|用例|文案)[：:]|(?:提醒|提示|建议|询问)(?:的)?(?:文案|内容|让?用户|大家|使用者|对方|模型|助手)"
    r"|(?:单测|用例|验收|触发).{0,40}(?:调研|蓝狗|选型|外部方案)"
    r"|(?:调研|选型|外部方案).{0,64}(?:单测|用例|验收|触发)"
    r"|(?:二选一|二合一|文案|选项|按钮).{0,20}(?:调研|上网|联网)", re.I,
)
_COMPARISON = re.compile(r"(?:哪个|哪种|哪款|怎么选|如何选|更稳|更好|有啥.{0,4}坑)")
_RECENT = re.compile(r"最近|近期|现在|今年|最新|20\d\d\s*年|近\s*\d+\s*天")


def _research_intent(view: PromptViews, clean: str) -> tuple[int, bool]:
    """Depth and explicit request are independent. No cross-task keyword pooling."""
    level = 0
    explicit = False
    # When a local restriction exists only its unrestricted siblings may request research.
    source = "\n".join(view.allowed_parts) if view.offline else clean
    for sentence in RESEARCH_CLAUSE_SPLIT_RE.split(_strip_leading_slash_cmd(source)):
        if not sentence.strip() or FUTURE_PLAN_CLAUSE_RE.search(sentence):
            continue
        for clause in re.split(r"[，,]|(?=另外请|同时请|顺便请)", sentence):
            c = clause.strip()
            if not c or NO_RESEARCH_VETO_RE.search(c):
                continue
            # Mask just the topic, preserving separate requests and word boundaries.
            c = RESEARCH_TOPIC_RE.sub(" ", c).strip()
            if not c:
                continue
            ask = _ASK.search(c)
            if re.search(r"翻译|译成|(?:需不需要|要不要|是否|需要)调研(?:吗|呢)?$|调研报告", c):
                continue
            if _META.search(c) and not (ask and re.match(r"(?:请|帮我|我想|麻烦)", ask[0])
                                        and c[ask.end():].strip()):
                continue
            web = _RESEARCH_WEB_RE.search(c) or _RESEARCH_SOURCE_RE.search(c)
            if not web and (_RESEARCH_LOCAL_TASK_RE.search(c) or
                            re.search(r"本机|本仓库|当前仓库|本地(?:源码|代码|配置|文件|日志)", c)):
                continue
            if re.search(r"(?:搜索|检索|查找|查询)(?:框|栏|按钮|页面|功能|接口|组件|结果页)", c) and not ask:
                continue
            public = web or _PUBLIC.search(c) or (view.external and re.search(r"官网|外部网址|官方", c))
            requested = (ask or _RESEARCH_EN_RE.search(c) or _EXTERNAL_TASK.search(c)
                         or (_LOOKUP.search(c) and public))
            if requested:
                level = max(level, 2 if DEEP_RESEARCH_LEVEL2_RE.search(c) else 1)
                explicit = True
            elif (_RECENT.search(c) and _COMPARISON.search(c)
                  and re.search(r"方案|开源|框架|产品|工具|版本|模型", c)):
                level = max(level, 1)
    return level, explicit


def format_research_discipline_msg(level: int, host: str = "") -> str:
    depth = "交叉核对独立来源" if level >= 2 else "优先核对一手来源"
    return (f"[UNIVERSAL_RESEARCH_GUARD] {depth}，从纯净中性核心词开始。"
            "按用户要求核实时间和出处；证据不足时说明缺口，不为次数凑检索。")


RESEARCH_DISCIPLINE_MSG = format_research_discipline_msg(1)


FUTURE_PLAN_CLAUSE_RE = re.compile(
    r"(?:等.{0,10}(?:小时|分钟|天)后|明天再|晚点再|以后再|下一步再|到时候(?:再|看)|先等社区|如果到时候)",
    re.I,
)


def _strip_leading_slash_cmd(text: str) -> str:
    return _LEADING_SLASH_CMD_RE.sub("", text, count=1).strip()


def evaluate_research_level(clean_text: str, task_tier: str = "T0") -> int:
    view = prompt_views(clean_text)
    return _research_intent(view, strip_noise(view.instruction))[0]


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
    if host == "cursor":
        found = shutil.which("cursor")
        return Path(found) if found else None
    return None


def codex_hooks_config_path(hook_file: Path) -> Path | None:
    """Use the doctor's inventory, never a guessed account or the first room."""
    explicit = os.environ.get("CODEX_HOME", "").strip()
    installer = Path(hook_file).absolute().parent
    if not explicit and installer.name != "guardrails-kit":
        return None
    try:
        from .doctor import _hook_sync
        inventory = _hook_sync()
        rooms = inventory.resolve_hook_homes()
        room = rooms[0] if explicit and len(rooms) == 1 else installer.parent.parent
        if room not in rooms or (not explicit and installer != room / "hooks/guardrails-kit"):
            return None
        return inventory.assert_safe_path(room / "hooks.json")
    except (ImportError, AttributeError, OSError, ValueError):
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
    hooks_config_path: Path | None | Callable[[], Path | None] = None,
    root: Path | None = None,
    view: PromptViews | None = None,
    clean: str | None = None,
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
        "research_explicit": False,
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
    view = view or prompt_views(raw_prompt)
    instruction = view.instruction
    paused = bool(PAUSE_BRAKE_RE.search(view.safety))
    result["session_paused"] = paused
    if paused:
        result["model_notices"].append(PAUSE_BRAKE_MSG)

    clean_text = strip_noise(instruction) if clean is None else clean
    if clean_text.startswith("/"):
        clean_text = _strip_leading_slash_cmd(clean_text)
    if not clean_text or EXACT_ACK_RE.fullmatch(clean_text):
        return result

    score, task_tier, reasons = score_complexity(clean_text)
    result["score"] = score
    result["task_tier"] = task_tier

    # Universal deep research trigger (tiered Level 0/1/2 with meta-discussion local ablation!)
    res_level, result["research_explicit"] = _research_intent(view, clean_text)
    result["research_level"] = res_level
    if res_level > 0:
        result["research_required"] = True
        if result["research_explicit"]:
            result["model_notices"].append(format_research_discipline_msg(res_level, host))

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
    # Inventory resolution can load a full installer. Only mismatches consume it.
    if callable(hooks_config_path):
        hooks_config_path = hooks_config_path()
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
