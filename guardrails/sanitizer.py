#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Payload sanitization for anti-drift prompts and Stop-gate Markdown link checking.

Fixes:
  - P1-5 & Codex catch #6: Strips fenced code blocks & inline code FIRST so a `---`
    inside a code block never truncates user text, and exposes `strip_attachments_full()`
    so offline/no-tools constraints anywhere in the user instruction are checked BEFORE
    truncating to 600 chars.
  - P1-20: Strips BOTH fenced code blocks AND inline backtick code spans before
    extracting real Markdown `[label](file:///...)` targets.
"""
from __future__ import annotations

import re
import urllib.parse
from typing import NamedTuple

SYSTEM_BLOCK_RE = re.compile(r"<SYSTEM_MESSAGE>[\s\S]*?</SYSTEM_MESSAGE>", re.I)
XML_DATA_BLOCK_RE = re.compile(
    r"<(?:REVIEW_TARGET_[A-F0-9]+|ATTACHMENT|CONTEXT|FILE_CONTENT)[^>]*>[\s\S]*?</(?:REVIEW_TARGET_[A-F0-9]+|ATTACHMENT|CONTEXT|FILE_CONTENT)>",
    re.I,
)
FENCED_CODE_RE = re.compile(r"(?:```|~~~)[\s\S]*?(?:```|~~~)")
_PROMPT_FENCE = re.compile(r"(`{3,}|~{3,})[\s\S]*?(?:\1|$)")
INLINE_CODE_RE = re.compile(r"`[^`\r\n]+`")
BLOCKQUOTE_RE = re.compile(r"^\s*>[^\n]*", re.M)
EXPLICIT_ATTACHMENT_RE = re.compile(
    r"(?:\n=== 附件文件:|\n### Source:|\n# (?:本机接线快照|Claude Opus|审计报告))[\s\S]*$",
    re.M,
)
HR_RE = re.compile(r"\n[ \t]*---+[ \t]*\n")

MD_FILE_LINK_RE = re.compile(
    r"\]\(\s*file:///([^)\s\"'<>`#]+)(?:#[^)\s\"'<>`]*)?\s*\)",
    re.I,
)


def _user_material(prompt: str) -> str:
    """Remove host-supplied content before inspecting user evidence or code."""
    text = prompt.replace("\r\n", "\n").replace("\r", "\n")
    text = XML_DATA_BLOCK_RE.sub(" ", SYSTEM_BLOCK_RE.sub(" ", text))
    # Ignore attachment markers inside examples. Preserve offsets into the original
    # material so that a real user fence remains evidence, without exposing its body.
    if HR_RE.search(text) or EXPLICIT_ATTACHMENT_RE.search(text):
        masked = _PROMPT_FENCE.sub(lambda m: " " * len(m[0]), text)
        attachment = EXPLICIT_ATTACHMENT_RE.search(masked)
        if attachment:
            text, masked = text[:attachment.start()], masked[:attachment.start()]
        hr = HR_RE.search(masked)
        if hr and len(masked) - hr.end() > 200 and any(
                k in masked[hr.end():hr.end() + 200] for k in ("附件", "报告", "快照", "Source:", "=== ")):
            text = text[:hr.start()]
    return text


def strip_non_instruction_blocks(prompt: str) -> str:
    """Keep ordinary user separators and discard quoted or executable examples."""
    text = _PROMPT_FENCE.sub(" ", _user_material(prompt or ""))
    return BLOCKQUOTE_RE.sub(" ", INLINE_CODE_RE.sub(" ", text)).strip()


# Preserve the location of a local object ("查 <path>" is a local lookup).
# Require an actual path shape, not prose alternatives like 子代理/新窗.
_PATH = re.compile(
    r"(?:(?<![a-z])[a-z]:[\\/]|\\\\|(?<![\w/])(?:~?[/]|\.\.?[\\/])(?=[\w.-]+[\\/])"
    r"|(?<![\w.-])[\w.-]+[\\/](?=[\w.-]+(?:[\\/]|\.[a-z]{1,8}\b)))"
    r"[^\s，。；？！、,;!?()（）<>\"'“”]+", re.I,
)
_GLOBAL_RULE_PATH = re.compile(
    r"rules[\\/]global\.md|E:[\\/]AI[\\/]AGENTS\.md|\.claude[\\/]CLAUDE\.md"
    r"|\.gemini[\\/](?:config[\\/])?(?:AGENTS|GEMINI)\.md", re.I,
)

# Match whole menus, never arbitrary numbered instructions. Share the current
# wording with the emitter so a copy without the badge is still recognizable.
STUCK_TITLE = "🟢🐶 Rottie 防死磕，三选一："
STUCK_OPTIONS = (
    "① 上网查最新资料和避坑帖，② 保留有效结论，换干净新窗或子代理重来，"
    "③ 退一步找根因，看看哪些步骤能省掉。先试哪条？"
)
STUCK_EXTRA = "（拿不准的话，也可以叫干净子代理或另一个模型帮忙判断）"
STUCK_MENU = STUCK_TITLE + STUCK_OPTIONS + STUCK_EXTRA
HANDOFF_NOTICE = "🟢🐶 Rottie 提醒清场：剥掉废稿，派干净子代理重做，或带有效结论开干净新窗继续。"
_OLD_OPTIONS = (
    "① 我先上网查最新资料和避坑帖，② 剥掉废稿，派干净子代理或带有效结论开干净新窗重来。你选哪个？"
)


def _menu_pattern(title: str, options: str) -> str:
    # A line break can replace punctuation between options or before the question.
    parts = re.split(r"，(?=[②③])|。", options)
    body = r"(?:[，。]\s*|\s+)".join(
        re.escape(part).replace(r"\ ", r"\s*").replace("，", r"，\s*") for part in parts
    )
    return rf"(?:{re.escape(title)}\s*)?{body}"


_REMINDER_ECHO = re.compile(
    re.escape(HANDOFF_NOTICE)
    + "|" + _menu_pattern(STUCK_TITLE, STUCK_OPTIONS) + rf"(?:\s*{re.escape(STUCK_EXTRA)})?"
    + "|" + _menu_pattern("🟢🐶 Rottie 防死磕，二选一：", _OLD_OPTIONS)
)

_TEMPLATE_LINE = re.compile(r"(?im)^[ \t]*source[ \t]+template[ \t]*:[^\n。；;]*")
_COMMENT = re.compile(r"<!--[\s\S]*?-->")
_QUOTED = re.compile(
    r"""“[^”\n]*”|‘[^’\n]*’|「[^」\n]*」|『[^』\n]*』|《[^》\n]*》|"[^"\n]*"|(?<![a-zA-Z])'[^'\n]*'(?![a-zA-Z])"""
)
_LITERAL_TASK = re.compile(
    r"(?:翻译|复制|拷贝|复述|照抄|照录)(?:下面这句话)?[：:][^。！？；;\n]*?(?=[，,](?:另外|同时|然后|请)|[。！？；;\n]|$)"
)


OFFLINE_NO_TOOLS_RE = re.compile(
    r"(?:禁止|不要|别|不用|无需|不必|严禁|不准|不需要|禁用|不可|不允许|不能|不许)(?:再)?(?:调用|使用|用|跑)?(?:任何)?(?:外部)?(?:工具|上网|联网|访问外网|查网|搜索|检索|读文件|查社区|去\s*github|看社区)"
    r"|(?:只|仅)(?:看|用|查|限)(?:本机|本地)|不(?:上网|联网|访问外网|查网)|离线(?:完成|处理|运行)|不(?:查|搜)(?:外部|网上)|仅本地|仅基于(?:下文|附件|所给|提供)|直接基于(?:下文|附件|上面)"
    r"|\b(?:do\s+not|don't|never)\s+(?:call|use|run)\s+(?:any\s+)?(?:tools?|web\s+search|files?)\b"
    r"|\b(?:no\s+tools?|no\s+web\s+search|offline\s+only)\b",
    re.I,
)

RESEARCH_CLAUSE_SPLIT_RE = re.compile(
    r"(?:[。！？；;\n]+|(?<=\S)\.(?=\s|$)"
    r"|[，,]+(?=\s*(?:另外|同时|顺便|附带|但是?|不过|而|并且|以及|然后|第[一二三四五六七八九十\d]+[项步部分点条章节段个]|[1-9][.、)]|also|however|meanwhile|part\s+\d+|item\s+\d+)))",
    re.I,
)
_LOCAL_OFFLINE_SCOPE_RE = re.compile(
    r"(?:第[一二三四五六七八九十\d]+[项步部分点条章节段个]|(?:这|该|某|上|下|前|后|另)一?(?:部分|项|步|段|节|个|块|处)"
    r"|[\u4e00-\u9fffA-Za-z0-9_-]{1,8}(?:部分|模块|环节|板块|方面|这边|这块|这一块)"
    r"|局部|仅针对|只针对|其中(?:一|第)"
    r"|\b(?:for\s+the\s+\w+\s+(?:part|portion|section)|part\s+\d+|section\s+\d+|item\s+\d+|for\s+this\s+part)\b)",
    re.I,
)
_GLOBAL_OFFLINE_SCOPE_RE = re.compile(
    r"(?:本轮|全程|本次|整体|所有|全部|整篇|全篇|全过程"
    r"|\b(?:entire\s+turn|this\s+turn|globally|for\s+all\s+parts|whole\s+task)\b)",
    re.I,
)

_OBJECT = re.compile(r"(?<![\w.-])[\w.-]+\.[a-zA-Z][a-zA-Z0-9]{0,9}(?![\w.-])")
_URL = re.compile(r"https?://[^\s，。！？；]+", re.I)
_OBSERVED = re.compile(
    r"(?:我|刚|实际|本机).{0,20}(?:执行|跑了|运行了|看到|找到|查到|测到|显示|用的是|这边是)"
    r"|(?:日志|截图|堆栈|输出|报错|原文|版本|文档)(?:显示|写着?|是|为|如下|[：:])"
    r"|(?:实际|明明)(?:有|是|存在|没有)|Traceback|(?:Error|Exception):"
    r"|\b(?:logs? show|output is|i (?:ran|saw|checked|use|am on))\b", re.I,
)


class PromptViews(NamedTuple):
    instruction: str
    material: str
    paths: tuple[str, ...]
    has_evidence: bool
    objects: tuple[str, ...]
    external: bool
    offline: bool
    allowed_parts: tuple[str, ...]
    safety: str


def prompt_views(prompt: str) -> PromptViews:
    """Keep source material in memory. Only the instruction can request actions."""
    paths = []
    def local(m):
        paths.append(m[0])
        return " 本地文件 全局规则 " if _GLOBAL_RULE_PATH.search(m[0]) else " 本地文件 "

    material = _TEMPLATE_LINE.sub("", _user_material(prompt))
    prose, fences = _PROMPT_FENCE.subn(" ", material)
    evidence = bool(fences or _URL.search(prose) or _OBSERVED.search(prose))
    prose = BLOCKQUOTE_RE.sub(" ", _COMMENT.sub(" ", prose))
    identifiers = tuple(m[0][1:-1] for m in INLINE_CODE_RE.finditer(prose) if m[0][1:-1].isidentifier())
    prose = INLINE_CODE_RE.sub(
        lambda m: m[0][1:-1] if _PATH.fullmatch(m[0][1:-1]) else " ", prose)
    # Quoted text is not an instruction. A literal task may still end in a real veto.
    prose = _URL.sub(" 外部网址 ", _QUOTED.sub(" 引用内容 ", prose))
    prose = _REMINDER_ECHO.sub("\n", prose).strip()
    safety = _PATH.sub(" 本地文件 ", prose)
    text = _PATH.sub(local, _LITERAL_TASK.sub(" ", prose)).strip()
    objects = tuple(_OBJECT.findall(text)) + identifiers
    external = bool(re.search(r"外部网址|官网|官方(?:资料|文档|出处|发布)", text))

    # Apply prohibitions before advisory cleanup. A scoped ban cannot erase a sibling task.
    allowed = []
    offline = False
    for part in RESEARCH_CLAUSE_SPLIT_RE.split(safety):
        if OFFLINE_NO_TOOLS_RE.search(part):
            offline = True
            if _GLOBAL_OFFLINE_SCOPE_RE.search(part) or not _LOCAL_OFFLINE_SCOPE_RE.search(part):
                allowed.clear()
                break
        elif part.strip():
            allowed.append(part.strip())
    if offline:
        # Only the permitted clauses can feed research. Never feed the safety view directly.
        allowed = [_LITERAL_TASK.sub(" ", part) for part in allowed]
    return PromptViews(text, prompt, tuple(paths), evidence, objects, external, offline, tuple(allowed), safety)


def instruction_text(prompt: str) -> str:
    return prompt_views(prompt).instruction


def sanitize_user_prompt(prompt: str, max_chars: int = 600) -> str:
    """Return bounded direct user instruction text."""
    text = strip_non_instruction_blocks(prompt)
    if len(text) > max_chars:
        half = max_chars // 2
        text = text[:half] + "\n" + text[-half:]
    return text


def extract_real_markdown_file_paths(reply_text: str) -> list[str]:
    """Extract only real local paths from Markdown links `](file:///...)`, ignoring all code spans."""
    if not reply_text:
        return []
    cleaned = FENCED_CODE_RE.sub(" ", reply_text)
    cleaned = INLINE_CODE_RE.sub(" ", cleaned)
    paths: list[str] = []
    seen: set[str] = set()
    for m in MD_FILE_LINK_RE.finditer(cleaned):
        decoded = urllib.parse.unquote(m.group(1)).strip()
        if not decoded or "..." in decoded or "<" in decoded or "`" in decoded:
            continue
        if not re.match(r"^[A-Za-z]:/", decoded):
            decoded = "/" + decoded.lstrip("/")
        if len(decoded) <= 3:
            continue
        if decoded not in seen:
            seen.add(decoded)
            paths.append(decoded)
    return paths
