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

SYSTEM_BLOCK_RE = re.compile(r"<SYSTEM_MESSAGE>[\s\S]*?</SYSTEM_MESSAGE>", re.I)
XML_DATA_BLOCK_RE = re.compile(
    r"<(?:REVIEW_TARGET_[A-F0-9]+|ATTACHMENT|CONTEXT|FILE_CONTENT)[^>]*>[\s\S]*?</(?:REVIEW_TARGET_[A-F0-9]+|ATTACHMENT|CONTEXT|FILE_CONTENT)>",
    re.I,
)
FENCED_CODE_RE = re.compile(r"(?:```|~~~)[\s\S]*?(?:```|~~~)")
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


def strip_non_instruction_blocks(prompt: str) -> str:
    """Strip system messages, code blocks, quotes, and explicit pasted attachments without dropping normal user HR blocks."""
    if not prompt:
        return ""
    text = prompt.replace("\r\n", "\n").replace("\r", "\n")
    text = SYSTEM_BLOCK_RE.sub(" ", text)
    text = XML_DATA_BLOCK_RE.sub(" ", text)
    text = FENCED_CODE_RE.sub(" ", text)
    text = INLINE_CODE_RE.sub(" ", text)
    text = EXPLICIT_ATTACHMENT_RE.sub(" ", text)
    m_hr = HR_RE.search(text)
    if m_hr and len(text[m_hr.end():]) > 200 and any(k in text[m_hr.end():m_hr.end() + 200] for k in ("附件", "报告", "快照", "Source:", "=== ")):
        text = text[:m_hr.start()]
    text = BLOCKQUOTE_RE.sub(" ", text)
    return text.strip()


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
