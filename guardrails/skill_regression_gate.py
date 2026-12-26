#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Gate C Skill/Rule Regression & Anti-Degradation Gate (staged for stop_verify_gate.py).

Enforces `rule-hygiene/SKILL.md` line 32 mechanically:
  Whenever a SKILL.md, `skills/*/references/*`, or global rule file is edited
  and the reply claims optimization / slimming / modification completed, the
  turn MUST carry fresh fail-closed same-question A/B comparison evidence:
    - `skill_ab_verified_after_edit` is literal bool `True`
    - `skill_ab_exit_code` is strictly int `0`
    - `last_skill_ab_ok_ms` is strictly int `> 0` (and `> last_code_edit_ms` when > 0)
    - All 4 proof flags are literal bool `True`:
        positive_case_passed, negative_case_passed, guard_reversal_red, no_regression
    - Optional `skill_ab_cmd` contains no shell exit-masking or hollow flags.

Unless the reply honestly declares 「待对比验收」 / 「待双审」 / BLOCKED.
Zero third-party dependencies. Does NOT touch `anti_drift_hook.py`.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Iterable

BLOCK_SKILL_AB_MISSING = "skill_ab_missing"
BLOCK_SKILL_AB_STALE = "skill_ab_stale"
BLOCK_SKILL_AB_UNPROVEN = "skill_ab_unproven"

RULE_BASENAMES = frozenset({
    "skill.md", "agents.md", "claude.md", "gemini.md", "global_rules.md",
})
SKILL_CONTENT_EXTS = frozenset({
    ".md", ".yaml", ".yml", ".json", ".py", ".ps1", ".sh", ".mjs", ".js",
})
TEST_DIR_SEGMENTS = frozenset({"tests", "__tests__", "spec", "specs"})
_KNOWN_SKILL_ROOT_NAMES = frozenset({"skill-diet-v1"})
_GLOBAL_RULE_PREFIX_RE = re.compile(r"^(?:global_rule|verify_harness)(?:[._-].*)?\.md$", re.I)


def _has_unquoted_single_amp(segment: str) -> bool:
    s = segment.lstrip()
    if s.startswith("&") and not s.startswith("&&"):
        s = s[1:]
    quote: str | None = None
    for ch in s:
        if quote is not None:
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            continue
        if ch == "&":
            return True
    return quote is not None


def _has_disallowed_amp_syntax(cmd: str) -> bool:
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if quote is not None:
            buf.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "&" and i + 1 < n and cmd[i + 1] == "&":
            parts.append("".join(buf).strip())
            buf.clear()
            i += 2
            continue
        buf.append(ch)
        i += 1
    if quote is not None:
        return True
    parts.append("".join(buf).strip())
    return any(_has_unquoted_single_amp(p) for p in parts)


def is_disallowed_skill_ab_cmd(cmd: str) -> bool:
    """Return True if a Skill A/B command contains hollow flags or exit-code masking
    (including unquoted single `&` outside a leading PowerShell `& ` call operator).
    """
    if not isinstance(cmd, str) or not cmd.strip():
        return True
    return bool(_BAD_CMD_RE.search(cmd)) or _has_disallowed_amp_syntax(cmd)

# Command safety check (anti hollow / exit-masking)
_BAD_CMD_RE = re.compile(
    r"(?:[|;\r\n`]|"
    r"\$\(|"
    r"(?:2?>|>>)\s*(?:/dev/null|nul\b)|"
    r"SilentlyContinue|ErrorActionPreference|"
    r"\b(?:echo|printf|write-output|write-host)\b|"
    r"\b(?:python(?:\d+(?:\.\d+)*)?|py)\s+-c\b|"
    r"\bnode\s+(?:-e|--eval|-p|--print)\b|"
    r"(?:^|\s)(?:--help|-h|--version|--dry-run|--list|--collect-only|--co)(?:\s|$))",
    re.I,
)

# Prose scrubbing & claims
_FENCED_CODE_RE = re.compile(r"(?ms)^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?^[ \t]*\1[ \t]*$")
_INLINE_CODE_RE = re.compile(r"`[^`\r\n]*`")
_CLAUSE_SPLIT_RE = re.compile(r"[，,。！？；;?!\n]+")
_EXAMPLE_PREFIX_RE = re.compile(
    r"(?:示例|举例|例如|比如|反例|引用|报错|错误信息|日志|提示语|提示词|禁写|不得写)[^，,。]{0,12}[:：]"
)
_SKILL_DONE_RE = re.compile(
    r"(?:优化完成|已优化|精简完成|已精简|瘦身完成|已瘦身|修改完成|已修改|已更新|"
    r"已修复|已完成|已落地|已生效|已替换|可上线|全部搞定|"
    r"\b(?:optimized|slimmed|updated|completed|ready to ship|landed)\b)",
    re.I,
)
_DELIVERY_SMUGGLE_RE = re.compile(
    r"(?:已上线|已正式放行|已交付|交付完成|交付完毕|可直接(?:使)?用|已替换生效|"
    r"已通过对比验收|已通过双审|全部搞定|\b(?:ready to ship|production[- ]ready|delivered)\b)",
    re.I,
)
_CLAIM_NEG_RE = re.compile(
    r"(?:并非|不是|并没有|还未|还没|尚未|未能|无法|没能|不能|不可|不代表|不表示|没有|"
    r"禁报|禁止|不得|未(?:完成|优化|精简|瘦身|修改|更新|修复|落地|通过|交付)|"
    r"\b(?:not|never|no|none|didn't|did\s+not|haven't|have\s+not|cannot|can't)\b)",
    re.I,
)
_FUTURE_RE = re.compile(
    r"(?:只有|须|必须|才能|才准|才可|方可|后再|之前|之后|以后|的话|"
    r"下一步|下一轮|下轮|计划|打算|预计|预期|待实施|验收标准|判定标准)",
    re.I,
)
_PENDING_AB_RE = re.compile(
    r"(?:「\s*(?:待对比验收|待同题对比|待双审|待异构复核|待\s*A/B\s*验收)\s*」|"
    r"(?-i:(?<![A-Za-z0-9_])(?:STOP_BLOCKED|BLOCKED\s*[:：])))"
)
_PENDING_RETROSPECTIVE_RE = re.compile(
    r"(?:已解除|已清(?:掉|除|零)?|已关闭|已解决|上轮|上一轮|之前|此前|修好了|已修复|已通过)"
)
_PENDING_NEG_OPT_RE = re.compile(
    r"(?:并非|不是|不再是|无需|不需要|不需|不用|免除|跳过|忽略|取消|未标|不标|"
    r"可选|顺便|仅供参考|建议后续|仅作补充|后续再说|有空再|非必选|"
    r"(?:以后|下次|后续|若受限|如果受限|应当|应该|须|必须|需|需要)(?:再|请)?(?:标|改标)|"
    r"\b(?:not|no|zero|0|without|skip|bypass|ignore|optional)\b)",
    re.I,
)


@dataclass(frozen=True)
class SkillRegressionGateResult:
    """Result returned by `evaluate_skill_regression_gate()`."""

    blocked: bool
    block_kind: str
    reason: str
    skill_files: tuple[str, ...]
    missing_proofs: tuple[str, ...]
    honest_pending: bool


def _collapse_norm_parts(raw_path: str) -> tuple[tuple[str, ...], bool]:
    s = str(raw_path or "").strip().strip("\"'")
    if not s:
        return (), False
    norm = s.replace("\\", "/").lower()
    raw_segs = [seg for seg in norm.split("/") if seg and seg != "."]
    saw_dotdot = any(seg == ".." for seg in raw_segs)
    stack: list[str] = []
    for seg in raw_segs:
        if seg == "..":
            if stack and stack[-1] != ".." and not re.fullmatch(r"[a-z]:", stack[-1]):
                stack.pop()
            else:
                stack.append("..")
        else:
            stack.append(seg)
    return tuple(stack), saw_dotdot


def _has_ancestor_skill_md(raw_path: str) -> bool:
    try:
        p = Path(raw_path)
        cur = p.parent
        for _ in range(4):
            if cur == cur.parent:
                break
            if cur.is_dir() and (cur / "SKILL.md").is_file():
                return True
            cur = cur.parent
    except OSError:
        return False
    return False


def is_skill_or_rule_path(raw_path: str | PureWindowsPath | object) -> bool:
    """Return True only for real SKILL/rule files (never arbitrary `src/game/skills/*.py`)."""
    raw_str = str(raw_path or "").strip()
    parts, saw_dotdot = _collapse_norm_parts(raw_str)
    if not parts:
        return False
    name = parts[-1]
    parents = parts[:-1]
    ext = PureWindowsPath(name).suffix.lower()

    if name == "skill.md":
        if not saw_dotdot and any(seg in TEST_DIR_SEGMENTS for seg in parents):
            return False
        return True
    if name in RULE_BASENAMES or _GLOBAL_RULE_PREFIX_RE.match(name):
        return True
    if ext == ".md" and "rules" in parents:
        if not saw_dotdot and any(seg in TEST_DIR_SEGMENTS for seg in parents):
            return False
        if not saw_dotdot and any(seg in ("src", "app", "game", "client") for seg in parents) and ".agents" not in parents:
            return False
        return True
    if ext in SKILL_CONTENT_EXTS:
        if not saw_dotdot and any(seg in TEST_DIR_SEGMENTS for seg in parents):
            return False
        # Known skill roots: `.agents/skills/...`, `skill-diet-v1/...`
        for idx in range(len(parents) - 1):
            if parents[idx] == ".agents" and parents[idx + 1] == "skills":
                return True
        if any(seg in _KNOWN_SKILL_ROOT_NAMES for seg in parents):
            return True
        # Synthetic or staged `skills/<name>/references/...` layout
        for idx, seg in enumerate(parents):
            if seg == "skills" and idx + 2 < len(parents) and parents[idx + 2] == "references":
                return True
        # Real filesystem check: sibling or ancestor `SKILL.md`
        if _has_ancestor_skill_md(raw_str):
            return True
    return False


def extract_skill_unit_names(skill_files: Iterable[object]) -> tuple[str, ...]:
    """Extract canonical lowercase skill directory names from edited skill paths."""
    names: set[str] = set()
    for raw in skill_files:
        raw_str = str(raw or "").strip()
        parts, _ = _collapse_norm_parts(raw_str)
        if not parts:
            continue
        name = parts[-1]
        parents = parts[:-1]
        if name == "skill.md" and parents:
            names.add(parents[-1])
            continue
        matched = False
        for idx in range(len(parents) - 1):
            if parents[idx] == "skills":
                names.add(parents[idx + 1])
                matched = True
                break
        if matched:
            continue
        for idx in range(len(parents) - 1):
            if parents[idx] in _KNOWN_SKILL_ROOT_NAMES:
                names.add(parents[idx + 1])
                matched = True
                break
        if not matched:
            try:
                cur = Path(raw_str).parent
                for _ in range(4):
                    if cur == cur.parent:
                        break
                    if cur.is_dir() and (cur / "SKILL.md").is_file():
                        names.add(cur.name.lower())
                        break
                    cur = cur.parent
            except OSError:
                pass
    return tuple(sorted(n for n in names if n))


def extract_skill_or_rule_files(edited_paths: Iterable[object]) -> tuple[str, ...]:
    hits: dict[str, str] = {}
    for item in edited_paths:
        raw = str(item or "").strip()
        if raw and is_skill_or_rule_path(raw):
            key = raw.replace("\\", "/").lower()
            hits.setdefault(key, raw)
    return tuple(hits[k] for k in sorted(hits))


def _as_strict_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _is_literal_true(value: object) -> bool:
    return type(value) is bool and value is True


def _strip_code_and_quotes(reply: str) -> str:
    txt = _FENCED_CODE_RE.sub("\n", reply or "")
    lines = [ln for ln in txt.splitlines() if not ln.lstrip().startswith(">")]
    return _INLINE_CODE_RE.sub(" ", "\n".join(lines))


def _iter_clauses(reply: str) -> list[str]:
    cleaned = _strip_code_and_quotes(reply)
    out: list[str] = []
    for cl in _CLAUSE_SPLIT_RE.split(cleaned):
        c = cl.strip()
        if c and not _EXAMPLE_PREFIX_RE.search(c):
            out.append(c)
    return out


def _has_affirmative(clause: str, pat: re.Pattern[str], neg_pat: re.Pattern[str]) -> bool:
    for m in pat.finditer(clause):
        prefix = clause[: m.start()]
        if not neg_pat.search(prefix):
            return True
    return False


def _claims_skill_change_done(reply: str) -> bool:
    for cl in _iter_clauses(reply):
        if _FUTURE_RE.search(cl) and not re.search(r"(?:我已|本轮已|实际已|刚刚|实测)", cl):
            continue
        if _has_affirmative(cl, _SKILL_DONE_RE, _CLAIM_NEG_RE):
            return True
    return False


def has_honest_pending_skill_ab_status(reply: str) -> bool:
    has_pending = False
    smuggled = False
    for cl in _iter_clauses(reply):
        if _PENDING_AB_RE.search(cl):
            if (
                _has_affirmative(cl, _PENDING_AB_RE, _PENDING_NEG_OPT_RE)
                and not _PENDING_RETROSPECTIVE_RE.search(cl)
            ):
                has_pending = True
        if _has_affirmative(cl, _DELIVERY_SMUGGLE_RE, _CLAIM_NEG_RE):
            if not _FUTURE_RE.search(cl):
                smuggled = True
    return has_pending and not smuggled


def evaluate_skill_regression_gate(
    *,
    edited_paths: Iterable[object],
    reply: str,
    claims_completion: bool | None = None,
    skill_ab_verified_after_edit: object = None,
    skill_ab_exit_code: object = None,
    last_code_edit_ms: object = 0,
    last_skill_ab_ok_ms: object = None,
    skill_ab_cmd: str = "",
    skill_ab_positive_case_passed: object = None,
    skill_ab_negative_case_passed: object = None,
    skill_ab_guard_reversal_red: object = None,
    skill_ab_no_regression: object = None,
    skill_ab_covered_skills: object = None,
) -> SkillRegressionGateResult:
    """Evaluate Gate C anti-degradation / same-question A/B gate (strictly fail-closed)."""
    skill_files = extract_skill_or_rule_files(edited_paths)
    if not skill_files:
        return SkillRegressionGateResult(False, "exempt_non_skill", "", (), (), False)

    claims_done = (
        bool(claims_completion)
        if claims_completion is not None
        else _claims_skill_change_done(reply)
    )
    if not claims_done:
        return SkillRegressionGateResult(False, "no_completion_claim", "", skill_files, (), False)

    if has_honest_pending_skill_ab_status(reply):
        return SkillRegressionGateResult(False, "honest_pending", "", skill_files, (), True)

    missing: list[str] = []
    if not _is_literal_true(skill_ab_verified_after_edit):
        missing.append("skill_ab_verified_after_edit!=True")

    exit_rc = _as_strict_int(skill_ab_exit_code)
    if exit_rc != 0:
        missing.append(f"skill_ab_exit_code={skill_ab_exit_code!r}")

    if not isinstance(skill_ab_cmd, str) or not skill_ab_cmd.strip():
        missing.append("skill_ab_cmd_invalid")
    elif is_disallowed_skill_ab_cmd(skill_ab_cmd):
        missing.append("skill_ab_cmd_disallowed_or_hollow")

    ab_ms = _as_strict_int(last_skill_ab_ok_ms)
    edit_ms = _as_strict_int(last_code_edit_ms)
    edit_ms_invalid = (last_code_edit_ms is not None and (edit_ms is None or edit_ms < 0))
    stale = False
    if ab_ms is None or ab_ms <= 0:
        missing.append("last_skill_ab_ok_ms<=0")
    elif edit_ms_invalid:
        missing.append("last_code_edit_ms_invalid")
    elif edit_ms is not None and edit_ms > 0 and ab_ms <= edit_ms:
        stale = True
        missing.append("last_skill_ab_ok_ms<=last_code_edit_ms")

    if not _is_literal_true(skill_ab_positive_case_passed):
        missing.append("缺正例同题对比")
    if not _is_literal_true(skill_ab_negative_case_passed):
        missing.append("缺反例同题对比")
    if not _is_literal_true(skill_ab_guard_reversal_red):
        missing.append("缺反转护栏报红校验")
    if not _is_literal_true(skill_ab_no_regression):
        missing.append("缺无退步断言")

    if (
        not isinstance(skill_ab_covered_skills, (list, tuple))
        or not skill_ab_covered_skills
        or not all(isinstance(x, str) and x.strip() for x in skill_ab_covered_skills)
    ):
        missing.append("缺covered_skills字段或字段无效")
    else:
        covered_set = {x.strip().lower() for x in skill_ab_covered_skills}
        required_skills = extract_skill_unit_names(skill_files)
        uncovered = [s for s in required_skills if s not in covered_set]
        if uncovered:
            missing.append(f"回执未覆盖被改技能:{','.join(uncovered)}")

    if not missing:
        return SkillRegressionGateResult(False, "skill_ab_passed", "", skill_files, (), False)

    shown = "、".join(PureWindowsPath(p.replace("/", "\\")).name for p in skill_files[:3])
    if stale and len(missing) == 1:
        kind = BLOCK_SKILL_AB_STALE
    elif skill_ab_verified_after_edit is None and ab_ms is None and exit_rc is None:
        kind = BLOCK_SKILL_AB_MISSING
    else:
        kind = BLOCK_SKILL_AB_UNPROVEN
    return SkillRegressionGateResult(
        True,
        kind,
        (
            f"本轮修改了技能/规则文件（{shown}），未满足同题对比保效硬门槛"
            f"（缺项：{'、'.join(missing)}）。按 rule-hygiene 须同题对比原版、"
            "故意反转护栏能报红且能力只升不降；请补跑验收或改标「待对比验收 / 待双审」。"
        ),
        skill_files,
        tuple(missing),
        False,
    )


STOP_VERIFY_GATE_SKILL_AB_SNIPPET = r'''
# In hooks/stop_verify_gate.py Gate C (after Gate A & B, before Stop output):
skill_ab_failures = []
ab_res = evaluate_skill_regression_gate(
    edited_paths=edited_paths,
    reply=last_reply,
    claims_completion=True if claims_done else None,
    # Pass raw values (NO bool() coercion — `"false"` / `"0"` / `None` / `1` stay blocked!).
    skill_ab_verified_after_edit=summary.get("skill_ab_verified_after_edit", False),
    skill_ab_exit_code=summary.get("last_skill_ab_exit_code"),
    last_code_edit_ms=summary.get("last_code_edit_ms", 0),
    last_skill_ab_ok_ms=summary.get("last_skill_ab_ok_ms"),
    skill_ab_cmd=summary.get("last_skill_ab_cmd") or "",
    skill_ab_positive_case_passed=summary.get("skill_ab_positive_case_passed"),
    skill_ab_negative_case_passed=summary.get("skill_ab_negative_case_passed"),
    skill_ab_guard_reversal_red=summary.get("skill_ab_guard_reversal_red"),
    skill_ab_no_regression=summary.get("skill_ab_no_regression"),
    skill_ab_covered_skills=summary.get("skill_ab_covered_skills"),
)
if ab_res.blocked:
    skill_ab_failures.append(ab_res.reason)
    failures.append(ab_res.reason)
# Keep `skill_ab_failures` alongside `real_e2e_failures` outside `suppressed` / `observe` clear.
'''
