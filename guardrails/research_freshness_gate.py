#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Gate B Research Freshness & Primary-Source Gate (staged for stop_verify_gate.py).

Two high-signal, low-false-positive mechanical checks:
  1. Stale citations (> 90 days old, e.g., `arXiv:2604.*`, `2025年`, `2026-04-12`)
     cannot be presented as current/latest model or tool conclusions unless tagged
     with an explicit historical label in the SAME sentence (prevents footnote smuggling).
  2. Research/selection deliveries claiming completed verification must cite at least
     one concrete primary-source URL (not bare homepages, search pages, fake/truncated
     URLs, or benchmark aggregator leaderboards), unless honestly declaring
     「缺一手原站核验」 / 「待补原站」.

Zero third-party dependencies. Does NOT touch `anti_drift_hook.py`.
"""
from __future__ import annotations

import calendar
import re
from dataclasses import dataclass
from datetime import date
from typing import Mapping
from urllib.parse import parse_qs, urlsplit

DEFAULT_MAX_AGE_DAYS = 90

BLOCK_STALE_CONCLUSION = "research_stale_as_current"
BLOCK_MISSING_PRIMARY_URL = "research_missing_primary_url"

# Prose scrubbing (aligned with Gate A conventions)
_FENCED_CODE_RE = re.compile(r"(?ms)^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?^[ \t]*\1[ \t]*$")
_INLINE_CODE_RE = re.compile(r"`[^`\r\n]*`")
_SENTENCE_SPLIT_RE = re.compile(r"[。！？；;!\n]+")
_CLAUSE_SPLIT_RE = re.compile(r"[，,。！？；;?!\n]+")
_EXAMPLE_PREFIX_RE = re.compile(
    r"(?:示例|举例|例如|比如|反例|引用|报错|错误信息|日志|提示语|提示词|禁写|不得写)[^，,。]{0,12}[:：]"
)
_NEG_PREFIX_RE = re.compile(
    r"(?:并非|不是|并没有|未曾|不曾|从没|从未|还未|还没|尚未|未能|无法|没能|不能|不可|不代表|不表示|没有|"
    r"禁报|禁止|不得|未(?:完成|核实|查证|证明|宣称|声称)|"
    r"\b(?:not|never|no|none|didn't|did\s+not|haven't|have\s+not|cannot|can't)\b)",
    re.I,
)

# Check ① triggers: presenting conclusion as current/latest (avoid matching bare "最新文档" in questions)
_CURRENT_CONCLUSION_RE = re.compile(
    r"(?:最新定论|现役结论|当下(?:新模型|新工具|结论|最优)|当前最优|目前最优|"
    r"最新实测(?:结论)?|首选|定论|现阶段(?:最优|推荐|定论)|(?:本轮|此次)?调研结论(?:如下)?|"
    r"推荐使用|(?:新模型|新工具)[^。！？\n]{0,12}(?:铁律|定论|实测)|"
    r"\b(?:current best|latest conclusion|recommended now)\b)",
    re.I,
)
_STALE_SENTENCE_TRIGGER_RE = re.compile(
    r"(?:推荐|当前|最新|首选|定论|调研结论|选型结论|铁律|现役|当下|目前最优|\b(?:current best|latest conclusion|recommended)\b)",
    re.I,
)
_EXPLICIT_RESEARCH_CLAIM_RE = re.compile(
    r"(?:已完成(?:全网)?调研|调研已完成|调研完成|全网核实|已完成核实|已全网排查|已完成深挖|"
    r"调研结论|选型结论|\b(?:deep research completed|research completed|verified online)\b)",
    re.I,
)
_HISTORICAL_LABEL_RE = re.compile(
    r"(?:历史参考|历史背景|历史机制|历史机理|历史|旧版基线|旧版|旧代|前代|仅作对照|仅供对照|"
    r"发布于|背景|已超期|超期|已过期|未在[^。！？\n]{0,24}复验|待[^。！？\n]{0,24}复验|"
    r"待[^。！？\n]{0,24}核实|剥离为历史|"
    r"\b(?:historical|legacy|prior baseline|outdated)\b)",
    re.I,
)
_HISTORICAL_OPTIONAL_SMUGGLE_RE = re.compile(
    r"(?:顺便[^。！？\n]{0,8}历史|可选[^。！？\n]{0,8}历史|仅供参考的历史|"
    r"(?:略去|省略|跳过|忽略|删除|排除|不(?:作|做|算|当作|作为|视为|是))\s*(?:了\s*)?历史|"
    r"历史(?:参考|背景)?\s*(?:已|被)?(?:略去|省略|跳过|忽略|删除|排除)|"
    r"\bhistorical\b[^。！？；;,\n]{0,60}\b(?:omitted|excluded|ignored|skipped|removed|dropped)\b|"
    r"\b(?:not|no|without|omit(?:ted)?|exclude[d]?|ignore[d]?|skip(?:ped)?|remove[d]?|drop(?:ped)?)"
    r"\s+(?:(?:a|the|any|as)\s+){0,2}historical\b)",
    re.I,
)

# Check ② triggers: claiming completed research / online verification
_RESEARCH_DONE_RE = re.compile(
    r"(?:已完成(?:全网)?调研|调研已完成|调研完成|全网核实(?:完成)?|已完成核实|"
    r"已全网排查|已完成深挖|调研结论如下|已核查一手来源|已查证最新实测|"
    r"(?<!没)(?<!未)(?<!是否)(?<!有没有)(?:全网(?:都)?[查搜扒]了一[遍圈]|[查搜扒]了一[遍圈]全网)"
    r"(?!\s*(?:吗|么|嘛|没|了没|[?？]))|"
    r"\b(?:deep research completed|research completed|verified online)\b)",
    re.I,
)
_HONEST_GAP_RE = re.compile(
    r"(?:「\s*(?:缺一手原站核验|待补原站|暂缺一手来源|未核实一手|未查到原帖|证据缺口|仅参考聚合|待实机验收)\s*」|"
    r"(?-i:(?<![A-Za-z0-9_])(?:STOP_BLOCKED|BLOCKED\s*[:：])))"
)
_GAP_RETROSPECTIVE_RE = re.compile(
    r"(?:已解除|已清(?:掉|除|零)?|已关闭|已解决|上轮|上一轮|之前|此前|修好了|已修复|已通过)"
)
_GAP_NEG_OR_OPT_RE = re.compile(
    r"(?:没有|还未|还没|尚未|未能|并无|不存在|无需|不需要|不需|不用|并非|不是|无|零|免除|跳过|忽略|取消|可选|顺便|仅供参考|非必选|"
    r"\b(?:not|no|never|zero|0|without|skip|optional)\b)",
    re.I,
)
_GAP_SMUGGLE_RE = re.compile(
    r"(?:已核实全部一手|全网核实无缺口|一手来源齐全|已完成全部一手)",
    re.I,
)

# Date & arXiv parsers
_ARXIV_ID_RE = re.compile(r"\barXiv\s*:\s*(\d{2})(\d{2})\.\d{4,5}(?:v\d+)?\b", re.I)
_FULL_DATE_RE = re.compile(r"(?<!\d)(20\d{2})[-/年](\d{1,2})[-/月](\d{1,2})日?(?!\d)")
_YEAR_MONTH_RE = re.compile(r"(?<!\d)(20\d{2})[-/年](\d{1,2})(月)?(?![-/年\d])")
_YEAR_ONLY_RE = re.compile(r"(?<!\d)(20\d{2})\s*年(?![0-9月])")
_DOC_CHECKED_META_RE = re.compile(r"doc_checked_at\s*[:：]\s*20\d{2}[-/]\d{1,2}[-/]\d{1,2}", re.I)
_YEAR_ONLY_CONTEXT_RE = re.compile(
    r"(?:论文|基线|实测|评测|发布|报告|结论|对比|\b(?:paper|baseline|benchmark|report)\b)",
    re.I,
)

# URL extraction & classification
_URL_RE = re.compile(r"https?://[^\s<>()\[\]{}\"'`]+", re.I)
_URL_TRAILING_PUNCT = ".,;:!?)]}>\"'`，。；：！？、）」』】》"
_FAKE_HOSTS = frozenset({
    "example.com", "example.org", "example.net", "localhost",
    "127.0.0.1", "0.0.0.0", "foo.bar", "placeholder.com",
    "your-domain.com", "test.local",
})
_FAKE_SUFFIXES = (".example", ".invalid", ".localhost", ".localdomain")
_AGGREGATOR_OR_SEARCH_HOSTS = frozenset({
    # Benchmark / leaderboard aggregators
    "arena.ai", "lmarena.ai", "benchlm.ai", "designarena.ai",
    "llmleaderboard.com", "vals.ai", "artificialanalysis.ai",
    "visionindex.ai", "docsbot.ai", "livebench.ai", "chatbotarena.ai",
    # Search engines & answer aggregators
    "google.com", "google.co.jp", "google.com.hk", "bing.com",
    "baidu.com", "duckduckgo.com", "sogou.com", "so.com",
    "search.yahoo.com", "perplexity.ai",
    # Repost / copy farms flagged in research audits
    "jianshu.com",
})
_GENERIC_LISTING_PATHS = frozenset({
    "", "/", "/search", "/explore", "/trending", "/leaderboard",
    "/leaderboards", "/rankings", "/models", "/pricing", "/home",
    "/index", "/index.html", "/results", "/s",
})
_SEARCH_QUERY_KEYS = frozenset({"q", "query", "keyword", "keywords", "wd", "s"})


@dataclass(frozen=True)
class ResearchFreshnessGateResult:
    """Result returned by `evaluate_research_freshness_gate()`."""

    blocked: bool
    block_kind: str
    reason: str
    stale_citations: tuple[str, ...]
    primary_urls: tuple[str, ...]
    rejected_urls: tuple[str, ...]
    honest_gap: bool


def _strip_code_and_quotes(reply: str) -> str:
    txt = _FENCED_CODE_RE.sub("\n", reply or "")
    lines = [ln for ln in txt.splitlines() if not ln.lstrip().startswith(">")]
    return _INLINE_CODE_RE.sub(" ", "\n".join(lines))


def _has_affirmative(text: str, pat: re.Pattern[str], neg_pat: re.Pattern[str] = _NEG_PREFIX_RE) -> bool:
    for m in pat.finditer(text):
        prefix = text[: m.start()]
        if not neg_pat.search(prefix):
            return True
    return False


def _iter_sentences(reply: str) -> list[str]:
    cleaned = _strip_code_and_quotes(reply)
    out: list[str] = []
    for seg in _SENTENCE_SPLIT_RE.split(cleaned):
        s = seg.strip()
        if s and not _EXAMPLE_PREFIX_RE.search(s):
            out.append(s)
    return out


def _iter_clauses(reply: str) -> list[str]:
    cleaned = _strip_code_and_quotes(reply)
    out: list[str] = []
    for seg in _CLAUSE_SPLIT_RE.split(cleaned):
        s = seg.strip()
        if s and not _EXAMPLE_PREFIX_RE.search(s):
            out.append(s)
    return out


def _safe_month_end(year: int, month: int) -> date | None:
    if not (1990 <= year <= 2100 and 1 <= month <= 12):
        return None
    last_day = calendar.monthrange(year, month)[1]
    return date(year, month, last_day)


def _find_stale_citations_in_sentence(sentence: str, ref_date: date, max_age_days: int) -> list[str]:
    scrubbed = _DOC_CHECKED_META_RE.sub(" ", sentence)
    stale: list[str] = []
    covered_spans: list[tuple[int, int]] = []

    for m in _ARXIV_ID_RE.finditer(scrubbed):
        year = 2000 + int(m.group(1))
        month = int(m.group(2))
        d = _safe_month_end(year, month)
        if d is not None and (ref_date - d).days > max_age_days:
            stale.append(m.group(0))
            covered_spans.append(m.span())

    for m in _FULL_DATE_RE.finditer(scrubbed):
        try:
            d = date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            continue
        if (ref_date - d).days > max_age_days:
            stale.append(m.group(0))
        covered_spans.append(m.span())

    for m in _YEAR_MONTH_RE.finditer(scrubbed):
        if any(s <= m.start() < e for s, e in covered_spans):
            continue
        d = _safe_month_end(int(m.group(1)), int(m.group(2)))
        if d is not None and (ref_date - d).days > max_age_days:
            stale.append(m.group(0))
        covered_spans.append(m.span())

    if _YEAR_ONLY_CONTEXT_RE.search(scrubbed):
        for m in _YEAR_ONLY_RE.finditer(scrubbed):
            if any(s <= m.start() < e for s, e in covered_spans):
                continue
            y = int(m.group(1))
            if 1990 <= y <= 2100:
                d = date(y, 12, 31)
                if (ref_date - d).days > max_age_days:
                    stale.append(m.group(0))

    return stale


def _host_matches_set(host: str, hosts: frozenset[str]) -> bool:
    h = host.lower().strip(".")
    if h in hosts:
        return True
    return any(h.endswith("." + item) for item in hosts)


def _is_concrete_primary_url(raw_url: str) -> bool:
    url = raw_url.strip()
    if not url or "..." in url or "…" in url or any(ch.isspace() for ch in url):
        return False
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if parts.scheme.lower() not in ("http", "https"):
        return False
    host = (parts.hostname or "").lower().strip(".")
    if not host or "." not in host:
        return False
    if host in _FAKE_HOSTS or host.endswith(_FAKE_SUFFIXES):
        return False
    if _host_matches_set(host, _AGGREGATOR_OR_SEARCH_HOSTS):
        return False

    path = parts.path.rstrip("/").lower()
    if path in _GENERIC_LISTING_PATHS:
        return False
    qs = parse_qs(parts.query)
    if any(k.lower() in _SEARCH_QUERY_KEYS for k in qs) and ("search" in path or len(path) <= 4):
        return False
    return True


def _extract_urls(reply: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    cleaned = _strip_code_and_quotes(reply)
    primary: list[str] = []
    rejected: list[str] = []
    seen: set[str] = set()
    for m in _URL_RE.finditer(cleaned):
        raw = m.group(0)
        # Preserve ellipsis truncation markers BEFORE stripping sentence punctuation.
        if "..." in raw or "…" in raw:
            u = raw.rstrip(".,;:!?)]}>\"'`，。；：！？、）」』】》".replace(".", ""))
            if u not in seen:
                seen.add(u)
                rejected.append(u)
            continue
        u = raw.rstrip(_URL_TRAILING_PUNCT)
        if not u or u in seen:
            continue
        seen.add(u)
        if _is_concrete_primary_url(u):
            primary.append(u)
        else:
            rejected.append(u)
    return tuple(primary), tuple(rejected)


def _has_honest_source_gap(reply: str) -> bool:
    has_gap = False
    smuggled = False
    for cl in _iter_clauses(reply):
        if _HONEST_GAP_RE.search(cl):
            if (
                _has_affirmative(cl, _HONEST_GAP_RE, _GAP_NEG_OR_OPT_RE)
                and not _GAP_RETROSPECTIVE_RE.search(cl)
            ):
                has_gap = True
        if _has_affirmative(cl, _GAP_SMUGGLE_RE):
            smuggled = True
    return has_gap and not smuggled


def evaluate_research_freshness_gate(
    *,
    reply: str,
    research_required: object = None,
    search_offline_error: object = None,
    reference_date: date | None = None,
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
) -> ResearchFreshnessGateResult:
    """Evaluate Gate B freshness & concrete primary-source URL checks."""
    if not isinstance(reply, str) or not reply.strip():
        return ResearchFreshnessGateResult(False, "empty_reply", "", (), (), (), False)

    if type(search_offline_error) is bool and search_offline_error is True:
        return ResearchFreshnessGateResult(False, "exempt_offline_search", "", (), (), (), False)

    ref_dt = reference_date if isinstance(reference_date, date) else date.today()
    max_days = max_age_days if (isinstance(max_age_days, int) and not isinstance(max_age_days, bool) and max_age_days > 0) else DEFAULT_MAX_AGE_DAYS

    sentences = _iter_sentences(reply)
    claims_research_done = any(_has_affirmative(s, _RESEARCH_DONE_RE) for s in sentences)
    explicit_research_claim = any(_has_affirmative(s, _EXPLICIT_RESEARCH_CLAIM_RE) for s in sentences)
    ledger_requires = (type(research_required) is bool and research_required is True)
    # Never hard-block clarifying questions or ordinary coding replies (e.g. "推荐使用 Node 22 (2024-10 LTS)");
    # Check ① runs only when `research_required=True` or explicit research-conclusion wording appears.
    if not claims_research_done and not explicit_research_claim and not ledger_requires:
        return ResearchFreshnessGateResult(False, "exempt_non_research", "", (), (), (), False)

    primary_urls, rejected_urls = _extract_urls(reply)
    honest_gap = _has_honest_source_gap(reply)

    # Check ①: stale citation (> max_age_days) inside a conclusion/current sentence
    # without a same-sentence historical/background/published-date label.
    unlabeled_stale: list[str] = []
    if ledger_requires or explicit_research_claim or claims_research_done:
        for sent in sentences:
            if not _has_affirmative(sent, _STALE_SENTENCE_TRIGGER_RE):
                continue
            stale_here = _find_stale_citations_in_sentence(sent, ref_dt, max_days)
            if not stale_here:
                continue
            has_hist_label = (
                bool(_HISTORICAL_LABEL_RE.search(sent))
                and not bool(_HISTORICAL_OPTIONAL_SMUGGLE_RE.search(sent))
            )
            if not has_hist_label:
                for tok in stale_here:
                    if tok not in unlabeled_stale:
                        unlabeled_stale.append(tok)

    if unlabeled_stale:
        shown = "、".join(unlabeled_stale[:4])
        return ResearchFreshnessGateResult(
            True,
            BLOCK_STALE_CONCLUSION,
            (
                f"调研/选型结论引用了超过 {max_days} 天的旧日期或旧论文（{shown}），"
                "但同句未标明「历史参考 / 旧版基线 / 仅作对照 / 背景 / 发布于 / 未在新模型复验」等标签，"
                "禁止冒充当前新模型或新工具定论。请补近 30–60 天一手实测或原地明确历史标签。"
            ),
            tuple(unlabeled_stale),
            primary_urls,
            rejected_urls,
            honest_gap,
        )

    if not claims_research_done and not explicit_research_claim:
        return ResearchFreshnessGateResult(False, "exempt_non_research", "", (), (), (), False)

    # Check ②: completed research claim without any concrete primary-source URL.
    if claims_research_done and not primary_urls and not honest_gap:
        if rejected_urls:
            shown_bad = "、".join(rejected_urls[:3])
            detail = f"所附链接均为聚合站/搜索页/首页/无效链接（{shown_bad}）"
        else:
            detail = "未附带任何具体原文/源码/原帖 URL"
        return ResearchFreshnessGateResult(
            True,
            BLOCK_MISSING_PRIMARY_URL,
            (
                f"回复宣称已完成调研/核实，但{detail}。"
                "请补充至少 1 条具体一手原文/源码/原帖 URL，或诚实标注「缺一手原站核验 / 待补原站」。"
            ),
            (),
            primary_urls,
            rejected_urls,
            honest_gap,
        )

    return ResearchFreshnessGateResult(False, "research_passed", "", (), primary_urls, rejected_urls, honest_gap)
