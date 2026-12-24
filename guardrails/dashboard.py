#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Zero-dependency local read-only web dashboard & plain-language rule translator for Rottie (v3.4).

Security & privacy invariants:
  - Pure Python 3.10+ stdlib (`http.server`, `json`, `html`, `base64`, `webbrowser`).
  - Strictly binds to `127.0.0.1` only (never `0.0.0.0`); GET-only read-only endpoints.
  - Zero SQLite writes, zero network calls, zero external CDN/font requests.
  - Safe JSON embedding + DOM `textContent` rendering + strict CSP headers (XSS-proof).
"""
from __future__ import annotations

import base64
import html
import json
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

_RULE_HUMAN_MAP: dict[str, tuple[str, str]] = {
    "STOP_GATE_BLOCK": (
        "拦下假完工：改完东西没真核对、报错装通过，或开头说了空口彩虹屁",
        "Blocked unverified finish: missing real check, disguised error, or empty flattery",
    ),
    "GIT_BYPASS_DENY": (
        "拦下绕过检查：AI 企图跳过提交校验或篡改检查流程",
        "Blocked check bypass: AI tried to skip commit checks or hook guards",
    ),
    "NEVER_UNLOCK_CMD_DENY": (
        "护住核心防线：AI 试图通过命令修改或删除受保护的护栏与关键配置",
        "Protected core setup: AI tried to modify or delete guarded hooks/configs via shell",
    ),
    "NEVER_UNLOCK_PATH_DENY": (
        "护住核心文件：AI 试图直接改写或删除受保护的护栏与配置路径",
        "Protected core file: AI tried to edit or delete a guarded hook/config path",
    ),
    "NEVER_UNLOCK_LINK_DENY": (
        "拦下软链绕过：禁止对受保护配置目录创建快捷跳转/符号链接",
        "Blocked symlink bypass: prevented creating links/junctions targeting protected dirs",
    ),
    "PROTECTED_CMD_DENY": (
        "护住受保护目录：AI 试图通过命令改动受保护路径",
        "Protected path: AI tried to mutate a protected directory via shell",
    ),
    "LEASE_SELF_MUTATE_DENY": (
        "撕掉假放行条：AI 企图在后台自己给自己签发权限通行证（EXIT 77）",
        "Shredded fake slip: AI tried to approve its own permission lease (EXIT 77)",
    ),
    "PAUSE_BRAKE_DENY": (
        "喊停锁盘生效：你刚喊了「别动」，AI 企图继续偷偷改文件被当场按住",
        "Freeze lock held: AI tried to edit files while your 10-minute pause was active",
    ),
    "WORKSPACE_PAUSE_DENY": (
        "喊停锁盘生效：你刚喊了「别动」，AI 企图继续偷偷改文件被当场按住",
        "Freeze lock held: AI tried to edit files while your 10-minute pause was active",
    ),
    "FS_DESTRUCTIVE_DENY": (
        "拦下高危删文件：阻止了跨目录或系统关键位置的强制递归删除",
        "Blocked destructive delete: prevented cross-folder or protected recursive deletion",
    ),
    "WIN_REGISTRY_DENY": (
        "护住系统注册表：拦截了修改 Windows 关键注册表项的操作",
        "Protected Windows registry: blocked mutation of protected registry keys",
    ),
    "WIN_PERSISTENCE_DENY": (
        "护住系统启动项：拦截了修改系统环境变量或启动配置的操作",
        "Protected system startup: blocked persistent env or shell profile mutation",
    ),
    "HIGH_CONSEQUENCE_ASK": (
        "危险操作提醒：涉及对外发布、强推或破坏性改动，已交给你亲自拍板",
        "Risky action prompt: publishing or destructive change paused for your sign-off",
    ),
    "HIGH_COST_ASK": (
        "高消耗任务提醒：检测到调用高成本脚本或外部提交，先等你确认再跑",
        "High-cost prompt: expensive script or external write paused for confirmation",
    ),
    "WRAPPER_HIGH_COST_DENY": (
        "拦下套壳高危脚本：普通脚本里暗藏了受限或高风险调用",
        "Blocked hidden wrapper call: script concealed a restricted or high-cost action",
    ),
    "PAYLOAD_PROTECTED_DENY": (
        "安全兜底拦截：操作数据异常且涉及受保护路径，已按最稳策略拒绝",
        "Safety fallback block: malformed payload touched a protected path",
    ),
    "PAYLOAD_OVERSIZED": (
        "超大操作提醒：单次工具数据超过安全扫描上限，已暂停交给你确认",
        "Oversized payload prompt: tool call exceeded scan limit and needs confirmation",
    ),
    "PAYLOAD_MALFORMED_DENY": (
        "安全兜底拦截：操作数据格式损坏无法核验，已按安全策略拒绝",
        "Safety fallback block: malformed tool payload rejected safely",
    ),
    "HOOK_EXCEPTION_FAIL_CLOSED": (
        "安全兜底拦截：检查过程发生意外异常，看门狗按最稳策略先拦下",
        "Safety fallback block: internal check error failed closed safely",
    ),
}

_INLINE_ROTTIE_SVG = (
    "<svg viewBox='0 0 80 80' width='56' height='56' xmlns='http://www.w3.org/2000/svg' role='img' aria-label='Rottie'>"
    "<rect width='80' height='80' rx='18' fill='#14181F'/>"
    "<path d='M16 28 L24 12 L34 22 Z' fill='#2B313C'/>"
    "<path d='M64 28 L56 12 L46 22 Z' fill='#2B313C'/>"
    "<circle cx='40' cy='43' r='22' fill='#1F242D' stroke='#F5A623' stroke-width='2.4'/>"
    "<ellipse cx='32' cy='34' rx='4.2' ry='2.6' fill='#F5A623'/>"
    "<ellipse cx='48' cy='34' rx='4.2' ry='2.6' fill='#F5A623'/>"
    "<circle cx='32' cy='41' r='2.8' fill='#FFFFFF'/>"
    "<circle cx='48' cy='41' r='2.8' fill='#FFFFFF'/>"
    "<ellipse cx='40' cy='52' rx='10' ry='7.5' fill='#D98A2B'/>"
    "<ellipse cx='40' cy='49' rx='4.6' ry='3.2' fill='#111419'/>"
    "</svg>"
)


def explain_rule_human(
    rule_id: str,
    decision: str = "",
    detail: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Translate an internal rule_id + decision into plain Chinese & English sentences."""
    rid = (rule_id or "").strip().upper()
    dec = (decision or "").strip().upper()

    if rid == "STOP_GATE_BLOCK" and isinstance(detail, dict):
        failures = detail.get("failures")
        if isinstance(failures, list) and failures:
            joined = " ".join(str(x) for x in failures)
            if "语法" in joined or "SyntaxError" in joined:
                return (
                    "拦下假完工：改过的文件还有语法错误，打回去修好再交差",
                    "Blocked unverified finish: edited file still has a syntax error",
                )
            if "讨好" in joined or "捧场" in joined:
                return (
                    "掐断空口彩虹屁：开头先拍马屁不讲事实，已提醒直奔正题",
                    "Blocked empty flattery: nudged AI to drop sycophancy and give facts",
                )
            if "不存在" in joined:
                return (
                    "戳穿假文件路径：AI 引用的本地文件在硬盘上根本不存在",
                    "Caught phantom link: AI cited a local file path that does not exist",
                )
            if "测试" in joined or "校验" in joined:
                return (
                    "拦下假完工：改完代码还没跑过真实检查就喊“已修复”，已打回重验",
                    "Blocked unverified finish: claimed fixed after edits with no real test run",
                )

    if rid in _RULE_HUMAN_MAP:
        return _RULE_HUMAN_MAP[rid]

    label = rule_id.strip() or "GUARDRAIL"
    if dec == "BLOCK":
        return (
            f"已打回未达标的交差结果（规则：{label}）",
            f"Sent back unfinished result (rule: {label})",
        )
    if dec == "ASK":
        return (
            f"已暂停高风险操作并等你亲自确认（规则：{label}）",
            f"Paused risky action for your confirmation (rule: {label})",
        )
    if dec == "DENY":
        return (
            f"已当场拦下危险或违规操作（规则：{label}）",
            f"Blocked risky or restricted action (rule: {label})",
        )
    return (
        f"看门狗记录了一次护栏事件（规则：{label}）",
        f"Watchdog recorded a guardrail event (rule: {label})",
    )


def find_rottie_logo_data_uri() -> str:
    """Locate bundled `docs/images/rottie-logo.jpg` (bounded <=512 KiB read) and encode as data URI."""
    max_bytes = 512 * 1024
    pkg_dir = Path(__file__).resolve().parent
    candidates = [
        pkg_dir.parent / "docs" / "images" / "rottie-logo.jpg",
        pkg_dir / "_kit_data" / "docs" / "images" / "rottie-logo.jpg",
    ]
    for cand in candidates:
        try:
            if cand.is_file() and not cand.is_symlink():
                with cand.open("rb") as f:
                    raw = f.read(max_bytes + 1)
                if 0 < len(raw) <= max_bytes and raw[:3] == b"\xff\xd8\xff":
                    b64 = base64.b64encode(raw).decode("ascii")
                    return f"data:image/jpeg;base64,{b64}"
        except OSError:
            continue
    return ""


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON safely for inline `<script>` embedding (escapes `<`, `>`, `&`)."""
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_dashboard_html(
    status: dict[str, Any],
    *,
    lang: str = "zh",
    logo_data_uri: str = "",
) -> str:
    """Render self-contained, zero-CDN, read-only local HTML dashboard."""
    init_lang = "en" if str(lang).lower().startswith("en") else "zh"
    version_esc = html.escape(str(status.get("version") or "3.4.1"))
    if logo_data_uri.startswith("data:image/jpeg;base64,"):
        avatar_html = (
            f'<img class="avatar-img" src="{html.escape(logo_data_uri, quote=True)}" '
            f'alt="Rottie" width="56" height="56" />'
        )
    else:
        avatar_html = f'<div class="avatar-svg">{_INLINE_ROTTIE_SVG}</div>'

    initial_json = _safe_json_for_script(status)

    return f"""<!DOCTYPE html>
<html lang="{init_lang}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Rottie v{version_esc} · Watchdog Dashboard</title>
<style>
:root {{
  --bg: #0B0D10; --card: #12161D; --card2: #171C25; --border: #252C37;
  --ink: #E8ECF2; --muted: #9AA5B4; --amber: #F5A623; --amber-bg: rgba(245,166,35,.14);
  --green: #19C37D; --green-bg: rgba(25,195,125,.14);
  --red: #FF4D4F; --red-bg: rgba(255,77,79,.14);
  --blue: #4C9AFF; --blue-bg: rgba(76,154,255,.14);
}}
body.light {{
  --bg: #F5F7FA; --card: #FFFFFF; --card2: #F0F3F7; --border: #DCE2EA;
  --ink: #161B22; --muted: #57606A; --amber: #C97A00; --amber-bg: rgba(201,122,0,.11);
  --green: #0F8A56; --green-bg: rgba(15,138,86,.11);
  --red: #D92D20; --red-bg: rgba(217,45,32,.11);
  --blue: #1D6FD8; --blue-bg: rgba(29,111,216,.11);
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{
  font-family: "Segoe UI", "PingFang SC", "Microsoft YaHei", system-ui, sans-serif;
  background: var(--bg); color: var(--ink); line-height: 1.55; padding: 22px 18px 42px;
}}
.wrap {{ max-width: 1020px; margin: 0 auto; }}
.topbar {{
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 14px; padding: 16px 20px; background: var(--card); border: 1px solid var(--border);
  border-radius: 16px; margin-bottom: 18px;
}}
.brand {{ display: flex; align-items: center; gap: 14px; }}
.avatar-img {{ width: 56px; height: 56px; border-radius: 14px; object-fit: cover; border: 2px solid var(--amber); }}
.avatar-svg {{ width: 56px; height: 56px; display: flex; align-items: center; justify-content: center; }}
.brand h1 {{ font-size: 20px; font-weight: 700; letter-spacing: .2px; }}
.sub {{ font-size: 13px; color: var(--muted); margin-top: 2px; }}
.actions {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
.btn {{
  background: var(--card2); color: var(--ink); border: 1px solid var(--border);
  border-radius: 10px; padding: 7px 12px; font-size: 13px; cursor: pointer; font-weight: 600;
}}
.btn:hover {{ border-color: var(--amber); }}
.pill {{
  display: inline-flex; align-items: center; gap: 6px; font-size: 12px; font-weight: 600;
  padding: 4px 10px; border-radius: 999px;
}}
.pill-green {{ background: var(--green-bg); color: var(--green); }}
.pill-amber {{ background: var(--amber-bg); color: var(--amber); }}
.pill-red {{ background: var(--red-bg); color: var(--red); }}
.pill-muted {{ background: var(--card2); color: var(--muted); }}
.grid-4 {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 16px; }}
.grid-3 {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; margin-bottom: 16px; }}
@media (max-width: 780px) {{ .grid-4, .grid-3 {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }} }}
@media (max-width: 480px) {{ .grid-4, .grid-3 {{ grid-template-columns: 1fr; }} }}
.card {{
  background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 16px;
}}
.kpi-label {{ font-size: 12px; color: var(--muted); font-weight: 600; }}
.kpi-val {{ font-size: 28px; font-weight: 800; margin: 6px 0 4px; font-variant-numeric: tabular-nums; }}
.kpi-sub {{ font-size: 12px; color: var(--muted); }}
.spotlight {{
  border-left: 4px solid var(--amber); background: var(--card); border-top: 1px solid var(--border);
  border-right: 1px solid var(--border); border-bottom: 1px solid var(--border);
  border-radius: 12px; padding: 14px 18px; margin-bottom: 16px;
}}
.spotlight-title {{ font-size: 12px; color: var(--amber); font-weight: 700; text-transform: uppercase; }}
.spotlight-body {{ font-size: 15px; font-weight: 600; margin-top: 4px; }}
.spotlight-meta {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
.sec-title {{ font-size: 14px; font-weight: 700; margin: 18px 0 10px; color: var(--muted); }}
.host-head {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 10px; }}
.host-name {{ font-size: 16px; font-weight: 700; }}
.host-meta {{ font-size: 12px; color: var(--muted); display: grid; gap: 4px; }}
.log-list {{ display: grid; gap: 8px; }}
.log-row {{
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px;
  padding: 12px 14px; background: var(--card2); border-radius: 10px; border: 1px solid var(--border);
}}
.log-main {{ font-size: 14px; font-weight: 600; }}
.log-sub {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
.mono {{ font-family: ui-monospace, "Cascadia Code", Consolas, monospace; font-size: 12px; }}
.cmds {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }}
@media (max-width: 720px) {{ .cmds {{ grid-template-columns: 1fr; }} }}
.cmd-card {{ background: var(--card2); border: 1px solid var(--border); border-radius: 10px; padding: 12px; }}
.cmd-title {{ font-size: 14px; font-weight: 700; margin-bottom: 4px; }}
.cmd-desc {{ font-size: 12px; color: var(--muted); }}
footer {{ margin-top: 22px; font-size: 12px; color: var(--muted); text-align: center; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div class="brand">
      {avatar_html}
      <div>
        <h1 id="t-title"></h1>
        <div class="sub" id="t-sub"></div>
      </div>
    </div>
    <div class="actions">
      <span class="pill pill-green" id="t-ro-badge"></span>
      <button class="btn" id="btn-refresh" type="button"></button>
      <button class="btn" id="btn-lang" type="button"></button>
      <button class="btn" id="btn-theme" type="button"></button>
    </div>
  </div>

  <div class="grid-4" id="kpi-grid"></div>
  <div class="spotlight" id="spotlight"></div>

  <div class="sec-title" id="sec-hosts"></div>
  <div class="grid-4" id="host-grid"></div>

  <div class="sec-title" id="sec-logs"></div>
  <div class="card"><div class="log-list" id="log-list"></div></div>

  <div class="sec-title" id="sec-cmds"></div>
  <div class="cmds" id="cmd-grid"></div>

  <footer id="t-footer"></footer>
</div>
<script>
const I18N = {{
  zh: {{
    title: "Rottie（罗威纳）看门狗看板",
    sub: "纯本地只读面板 · 零联网 · 不消耗一分钱 AI 额度",
    ro: "100% 本地只读",
    refresh: "刷新战绩",
    langBtn: "EN",
    themeDark: "浅色模式",
    themeLight: "深色模式",
    kpiChecks: "今日检查次数",
    kpiChecksSub: "正常干活时静默放行，不打扰",
    kpiStops: "今日拦下假完工",
    kpiStopsSub: "没真核对或报错装通过直接打回",
    kpiDanger: "今日危险拦截与提醒",
    kpiDangerSub: (b, a) => `硬拦截 ${{b}} 次 · 弹窗提醒 ${{a}} 次`,
    kpiLatency: "今日累计额外耗时",
    kpiLatencySub: (avg) => `单次平均仅 ${{avg}} ms`,
    spotTitle: "最近一次出手（白话说明）",
    spotCalm: "今天风平浪静，Rottie 正趴在门口打盹。",
    spotCalmSub: "有 AI 企图偷懒、绕过检查或喊停偷改文件时，这里会立刻记下一笔。",
    spotErr: "审计数据暂不可用（数据库读取失败或缺少时间戳）。",
    spotErrSub: "无法确认今日是否发生拦截，请先用 rottie status 查看数据库状态。",
    secHosts: "四端在岗状态",
    secLogs: "今日拦截与提醒记录（最多 8 条）",
    secCmds: "平时遛狗记住这 3 个口令",
    onDuty: "在岗守护中",
    partial: "待完成接线",
    absent: "未检测到",
    hooksLbl: (n) => `门禁钩子：${{n}}/4`,
    rulesLbl: (ok) => `规则文件：${{ok ? "已生效" : "未写入"}}`,
    statsLbl: (t, a) => `累计回合：${{t}} · 审计事件：${{a}}`,
    noLogs: "今日暂无拦截或提醒记录。",
    errLogs: "审计数据不可用，暂时无法读取今日记录。",
    cmds: [
      ["喊「别动！」", "聊天里直接说“先停一下”，Rottie 立马锁盘 10 分钟，不耽误你开别的窗口。"],
      ["喊「松一下绳！」", "在自己终端跑 guardrails-lease grant，限时限文件夹放行，到点自动拴紧。"],
      ["喊「叼回来！」", "改崩了随时用 ai-snap diff / restore 一键对比并还原动手前的干净底稿。"],
    ],
    footer: (ver, mode, leases) => `Rottie v${{ver}} · 数据库模式：${{mode}} · 有效临时通行证：${{leases}} · 仅监听 127.0.0.1`,
  }},
  en: {{
    title: "Rottie Watchdog Dashboard",
    sub: "100% local read-only panel · zero cloud calls · zero extra AI tokens",
    ro: "Local Read-Only",
    refresh: "Refresh",
    langBtn: "中文",
    themeDark: "Light Mode",
    themeLight: "Dark Mode",
    kpiChecks: "Checks Today",
    kpiChecksSub: "Quietly allows normal work without nagging",
    kpiStops: "Unverified Finishes Blocked",
    kpiStopsSub: "Rejected missing checks or disguised errors",
    kpiDanger: "Risky Blocks & Prompts",
    kpiDangerSub: (b, a) => `${{b}} hard blocks · ${{a}} confirmations`,
    kpiLatency: "Total Extra Time Today",
    kpiLatencySub: (avg) => `Avg ${{avg}} ms per check`,
    spotTitle: "Latest Watchdog Action (Plain Language)",
    spotCalm: "All quiet today — Rottie is napping by the door.",
    spotCalmSub: "Any blocked fake check, bypass attempt, or risky edit will show up right here.",
    spotErr: "Audit data unavailable (database error or missing timestamps).",
    spotErrSub: "Cannot verify today's interventions — run `rottie status` to inspect DB errors.",
    secHosts: "Client Guard Status",
    secLogs: "Today's Interventions (Last 8)",
    secCmds: "3 Commands to Walk Your Dog",
    onDuty: "On Duty",
    partial: "Needs Wiring",
    absent: "Not Detected",
    hooksLbl: (n) => `Hooks wired: ${{n}}/4`,
    rulesLbl: (ok) => `Rules: ${{ok ? "Active" : "Missing"}}`,
    statsLbl: (t, a) => `Turns: ${{t}} · Audits: ${{a}}`,
    noLogs: "No interventions recorded today.",
    errLogs: "Audit data unavailable; unable to read today's log.",
    cmds: [
      ['"Freeze!"', 'Say "wait / hold on" in chat — Rottie locks file edits for 10 minutes in that session.'],
      ['"Give it slack!"', "Run guardrails-lease grant in your own terminal for a timed, folder-scoped pass."],
      ['"Fetch it back!"', "Use ai-snap diff / restore anytime to rewind cleanly before AI broke things."],
    ],
    footer: (ver, mode, leases) => `Rottie v${{ver}} · SQLite: ${{mode}} · Active leases: ${{leases}} · 127.0.0.1 only`,
  }}
}};

let LANG = {json.dumps(init_lang)};
let DATA = {initial_json};

function el(tag, cls, text) {{
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}}

function fmtNum(v) {{ return (v === null || v === undefined) ? "?" : String(v); }}

function render() {{
  const T = I18N[LANG];
  document.documentElement.lang = LANG;
  document.getElementById("t-title").textContent = T.title;
  document.getElementById("t-sub").textContent = T.sub;
  document.getElementById("t-ro-badge").textContent = T.ro;
  document.getElementById("btn-refresh").textContent = T.refresh;
  document.getElementById("btn-lang").textContent = T.langBtn;
  document.getElementById("btn-theme").textContent = document.body.classList.contains("light") ? T.themeLight : T.themeDark;
  document.getElementById("sec-hosts").textContent = T.secHosts;
  document.getElementById("sec-logs").textContent = T.secLogs;
  document.getElementById("sec-cmds").textContent = T.secCmds;

  const td = DATA.today || {{}};
  const checks = td.checks;
  const stops = td.unverified_stops;
  const blocks = td.dangerous_blocks;
  const asks = td.dangerous_asks;
  const totalMs = td.total_elapsed_ms;
  const avgMs = td.avg_elapsed_ms;
  const dangerTotal = (typeof blocks === "number" && typeof asks === "number") ? (blocks + asks) : null;
  const totalMsDisp = (typeof totalMs === "number") ? `${{totalMs}} ms` : "?";

  const kpi = document.getElementById("kpi-grid");
  kpi.replaceChildren();
  [
    [T.kpiChecks, fmtNum(checks), T.kpiChecksSub],
    [T.kpiStops, fmtNum(stops), T.kpiStopsSub],
    [T.kpiDanger, fmtNum(dangerTotal), T.kpiDangerSub(fmtNum(blocks), fmtNum(asks))],
    [T.kpiLatency, totalMsDisp, T.kpiLatencySub(fmtNum(avgMs))],
  ].forEach(([lbl, val, sub]) => {{
    const c = el("div", "card");
    c.append(el("div", "kpi-label", lbl), el("div", "kpi-val", val), el("div", "kpi-sub", sub));
    kpi.append(c);
  }});

  const spot = document.getElementById("spotlight");
  spot.replaceChildren();
  spot.append(el("div", "spotlight-title", T.spotTitle));
  const recentPlain = td.recent_plain;
  const last = td.last_intervention;
  if (!Array.isArray(recentPlain)) {{
    spot.append(el("div", "spotlight-body", T.spotErr));
    spot.append(el("div", "spotlight-meta", T.spotErrSub));
  }} else if (last) {{
    const msg = LANG === "zh" ? (last.plain_zh || last.plain_en) : (last.plain_en || last.plain_zh);
    spot.append(el("div", "spotlight-body", msg));
    spot.append(el("div", "spotlight-meta mono", `${{last.time_local || ""}} · ${{last.host || "unknown"}} · [${{last.decision || ""}}] ${{last.rule_id || ""}}`));
  }} else {{
    spot.append(el("div", "spotlight-body", T.spotCalm));
    spot.append(el("div", "spotlight-meta", T.spotCalmSub));
  }}

  const hGrid = document.getElementById("host-grid");
  hGrid.replaceChildren();
  const hosts = DATA.hosts || {{}};
  [["antigravity", "Antigravity"], ["codex", "Codex"], ["claude_code", "Claude Code"], ["cursor", "Cursor"]].forEach(([key, label]) => {{
    const h = hosts[key] || {{}};
    const c = el("div", "card");
    const head = el("div", "host-head");
    head.append(el("div", "host-name", label));
    let pillCls = "pill pill-muted", pillTxt = T.absent;
    if ((h.hooks_wired || 0) >= 4) {{ pillCls = "pill pill-green"; pillTxt = T.onDuty; }}
    else if (h.detected || h.kit_dir_present || (h.hooks_wired || 0) > 0) {{ pillCls = "pill pill-amber"; pillTxt = T.partial; }}
    head.append(el("span", pillCls, pillTxt));
    const meta = el("div", "host-meta");
    meta.append(
      el("div", "", T.hooksLbl(h.hooks_wired || 0)),
      el("div", "", T.rulesLbl(Boolean(h.rules_present))),
      el("div", "", T.statsLbl(fmtNum(h.turns_recorded), fmtNum(h.audit_events))),
    );
    c.append(head, meta);
    hGrid.append(c);
  }});

  const logs = document.getElementById("log-list");
  logs.replaceChildren();
  if (!Array.isArray(recentPlain)) {{
    logs.append(el("div", "sub", T.errLogs));
  }} else if (!recentPlain.length) {{
    logs.append(el("div", "sub", T.noLogs));
  }} else {{
    recentPlain.forEach((ev) => {{
      const row = el("div", "log-row");
      const left = el("div");
      const plain = LANG === "zh" ? (ev.plain_zh || ev.plain_en) : (ev.plain_en || ev.plain_zh);
      left.append(el("div", "log-main", plain));
      left.append(el("div", "log-sub mono", `${{ev.time_local || ""}} · ${{ev.host || "unknown"}} · ${{ev.rule_id || ""}}`));
      const dec = String(ev.decision || "").toUpperCase();
      const cls = (dec === "DENY" || dec === "BLOCK") ? "pill pill-red" : "pill pill-amber";
      row.append(left, el("span", cls, dec || "EVENT"));
      logs.append(row);
    }});
  }}

  const cGrid = document.getElementById("cmd-grid");
  cGrid.replaceChildren();
  T.cmds.forEach(([ct, cd]) => {{
    const card = el("div", "cmd-card");
    card.append(el("div", "cmd-title", ct), el("div", "cmd-desc", cd));
    cGrid.append(card);
  }});

  const db = DATA.database || {{}};
  document.getElementById("t-footer").textContent = T.footer(
    DATA.version || "",
    db.journal_mode || "uninitialized",
    fmtNum(db.active_leases),
  );
}}

document.getElementById("btn-lang").addEventListener("click", () => {{
  LANG = LANG === "zh" ? "en" : "zh";
  render();
}});
document.getElementById("btn-theme").addEventListener("click", () => {{
  document.body.classList.toggle("light");
  render();
}});
document.getElementById("btn-refresh").addEventListener("click", async () => {{
  try {{
    const r = await fetch("/api/status", {{ cache: "no-store" }});
    if (r.ok) {{
      DATA = await r.json();
      render();
    }}
  }} catch (_err) {{}}
}});
render();
</script>
</body>
</html>
"""


def create_dashboard_server(
    *,
    collect_fn: Callable[[], dict[str, Any]],
    port: int = 0,
    lang: str = "zh",
    logo_data_uri: str | None = None,
) -> ThreadingHTTPServer:
    """Create a strictly loopback-only (`127.0.0.1`), read-only dashboard HTTP server."""
    if not isinstance(port, int) or port < 0 or port > 65535:
        raise ValueError(f"Invalid loopback port: {port!r}")
    resolved_logo = find_rottie_logo_data_uri() if logo_data_uri is None else logo_data_uri
    init_lang = "en" if str(lang).lower().startswith("en") else "zh"

    class _DashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_bytes(self, status: int, content_type: str, body: bytes, *, is_html: bool = False) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if is_html:
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; "
                    "script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'",
                )
            self.end_headers()
            self.wfile.write(body)

        def _is_valid_host_header(self) -> bool:
            hosts = self.headers.get_all("Host") or []
            if len(hosts) != 1:
                return False
            bound_port = self.server.server_address[1]
            return hosts[0].strip() == f"127.0.0.1:{bound_port}"

        def do_GET(self) -> None:  # noqa: N802
            if not self._is_valid_host_header():
                self._send_bytes(HTTPStatus.FORBIDDEN, "text/plain; charset=utf-8", b"Forbidden Host")
                return
            path_only = self.path.split("?", 1)[0]
            if path_only in ("/", "/index.html"):
                snapshot = collect_fn()
                page = render_dashboard_html(snapshot, lang=init_lang, logo_data_uri=resolved_logo)
                self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", page.encode("utf-8"), is_html=True)
                return
            if path_only == "/api/status":
                snapshot = collect_fn()
                raw = json.dumps(snapshot, ensure_ascii=False, indent=2).encode("utf-8")
                self._send_bytes(HTTPStatus.OK, "application/json; charset=utf-8", raw)
                return
            if path_only == "/health":
                raw = json.dumps({"ok": True, "readonly": True}).encode("utf-8")
                self._send_bytes(HTTPStatus.OK, "application/json; charset=utf-8", raw)
                return
            self._send_bytes(HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8", b"Not Found")

        def _reject_write(self) -> None:
            self._send_bytes(HTTPStatus.METHOD_NOT_ALLOWED, "text/plain; charset=utf-8", b"Read-Only Dashboard")

        do_POST = _reject_write  # noqa: N815
        do_PUT = _reject_write  # noqa: N815
        do_DELETE = _reject_write  # noqa: N815
        do_PATCH = _reject_write  # noqa: N815

    server = ThreadingHTTPServer(("127.0.0.1", port), _DashboardHandler)
    server.daemon_threads = True
    return server


def serve_dashboard(
    *,
    collect_fn: Callable[[], dict[str, Any]],
    port: int = 0,
    open_browser: bool = True,
    lang: str = "zh",
) -> int:
    """Start the local read-only dashboard server until Ctrl+C."""
    server = create_dashboard_server(collect_fn=collect_fn, port=port, lang=lang)
    bound_port = server.server_address[1]
    url = f"http://127.0.0.1:{bound_port}/"
    print(f"Rottie local read-only dashboard running at: {url}")
    print("Press Ctrl+C to stop.")
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
