#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unified Anti-Drift, Universal Complexity Gate & Research/Pause Entry Hook (v3.2+).

Single-process PreInvocation / UserPromptSubmit entry point across Antigravity,
Claude Code, and Codex:
  Stage 1: Universal domain-agnostic `complexity_gate` (coding, creative/story,
           deep content/meme research, strategy/planning) + `/goal` pause brake
           + universal deep-research anti-leading-query guard.
  Stage 2: Anti-flipflop, Prompt/Skill review, Stuck-research & Clean-handoff
           streak detection.
  Atomic SQLite `turn_ledgers` reset per new turn (carrying `research_required`
  and `session_paused` directly to `self_protect_hook.py` & `stop_verify_gate.py`).
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


def _preimport_assert_no_reparse(raw_path: str, allow_missing_leaf: bool = False) -> None:
    p = Path(os.path.abspath(raw_path))
    parts = [s for s in p.parts[1:] if s not in ("", ".")]
    if os.name == "nt":
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetFileAttributesW.argtypes = [ctypes.c_wchar_p]
        k32.GetFileAttributesW.restype = ctypes.c_uint32
        cur = Path(p.anchor)
        for seg in [None, *parts]:
            if seg is not None:
                cur = cur / seg
            q = str(cur)
            if len(q) >= 248 and not q.startswith(("\\\\?\\", "\\\\.\\")):
                q = ("\\\\?\\UNC\\" + q[2:]) if q.startswith("\\\\") else ("\\\\?\\" + q)
            ctypes.set_last_error(0)
            attrs = int(k32.GetFileAttributesW(q))
            if attrs == 0xFFFFFFFF:
                err = int(ctypes.get_last_error())
                if allow_missing_leaf and seg is not None and err in (2, 3):
                    return
                raise ValueError(f"attr_failed:{cur}:winerr={err}")
            if attrs & 0x0400:
                raise ValueError(f"reparse_detected:{cur}")
    else:
        _darwin_ssv = {"/var": "private/var", "/tmp": "private/tmp", "/etc": "private/etc"}
        cur = Path(p.anchor)
        for seg in [None, *parts]:
            if seg is not None:
                cur = cur / seg
            try:
                st = os.lstat(cur)
            except FileNotFoundError:
                if allow_missing_leaf and seg is not None:
                    return
                raise ValueError(f"missing:{cur}")
            if stat.S_ISLNK(st.st_mode):
                cur_s = str(cur)
                if sys.platform == "darwin" and cur_s in _darwin_ssv:
                    try:
                        if os.readlink(cur) == _darwin_ssv[cur_s]:
                            priv_cur = Path(f"/{_darwin_ssv[cur_s]}")
                            st_priv = os.lstat(priv_cur)
                            if stat.S_ISDIR(st_priv.st_mode) and not stat.S_ISLNK(st_priv.st_mode) and getattr(st_priv, "st_uid", -1) == 0:
                                cur = priv_cur
                                continue
                    except OSError:
                        pass
                raise ValueError(f"symlink_detected:{cur}")


def _preimport_verify_trusted_root(script_file: str) -> Path:
    raw_abs = os.path.abspath(script_file)
    _preimport_assert_no_reparse(raw_abs, allow_missing_leaf=False)
    st_script = os.lstat(raw_abs)
    if not stat.S_ISREG(st_script.st_mode) or stat.S_ISLNK(st_script.st_mode):
        raise ValueError(f"script_not_regular_file:{raw_abs}")
    parent = Path(os.path.dirname(raw_abs))
    dev_root_allowed = os.environ.get("AI_GUARDRAILS_ALLOW_DEV_ROOT", "").strip() == "1"
    candidates: tuple[Path, ...] = (parent, parent.parent) if dev_root_allowed else (parent,)
    pkg_parent: Path | None = None
    for cand in candidates:
        gdir = cand / "guardrails"
        _preimport_assert_no_reparse(str(gdir), allow_missing_leaf=True)
        try:
            st_gdir = os.lstat(gdir)
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(st_gdir.st_mode) or stat.S_ISLNK(st_gdir.st_mode):
            raise ValueError(f"guardrails_pkg_not_dir:{gdir}")
        init_py = gdir / "__init__.py"
        _preimport_assert_no_reparse(str(init_py), allow_missing_leaf=False)
        st_init = os.lstat(init_py)
        if not stat.S_ISREG(st_init.st_mode) or stat.S_ISLNK(st_init.st_mode):
            raise ValueError(f"guardrails_init_not_regular_file:{init_py}")
        _preimport_assert_no_reparse(str(gdir / "__pycache__"), allow_missing_leaf=True)
        pkg_parent = cand
        break
    if pkg_parent is None:
        raise ValueError("guardrails_pkg_missing")
    if dev_root_allowed:
        return pkg_parent
    home = Path.home()
    codex_env = os.environ.get("CODEX_HOME", "").strip()
    codex_home = Path(codex_env).expanduser() if codex_env else (home / ".codex")
    allowed = [
        home / ".gemini" / "config" / "hooks",
        home / ".gemini" / "config" / "hooks" / "guardrails-kit",
        home / ".claude" / "hooks",
        home / ".claude" / "hooks" / "guardrails-kit",
        codex_home / "hooks",
        codex_home / "hooks" / "guardrails-kit",
        home / ".codex" / "hooks",
        home / ".codex" / "hooks" / "guardrails-kit",
    ]
    extra = os.environ.get("AI_GUARDRAILS_TRUSTED_HOOK_ROOTS", "").strip()
    if extra:
        for item in extra.split(os.pathsep):
            if item.strip():
                allowed.append(Path(item.strip()).expanduser())
    p_norm = os.path.normcase(str(parent)).replace("\\", "/").rstrip("/")
    pkg_parent_norm = os.path.normcase(str(pkg_parent)).replace("\\", "/").rstrip("/")
    pkg_dir_norm = os.path.normcase(str(pkg_parent / "guardrails")).replace("\\", "/").rstrip("/")
    for root in allowed:
        r_abs = os.path.abspath(str(root))
        r_norm = os.path.normcase(r_abs).replace("\\", "/").rstrip("/")
        if p_norm == r_norm and pkg_parent_norm == r_norm and pkg_dir_norm == f"{r_norm}/guardrails":
            _preimport_assert_no_reparse(r_abs, allow_missing_leaf=False)
            return pkg_parent
    raise ValueError(f"untrusted_hook_root:{parent}")


def _preimport_peek_host() -> str:
    args = sys.argv[1:]
    for i, a in enumerate(args):
        if a == "--host" and i + 1 < len(args):
            return args[i + 1].strip().lower()
        if a.startswith("--host="):
            return a.split("=", 1)[1].strip().lower()
    return os.environ.get("AI_GUARDRAILS_HOST", "").strip().lower() or "antigravity"


try:
    _PKG_ROOT = _preimport_verify_trusted_root(__file__)
except Exception as _trust_exc:
    _msg = f"[UNTRUSTED_HOOK_ROOT] 拒绝在非受信任目录或含重解析点路径加载 Hook（{_trust_exc}）。"
    sys.stderr.write(_msg + "\n")
    _h = _preimport_peek_host()
    if _h in ("codex", "claude_code"):
        _out = {"decision": "block", "reason": _msg}
    else:
        _out = {"injectSteps": [{"errorMessage": {"userMessage": _msg}}], "terminationBehavior": "terminate"}
    sys.stdout.write(json.dumps(_out, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    raise SystemExit(0)

_HERE = Path(os.path.abspath(__file__)).parent
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from guardrails import state_root  # noqa: E402
from guardrails.complexity_gate import (  # noqa: E402
    evaluate_complexity_and_research,
    is_subagent_call,
    normalize_prompt_hash,
)
from guardrails.ledger import bind_subagent_turn, reset_turn  # noqa: E402
from guardrails.path_guard import find_override_file  # noqa: E402
from guardrails.protocol import (  # noqa: E402
    detect_protocol,
    emit_json,
    format_prompt_block,
    format_prompt_inject,
    parse_explicit_host,
    read_stdin_json,
)
from guardrails.sanitizer import sanitize_user_prompt, strip_non_instruction_blocks  # noqa: E402
from guardrails.snapshot import take_turn_snapshot  # noqa: E402

try:
    if str(_HERE) not in sys.path:
        sys.path.insert(0, str(_HERE))
    from dual_guard_evolve import append_event  # type: ignore
except Exception:
    append_event = None


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _identity(data: dict, *keys: str) -> str | None:
    return next(
        (data[k].strip() for k in keys if isinstance(data.get(k), str) and data[k].strip()),
        None,
    )


def _lock(file) -> bool:
    if os.name == "nt":
        from msvcrt import LK_NBLCK, locking

        def acquire():
            file.seek(0)
            locking(file.fileno(), LK_NBLCK, 1)
    else:
        from fcntl import LOCK_EX, LOCK_NB, flock

        def acquire():
            flock(file, LOCK_EX | LOCK_NB)

    deadline = time.monotonic() + 0.06
    while True:
        try:
            acquire()
            return True
        except OSError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)


def _unlock(file) -> None:
    try:
        if os.name == "nt":
            from msvcrt import LK_UNLCK, locking

            file.seek(0)
            locking(file.fileno(), LK_UNLCK, 1)
        else:
            from fcntl import LOCK_UN, flock

            flock(file, LOCK_UN)
    except OSError:
        pass


def _read_state(path: Path) -> dict:
    try:
        with path.open("rb") as f:
            raw = f.read(8193)
        st = json.loads(raw) if len(raw) <= 8192 else {}
    except (FileNotFoundError, ValueError, RecursionError):
        return {}
    return st if isinstance(st, dict) else {}


def _write_state(path: Path, state: dict) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, suffix=".tmp", delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(json.dumps(state, separators=(",", ":")).encode("utf-8"))
            f.close()
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def _load_complexity_settings() -> tuple[str, dict[str, str]]:
    mode = "warn_only"
    custom: dict[str, str] = {}
    ov_p = find_override_file(Path(__file__))
    if ov_p is None:
        return mode, custom
    try:
        raw = json.loads(ov_p.read_text(encoding="utf-8-sig"))
        if isinstance(raw, dict):
            cg = raw.get("complexity_gate")
            if isinstance(cg, dict):
                m = str(cg.get("on_severe_mismatch") or "").strip().lower()
                if m in ("warn_only", "block_once"):
                    mode = m
                ct = cg.get("custom_model_tiers")
                if isinstance(ct, dict):
                    custom = {str(k).lower(): str(v).upper() for k, v in ct.items()}
    except Exception:
        pass
    return mode, custom


def _host_hooks_config_path(protocol: str) -> Path | None:
    home = Path.home()
    if protocol == "antigravity":
        return home / ".gemini" / "config" / "hooks.json"
    if protocol == "codex":
        return home / ".codex" / "hooks.json"
    if protocol == "claude_code":
        return home / ".claude" / "settings.json"
    return None


ACK_RE = re.compile(
    r"(?:好(?:的|呀|啊)?|嗯+|收到|明白(?:了)?|知道了|没问题|可以|行|对|是的|确认"
    r"|同意|继续(?:吧|即可)?|接着来|按这个来|就这样|谢谢|辛苦了|ok(?:ay)?"
    r"|yes|sure|got it|go ahead|continue|thanks)"
    r"(?:[，,、。.!！\s]+(?:好(?:的)?|收到|继续(?:吧)?|谢谢|thanks))*[。.!！\s]*",
    re.I,
)
_CLAUSE_SPLIT = re.compile(r"[，,。！？；;\n]+")

PUSHBACK_EVIDENCE = re.compile(
    r"https?://|[`~]{1,3}|[A-Za-z]:\\|\.(?:py|js|ts|json|md|ps1|sh|yaml|yml|toml|txt|log)\b"
    r"|报错|异常|日志|截图|输出是|实际是|因为|你看|文档写|这里写|原文|代码里|刚才查|我用的是|我这里是|我这边|版本是"
    r"|\b(?:error|exception|traceback|because|according to|log shows|output is|i use|i am on)\b",
    re.I,
)
_PUSHBACK_LEAD = r"(?:(?:嗯|诶|哎|等等|等一下|慢着|不是|不对|真的)[，,\s]+)?"
SHORT_PUSHBACK = re.compile(
    rf"^{_PUSHBACK_LEAD}(?:"
    r"(?:你)?确定[^，,。！？；\n]{0,20}(?:吗|么)"
    r"|(?:你)?确定(?:没搞错|没问题)"
    r"|(?:真的|确定)(?:吗|么|假的)"
    r"|(?:是不是|你是不是)?(?:搞错了|弄错了|记错了|看错了|算错了)(?:吧|吗|么)?"
    r"|(?:没搞错|没弄错|不对|不是|不可能)吧"
    r"|我记得不是(?:这样|这个|那样)"
    r"|(?:再确认一下|再核实一下|你再想想|认真想想)"
    r"|\b(?:are you sure|really|is that right|double[- ]?check|you sure|i don't think so)\b"
    r")[？?！!。.\s]*$",
    re.I,
)
ANTI_FLIPFLOP_REMINDER = (
    "[ANTI_FLIPFLOP_GUARD] 检测到无新证据的短反问：先核实原件/事实再回应；"
    "若原判断有实据且无新反证，坚持立场并亮出依据，禁止直接道歉滑跪改口；确有错则直接认错修正。"
)

_PS_NOUN = r"(?:提示词|(?:四视图|拍片|测试|分镜|风格|生图|视频|模型|反推|场景|角色)词|prompt|skill|技能)"
PROMPT_SKILL = re.compile(
    rf"(?:写|改|优化|设计|新建|创建|生成|制定|草拟|修订|重构|查杀)[^，。！？；\n]{{0,8}}{_PS_NOUN}"
    rf"|{_PS_NOUN}[^，。！？；\n]{{0,6}}(?:写|改|优化|设计|审查|完善|定稿|修订|重构|查杀)",
    re.I,
)
PROMPT_REVIEW_REMINDER = (
    "[PROMPT_REVIEW_GUARD] 写任何提示词前必先打开该项目最新模板/规范，照格子填空并首行注明模板路径；"
    "需跑图/执行除非用户明说直接跑，否则先发词确认；任何提示词/Skill 落盘前先白话报备动了什么与预期效果，再经跨模型或干净子代理查杀（P0/P1 清零或 4 轮熔断即停）。"
)

CLEAN_HANDOFF_EXPLICIT = re.compile(
    r"清场派活|别带废稿|干净交接|清场重开|清场重来|开新窗重来|\b(?:clean[- ]handoff|start fresh)\b",
    re.I,
)
CLEAN_HANDOFF_FRUSTRATION = re.compile(r"改僵了|越改越僵|越改越差", re.I)
CLEAN_HANDOFF_NEGATE = re.compile(
    r"(?:不要|不需要|用不着|先别|不用|无需|不必|暂停|禁止|并非|不是|别(?!带废稿))[^，,。！？；\n]{0,8}(?:清场|干净子代理|干净交接|重开|重来|开新窗)"
    r"|(?:解释|什么意思|什么是|介绍一下|原理|含义)[^，,。！？；\n]{0,12}(?:清场|干净交接|clean[- ]handoff)",
    re.I,
)
STREAK_REVISION = re.compile(
    r"不对|太极端|跑偏|改一下|再改|重改|重写|重新写|换个|不够(?:自然|好|对味|准|贴合|彻底|深入)?|还是不行|还是不对|又变成|又(?:退回|丢了|坏了)|怎么又|别乱改|没改好|没修好|写僵|太僵"
    r"|一直(?:失败|不行|报错|出错)|老是(?:出问题|失败|错|不行|翻车)|反复(?:失败|出错|翻车)|越改越乱"
    r"|\b(?:revise|revert|regression|try again|still wrong|still broken|keeps? failing|going in circles)\b",
    re.I,
)
STREAK_NEGATE = re.compile(r"(?:没有|没|并没|并未|不算|不是)[^，,。！？；\n]{0,8}(?:跑偏|不对|僵|错|问题|改僵|失败)", re.I)
CLEAN_HANDOFF_REMINDER = (
    "[CLEAN_HANDOFF_GUARD] 触发清场交接（近 5 轮累计≥2 次纠偏/失败或明确清场信号）："
    "停止在当前上下文继续叠补丁；按 clean-handoff 剥离废稿、浓缩 4 格结果导向交接包并派发干净子代理重开。"
)

OFFLINE_OR_NO_TOOLS_RE = re.compile(
    r"(?:禁止|不要|别|不用|无需|不必|严禁|不准)(?:再)?(?:调用|使用|跑)?(?:任何)?(?:外部)?(?:工具|联网|搜索|检索|读文件|查社区|去\s*github|看社区)"
    r"|只看本地|仅基于(?:下文|附件|所给|提供)|直接基于(?:下文|附件|上面)|不(?:查|搜|调研|联网)\s*(?:github|社区|开源|网上|插件|工具|模型)?"
    r"|\b(?:do\s+not|don't|never)\s+(?:call|use|run)\s+(?:any\s+)?(?:tools?|web\s+search|files?)"
    r"|\b(?:no\s+tools?|no\s+web\s+search|offline\s+only|without\s+(?:calling|using)\s+tools?|based\s+only\s+on\s+(?:the\s+)?(?:text|attached|below))\b",
    re.I,
)
STUCK_TECH_CTX = re.compile(
    r"安装|构建|启动|运行|脚本|插件|命令|跑图|出图|工作流|钩子|环境|代码|模型|训练|微调|依赖|端口|权限|配置|接口|报错|异常"
    r"|\b(?:api|cli|git|npm|pip|python|node|hook|mcp|skill|build|test|script|plugin|error|exception|lora)\b",
    re.I,
)
STUCK_STRONG = re.compile(
    r"报错|连续.{0,4}失败|第[二两2]次.{0,4}失败|重试.{0,6}(?:失败|不行|报错)"
    r"|(?:安装|构建|启动|运行|脚本|插件|命令|工作流|钩子|环境|代码|模型|训练).{0,12}(?:卡住|卡壳|翻车|失败|报错|不行)"
    r"|\b(?:failed twice|build failed|keeps? failing|still failing)\b",
    re.I,
)
STUCK_RESOLVED = re.compile(r"(?:报错|问题|故障|bug|卡住|失败).{0,6}(?:已修复|解决了|已经好了|修好了|没问题了)", re.I)
STUCK_NEGATED = re.compile(r"(?:没|没有|未|无|并没|并未)(?:有|出现|发生|遇到|碰到)?(?:报错|出错|失败|卡住|卡壳|翻车|异常)", re.I)

COMM_TECH = re.compile(
    r"(?:插件|工具|框架|开源项目|开源|类库|依赖库|工作流|脚本|模型|微调|(?:模型|视频|生图)训练"
    r"|(?<![A-Za-z0-9_])(?:lora|mcp|skill|agent|hook|extension|plugin)(?![A-Za-z0-9_]))",
    re.I,
)
COMM_SOURCE = re.compile(r"(?:github|开源界?|插件市场|marketplace|社区|B站|知乎|贴吧|小红书|reddit)", re.I)
COMM_INTENT = re.compile(
    r"(?:调研|检索|搜(?:一下|索)|查找|盘点|对比|推荐|替代(?:方案|品)?|有没有|最近(?:出|流行|火)"
    r"|怎么选|选哪个|哪个(?:更)?好用|踩坑|翻车|\b(?:recommend|research|compare|latest|alternatives?|pitfalls?)\b)",
    re.I,
)
COMPLEX_RESEARCH_TASK = re.compile(
    r"(?:整体架构|架构(?:设计|定稿|重构|迁移|评审)|技术选型|安全审计|从零搭建|新工作流|自动化流水线|系统性(?:重构|改造))"
    r"|(?:(?:跨模块|多模块|大规模)(?:重构|改造|迁移|设计))"
    r"|\b(?:architecture(?:al)?\s+(?:design|redesign|migration)|system\s+design|security\s+audit|from\s+scratch|cross[- ]module\s+(?:refactor|migration))\b",
    re.I,
)
STUCK_RESEARCH_REMINDER = (
    "[STUCK_RESEARCH_GUARD] 遇报错、卡住或持续故障时，禁闭门盲试：先广后深检索近 30–60 天官方进阶文档与社区高星 Issues，反查翻车坑并交叉印证后再落地。"
)
COMMUNITY_RESEARCH_REMINDER = (
    "[COMMUNITY_RESEARCH_GUARD] 涉及技术选型、复杂架构或社区调研时，禁凭旧记忆下结论：检索近 30–60 天官方进阶文档与高星实测，交叉印证并标明来源与风险退路。"
)


def evaluate_prompt(raw_prompt: str, previous: dict, turn_key: str | None) -> tuple[dict, str, str, bool]:
    """Return (new_state, message, category, is_new_turn)."""
    if turn_key and previous.get("event") == turn_key:
        return previous, "", "", False

    turn = previous.get("turn")
    turn = turn + 1 if type(turn) is int and turn >= 0 else 1
    raw_last = previous.get("last")
    last = (
        {k: c for k, c in raw_last.items() if isinstance(k, str) and type(c) is int and 0 < c < turn}
        if isinstance(raw_last, dict)
        else {}
    )
    raw_rev = previous.get("rev_turns")
    rev_turns = (
        [t for t in raw_rev if type(t) is int and 0 < t < turn and (turn - t) <= 5]
        if isinstance(raw_rev, list)
        else []
    )
    current: dict = {"turn": turn, "event": turn_key, "last": last}

    full_clean = strip_non_instruction_blocks(raw_prompt)
    offline_forbidden = bool(OFFLINE_OR_NO_TOOLS_RE.search(full_clean))
    clean = sanitize_user_prompt(raw_prompt)
    if not clean or ACK_RE.fullmatch(clean):
        if rev_turns:
            current["rev_turns"] = rev_turns
        return current, "", "ack", True

    msgs: list[str] = []
    out_kind = "none"

    pushback_hit = None
    if turn >= 2 and len(clean) <= 60 and "\n" not in clean and not PUSHBACK_EVIDENCE.search(clean):
        pushback_hit = SHORT_PUSHBACK.search(clean)
    if pushback_hit and (turn - last.get("anti_flipflop", -99) >= 2):
        last["anti_flipflop"] = turn
        msgs.append(ANTI_FLIPFLOP_REMINDER)
        out_kind = "anti_flipflop"

    if not offline_forbidden and PROMPT_SKILL.search(clean) and (turn - last.get("prompt_review", -99) >= 1):
        last["prompt_review"] = turn
        msgs.append(PROMPT_REVIEW_REMINDER)
        if out_kind == "none":
            out_kind = "prompt_review"

    stuck_hit = False
    if not offline_forbidden:
        for clause in _CLAUSE_SPLIT.split(clean):
            c = clause.strip()
            if not c or STUCK_RESOLVED.search(c) or STUCK_NEGATED.search(c):
                continue
            if STUCK_STRONG.search(c) and STUCK_TECH_CTX.search(clean):
                stuck_hit = True
                break
        if stuck_hit and (turn - last.get("stuck_research", -99) >= 1):
            last["stuck_research"] = turn
            msgs.append(STUCK_RESEARCH_REMINDER)
            if out_kind == "none":
                out_kind = "stuck_research"
        elif not stuck_hit:
            comm_hit = False
            for clause in _CLAUSE_SPLIT.split(clean):
                c = clause.strip()
                if not c:
                    continue
                if (COMM_TECH.search(c) and COMM_INTENT.search(c)) or (COMM_SOURCE.search(c) and COMM_INTENT.search(c)) or COMPLEX_RESEARCH_TASK.search(c):
                    comm_hit = True
                    break
            if comm_hit and (turn - last.get("community_research", -99) >= 3):
                last["community_research"] = turn
                msgs.append(COMMUNITY_RESEARCH_REMINDER)
                if out_kind == "none":
                    out_kind = "community_research"

    streak_hit = False
    explicit_handoff = False
    handoff_denied = bool(CLEAN_HANDOFF_NEGATE.search(full_clean))
    if not handoff_denied:
        for clause in _CLAUSE_SPLIT.split(clean):
            c = clause.strip()
            if not c:
                continue
            if CLEAN_HANDOFF_EXPLICIT.search(c) or CLEAN_HANDOFF_FRUSTRATION.search(c):
                explicit_handoff = True
            if not STREAK_NEGATE.search(c) and STREAK_REVISION.search(c):
                streak_hit = True

    if (streak_hit or stuck_hit) and not pushback_hit and turn not in rev_turns:
        rev_turns.append(turn)

    explicit_ok = (not offline_forbidden) and explicit_handoff and not handoff_denied and (turn - last.get("clean_handoff", -99) >= 1)
    streak_ok = (not offline_forbidden) and (turn >= 3) and (len(rev_turns) >= 2) and not handoff_denied and (turn - last.get("clean_handoff", -99) >= 3)
    if explicit_ok or streak_ok:
        last["clean_handoff"] = turn
        rev_turns = []
        msgs.append(CLEAN_HANDOFF_REMINDER)
        if out_kind == "none":
            out_kind = "clean_handoff"

    if rev_turns:
        current["rev_turns"] = rev_turns[-5:]

    return current, "\n".join(msgs), out_kind, True


def handle(data: dict, explicit_host: str = "") -> dict:
    if os.environ.get("AI_GUARDRAILS_BYPASS_DRIFT", "").strip() == "1":
        return {}

    protocol = detect_protocol(data, explicit_host)
    if protocol == "antigravity":
        if data.get("hookEventName") != "PreInvocation" or data.get("invocationNum", 0) != 0:
            return {}
        prompt = _identity(data, "lastUserInput")
        session = _identity(data, "conversationId", "transcriptPath")
        turn_key = _identity(data, "turnId", "turn_id")
        steps = data.get("initialNumSteps")
        if turn_key:
            turn_key = _digest(turn_key)
        elif type(steps) is int and steps > 0 and prompt:
            turn_key = f"steps:{steps}:{_digest(prompt)}"
        namespace = "antigravity-guard"
    else:
        prompt = _identity(data, "prompt", "user_prompt", "lastUserInput")
        session = _identity(data, "session_id", "conversationId", "transcript_path")
        turn_key = _identity(data, "turn_id", "turnId")
        if turn_key:
            turn_key = _digest(turn_key)
        namespace = f"{protocol}-guard"

    if not prompt or not session:
        return {}

    # Subagent spawn: bind immutable `(parent_sid, parent_turn_seq)` and never reset parent turn!
    if is_subagent_call(data):
        try:
            bind_subagent_turn(data, explicit_host=protocol)
        except Exception:
            pass
        return {}

    delegate_mode = bool(re.search(r"(?:^|\s)\[delegate\](?=\s|$)", prompt, re.I))

    # Stage 1: Universal complexity gate + deep-research & pause brake
    cg_mode, custom_tiers = _load_complexity_settings()
    cg = evaluate_complexity_and_research(
        host=protocol,
        session_id=session,
        raw_prompt=prompt,
        data=data,
        on_severe_mismatch=cg_mode,
        custom_model_tiers=custom_tiers,
        hooks_config_path=_host_hooks_config_path(protocol),
    )
    if cg["action"] == "block":
        # Hard-stop BEFORE incrementing anti_drift turn counter or opening ledger!
        return format_prompt_block(protocol, cg["user_card"])

    # Stage 2: Anti-drift sentinel + atomic SQLite turn reset
    folder = state_root() / namespace
    folder.mkdir(parents=True, exist_ok=True)
    key = _digest(session)
    st_path = folder / f"{key}.json"
    lock_path = folder / f"{key[:12]}.lock"

    with lock_path.open("a+b") as lf:
        lock_acquired = _lock(lf)
        try:
            if not lock_acquired:
                sys.stderr.write(
                    f"[anti_drift_hook] WARN: session turn lock busy ({lock_path.name}); "
                    "continuing in degraded mode without JSON state mutation.\n"
                )
            prev = _read_state(st_path)
            cur, drift_msg, kind, is_new_turn = evaluate_prompt(prompt, prev, turn_key)
            ledger_ok = True
            ledger_err = ""
            if is_new_turn:
                try:
                    reset_turn(
                        data,
                        explicit_host=protocol,
                        prompt_sha256=normalize_prompt_hash(prompt),
                        research_required=bool(cg["research_required"]),
                        research_level=int(cg.get("research_level") or (1 if cg["research_required"] else 0)),
                        session_paused=bool(cg["session_paused"]),
                        preserve_pause_on_ack=(kind == "ack"),
                        delegate_mode=delegate_mode,
                    )
                except Exception as exc:
                    ledger_ok = False
                    ledger_err = f"{type(exc).__name__}: {exc}"
                    sys.stderr.write(
                        f"[guardrails WARN] turn ledger reset failed ({ledger_err}); "
                        "research/pause state for this turn may not be persisted.\n"
                    )
            # Do not persist event dedup if recording a new turn into SQLite ledger failed
            # or when operating in degraded mode without holding the session turn lock!
            if lock_acquired and cur != prev and (ledger_ok or not is_new_turn):
                _write_state(st_path, cur)
                if append_event is not None:
                    try:
                        tid = prev.get("telemetry_id")
                        if not isinstance(tid, str) or not re.fullmatch(r"[0-9a-f]{16}", tid):
                            tid = os.urandom(8).hex()
                        cur["telemetry_id"] = tid
                        _write_state(st_path, cur)
                        append_event(state_root(), tid, cur["turn"], kind, prompt, ())
                    except Exception:
                        pass
        finally:
            if lock_acquired:
                _unlock(lf)

    combined_notices: list[str] = list(cg.get("model_notices") or [])
    if drift_msg:
        combined_notices.append(drift_msg)
    user_card = str(cg.get("user_card") or "")
    if not ledger_ok:
        ledger_warn = (
            f"[guardrails WARN] 回合账本重置失败（{ledger_err}），"
            "当前回合的调研要求与暂停状态可能未写入 SQLite，已进入降级告警模式。"
        )
        combined_notices.append(ledger_warn)
        user_card = f"{user_card}\n{ledger_warn}".strip() if user_card else ledger_warn

    # Option A synchronous turn stealth snapshot OUTSIDE the 60ms session turn lock
    # (snapshot uses its own `_worktree_lock()` serialization and never blocks turn resets).
    if is_new_turn and os.environ.get("AI_GUARDRAILS_DISABLE_SNAPSHOT", "").strip() != "1":
        snap_cwd = ""
        raw_cwd = data.get("cwd")
        if isinstance(raw_cwd, str) and raw_cwd.strip():
            snap_cwd = raw_cwd.strip()
        else:
            ws_list = data.get("workspacePaths")
            if isinstance(ws_list, list) and ws_list and isinstance(ws_list[0], str):
                snap_cwd = ws_list[0].strip()
        if snap_cwd:
            try:
                snap_res = take_turn_snapshot(
                    snap_cwd,
                    host=protocol,
                    budget_sec=1.5,
                    debounce_sec=10.0,
                )
                relay_note = str(snap_res.get("agent_relay_notice") or "").strip()
                vis_note = str(snap_res.get("user_visible_notice") or "").strip()
                if relay_note:
                    combined_notices.append(relay_note)
                if vis_note:
                    user_card = f"{user_card}\n{vis_note}".strip() if user_card else vis_note
            except Exception as exc:
                warn_txt = f"[ai-snap] WARN: 回合快照执行异常（{type(exc).__name__}）。"
                if protocol == "antigravity":
                    combined_notices.append(f"[ai-snap 代理首行必转告] 请在回复首行原样向用户转告以下快照告警：{warn_txt}")
                else:
                    combined_notices.append(warn_txt)
                user_card = f"{user_card}\n{warn_txt}".strip() if user_card else warn_txt

    final_msg = "\n".join(dict.fromkeys(m for m in combined_notices if m.strip()))
    return format_prompt_inject(protocol, final_msg, user_card=user_card)


def main() -> int:
    explicit_host = parse_explicit_host()
    try:
        data, _ = read_stdin_json()
        return emit_json(handle(data, explicit_host))
    except Exception:
        return emit_json({})


if __name__ == "__main__":
    raise SystemExit(main())
