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
        home / ".cursor" / "hooks",
        home / ".cursor" / "hooks" / "guardrails-kit",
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
    sys.stderr.buffer.write((_msg + "\n").encode("utf-8", "backslashreplace"))
    _h = _preimport_peek_host()
    if _h in ("codex", "claude_code"):
        _out = {"decision": "block", "reason": _msg}
    else:
        _out = {"injectSteps": [{"errorMessage": {"userMessage": _msg}}], "terminationBehavior": "terminate"}
    sys.stdout.buffer.write((json.dumps(_out, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8", "backslashreplace"))
    sys.stdout.buffer.flush()
    raise SystemExit(0)

_HERE = Path(os.path.abspath(__file__)).parent
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from guardrails import state_root  # noqa: E402
from guardrails.db import record_hook_metric_nonblocking  # noqa: E402
from guardrails.complexity_gate import (  # noqa: E402
    codex_hooks_config_path,
    evaluate_complexity_and_research,
    format_research_discipline_msg,
    NO_RESEARCH_VETO_RE,
    RESEARCH_TOPIC_RE,
    is_subagent_call,
    normalize_prompt_hash,
    strip_noise,
)
from guardrails.ledger import bind_subagent_turn, reset_turn, quality_state  # noqa: E402
from guardrails.path_guard import find_override_file  # noqa: E402
from guardrails.protocol import (  # noqa: E402
    detect_protocol,
    emit_json,
    format_prompt_block,
    format_prompt_inject,
    parse_explicit_host,
    read_stdin_json,
    quality_mode,
)
from guardrails.sanitizer import (  # noqa: E402
    HANDOFF_NOTICE, STUCK_MENU, PromptViews, prompt_views,
)
from guardrails.snapshot import take_turn_snapshot  # noqa: E402

try:
    if str(_HERE) not in sys.path:
        sys.path.insert(0, str(_HERE))
    from dual_guard_evolve import append_event, read_rules  # type: ignore
except Exception:
    append_event = read_rules = None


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
        return codex_hooks_config_path(Path(__file__))
    if protocol == "claude_code":
        return home / ".claude" / "settings.json"
    if protocol == "cursor":
        return home / ".cursor" / "hooks.json"
    return None


ACK_RE = re.compile(
    r"(?:好(?:的|呀|啊)?|嗯+|收到|明白(?:了)?|知道了|没问题|可以|行|对|是的|确认"
    r"|同意|继续(?:吧|即可)?|接着来|按这个来|就这样|谢谢|辛苦了|ok(?:ay)?"
    r"|yes|sure|got it|go ahead|continue|thanks)"
    r"(?:[，,、。.!！\s]+(?:好(?:的)?|收到|继续(?:吧)?|谢谢|thanks))*[。.!！\s]*",
    re.I,
)
_CLAUSE_SPLIT = re.compile(r"[，,、。！？!?；;\n]+")

# Match a challenge clause, never a substring inside a proposed action.
_CHALLENGE = re.compile(
    r"(?:(?:你)?确定(?!(?:要|让我|是否))[^，,。！？?!；;\n]*[吗么]?"
    r"|(?:真的|确定)(?:吗|么|假的)|(?:是不是|你是不是)?(?:搞错了|弄错了|记错了|看错了|算错了)(?:吧|吗|么)?"
    r"|(?:没搞错|没弄错|不对|不是|不可能)吧|我记得不是(?:这样|这个|那样)"
    r"|(?:再确认一下|再核实一下|你再想想|认真想想)"
    r"|are you sure|really|is that right|double[- ]?check|you sure|i don't think so)\.?", re.I,
)


def _challenge(text: str) -> bool:
    if re.search(r"(?:其实|本来)(?:是)?想(?:说|问)|换个话题", text):
        return False
    for part in re.split(r"(?<=[？?！!。])|[，,；;\n]", text):
        c = part.strip()
        body = c.rstrip("？！?!。")
        if body.startswith(("你确定", "确定")) and not (
                c.endswith(("?", "？")) or body.endswith(("吗", "么", "没搞错", "没问题"))):
            continue
        if _CHALLENGE.fullmatch(body):
            return True
    return False


ANTI_FLIPFLOP_REMINDER = (
    "[ANTI_FLIPFLOP_GUARD] 检测到未见新证据的反问：先核实原件/事实再回应；"
    "若原判断有实据且无新反证，坚持立场并亮出依据，禁止直接道歉滑跪改口；确有错则直接认错修正。"
    "回复首行只亮一行「⚫🐶 Rottie 提醒先核原件：…」，用白话填核对结果，没查到就直说。"
)

# A short, unqualified request can address an agent skill. A compound such as
# “销售技能” or “游戏里的技能伤害” is not such a request.
_CREATE = r"(?:写一(?:版|份|个|段|套)|编写|设计|新建|新增|创建|生成|制定|草拟|开发|制作)"
_EDIT = rf"(?:写|改|修改|优化|精简|{_CREATE}|修订|重构|查杀|完善|定稿|审查)"
_TRIM = r"(?:瘦身|大扫除|精简|清理|减负|去重|优化|整理|压缩|简化|缩短|合并重复|合并一下|做(?:个)?减法)"
_BLOAT = r"(?:太长|太啰嗦|膨胀|臃肿|冗余|废话|看晕|太杂|又臭又长|写短|短一?[些点]|越写越长)"
_AGENT = r"(?:AI|智能体|助手|模型|Codex|Claude|Gemini|Agent|全局|项目级?|工作区)(?:\s*的)?"
_BARE_LEAD = rf"(?:^|{_TRIM}|{_EDIT}|把|给|对|这|那)(?:一下|一下子)?(?:这|那|一)?(?:个|份|条|套|本|些)?\s*"
_BARE_END = rf"(?=$|\s|的|说明|文档|文件|需要|该|能|要|做|请|有点|总结|太|很|现在|{_BLOAT}|{_TRIM}|{_EDIT})"
_AGENT_SKILL = re.compile(
    rf"(?<![A-Za-z0-9_])skills?(?:\.md)?(?![A-Za-z0-9_])|{_AGENT}\s*技能|{_BARE_LEAD}技能{_BARE_END}", re.I
)
_PS_NOUN = r"(?:提示词|(?:四视图|拍片|测试|分镜|风格|生图|视频|模型|反推|场景|角色)词|(?<![A-Za-z0-9_])prompts?(?![A-Za-z0-9_]))"
PROMPT_SKILL = re.compile(
    rf"{_CREATE}.*?{_PS_NOUN}|{_EDIT}.{{0,8}}{_PS_NOUN}|{_PS_NOUN}.{{0,6}}{_EDIT}", re.I
)
# Once an agent skill is identified, a creation verb may precede a long title.
_SKILL_EDIT = re.compile(
    rf"{_CREATE}.*?(?:技能|skills?)|{_EDIT}.{{0,10}}(?:技能|skills?)"
    rf"|(?:技能|skills?(?:\.md)?).{{0,8}}{_EDIT}", re.I
)
PROMPT_REVIEW_REMINDER = (
    "[PROMPT_REVIEW_GUARD] 按 ask-model 的模板与异构复核要求，先打开项目最新模板，提示词正文首行写路径。"
    "无模板先说明。未明说直接跑先发词确认。提示词或技能落盘前报备并独立异构复核，"
    "外发与费用须获准，缺条件只做预检并标待审。放行与止损按 verify-harness 的三灯与计轮。"
)

CLEAN_HANDOFF_EXPLICIT = re.compile(
    r"清场派活|别带废稿|干净交接|清场重开|清场重来|重开干净窗口|开新窗重来|(?:另开|新开|换|重开).{0,4}(?:窗口|对话).{0,5}(?:接着做|继续|接着来)"
    r"|(?:派|交给|让)(?:个|一个)?干净(?:的)?子代理|(?:带|保留)(?:上)?有效结论.{0,8}新窗"
    r"|(?:剥掉|丢掉|去掉|剥离|撇开)(?:之前的|旧的)?废稿|废稿(?:都|全部)?(?:丢掉|去掉|剥离|撇开)|(?:开|换)(?:个)?干净新窗(?:口)?(?:继续|重来|开工)"
    r"|^(?:请你?|帮我|please\s+)?(?:现在|直接)?\s*"
    r"(?:(?:用|使用|执行|调用|启动|运行|use|run)\s*[/\$]?clean[- ]handoff(?:\s*技能)?"
    r"|[/\$]?clean[- ]handoff|start fresh|清场)(?:\s*(?:吧|重来|重做|继续|派活|交接|please|now))?$",
    re.I,
)
CLEAN_HANDOFF_NEGATE = re.compile(
    r"(?:不要|不需要|用不着|先别|不用|无需|不必|暂停|禁止|并非|不是|别(?!带废稿))[^，,。！？；\n]{0,8}(?:清场|clean[- ]handoff|干净子代理|干净交接|重开|重来|开新窗|另开|新开|换窗口|丢掉废稿|剥离废稿|动手|开工|执行)"
    r"|(?:清场重来|开新窗重来|清场派活).{0,10}(?:意思|区别|含义|比较好|提醒|选项|功能|按钮|文案)"
    r"|(?:解释|什么意思|什么是|介绍一下|原理|含义|解释下)[^，,。！？；\n]{0,12}(?:清场|干净交接|clean[- ]handoff)",
    re.I,
)
# New requirements and successful, incremental edits are not failures.
STREAK_REVISION = re.compile(
    r"^(?:太极端|跑偏)(?:了|啊|吧|呀)?$"
    r"|(?:这版|这次|方案|你|又|还是|依然|仍然|怎么又).{0,10}(?:跑偏|不对|不行|太极端|改坏|丢了|退回|变成|没改|老样子|绕回|没变|不对劲|没了|没解决|没用|怪怪的|不自然|原来的问题)"
    r"|没改好|没修好|(?:已经)?说了(?:好?几|好多|[两三四五六七八九十2-9])(?:次|遍|轮)|改了.{1,4}(?:轮|次).{0,6}(?:没用|不行|一样|没变)|还[是有].{0,4}(?:不太对|没改对|没改好)|越改越(?:差|乱|僵|糟)|改僵了|原地打转|反复横跳|(?:修|改)\s*A\s*坏\s*B"
    r"|(?:一直|老是|反复)(?:失败|出错|翻车|不行|报错)|\b(?:try again|still wrong|still broken|keeps? failing|going in circles)\b",
    re.I,
)
STREAK_NEGATE = re.compile(r"(?:没有|没|并没|并未|不算|不是)[^，,。！？；\n]{0,8}(?:跑偏|不对|僵|错|问题|改僵|失败)", re.I)
_HANDOFF_RULE = "按 clean-handoff 核对权限、已耗轮次和止损条件，剥离废稿，准备四格交接包。未经授权不派发、不开窗。"
CLEAN_HANDOFF_REMINDER = (
    f"[CLEAN_HANDOFF_GUARD] 回复首行只亮一行「{HANDOFF_NOTICE}」" + _HANDOFF_RULE
)
STUCK_CHOICE = (
    f"[CLEAN_HANDOFF_GUARD] 首行原样问「{STUCK_MENU}」"
    "再只用一句白话说清当前卡在哪一步，停手等用户选择。不替用户决定，不自行搜网、改代码、"
    "删功能、开窗或派代理。③ 只重新审视方案，不授权删除代码或功能。"
)

_NO_SEARCH = re.compile(
    r"\b(?:without\s+(?:calling|using)\s+tools?|based\s+only\s+on\s+(?:the\s+)?(?:text|attached|below))\b",
    re.I,
)


def _offline(view: PromptViews) -> bool:
    return view.offline or bool(NO_RESEARCH_VETO_RE.search(view.safety) or _NO_SEARCH.search(view.safety))


_ATTEMPTS = re.compile(r"(?:过|了|重复|连续|反复)\s*(?:好?几|多|[二两三四五六七八九十]|[2-9]|\d{2,})\s*(?:次|遍|轮|回)")
_PERSISTING = re.compile(
    r"(?:还是|依然|依旧|仍然?|一直|又|都|却|全都)?(?:在)?"
    r"(?:报错|出错|失败|不对|不行|没用|不生效|没变化|没修好|没改好|卡住|原地打转|像广告)"
)
_RECURRENCE = re.compile(r"(?:反复|连续)(?:多次|好几次|[两三四五六七八九十\d]+次)?(?:出现|发生|复现|重现|没修好|没改好)")
_HYPOTHETICAL = re.compile(r"如果|假如|假设|要是|一旦|就退出|例句|举例|(?:写|实现|设计).{0,32}(?:脚本|函数|程序|逻辑)")
_RESOLVED = re.compile(r"(?:终于|已经|都|全都|现在|后来)(?:好了|成功|通过|解决|修好)|^(?:解决|修好|通过|成功)了")
_FAILURE_TREND = re.compile(r"(?:失败|failed)[^\d，。；\n]{0,12}(\d{1,9}(?:\s*(?:→|->)\s*\d{1,9})+)", re.I)


def _improving(text: str) -> bool:
    trend = _FAILURE_TREND.search(text)
    if not trend:
        return bool(re.search(r"(?:失败|failed).{0,12}(?:减少|降到|降至)", text, re.I))
    counts = [int(n) for n in re.findall(r"\d+", trend[1])]
    return all(a > b for a, b in zip(counts, counts[1:]))


STUCK_TECH_CTX = re.compile(
    r"闪退|进程|崩溃|无响应|安装|构建|启动|运行|脚本|插件|命令|跑图|出图|工作流|钩子|环境|代码|模型|训练集|训练任务|微调|依赖|端口|权限|配置|接口|报错|异常|修复|修不好|重试"
    r"|\b(?:api|cli|git|npm|pip|python|node|hook|mcp|skill|build|test|script|plugin|error|exception|lora)\b",
    re.I,
)
STUCK_STRONG = re.compile(
    r"(?:反复|连续|一直|总是|再次|又|第[二两2]次|重试|每次|一再|老是).{0,14}(?:失败|不行|出错|报错|卡住|闪退|崩溃|无响应)"
    r"|(?:安装|构建|启动|运行|脚本|插件|命令|工作流|钩子|环境|代码|模型|训练).{0,12}(?:卡住|卡壳|反复翻车)"
    r"|(?:报错|出错|失败|修不好|闪退|崩溃)(?:了)?(?:[二两三四五多几2-9](?:次|轮|回)|好多次)"
    r"|(?:还是|依然|仍然|依旧)(?:提示|报|找不到|失败|不行|无法|卡住)|\b(?:failed twice|keeps? failing|still failing)\b",
    re.I,
)
STUCK_RESOLVED = re.compile(r"(?:报错|问题|故障|bug|卡住|失败|闪退|崩溃).{0,6}(?:已修复|已解决|解决了|已经好了|修好了|没问题了)", re.I)
_RESOLVED_PAIR = re.compile(
    r"[^，,。！？；;\n]{0,48}(?:报错|问题|故障|bug|卡住|失败|闪退|崩溃)[^，,。！？；;\n]{0,16}"
    r"[，,]\s*(?:现在|后来|但)?(?:已经|已)(?:修复|解决|好了|修好了)", re.I,
)
STUCK_NEGATED = re.compile(r"(?:没|没有|未|无|并没|并未|不再)(?:有|出现|发生|遇到|碰到)?(?:报错|出错|失败|卡住|卡壳|翻车|异常|闪退|崩溃|无响应)", re.I)

# Research is selected only by the shared intent parser.
MAX_SKILL_HINTS_PER_TURN = 2
SKILL_HINT_COOLDOWN_TURNS = 3
_SENTENCE_SPLIT = re.compile(r"[。！？!?；;\n]+|\.(?![A-Za-z0-9_])")
_COMMA_SPLIT = re.compile(r"[，,、]+")
_ASCII_L = r"(?<![A-Za-z0-9_])"
_ASCII_R = r"(?![A-Za-z0-9_])"
_NEG_LEAD_RE = re.compile(
    r"(?:不要|不用|不需要|无需|不必|不想|不准|不许|不允许|不(?:再)?(?=精简|优化|改|写|启用|创建|新建|生成)|先别|别(?!的|人)|禁止|勿|切勿"
    rf"|{_ASCII_L}(?:don'?t|do\s+not|never|skip|avoid|no\s+need\s+to)(?:\s+(?:use|run|check|do|invoke|enable|apply))?{_ASCII_R})",
    re.I,
)

_BR_EXPLICIT = re.compile(rf"爆炸半径|影响面(?:排查|分析|评估)?|合入前排雷|{_ASCII_L}blast[- ]?radius{_ASCII_R}", re.I)
_BR_CHANGE = re.compile(
    rf"这样改|这么改|改(?:这里|这个|完|动|一下|了)|动(?:这个|这里|它)|删(?:掉|除)|替换|升级|重构|合(?:并|入)|提交"
    r"|(?:改|调整|修改|移除).{0,16}(?:代码|接口|函数|模块|配置|字段|组件)"
    rf"|{_ASCII_L}(?:diff|pr|merge|refactor|change|patch){_ASCII_R}",
    re.I,
)
_BR_WORRY = re.compile(
    r"安全吗|安不安全|稳不稳|靠不靠谱|(?:会不会|会)[^，,。！？；;\n]{0,10}(?:出事|出错|挂掉?|崩掉?|坏掉?|报错|翻车|影响|牵连|波及|破坏|带崩|搞坏|弄坏|带坏|炸掉?)"
    r"|有没有(?:副作用|隐患|坑|雷|风险|影响)"
    r"|影响(?:大不大|范围|哪些|别的|其他)|牵连到?|波及到?|帮我把(?:把)?关"
    rf"|{_ASCII_L}(?:safe\s+to|side\s+effects?|break\s+anything|what\s+could\s+this\s+break|regressions?){_ASCII_R}",
    re.I,
)

_SB_EXPLICIT = re.compile(rf"磨尖需求|术语重构|需求升维|{_ASCII_L}(?:sharpen[- ]?brief|reframe){_ASCII_R}", re.I)
_SB_EXPERT = re.compile(
    r"不懂这行|外行|业余|太土|说得太白|不够专业|行话|专业(?:叫法|说法|术语|词汇|表达)|行家|顶级高手|业内",
    re.I,
)
_SB_ASK = re.compile(
    r"怎么说|怎么叫|怎么写|怎么干|怎么做|帮我(?:理|改|重写|润色|梳理|翻译|拔高|设计)|教我|换成|改成|重构|提炼",
    re.I,
)
_SB_OBJ = re.compile(rf"需求|想法|点子|方案|任务书?|提示词|{_ASCII_L}(?:brief|prompt){_ASCII_R}", re.I)
_SB_DEEP = re.compile(r"做深|做透|打磨|磨尖|拔高|升维|专业化|写专业|改专业|更专业|更到位|更有深度|往深处", re.I)

_VH_EXPLICIT = re.compile(rf"验证技能|验货手册|验收底座|{_ASCII_L}(?:verify[- ]?harness|create[- ]?verification){_ASCII_R}", re.I)
_VH_AUTO = re.compile(
    r"自动(?:化)?|一键|每次改完|以后改完|让\s*AI\s*自己|自己点开|像真人一样|搭一套|配一套|建一套|写一套",
    re.I,
)
_VH_VERIFY = re.compile(
    r"验货|验收|端到端(?:测试|验证)?|自测(?:流程|底座|脚本|工具)?|点开(?:测|验证|操作)|留证|证明(?:它|功能)?真能跑"
    rf"|验证(?:流程|底座|方案|框架|脚本)|{_ASCII_L}(?:e2e|verification){_ASCII_R}",
    re.I,
)

_RH_EXPLICIT = re.compile(rf"^(?:请|帮我)?(?:规则治理|家规大扫除)|{_ASCII_L}(?:rule[- ]?hygiene|no[- ]?prose){_ASCII_R}", re.I)
_RH_REPEAT = re.compile(
    rf"(?:^|{_AGENT}|你们?|系统|机器人)\s*(?:怎么|为什么|为啥|还)?"
    r"(?:老是|总是|动不动就?|反复|怎么又|又(?:犯|踩)|第[三四五345]次|说了(?:好几|多少|无数)遍)", re.I
)
_RH_MISTAKE = re.compile(r"犯同一个错|犯老毛病|踩同一个坑|重复犯错|还是忘|记不住|不长记性|不守规矩|绕开规则", re.I)
_RH_DOC = re.compile(
    rf"{_ASCII_L}(?:AGENTS|CLAUDE|GEMINI|SKILL|global)\.md{_ASCII_R}"
    rf"|家规|提示词文档|{_AGENT}\s*(?:(?:制?定|写|设|执行|使用|遵守)的)?(?:工作|行为|操作)?(?:规则|铁律|规范|技能|规矩|守则)"
    rf"|{_BARE_LEAD}(?:规则|铁律|规范|技能){_BARE_END}|{_ASCII_L}skills?{_ASCII_R}", re.I
)
_RH_BLOAT = re.compile(rf"{_BLOAT}|{_TRIM}", re.I)
_RH_DUP = re.compile(r"重复|重叠|冗余|(?:内容|意思)(?:相同|一样|相近)|说的(?:是)?一回事")
_RH_CONTINUE = re.compile(rf"(?:请|帮我|麻烦)?{_TRIM}(?:一下|一下吧|一下子|吧|掉)?", re.I)
_BR_CONTINUE = re.compile(
    r"^(?:先|请|麻烦)?(?:帮我)?(?:看看|查查|分析一下|确认下)?(?:这样|那|这)?"
    r"(?:会不会|会(?:牵连|波及|影响)(?:到)?哪|有没有|安全吗|稳不稳|靠不靠谱)"
)
_BR_CONTEXT = re.compile(r"功能|代码|逻辑|模块|接口|脚本|配置|服务|组件|依赖|系统|程序|版本|^这样改$|^这么改$|\b(?:PR|diff|patch)\b", re.I)
_RH_RETRO = re.compile(r"复盘|回顾|总结一下", re.I)
_RH_ENV = re.compile(r"工作环境|工作流|老走弯路|浪费\s*token|工具调用|为什么总卡|规则体系|护栏效率", re.I)

SKILL_ROUTE_SPECS: tuple[tuple[str, str, re.Pattern[str], tuple[tuple[re.Pattern[str], re.Pattern[str]], ...]], ...] = (
    (
        "blast-radius",
        "变更影响面与合入排雷",
        _BR_EXPLICIT,
        ((_BR_CHANGE, _BR_WORRY),),
    ),
    (
        "verify-harness",
        "项目自动化验货与端到端验证底座",
        _VH_EXPLICIT,
        ((_VH_AUTO, _VH_VERIFY),),
    ),
    (
        "rule-hygiene",
        "规则瘦身、重复犯错治理或环境复盘",
        _RH_EXPLICIT,
        ((_RH_REPEAT, _RH_MISTAKE), (_RH_DOC, _RH_BLOAT), (_RH_RETRO, _RH_ENV)),
    ),
    (
        "sharpen-brief",
        "术语校准与需求做深重写",
        _SB_EXPLICIT,
        ((_SB_EXPERT, _SB_ASK), (_SB_OBJ, _SB_DEEP)),
    ),
)


def _discover_installed_optional_skills(
    protocol: str = "antigravity",
    cwd: str = "",
    home_dir: Path | None = None,
) -> set[str]:
    """Return subset of SKILL_ROUTE_SPECS names installed in roots discoverable by `protocol`."""
    home = home_dir if home_dir is not None else Path.home()
    host = (protocol or "antigravity").strip().lower()
    roots: list[Path] = []
    project_root = Path(cwd) if cwd and os.path.isdir(cwd) else None

    if host == "claude_code":
        if project_root is not None:
            roots.append(project_root / ".claude" / "skills")
        roots.append(home / ".claude" / "skills")
    elif host == "codex":
        codex_env = os.environ.get("CODEX_HOME", "").strip()
        codex_home = Path(codex_env).expanduser() if codex_env else (home / ".codex")
        if project_root is not None:
            roots.append(project_root / ".agents" / "skills")
        roots.extend((home / ".agents" / "skills", codex_home / "skills"))
    else:
        if project_root is not None:
            roots.append(project_root / ".agents" / "skills")
        roots.extend((home / ".agents" / "skills", home / ".gemini" / "config" / "skills"))

    found: set[str] = set()
    for name, _, _, _ in SKILL_ROUTE_SPECS:
        for root in roots:
            try:
                if (root / name / "SKILL.md").is_file():
                    found.add(name)
                    break
            except OSError:
                continue
    return found


def _clause_negates_skill(
    clause: str,
    exp_re: re.Pattern[str],
    combos: tuple[tuple[re.Pattern[str], re.Pattern[str]], ...],
) -> bool:
    """True if a negation lead in `clause` directly targets this skill's explicit or intent patterns."""
    for m in _NEG_LEAD_RE.finditer(clause):
        tail = clause[m.end() : m.end() + 28]
        if exp_re.search(tail):
            return True
        for a_re, b_re in combos:
            if b_re.search(tail) or a_re.search(tail):
                return True
    return False


_SKILL_REFERENCE = re.compile(r"(?:技能|skill)\s*(?:(?:叫|名为|是)\s*[a-z][a-z0-9-]*|[a-z][a-z0-9-]*\s*的?(?:说明|含义|文档|作用))$", re.I)


def _match_skill_route_hints(
    clean: str,
    full_clean: str,
    turn: int,
    last: dict[str, int],
    installed_skills: set[str] | None = None,
) -> list[tuple[str, str]]:
    """Match each intent within one clause, with narrow adjacent follow-ups."""
    if _NO_LOCAL_READ.search(full_clean or clean):
        return []
    sentences = [
        [c.strip() for c in _COMMA_SPLIT.split(s) if c.strip()]
        for s in _SENTENCE_SPLIT.split(clean) if s.strip()
    ]
    matched: list[tuple[str, str]] = []
    for skill_name, label, exp_re, combos in SKILL_ROUTE_SPECS:
        if len(matched) >= MAX_SKILL_HINTS_PER_TURN:
            break
        if installed_skills is not None and skill_name not in installed_skills:
            continue
        state_key = f"skill_{skill_name.replace('-', '_')}"
        if turn - last.get(state_key, -99) < SKILL_HINT_COOLDOWN_TURNS:
            continue
        hit = False
        for clauses in sentences:
            prev = ""
            for clause in clauses:
                if _SKILL_REFERENCE.search(clause) or _clause_negates_skill(clause, exp_re, combos):
                    prev = ""
                    continue
                # Do not pool unrelated verbs and objects across punctuation.
                hit = bool(exp_re.search(clause)) or any(
                    a.search(clause) and b.search(clause) for a, b in combos
                )
                if not hit and prev:
                    if skill_name == "blast-radius" and _BR_CONTINUE.match(clause):
                        hit = bool(_BR_CHANGE.search(prev) and _BR_WORRY.search(clause)
                                   and (_BR_CONTEXT.search(prev) or _BR_CONTEXT.search(clause)))
                    elif skill_name == "rule-hygiene" and _RH_CONTINUE.fullmatch(clause):
                        hit = bool(_RH_DOC.fullmatch(prev) or (_RH_DOC.search(prev) and _RH_DUP.search(prev)))
                if hit:
                    break
                prev = clause
            if hit:
                break
        if hit:
            last[state_key] = turn
            matched.append(
                (
                    skill_name,
                    f"[SKILL_ROUTE_HINT] 当前意图贴近「{label}」，建议先查阅已安装的 `{skill_name}` 技能并按其流程核验/推进。",
                )
            )
    return matched


# Keep the original, unabridged constraints for offline checks. Filtering here
# changes advisory text only, never the prompt sent to a host or its ledger.
_LITERAL = re.compile(r"照录|抄录|照抄|复述|转述|复制|拷贝|原样抄写|翻译|这句话(?:是)?什么意思|(?:有人|他|她)说")
_NO_LOCAL_READ = re.compile(
    r"(?:不要|不用|禁止|别|不许|严禁|不准|无需|不必|禁用)(?:再)?(?:调用|使用|用|跑)?(?:任何|所有)?(?:工具|读文件|读取文件|查阅技能)"
    r"|(?:仅|只|直接)基于(?:下文|附件|上面|所给|提供)|\b(?:no\s+tools?|based\s+only\s+on|"
    r"(?:do\s+not|don't|never|without)\s+(?:(?:call|use|run|calling|using)\s+)?(?:any\s+)?(?:tools?|files?))", re.I
)


# Prompt advice is separate from the failure streak. No second counter or cooldown.
_DRIFT_LEGACY = "[ANTI_DRIFT_GUARD] 锁定上轮已成立的核心，沿根因融合新旧要求，只改偏差。交付前核对新目标达成、既有核心保全。"
_DRIFT_DEFAULT = _DRIFT_LEGACY + "回复首行只亮一行「🟠🐶 Rottie 防覆盖：原样保住…，只改…」。填具体内容，逐项对照已认可的优点和这轮要求，没确认过的别编。"
_DRIFT_FALLBACK = re.compile(
    r"微调|纠偏|太极端|走极端|跑偏|又变成|改一下|再改|别乱改|改过头|矫枉过正"
    r"|(?:覆盖|保留|恢复).{0,8}(?:之前|原来|原有|既有)|\b(?:revise|revert|tweak|overcorrected)\b", re.I
)
_DRIFT_WEAK = set("但是 不过 不对 不对劲 不是 调整 补充 加上 重新 换个 不够 反而 怎么又 不需要 不用刻意 不用硬 不用凑 不用整齐 别老是 别机械 别硬 别凑 别强行 regression".split()) | {"keep the", "keep what", "try again"}
_REVISION_DENIED = re.compile(
    r"(?:不用|无需|不必|不需要|无须|不要|先别|别)(?:再|继续)?(?:改一下|改(?:了|$)|调整|微调|重写|换个)"
    r"|(?:已经不|不再|不算|并不)(?:太极端|跑偏|又变成)|\b(?:no need to|do not|don't) (?:revise|revert|try again)\b", re.I
)
_DRIFT_SKIP = re.compile(
    r"(?:没(?:有)?|并未|并不|不再|已经不|不是|不算|不需要|不用|无需|不必|不会|无须)"
    r"(?:再|继续|那么|这么|太|做)?(?:微调|调整|改(?!好|对|到|掉)(?:一下)?|再改|纠偏|太极端|跑偏|又变成|改过头)"
    r"|(?:没有|不会|并未|没|不再)(?:走极端|覆盖|再走极端)|(?:微调|调整|纠偏|跑偏|极端)(?:完了|好了|完成|过了|的意思|是什么意思|这个词)"
    r"|(?:解释一下|翻译|举例|举个例子|什么是|模型微调|微调模型|微调训练|微调数据)"
    r"|\b(?:no need to|do not (?!overwrite)|don't (?!overwrite)|already|fine[- ]?tun(?:e|ing)|explain|translate)\b", re.I
)
_DRIFT_CONTEXT = re.compile(
    r"(?:只|仅|稍微|再|帮我|请|基于.{0,10})(?:做点|做个|做些|把.{0,8})?(?:调整|改动|改下|改一改|补充)"
    r"|(?:上轮|上一版|刚才|原来|前面|之前|原有|上次).{0,18}(?:被覆盖|丢了|没了|别动|不动|保留|不要改|不要覆盖|别覆盖|别丢)"
    r"|(?:别|不要|别再|不能)(?:把.{0,10})?(?:覆盖|丢掉|改掉|抹掉|推翻).{0,10}(?:之前|原来|前面|上轮|上次|上一版|原有|已有)"
    r"|(?:别改过头|别跑偏|只改|仅改|稍改|小改|稍微改|改一点|调整一下|有点偏|还是不对|越改越差|别再?走极端)"
    r"|\b(?:small change|minor adjustment|keep (?:the (?:previous|original)|what worked)|don't overwrite)\b", re.I
)


# Pair an editing target with feedback. A list, a hedging word or a
# conjunction on its own says nothing about whether the user wants edits.
_EDIT_TARGET = (
    r"(?:开头|结尾|收尾|标题|正文|文案|例子|语气|节奏|措辞|配色|颜色|字体|布局|排版|背景色|画面|风格|"
    r"这(?:一)?(?:里|块|段|句|处|版|部分)|第[一二三四五六七八九十\d]+(?:点|段|句|页|条)|最后一(?:句|段)|"
    r"前面|后面|中间|前半段|后半段|按钮|封面|字幕|重点|细节|字号|行距|间距|图片|文字|读起来|听起来)"
)
_LOCAL_FEEDBACK = re.compile(
    rf"{_EDIT_TARGET}.{{0,14}}(?:(?:有点|有些)(?!冷|热|累|困|饿)|太(?!好|棒|赞|美|喜欢|完美|精彩)|偏|稍微|不够|怪怪|违和|生硬|别扭|差点|差了点|少了|(?<!好)(?<!强)多了|漏了|不见了|"
    r"不太|不喜欢|不满意|不合适|不舒服|不顺|过头|绕了点|放大|缩小|缩短|删掉|换成|能不能|可以再|再加|别动|别改|别删|保留|照旧|"
    r"(?:短|长|淡|亮|暗|大|小|宽|窄|轻|重|快|慢|自然|简洁|具体|柔和|精简)一?[点些])"
    rf"|(?:删掉|去掉|缩短|改改|换个|加个|补个|重写|精简|换掉|改掉|别动|保留).{{0,6}}{_EDIT_TARGET}"
    r"|(?:其它|其他|其余|剩下的|没提到的|没说的|别的地方).{0,6}(?:照旧|别动|不动|别改|不变|原样|保持|不要动|不许动)"
    r"|(?:只(?:是)?(?:想)?让你|没(?:有)?让你|不是让你|我说的是).{0,12}(?:改|换|删|加|重写|去掉)|怎么连.{1,12}都(?:改|变|删|没|换)|从一[个种]极端.{0,6}另一个极端"
    r"|(?:别|不要|不用)(?:把.{1,8})?(?:整篇|整个|全部|全盘|全都|通篇)(?:重写|推翻|改|删)"
    r"|\b(?:leave (?:the rest|everything else)|keep .{1,32} (?:intact|unchanged|as is|verbatim)|"
    r"(?:intro|ending|paragraph|title|tone|layout) (?:feels?|seems?|is) (?:a (?:bit|little)|too)|"
    r"(?:just|only) (?:change|edit|shorten|fix|rewrite))\b", re.I
)
_FOLLOW_UP = re.compile(
    r"^(?:还有一点|另(?:外)?一点|再补(?:充)?一点|再提一点|漏了一点)(?:[：:\s]|$)"
    r"|^(?:补充一个要求|再加一条|新的?要求[：:]|(?:重新写|重做).{0,6}(?:上面|刚才|这一|那一))"
    r"|(?:一是|二是|三是|[①-⑩])(?:字|图|字数|内容|信息|色彩|段落|细节).{0,6}(?:太|偏|不够|再|希望|需要)"
    r"|(?:感觉|觉得|还是|好像).{0,8}(?:少了点|缺了点|差点意思|不太对|不够自然)"
    r"|(?:在(?:这|此|原有|上一版).{0,6}基础上|顺便|另外|还想|能不能|能否|麻烦|可以).{0,8}(?:加[个一上]|补[个一上]|挪到|删掉|换成|改成)"
    r"|^(?:再|还要再)(?:加|补)(?:个|一|上)|^(?:能不能|可不可以|可以)?再(?:短|长|自然|具体|精简|口语化|详细|委婉|柔和|简单|清楚|直白|活泼|正式)一?[点些](?:吗|儿)?$"
    r"|^(?:感觉|总觉得|我觉得|好像|看着|读着)?(?:还是|有点|不太|好像|有些){1,3}(?:奇怪|别扭|生硬|啰嗦|不对|对劲|差点意思|不满意|怪|像广告)"
    r"|(?:之前|原先|刚刚|刚才|上一版).{0,12}(?:挺好|满意|不错).{0,6}(?:别|保留)"
    r"|(?:没改好|又改坏了|越改越乱|怎么又没了|还是老样子|又绕回[去来]了)"
    r"|\b(?:could you|can you|please) (?:also )?(?:add|include|remove|move)\b", re.I
)


def _drift_advice(direct: str, follow_up: bool = False) -> str:
    pattern, message, ignored = _DRIFT_FALLBACK, _DRIFT_DEFAULT, set()
    if read_rules is not None:
        try:
            path = _HERE / "dual_guard_rules.json"
            _preimport_assert_no_reparse(str(path))
            if not path.is_file():
                raise ValueError("missing dictionary")
            _, _, (_, pattern, exclude, messages, ignore) = read_rules(path)
            if exclude.fullmatch(direct):
                return ""
            message, ignored = messages["drift"], ignore["drift"]
        except (OSError, ValueError, TypeError, re.error, RecursionError):
            pass  # Older installations may not ship a dictionary.
    # Installers preserve existing dictionaries. Upgrade the stock message
    # without discarding a user-authored replacement.
    if message in (_DRIFT_LEGACY, _DRIFT_DEFAULT.replace("🟠🐶", "🐶", 1)):
        message = _DRIFT_DEFAULT
    for clause in _CLAUSE_SPLIT.split(direct):
        c = clause.strip()
        if not c or _REVISION_DENIED.search(c) or _DRIFT_SKIP.search(c) or STREAK_NEGATE.search(c):
            continue
        # A topic marker such as 这块 is not an editing target.
        topic = RESEARCH_TOPIC_RE.search(c)
        feedback = RESEARCH_TOPIC_RE.sub(" ", c) if topic else c
        if (_DRIFT_CONTEXT.search(feedback) or _LOCAL_FEEDBACK.search(feedback)
                or (follow_up and _FOLLOW_UP.search(feedback))):
            return message
        if topic:
            c = c[:topic.start()]  # Preserve an edit request preceding the topic.
        for match in pattern.finditer(c):
            word = match.group().casefold()
            # Old, user-preserved dictionaries contain generic conjunctions.
            if word not in ignored and word not in _DRIFT_WEAK:
                return message
        # Older dictionaries predate these literal cues.
        if any(term in c and term not in ignored for term in ("微调", "纠偏", "走极端", "改过头", "矫枉过正")):
            return message
    return ""


def _review_request(clause: str) -> bool:
    if re.search(r"(?:写|改|做)(?:完|好)了?[吗没]$", clause.strip()):
        return False
    if not (PROMPT_SKILL.search(clause) or (_AGENT_SKILL.search(clause) and _SKILL_EDIT.search(clause))):
        return False
    return not any(re.search(_EDIT, clause[m.end():m.end() + 18]) for m in _NEG_LEAD_RE.finditer(clause))


def _editing_global_rules(text: str) -> bool:
    """Advisory intent only. Never inspect templates or change a tool decision."""
    if re.search(r"只读|只查|只看|只讨论|仅讨论|(?:不(?:要|许|准)?|别|勿)"
                 r"(?:落盘|动文件|做修改|(?:写入(?:文件)?|执行)(?!\w))", text):
        return False
    # Keep each clause's own question mark, including the final clause.
    start = 0
    for sep in _CLAUSE_SPLIT.finditer(text + "\n"):
        part = text[start:sep.start()].strip()
        start = sep.end()
        if (re.search(r"全局(?:铁律|规则|规范|家规)|总铁律", part)
                and re.search(r"修改|更新|修订|精简|新增|补充|添加|加进|加到|加一条|写入|写进|放进|调整|改写|改(?:一下|下|全局|总铁律)", part)):
            if (_LITERAL.search(part) or _NEG_LEAD_RE.search(part)
                    or re.search(r"[?？]", sep.group())
                    or re.search(r"讨论|暂不|先不|不改|不写入|不执行|是否|为什么|怎么|如何|能否|[吗呢]$|改完了|已经改", part)):
                continue
            return True
    return False


def _transition(previous, current, feedback, view, task, failed, repeated, facts, offer_ready):
    """No semantic similarity scoring. A deliberate back-reference can inherit a target."""
    prior = previous.get("topic", "")
    turns = current["turn"]
    target = view.paths or view.objects
    if not target:
        subject = re.match(r"([\w.-]{1,32}?)(?:还是|仍然|依然|一直|又)(?:不对|失败|报错|不行)", feedback)
        if subject:
            target = (subject[1],)
    key = _digest(str((task, target))) if task or target else ""
    pointer = feedback.lstrip().startswith(("还是", "又", "依旧", "仍然", "越改越", "怎么又", "同一个", "仍旧", "still "))
    if not key and pointer:
        key = prior
    status = previous.get("health", "NORMAL")
    same = bool(prior and prior == key)
    if facts.get("progress") or _RESOLVED.search(feedback) or STUCK_RESOLVED.search(feedback) or _RESOLVED_PAIR.search(view.instruction):
        status, same = "NORMAL", False
    # A test counter carries no failure totals. Require a fresh negative report too.
    # Delivery retries (stop_streak) alone say nothing about lack of technical progress.
    tool_stuck = failed and facts.get("count", 0) >= 3 and (same or (pointer and not key))
    if not failed:
        current["health"] = "NORMAL"
        return False
    if not key:
        key = _digest("feedback:" + str(turns))
    current["topic"] = key
    if same and status == "OFFERED":
        # A bare back-reference is not a new attempt. Re-arm on renewed evidence
        # for the named target, or an explicit repeat failure after the cooldown.
        if not offer_ready or not (target or repeated or tool_stuck):
            current["health"] = "OFFERED"
            return False
        status = "STUCK"
    stuck = repeated or (turns >= 3 and (tool_stuck or (same and status in ("WATCH", "STUCK"))))
    current["health"] = "STUCK" if stuck else "WATCH"
    return stuck


def evaluate_prompt(
    raw_prompt: str,
    previous: dict,
    turn_key: str | None,
    installed_skills: set[str] | None = None,
    research_required: bool = False,
    task: str = "", facts: dict | None = None,
    *, view: PromptViews | None = None, clean: str | None = None,
    research_explicit: bool = True, observe: bool = False,
) -> tuple[dict, str, str, bool]:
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
    current: dict = {"turn": turn, "event": turn_key, "last": last, "health": "NORMAL"}

    view = view or prompt_views(raw_prompt)
    clean = strip_noise(view.instruction) if clean is None else clean
    offline_forbidden = _offline(view)
    if not clean or ACK_RE.fullmatch(clean):
        if rev_turns:
            current["rev_turns"] = rev_turns
        if not (facts or {}).get("progress"):
            current.update({k: previous[k] for k in ("health", "topic") if k in previous})
        return current, "", "ack", True

    msgs: list[str] = []
    direct = clean
    local_allowed = not _NO_LOCAL_READ.search(view.safety)
    challenge = turn >= 2 and not view.has_evidence and _challenge(clean)
    review = local_allowed and any(_review_request(c) for c in _CLAUSE_SPLIT.split(direct))

    # Count failures independently of permission to suggest either remedy.
    web_allowed = local_allowed and not offline_forbidden
    handoff_denied = bool(CLEAN_HANDOFF_NEGATE.search(direct))
    package = bool(re.search(r"(?:整理|写|准备|生成|做).{0,8}交接(?:包|说明|文档)", direct))
    explicit_handoff = False
    failed = repeated = False
    feedback = _RESOLVED_PAIR.sub(" ", direct)
    resolved = False
    for sentence in _SENTENCE_SPLIT.split(feedback):
        pending = prior_failure = hypothetical = False
        for clause in _COMMA_SPLIT.split(sentence):
            c = clause.strip()
            adjacent, pending = pending, False
            previous_failure, prior_failure = prior_failure, False
            if STUCK_RESOLVED.search(c) or _RESOLVED.search(c):
                resolved = True
                failed = repeated = False
                continue
            if not c or STUCK_NEGATED.search(c) or _DRIFT_SKIP.search(c):
                continue
            if CLEAN_HANDOFF_EXPLICIT.search(c) and not re.search(r"讨论|应该|是否|要不要|意思|吗$|举例", c):
                explicit_handoff = True
            hypothetical |= bool(_HYPOTHETICAL.search(c))
            if (hypothetical or STREAK_NEGATE.search(c) or _REVISION_DENIED.search(c)
                    or re.search(r"(?:没有|并未|不再|没)(?:反复|连续)", c)):
                continue
            attempts = _ATTEMPTS.search(c)
            tail = c[attempts.end():].strip() if attempts else c
            pending = bool(attempts and not tail)
            if ((attempts or adjacent) and _PERSISTING.match(tail)) or (
                    _RECURRENCE.search(c) and (re.search(r"bug|故障|问题|报错|没修好|没改好", c, re.I)
                    or (previous_failure and re.match(r"^(?:已经)?(?:反复|连续)", c)))):
                repeated = True
            tech = bool(STUCK_STRONG.search(c) and STUCK_TECH_CTX.search(c))
            prior_failure = bool(STREAK_REVISION.search(c) or tech)
            failed |= prior_failure or repeated
    if (resolved or _improving(feedback)) and not repeated:
        failed = False
    if resolved or _RESOLVED_PAIR.search(direct) or (facts or {}).get("progress"):
        rev_turns = []
    offer_ready = turn - last.get("clean_handoff", -99) >= 3
    stuck = _transition(previous, current, feedback, view, task, failed, repeated, facts or {}, offer_ready)
    if failed:
        if previous.get("topic") and previous["topic"] != current["topic"] and (view.paths or view.objects):
            rev_turns = []
        rev_turns.append(turn)
    choice = stuck and web_allowed and offer_ready
    handoff = explicit_handoff and not handoff_denied
    advice = _drift_advice(direct, turn > 1)
    if package and not explicit_handoff:
        msgs.append("整理交接材料，仅总结已核实的事实、约束和待办，不自行开窗或派发。")
    if review:
        msgs.append(PROMPT_REVIEW_REMINDER)

    # Pick exactly once. Lower-priority facts cannot veto another rule or spend its cooldown.
    candidates = (
        ("research", research_required and research_explicit),
        ("clean_handoff", handoff or (choice and not handoff_denied)),
        ("research", research_required),
        ("drift", bool(advice)),
        ("anti_flipflop", challenge and turn - last.get("anti_flipflop", -99) >= 2),
        ("prompt_review", review),
    )
    out_kind = next((kind for kind, eligible in candidates if eligible), "none")
    if not observe and out_kind in ("anti_flipflop", "clean_handoff", "prompt_review"):
        last[out_kind] = turn
    if out_kind == "research":
        msgs.append("回复首行只亮一行「🔵🐶 Rottie 提醒调研：…」，用白话说要查什么或实际查到什么，没查别说查过。")
        if handoff:
            msgs.append(_HANDOFF_RULE)
    elif out_kind == "clean_handoff":
        if not observe:
            rev_turns = []
            if choice and not handoff:
                current["health"] = "OFFERED"
        msgs.append(CLEAN_HANDOFF_REMINDER if handoff else STUCK_CHOICE)
    elif out_kind == "drift":
        msgs.append(advice)
    elif out_kind == "anti_flipflop":
        msgs.append(ANTI_FLIPFLOP_REMINDER)
    elif out_kind == "prompt_review":
        msgs.append("回复首行只亮一行「🔵🐶 Rottie 提醒先看模板：…」，写明实际核对的模板或缺口。")
    if advice and out_kind != "drift":
        msgs.append("[ANTI_DRIFT_GUARD] 保住已认可的核心，只改偏差。")

    if (local_allowed and turn - last.get("thin_rules", -99) >= SKILL_HINT_COOLDOWN_TURNS
            and _editing_global_rules(direct)):
        if not observe:
            last["thin_rules"] = turn
        if out_kind == "none":
            out_kind = "thin_rules"
        msgs.append("全局只留通用底线和简短索引，具体做法放进对应技能。")

    skill_hits = _match_skill_route_hints(direct, view.safety, turn, last.copy() if observe else last, installed_skills=installed_skills)
    for skill_name, hint_msg in skill_hits:
        msgs.append(hint_msg)
        if out_kind == "none":
            out_kind = f"skill_{skill_name.replace('-', '_')}"

    if rev_turns:
        current["rev_turns"] = rev_turns[-5:]

    return current, "\n".join(msgs), out_kind, True


def _crossnode_child_report(session: str, step_key: str, prev: dict, prompt: str) -> int | None:
    """Recognize one new child completion, without ever crediting searches here."""
    import sqlite3
    from contextlib import closing

    local = os.environ.get("LOCALAPPDATA")
    prior = str(prev.get("event") or "").split(":")
    step = step_key.split(":")
    if not local or len(prior) != 3 or prior[0] != "steps" or prior[2] != step[2]:
        return None
    try:
        if int(prior[1]) >= int(step[1]):
            return None
        # Crossnode gives each submitted task a distinct id. Reject ambiguity and
        # intervening user input. A previous task's child cannot satisfy this join.
        catalogue = Path(local) / "CrossnodeWorkstation/installed/stable/state/catalogue.sqlite"
        with closing(sqlite3.connect(catalogue.as_uri() + "?mode=ro", uri=True, timeout=0.03)) as cn:
            cn.execute("BEGIN")
            tasks = cn.execute(
                """SELECT a.id, EXISTS(
                      SELECT 1 FROM conversation_interjections AS i
                      WHERE i.target_session_id=a.id OR i.delivered_session_id=a.id)
                   FROM agent_sessions AS a
                   WHERE a.provider='antigravity' AND a.status='running'
                     AND a.native_session_id=? LIMIT 2""", (session,)
            ).fetchall()
            if len(tasks) != 1 or tasks[0][1] or not tasks[0][0]:
                return None
            report = cn.execute(
                """SELECT seq, json_extract(payload_json,'$.native.params.native_id')
                   FROM session_events WHERE session_id=? AND kind='native.event' AND seq>?
                   AND json_extract(payload_json,'$.native_type')='crossnode/subagent'
                   AND json_extract(payload_json,'$.native.params.parent_native_id')=?
                   AND json_extract(payload_json,'$.native.params.status')='completed'
                   ORDER BY seq DESC LIMIT 1""",
                (tasks[0][0], int(prev.get("cn_report", 0)), session)
            ).fetchone()
        if not report or not report[1]:
            return None
        ledger = state_root() / "guardrails.db"
        with closing(sqlite3.connect(ledger.as_uri() + "?mode=ro", uri=True, timeout=0.03)) as state:
            bound = state.execute(
                """SELECT 1 FROM turn_ledgers t JOIN subagent_bindings b
                   ON b.host=t.host AND b.parent_session_id=t.session_id
                      AND b.parent_turn_seq=t.turn_seq
                   WHERE t.host='antigravity' AND t.session_id=? AND t.turn_open=1
                     AND t.active_prompt_sha256=?
                     AND b.actor_id=? LIMIT 1""",
                (session, normalize_prompt_hash(prompt), report[1])
            ).fetchone()
        return int(report[0]) if bound else None
    except (OSError, sqlite3.Error, ValueError, TypeError, OverflowError):
        return None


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
        step_fallback = not turn_key
        steps = data.get("initialNumSteps")
        if steps is None:
            steps = data.get("step_index")
        if turn_key:
            turn_key = _digest(turn_key)
        elif type(steps) is int and steps >= 0 and prompt:
            turn_key = f"steps:{steps}:{_digest(prompt)}"
        namespace = "antigravity-guard"
    else:
        raw_ev = str(data.get("hook_event_name") or data.get("hookEventName") or "").strip()
        if raw_ev in ("PreCompact", "PostCompact"):
            if not is_subagent_call(data):
                try:
                    from guardrails.task_pilot_bridge import on_compact as _tp_on_compact

                    _tp_on_compact(protocol, raw_ev, data)
                except BaseException:
                    pass
            return {}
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

    view = prompt_views(prompt)
    instruction = view.instruction
    clean = strip_noise(instruction)
    delegate_mode = bool(re.search(r"(?:^|\s)\[delegate\](?=\s|$)", instruction, re.I))

    # Stage 1: Universal complexity gate + deep-research & pause brake
    cg_mode, custom_tiers = _load_complexity_settings()
    cg = evaluate_complexity_and_research(
        host=protocol,
        session_id=session,
        raw_prompt=prompt, view=view, clean=clean,
        data=data,
        on_severe_mismatch="warn_only" if quality_mode() == "observe" else cg_mode,
        custom_model_tiers=custom_tiers,
        hooks_config_path=lambda: _host_hooks_config_path(protocol),
    )
    observing = quality_mode() == "observe"
    if cg["action"] == "block" and not observing:
        # Hard-stop BEFORE incrementing anti_drift turn counter or opening ledger!
        return format_prompt_block(protocol, cg["user_card"])

    # Stage 2: Anti-drift sentinel + atomic SQLite turn reset
    folder = state_root() / namespace
    folder.mkdir(parents=True, exist_ok=True)
    key = _digest(session)
    st_path = folder / f"{key}.json"
    lock_path = folder / f"{key[:12]}.lock"

    # Discover installed optional skills OUTSIDE the 60ms session lock, scoped to current host & workspace
    skill_cwd = ""
    raw_skill_cwd = data.get("cwd")
    if isinstance(raw_skill_cwd, str) and raw_skill_cwd.strip():
        skill_cwd = raw_skill_cwd.strip()
    else:
        ws_list = data.get("workspacePaths")
        if isinstance(ws_list, list) and ws_list and isinstance(ws_list[0], str):
            skill_cwd = ws_list[0].strip()
    installed_opt_skills = _discover_installed_optional_skills(protocol=protocol, cwd=skill_cwd)

    with lock_path.open("a+b") as lf:
        lock_acquired = _lock(lf)
        try:
            if not lock_acquired:
                sys.stderr.write(
                    f"[anti_drift_hook] WARN: session turn lock busy ({lock_path.name}); "
                    "continuing in degraded mode without JSON state mutation.\n"
                )
            prev = _read_state(st_path)
            try:
                facts = quality_state(protocol, session)
                persisted = facts.get("feedback") or {}
                if persisted.get("turn", 0) > prev.get("turn", 0):
                    prev = persisted
            except Exception:
                facts = {}
            report = None
            if (protocol == "antigravity" and step_fallback and lock_acquired
                    and turn_key and turn_key.startswith("steps:")):
                report = _crossnode_child_report(session, turn_key, prev, prompt)
            cur, drift_msg, kind, is_new_turn = evaluate_prompt(
                prompt, prev, prev["event"] if report else turn_key, installed_skills=installed_opt_skills,
                research_required=bool(cg["research_required"]),
                view=view, clean=clean, observe=observing, research_explicit=cg["research_explicit"],
                task=_identity(data, "task_id", "taskId", "goal_id") or "", facts=facts,
            )
            if report:
                cur = {**prev, "event": turn_key, "cn_report": report}
            ledger_ok = True
            ledger_err = ""
            if is_new_turn:
                if observing:
                    cur["observed"] = kind
                try:
                    reset_turn(
                        data,
                        explicit_host=protocol,
                        prompt_sha256=normalize_prompt_hash(prompt),
                        research_required=bool(cg["research_required"]),
                        research_level=int(cg.get("research_level") or (1 if cg["research_required"] else 0)),
                        session_paused=bool(cg["session_paused"]),
                        preserve_pause_on_ack=(kind == "ack"),
                        delegate_mode=delegate_mode, feedback=cur,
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
                if append_event is not None and not observing and is_new_turn:
                    tid = prev.get("telemetry_id")
                    if not isinstance(tid, str) or not re.fullmatch(r"[0-9a-f]{16}", tid):
                        tid = os.urandom(8).hex()
                    cur["telemetry_id"] = tid
                _write_state(st_path, cur)
                if append_event is not None and not observing and is_new_turn:
                    try:
                        append_event(state_root(), tid, cur["turn"], kind, prompt, ())
                    except Exception:
                        pass
        finally:
            if lock_acquired:
                _unlock(lf)

    combined_notices: list[str] = list(cg.get("model_notices") or [])
    if delegate_mode:
        host_cap = {
            "antigravity": "Antigravity 主窗负责派单/裁决/终验，大块调研与草稿优先分流给子代理或 ds-flash 外脑",
            "codex": "Codex 主窗仅负责派单、关键裁决与最终实测，批量编码/红队初筛优先分流给 ds-flash 外脑",
            "claude_code": "Claude Code 主窗负责派单与验收，长耗时只读探索分流给独立子代理",
        }.get(protocol, "主窗负责派单、关键裁决与最终验收，大块执行分流给子代理或外脑")
        combined_notices.append(
            f"[DELEGATE_MODE] 已启用 [delegate] 分流模式（{host_cap}）；子代理/外脑产出须经主窗实测验收后方可宣称完成。"
        )
    if kind == "research" and not cg["research_explicit"]:
        combined_notices.append(format_research_discipline_msg(cg["research_level"], protocol))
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

    # Stage 3 (Post-ALLOW lazy-import Fail-Open, ONLY on is_new_turn so duplicate prompts never wipe turn_has_writes)
    if is_new_turn:
        is_offline_prompt = _offline(view)
        try:
            from guardrails.task_pilot_bridge import on_prompt as _tp_on_prompt
            tp_notice = _tp_on_prompt(
                protocol,
                data,
                is_first_turn=bool(int(cur.get("turn") or 0) == 1 and not is_offline_prompt),
                cwd=skill_cwd,
            )
            if tp_notice:
                combined_notices.append(tp_notice)
        except BaseException as exc:
            sys.stderr.write("[task-pilot] prompt observer unavailable: " + type(exc).__name__ + "\n")
        try:
            if not is_offline_prompt:
                from guardrails.native_links import notice
                state_notice = notice(protocol, data, skill_cwd, int(cur.get("turn") or 0) == 1)
                if state_notice:
                    combined_notices.append(state_notice)
        except Exception as exc:
            sys.stderr.write("[native-links] prompt observer unavailable: " + type(exc).__name__ + "\n")

    final_msg = "\n".join(dict.fromkeys(m for m in combined_notices if m.strip()))
    if observing:
        from guardrails.complexity_gate import PAUSE_BRAKE_MSG
        final_msg = PAUSE_BRAKE_MSG if cg["session_paused"] else ""
        user_card = ""
    if not is_new_turn:
        return {}
    # One badge instruction even when model tier and task hints coincide.
    if kind in ("research", "clean_handoff", "drift", "anti_flipflop", "prompt_review"):
        final_msg = final_msg.replace("代理首行必转告", "快照告警").replace(
            "请在回复首行原样向用户转告以下快照告警", "请向用户转告以下快照告警")
        final_msg = final_msg.replace("请在回复首行原样先向用户转告这句黄牌提醒", "简要说明模型限制")
    return format_prompt_inject(protocol, final_msg, user_card=user_card)


def main() -> int:
    t0 = time.perf_counter()
    explicit_host = parse_explicit_host()
    protocol = explicit_host or "antigravity"
    try:
        data, _ = read_stdin_json()
        protocol = detect_protocol(data, explicit_host)
        return emit_json(handle(data, explicit_host))
    except Exception:
        return emit_json({})
    finally:
        try:
            record_hook_metric_nonblocking(protocol, "anti_drift", int(round((time.perf_counter() - t0) * 1000)))
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
