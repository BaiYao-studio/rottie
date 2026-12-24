#!/usr/bin/env python3
"""Generate a local dual-guard proposal or merge explicitly selected entries."""

from collections import Counter, defaultdict, deque
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import tempfile
import time

HERE = Path(__file__).resolve().parent
RULES_FILE = "dual_guard_rules.json"
EVENTS_FILE = "dual_guard_events.jsonl"
KINDS = ("essence", "drift")
LIMIT = 2000
RETAIN = 1600
MAX_RULES_BYTES = 64 * 1024
MIN_COUNT = 3

# Compatibility with the bounded patterns shipped in the standalone hooks.
# Local additions use literals (optionally anchored), so a bad configuration
# cannot introduce expensive regular expressions on the prompt path.
LEGACY_ACK = (
    r"(?:好(?:的|呀|啊)?|嗯+|收到|明白(?:了)?|知道了|没问题|可以|行|对|是的|确认"
    r"|同意|继续(?:吧|即可)?|接着来|按这个来|就这样|谢谢|辛苦了|ok(?:ay)?"
    r"|yes|sure|got it|go ahead|continue|thanks)"
    r"(?:[，,、。.!！\s]+(?:好(?:的)?|收到|继续(?:吧)?|谢谢|thanks))*[。.!！\s]*"
)
LEGACY_PATTERNS = {
    r"如何.{0,4}(?:解决|优化|设计|判断|处理)",
    r"怎么.{0,4}(?:解决|优化|做|判断|处理|选|修)",
    r"发现.{0,4}问题",
    r"\b(?:root cause|why does|why is|how (?:can|should) (?:i|we))\b",
    r"(?:覆盖|保留|恢复).{0,8}(?:之前|原来|原有|既有)",
    r"\b(?:revise|revert|keep (?:the|what)|regression|try again)\b",
}
LITERAL_PATTERN = re.compile(r"\^?(?:[\w ,，。！、？-]|\\[ .?!+\-(){}\[\]^$|\\])+(?:\\b)?")
ACK_CUE = re.compile(r"好(?:的|呀|啊)?|嗯+|收到|继续(?:吧|即可)?|谢谢|ok(?:ay)?|thanks", re.I)

# Only these linguistic cues can be retained from a prompt. Everything else in
# the first 20 characters, including names, values and paths, is discarded.
SEEDS = {
    "essence": (
        r"(?:那(?:么)?[，, ]*)?(?:凭什么|为何|为啥|缘何|还有呢|原因呢|要怎样|该如何|"
        r"可否解释|能否说明|能解释一下吗|到底怎么|是否意味着|再问一句|再追问|你怎么看)",
        r"\b(?:what if|what about|why not|how come|could you explain|can you clarify)\b",
    ),
    "drift": (
        r"(?:请|麻烦)?(?:再|重新|还是|别|不要|先)(?:检查|核对|核查|确认|问一下|复核|"
        r"看一下|看看|说清楚|解释|考虑|保留|沿用|换一种|对照|想想|想一想|区分)",
        r"(?:仍然|还是|依然|好像|似乎|这里|这次|刚才)(?:有误|有偏差|不成立|"
        r"没说清|有出入|不一致|有问题|不妥|没对齐)",
        r"我(?:的意思是|指的是|说的是)|你(?:误会了|理解错了)|准确(?:地)?说|换句话说|只改|改回|请保留",
        r"\b(?:double[- ]check|please reconsider|still incorrect|that misses|hold on|i meant|leave it as is)\b",
    ),
}
OPENERS = {kind: re.compile("|".join(patterns), re.I) for kind, patterns in SEEDS.items()}
SAFE_CUE = re.compile(
    r"为什么|怎么办|根因|本质|有个问题|你觉得呢|可行吗|但是|不过|不对|太极端|跑偏|"
    r"改一下|再改|调整|补充|加上|重新|换个|不够|反而|又变成|怎么又|"
    r"如何(?:解决|优化|设计|判断|处理)|怎么(?:解决|优化|做|判断|处理|选|修)|"
    r"root cause|why does|why is|how (?:can|should) (?:i|we)|"
    r"revise|revert|keep (?:the|what)|regression|try again|"
    + "|".join(pattern for patterns in SEEDS.values() for pattern in patterns),
    re.I,
)


def compile_rules(config):
    """Validate the whole editable file before any setting can take effect."""
    if not isinstance(config, dict):
        raise ValueError("词表必须是 JSON 对象")
    compiled = []
    for kind in (*KINDS, "exclude"):
        patterns = config.get(kind)
        legacy = {LEGACY_ACK} if kind == "exclude" else LEGACY_PATTERNS
        if not isinstance(patterns, list) or any(
            not isinstance(item, str) or not 1 <= len(item) <= 512
            or (item not in legacy and not LITERAL_PATTERN.fullmatch(item)) or not item.strip()
            for item in patterns
        ):
            raise ValueError(f"无效的词表字段 {kind}")
        pattern = re.compile("|".join(f"(?:{item})" for item in patterns) or r"(?!)", re.I)
        if pattern.match(""):
            raise ValueError(f"词表字段 {kind} 可命中空输入")
        compiled.append(pattern)

    messages = config.get("messages")
    if not isinstance(messages, dict) or any(
        not isinstance(messages.get(kind), str) or not 1 <= len(messages[kind]) <= (160 if kind == "drift" else 100)
        or not messages[kind].strip() or not messages[kind].isprintable()
        for kind in (*KINDS, "both")
    ):
        raise ValueError("提醒须为非空单行文案，防覆盖最多 160 字符，其余最多 100 字符")

    ignore = config.get("ignore_hits", {})
    if not isinstance(ignore, dict):
        raise ValueError("ignore_hits 必须是对象")
    ignored = {}
    for kind in KINDS:
        terms = ignore.get(kind, [])
        if not isinstance(terms, list) or any(
            not isinstance(term, str) or not term.strip() or not term.isprintable()
            or len(term) > 20 for term in terms
        ):
            raise ValueError(f"无效的忽略词字段 {kind}")
        ignored[kind] = {term.casefold() for term in terms}
    return (*compiled, messages, ignored)


def read_rules(path):
    with path.open("rb") as file:
        raw = file.read(MAX_RULES_BYTES + 1)
    if len(raw) > MAX_RULES_BYTES:
        raise ValueError("词表超过 64 KiB")
    config = json.loads(raw.decode("utf-8-sig"))
    return raw, config, compile_rules(config)


def events_path(directory):
    override = os.environ.get("AI_HOOK_STATE_DIR")
    return (Path(override) if override else directory) / ".state" / EVENTS_FILE


@contextmanager
def locked(path, seconds=0.06):
    with path.open("a+b") as file:
        if os.name == "nt":
            from msvcrt import LK_NBLCK, locking

            def acquire():
                file.seek(0)
                locking(file.fileno(), LK_NBLCK, 1)
        else:
            from fcntl import LOCK_EX, LOCK_NB, flock

            def acquire():
                flock(file, LOCK_EX | LOCK_NB)

        deadline = time.monotonic() + seconds
        while True:
            try:
                acquire()
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)
        yield file


def atomic_write(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, suffix=".tmp", delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
            file.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def short_fragment(prompt, category, hits):
    if category in (*KINDS, "both"):
        for hit in hits:
            if hit is not None and hit.end() <= 20 and SAFE_CUE.fullmatch(hit[0]):
                return hit[0].casefold()
    if category == "none":
        for opener in OPENERS.values():
            match = opener.match(prompt[:20])
            if match:
                return match[0].casefold()
    if category == "ack" and ACK_CUE.fullmatch(prompt[:20]):
        return prompt[:20].casefold()
    return ""


def append_event(directory, session, number, category, prompt, hits):
    """Best-effort telemetry. No prompt or host identifier is sent elsewhere."""
    path = events_path(directory)
    row = {
        "timestamp": int(time.time()),
        "turn": f"{session}:{number}",
        "category": category,
        "snippet": short_fragment(prompt, category, hits),
    }
    encoded = (json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with locked(path.with_suffix(".lock")) as lock_file:
            size = path.stat().st_size if path.exists() else 0
            lock_file.seek(0)
            saved_size, _, saved_count = lock_file.read(40).partition(b" ")
            count = int(saved_count) if saved_size == str(size).encode() and saved_count.isdigit() else None
            if count is None or count >= LIMIT:
                lines = deque(maxlen=LIMIT)
                if size:
                    with path.open("rb") as file:
                        lines.extend(file)
                count = len(lines)
                if lines and count < LIMIT and not lines[-1].endswith(b"\n"):
                    encoded = b"\n" + encoded
            if count >= LIMIT:
                tail = list(lines)[-(RETAIN - 1):]
                data = b"".join(line.rstrip(b"\r\n") + b"\n" for line in tail) + encoded
                atomic_write(path, data)
                size, count = len(data), len(tail) + 1
            else:
                with path.open("ab") as file:
                    file.write(encoded)
                    size, count = file.tell(), count + 1
            lock_file.seek(0)
            lock_file.truncate()
            lock_file.write(f"{size} {count}".encode("ascii"))
    except OSError:
        pass


def read_events(path, cutoff, now):
    sessions = defaultdict(dict)
    try:
        with path.open("rb") as file:
            for line in file:
                try:
                    row = json.loads(line)
                    timestamp, turn = row["timestamp"], row["turn"]
                    category, snippet = row["category"], row["snippet"]
                    if type(timestamp) is not int or not cutoff <= timestamp <= now:
                        continue
                    match = re.fullmatch(r"([0-9a-f]{16}):([1-9][0-9]{0,11})", turn)
                    if not match or category not in (*KINDS, "both", "ack", "none", "suppressed", "excluded"):
                        continue
                    validator = ACK_CUE if category == "ack" else SAFE_CUE
                    if not isinstance(snippet, str) or len(snippet) > 20 or (snippet and not validator.fullmatch(snippet)):
                        continue
                    sessions[match[1]][int(match[2])] = (timestamp, category, snippet)
                except (ValueError, KeyError, TypeError, RecursionError):
                    continue
    except FileNotFoundError:
        pass
    return sessions


def candidates(sessions, compiled, now):
    total, confirmations, single_turn, missed = (Counter() for _ in range(4))
    essence, drift, exclude, _, ignored = compiled
    for turns in sessions.values():
        for number, (timestamp, category, phrase) in turns.items():
            if not phrase:
                continue
            for kind, pattern in zip(KINDS, (essence, drift)):
                key = (kind, phrase)
                hit = pattern.search(phrase)
                if (category in (kind, "both") and phrase not in ignored[kind]
                        and hit and hit[0].casefold() == phrase):
                    total[key] += 1
                    next_turn = turns.get(number + 1)
                    if next_turn and next_turn[1] == "ack":
                        confirmations[key] += 1
                    elif len(turns) == number == 1 and now - timestamp >= 3600:
                        single_turn[key] += 1
                if (category == "none" and number > 1 and not exclude.fullmatch(phrase)
                        and not pattern.search(phrase) and phrase not in ignored[kind]
                        and OPENERS[kind].fullmatch(phrase)):
                    missed[key] += 1
    a = []
    for key, count in total.most_common():
        evidence = confirmations[key] + single_turn[key]
        if evidence >= MIN_COUNT and evidence * 3 >= count * 2:
            a.append((*key, count, confirmations[key], single_turn[key]))
    b = [(*key, count) for key, count in missed.most_common() if count >= MIN_COUNT]
    return a, b


def render_report(sessions, compiled, days, now):
    false_hits, missed_hits = candidates(sessions, compiled, now)
    count = sum(map(len, sessions.values()))
    lines = ["# 双铁律每日复盘提案", "", f"最近 {days} 天 · {count} 条有效记录", "",
             "## A · 疑似高频误触", ""]
    for kind, phrase, total, ack, single in false_hits[:10]:
        lines.append(f'- `{phrase}` · 命中 {total} 次，即时确认 {ack} 次，单轮无后续 {single} 次。'
                     f' 选中后运行 `--apply ignore-{kind} "{phrase}"`。')
    if not false_hits:
        lines.append("暂无达到阈值的候选。")
    lines.extend(["", "## B · 疑似高频漏触发", ""])
    for kind, phrase, count in missed_hits[:10]:
        lines.append(f'- `{phrase}` · 多轮中出现 {count} 次。'
                     f' 选中后运行 `--apply add-{kind} "{phrase}"`。')
    if not missed_hits:
        lines.append("暂无达到阈值的候选。")
    return "\n".join(lines) + "\n"


def apply_changes(path, edits):
    with locked(path.with_suffix(".lock"), seconds=1):
        before, config, compiled = read_rules(path)
        changed = False
        ignored = config.get("ignore_hits", {})
        for action, phrase in edits:
            operation, separator, kind = action.partition("-")
            if not separator or kind not in KINDS or operation not in ("add", "ignore"):
                raise ValueError(f"未知应用操作 {action}")
            phrase = phrase.strip().casefold()
            if len(phrase) > 20 or not SAFE_CUE.fullmatch(phrase):
                raise ValueError("确认项必须是报告中的短语")
            pattern = compiled[KINDS.index(kind)]
            if operation == "ignore":
                hit = pattern.search(phrase)
                if not hit or hit[0].casefold() != phrase:
                    raise ValueError(f"{phrase} 已无法作为 {kind} 的完整命中项")
                terms = ignored.setdefault(kind, [])
                if phrase not in compiled[-1][kind] and phrase not in terms:
                    terms.append(phrase)
                    changed = True
            else:
                if not OPENERS[kind].fullmatch(phrase) or compiled[2].fullmatch(phrase):
                    raise ValueError(f"{phrase} 无法作为 {kind} 的新增开头词")
                suffix = r"\b" if phrase[-1].isascii() and phrase[-1].isalnum() else ""
                rule = "^" + re.escape(phrase) + suffix
                if rule not in config[kind] and not pattern.search(phrase):
                    config[kind].append(rule)
                    changed = True
        if not changed:
            return None
        if ignored:
            config["ignore_hits"] = ignored
        compile_rules(config)
        data = (json.dumps(config, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        if len(data) > MAX_RULES_BYTES or path.read_bytes() != before:
            raise ValueError("词表过大或已被其他进程修改")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        backup = path.with_name(f"{path.name}.{stamp}.bak")
        with backup.open("xb") as file:
            file.write(before)
            file.flush()
            os.fsync(file.fileno())
        if path.read_bytes() != before:
            raise ValueError("生成备份后词表被其他进程修改")
        atomic_write(path, data)
        return backup


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--days", type=int, default=1, help="回看最近 N 天")
    parser.add_argument("--apply", action="append", nargs=2, metavar=("操作", "短语"),
                        help="应用一条已确认项，可重复指定")
    args = parser.parse_args()
    if args.days < 1:
        parser.error("--days 必须大于零")
    try:
        rules_path = HERE / RULES_FILE
        if args.apply:
            backup = apply_changes(rules_path, args.apply)
            print(f"词表已更新，备份 {backup.name}" if backup else "词表无需更新")
            return
        _, _, compiled = read_rules(rules_path)
        now = int(time.time())
        sessions = read_events(events_path(HERE), now - args.days * 86400, now)
        report = render_report(sessions, compiled, args.days, now)
        output = HERE / "dual_guard_daily_proposal.md"
        atomic_write(output, report.encode("utf-8"))
        print(output)
    except (OSError, ValueError, re.error, RecursionError) as error:
        parser.exit(1, f"复盘未完成：{error}\n")


if __name__ == "__main__":
    main()
