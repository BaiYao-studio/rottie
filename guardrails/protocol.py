#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cross-platform hook I/O protocol adapter (Antigravity / Claude Code / Codex, v3.3).

Key invariants:
  - Supports explicit `--host antigravity|codex|claude_code` (or `AI_GUARDRAILS_HOST`)
    so Codex's `Bash` tool is never misclassified as Claude Code.
  - Antigravity `ask` ALWAYS emits `force_ask` (never plain `ask`); Codex `ask` ALWAYS
    maps to `deny` with clear messaging distinguishing terminal bans vs missing lease;
    Claude Code `ask` emits standard `permissionDecision: "ask"`.
  - `format_stop` guarantees a non-empty `reason` on Claude/Codex `block` and emits
    `continue` on Antigravity.
  - `extract_command_entries` tracks engine & batch/DAG metadata (`fastsh/run_batch`
    `cmds` and `jobs` DAG explicitly marked for lease exclusion).
  - `extract_write_entries` captures source & destination paths for add/overwrite/
    rename/move/delete operations.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

VALID_HOSTS = ("antigravity", "claude_code", "codex", "cursor")

WRITE_TOOLS = {
    "write_file",
    "edit_file",
    "mcp_agy-fast_fast_apply_edits",
    "apply_edits",
    "Write",
    "Edit",
    "MultiEdit",
    "NotebookEdit",
    "apply_patch",
    "StrReplace",
    "Delete",
}

RUN_TOOLS = {
    "run_command",
    "mcp_agy-fast_fast_run_checks",
    "run_checks",
    "Bash",
    "PowerShell",
    "shell",
    "exec_command",
    "Shell",
    "ShellExecution",
}

MCP_SHELL_TOOLS = {
    "call_mcp_tool",
    "mcp_fastsh_run",
    "mcp_fastsh_run_batch",
    "mcp_fastsh_session",
    "mcp__fastsh__run",
    "mcp__fastsh__run_batch",
    "mcp__fastsh__session",
}

PATCH_HEADER_RE = re.compile(
    r"^\*{3}\s+(Update File|Add File|Delete File|Move to):\s*(.+?)\s*$",
    re.M,
)

FASTSH_DAG_REF_RE = re.compile(r"\$(?:\{(?:OUT|FILE)_[A-Za-z0-9_]+\}|(?:OUT|FILE)_[A-Za-z0-9_]+)")


class PayloadReadError(ValueError):
    """Raised when stdin exceeds size cap or fails JSON parsing, preserving raw prefix."""

    def __init__(self, message: str, raw_prefix: str = "", oversized: bool = False) -> None:
        super().__init__(message)
        self.raw_prefix = raw_prefix
        self.oversized = oversized


def parse_explicit_host(argv: list[str] | None = None) -> str:
    """Parse optional `--host <antigravity|claude_code|codex>` or `AI_GUARDRAILS_HOST`."""
    args = sys.argv[1:] if argv is None else argv
    for i, a in enumerate(args):
        if a == "--host" and i + 1 < len(args):
            cand = args[i + 1].strip().lower()
            if cand not in VALID_HOSTS:
                raise PayloadReadError(f"Invalid --host value: {cand!r}")
            return cand
        elif a.startswith("--host="):
            cand = a.split("=", 1)[1].strip().lower()
            if cand not in VALID_HOSTS:
                raise PayloadReadError(f"Invalid --host value: {cand!r}")
            return cand
    env_h = os.environ.get("AI_GUARDRAILS_HOST", "").strip().lower()
    if env_h:
        if env_h not in VALID_HOSTS:
            raise PayloadReadError(f"Invalid AI_GUARDRAILS_HOST value: {env_h!r}")
        return env_h
    return ""


def read_stdin_json(max_bytes: int = 2 * 1024 * 1024) -> tuple[dict[str, Any], str]:
    raw_bytes = sys.stdin.buffer.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        prefix = raw_bytes[:65536].decode("utf-8-sig", errors="replace")
        raise PayloadReadError(
            f"Hook input exceeded {max_bytes} bytes limit",
            raw_prefix=prefix,
            oversized=True,
        )
    try:
        raw = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise PayloadReadError("Invalid UTF-8 hook input") from exc
    if not raw.strip():
        return {}, raw
    try:
        data = json.loads(raw)
    except Exception as exc:
        raise PayloadReadError(f"Invalid JSON input: {exc}", raw_prefix=raw[:65536]) from exc
    if not isinstance(data, dict):
        raise PayloadReadError("Hook input must be a JSON object", raw_prefix=raw[:65536])
    return data, raw


def quality_mode() -> str:
    mode = os.environ.get("AI_GUARDRAILS_MODE", "").strip().lower()
    return mode if mode in ("observe", "strict") else "balanced"


def emit_json(obj: dict[str, Any]) -> int:
    line = json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n"
    if hasattr(sys.stdout, "buffer"):
        sys.stdout.buffer.write(line.encode("utf-8", "backslashreplace"))
        sys.stdout.buffer.flush()
    else:
        sys.stdout.write(json.dumps(obj, ensure_ascii=True) + "\n")
        sys.stdout.flush()
    return 0


_CURSOR_HOOK_EVENTS = frozenset({
    "beforeSubmitPrompt",
    "preToolUse",
    "postToolUse",
    "postToolUseFailure",
    "beforeShellExecution",
    "afterShellExecution",
    "beforeMCPExecution",
    "afterMCPExecution",
    "beforeReadFile",
    "afterFileEdit",
    "stop",
})


def detect_protocol(data: dict[str, Any], explicit_host: str = "") -> str:
    """Return 'antigravity', 'codex', 'claude_code', or 'cursor' (explicit host takes top priority)."""
    if explicit_host in VALID_HOSTS:
        return explicit_host
    if any(k in data for k in ("toolCall", "hookEventName", "lastUserInput", "terminationReason", "executionNum", "conversationId")):
        return "antigravity"
    host = str(data.get("client") or data.get("host") or "").lower()
    if "cursor" in host:
        return "cursor"
    if "codex" in host:
        return "codex"
    if "claude" in host:
        return "claude_code"
    tp = str(data.get("transcript_path") or data.get("transcriptPath") or "").replace("\\", "/").lower()
    if "/.cursor/" in tp:
        return "cursor"
    if "/.codex/" in tp or "codex-sessions" in tp:
        return "codex"
    if "/.claude/" in tp:
        return "claude_code"
    ev_name = str(data.get("hook_event_name") or "")
    if ev_name in _CURSOR_HOOK_EVENTS or "conversation_id" in data or "workspace_roots" in data:
        return "cursor"
    tool_name = str(data.get("tool_name") or data.get("toolName") or "")
    if tool_name in ("StrReplace", "ShellExecution"):
        return "cursor"
    if tool_name in ("apply_patch", "exec_command", "shell"):
        return "codex"
    if any(k in data for k in ("hook_event_name", "tool_name", "tool_input", "stop_hook_active", "session_id")):
        return "claude_code"
    return "antigravity"


def format_pre_tool(
    protocol: str,
    decision: str,
    reason: str = "",
    *,
    claude_auto_allow: bool = False,
) -> dict[str, Any]:
    if decision == "neutral":
        return {"decision": "allow"} if protocol == "antigravity" else {}
    if decision == "lease_allow":
        if protocol == "antigravity":
            return {"decision": "allow"}
        if protocol == "cursor" and claude_auto_allow:
            return {"continue": True, "permission": "allow", "agent_message": reason}
        if protocol == "claude_code" and claude_auto_allow:
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                    "permissionDecisionReason": reason,
                }
            }
        return {}
    if protocol == "antigravity":
        if decision == "ask":
            return {"decision": "force_ask", "reason": reason}
        return {"decision": "deny", "reason": reason}
    if protocol == "cursor":
        if decision == "ask":
            return {
                "continue": True,
                "permission": "ask",
                "user_message": reason,
                "agent_message": reason,
            }
        return {
            "continue": False,
            "permission": "deny",
            "user_message": reason,
            "agent_message": reason,
        }
    if decision == "ask" and protocol == "claude_code":
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": reason,
            }
        }
    if decision == "ask" and protocol == "codex":
        if "guardrails-lease" in reason:
            final_reason = f"[Codex 缺临时房卡·请由用户在终端开卡] {reason}"
        else:
            final_reason = f"[Codex 不支持交互式确认弹窗，已自动拦截；如需执行请由用户在终端操作或开卡] {reason}"
    elif decision == "deny" and protocol == "codex":
        if "guardrails-lease" in reason:
            final_reason = f"[Codex 缺临时房卡·请终端开卡] {reason}"
        elif "终局禁令" not in reason and "USER_PAUSE_BRAKE" not in reason:
            final_reason = f"[终局禁令·请勿重试] {reason}"
        else:
            final_reason = reason
    else:
        final_reason = reason
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": final_reason,
        }
    }


def format_stop(protocol: str, block: bool, reason: str = "") -> dict[str, Any]:
    if not block:
        return {}
    safe_reason = (reason or "").strip() or "[出门硬验收拦截] 检测到未闭环校验项，请完成核查后再结束。"
    if protocol == "antigravity":
        return {"decision": "continue", "reason": safe_reason}
    if protocol == "cursor":
        return {"followup_message": safe_reason}
    return {"decision": "block", "reason": safe_reason}


def format_prompt_inject(protocol: str, message: str, *, user_card: str = "") -> dict[str, Any]:
    if not message and not user_card:
        return {}
    if protocol == "antigravity":
        sm: dict[str, Any] = {"systemMessage": message}
        if user_card:
            sm["metadata"] = {"user_markdown": user_card}
        return {"injectSteps": [{"systemMessage": sm}]}
    if protocol == "cursor":
        out_c: dict[str, Any] = {"continue": True}
        if user_card:
            out_c["user_message"] = user_card
        if message:
            out_c["agent_message"] = message
        return out_c
    out: dict[str, Any] = {}
    if user_card:
        out["systemMessage"] = user_card
    if message:
        out["hookSpecificOutput"] = {
            "hookEventName": "UserPromptSubmit",
            "additionalContext": message,
        }
    return out


def format_prompt_block(protocol: str, reason: str) -> dict[str, Any]:
    safe_reason = (reason or "").strip() or "[护栏拦截] 请求被安全门禁阻止。"
    if protocol == "antigravity":
        return {
            "injectSteps": [{"errorMessage": {"userMessage": safe_reason}}],
            "terminationBehavior": "terminate",
        }
    if protocol == "cursor":
        return {"continue": False, "user_message": safe_reason}
    return {"decision": "block", "reason": safe_reason}


def extract_session_id(data: dict[str, Any]) -> str:
    for k in ("conversationId", "conversation_id", "session_id", "transcriptPath", "transcript_path"):
        v = data.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def extract_call_id(data: dict[str, Any]) -> str:
    """Extract real cross-event tool call ID.

    Antigravity: `toolCall.id`
    Claude Code / Codex: prefer `tool_use_id` (Codex fallback `call_id`, `toolCallId`).
    """
    call = data.get("toolCall")
    if isinstance(call, dict) and call.get("id") is not None and not isinstance(call.get("id"), bool):
        cid = str(call["id"]).strip()
        if cid:
            return cid
    for k in ("tool_use_id", "call_id", "toolCallId"):
        v = data.get(k)
        if v is not None and not isinstance(v, bool):
            sv = str(v).strip()
            if sv:
                return sv
    return ""


def extract_research_queries(tool: str, inp: dict[str, Any]) -> list[str]:
    """Extract normalized web/external research queries or URLs from tool inputs."""
    low_t = tool.lower()
    queries: list[str] = []
    if low_t in ("search_web", "websearch", "web_search"):
        for k in ("query", "q", "search_query"):
            v = inp.get(k)
            if isinstance(v, str) and v.strip():
                queries.append(f"q:{v.strip()}")
    elif low_t in ("webfetch", "web_fetch", "read_url_content"):
        for k in ("url", "Url", "uri"):
            v = inp.get(k)
            if isinstance(v, str) and v.strip():
                queries.append(f"u:{v.strip()}")
    elif "browser" in low_t:
        for k in ("url", "Url", "query", "Prompt"):
            v = inp.get(k)
            if isinstance(v, str) and v.strip():
                sv = v.strip()
                if re.match(r"^https?://", sv, re.I):
                    queries.append(f"u:{sv}")
                else:
                    queries.append(f"b:{sv[:160]}")
    else:
        for cmd, _ in extract_commands_with_cwd(tool, inp, ""):
            m_fetch = re.search(r"\bfetch\s+['\"]?(https?://\S+)", cmd, re.I)
            if m_fetch:
                url = m_fetch.group(1).strip("\"'")
                queries.append(f"u:{url}")
            m_ws = re.search(r"\bwebsearch\s+(.+)", cmd, re.I)
            if m_ws:
                queries.append(f"q:{m_ws.group(1).strip()[:160]}")
            m_gh = re.search(r"\bgh\s+(?:search|issue|api)\s+(.+)", cmd, re.I)
            if m_gh:
                queries.append(f"gh:{m_gh.group(1).strip()[:160]}")
    return queries


_OUTCOME_FAIL_RE = re.compile(
    r"(?:FAILED\s*\(|\b[1-9]\d*\s+failed\b|\bERRORS?\s*=\s*[1-9]\d*|exit(?:ed)?\s+(?:with\s+)?(?:code\s+)?[1-9]\d*|Traceback \(most recent call last\)|\bNOT\s+OK\b)",
    re.I,
)
_CODEX_TEXT_OK_RE = re.compile(
    r"(?:(?<!NOT\s)\bOK\b|\b[1-9]\d*\s+passed\b|exit(?:ed)?\s+(?:with\s+)?(?:code\s+)?0\b|\b\d+/\d+\s+OK\b)",
    re.I,
)


def _extract_response_text(tr: Any) -> str:
    if isinstance(tr, str):
        return tr
    if isinstance(tr, dict):
        parts: list[str] = []
        for k in ("stdout", "stderr", "output"):
            v = tr.get(k)
            if isinstance(v, str) and v:
                parts.append(v)
        content = tr.get("content")
        if isinstance(content, str) and content:
            parts.append(content)
        elif isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and isinstance(item.get("text"), str) and item["text"]:
                    parts.append(item["text"])
                elif isinstance(item, str) and item:
                    parts.append(item)
        return "\n".join(parts)
    return ""


def extract_post_tool_outcome(protocol: str, data: dict[str, Any]) -> tuple[bool, bool]:
    """Return (is_definite_success, is_definite_failure) honoring host-specific schemas."""
    ev = str(data.get("hook_event_name") or data.get("hookEventName") or "")
    if ev == "PostToolUseFailure":
        return False, True
    if data.get("isError") is True or data.get("is_error") is True or data.get("error") or data.get("tool_error"):
        return False, True
    for k in ("exitCode", "exit_code", "returncode"):
        v = data.get(k)
        if type(v) is int:
            return (v == 0), (v != 0)
    tr = data.get("tool_response") or data.get("result")
    if isinstance(tr, dict):
        if tr.get("isError") is True or tr.get("is_error") is True or tr.get("error") or tr.get("tool_error"):
            return False, True
        for k in ("exitCode", "exit_code", "returncode"):
            v = tr.get(k)
            if type(v) is int:
                return (v == 0), (v != 0)
        txt = _extract_response_text(tr)
        if _OUTCOME_FAIL_RE.search(txt):
            return False, True
        if protocol == "codex":
            if _CODEX_TEXT_OK_RE.search(txt):
                return True, False
            return False, False
        return True, False
    if isinstance(tr, str):
        if _OUTCOME_FAIL_RE.search(tr):
            return False, True
        if protocol == "codex":
            if _CODEX_TEXT_OK_RE.search(tr):
                return True, False
            return False, False
        return True, False
    if protocol == "antigravity":
        return True, False
    if protocol == "claude_code":
        return True, False
    return False, False


def extract_tool_call(data: dict[str, Any]) -> tuple[str, dict[str, Any], str]:
    cwd = str(data.get("cwd") or "")
    if not cwd:
        ws_roots = data.get("workspace_roots")
        if isinstance(ws_roots, list) and ws_roots and isinstance(ws_roots[0], str):
            cwd = ws_roots[0].strip()
    call = data.get("toolCall")
    if isinstance(call, dict):
        name = str(call.get("name") or "")
        args = call.get("args")
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except Exception as exc:
                raise PayloadReadError(f"Malformed JSON args for tool {name}: {exc}", raw_prefix=args[:65536]) from exc
        return name, (args if isinstance(args, dict) else {}), cwd
    name = str(data.get("toolName") or data.get("tool_name") or "")
    args = data.get("toolInput") or data.get("tool_input") or {}
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except Exception as exc:
            raise PayloadReadError(f"Malformed JSON tool_input for tool {name}: {exc}", raw_prefix=args[:65536]) from exc
    return name, (args if isinstance(args, dict) else {}), cwd


def _join_with_cwd(raw_path: str, base_cwd: str) -> str:
    s = raw_path.strip("\r\n")
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        s = s[1:-1]
    if not s.strip():
        return ""
    # Preserve trailing dot/space or ADS colons verbatim for lexical inspection in path_guard!
    cleaned = s.lstrip()
    if cleaned.endswith((".", " ")) or (":" in cleaned[2:] if len(cleaned) >= 2 and cleaned[1] == ":" else ":" in cleaned):
        if base_cwd and not (cleaned.startswith(("/", "\\")) or (len(cleaned) >= 3 and cleaned[1] == ":" and cleaned[2] in ("/", "\\"))):
            return base_cwd.rstrip("/\\") + os.sep + cleaned
        return cleaned
    cleaned = cleaned.strip()
    p = Path(cleaned).expanduser()
    if base_cwd and not p.is_absolute():
        return str(Path(base_cwd) / p)
    return str(p)


def crossnode_call(tool: str, inp: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    name = tool.lower()
    if name == "call_mcp_tool" and str(inp.get("ServerName")).lower() == "crossnode":
        name = str(inp.get("ToolName") or "").lower()
        args = inp.get("Arguments", {})
        if isinstance(args, str):
            args = json.loads(args)
        if not isinstance(args, dict) or not name:
            raise ValueError("Invalid Crossnode arguments")
        inp = args
    elif not name.startswith(("mcp__crossnode__", "mcp_crossnode_", "crossnode_")):
        return "", inp
    return re.sub(r"^(?:mcp__crossnode__|mcp_crossnode_|crossnode_)", "", name), inp


def _base(args: dict[str, Any], cwd: str) -> str:
    value = args.get("cwd") or args.get("workdir")
    return _join_with_cwd(value, cwd) if isinstance(value, str) and value.strip() else cwd


def extract_read_entries(tool: str, inp: dict[str, Any], hook_cwd: str = "") -> list[str]:
    name, args = crossnode_call(tool, inp)
    cwd = _base(args, hook_cwd)
    paths = []
    if name in {"files_read", "files_stat", "images_read"}:
        if not isinstance(args.get("paths", []), list) or not isinstance(args.get("items", []), list):
            raise ValueError("Invalid Crossnode read targets")
        paths.extend(args.get("paths", []))
        paths.extend(item["path"] for item in args.get("items", []))
    elif name in {"files_list", "files_search", "documents_read", "video_frames", "rules_read"}:
        if args.get("path"):
            paths.append(args["path"])
        elif name in {"files_list", "files_search"}:
            paths.append(".")
    elif tool.lower() in {"read_file", "read", "glob", "grep", "ls"}:
        paths.extend(args[k] for k in ("file_path", "path", "Path", "filePath", "absolute_path", "TargetFile", "directory")
                     if args.get(k))
        if tool.lower() == "glob" and args.get("pattern"):
            paths.append(args["pattern"])
        if not paths:
            paths.append(".")
    return [_join_with_cwd(path, cwd) for path in paths]


def extract_write_entries(tool: str, inp: dict[str, Any], hook_cwd: str = "") -> list[tuple[str, bool]]:
    """Extract `(joined_path, is_delete_or_move)` entries covering add/overwrite/rename/move/delete."""
    entries: list[tuple[str, bool]] = []
    name, args = crossnode_call(tool, inp)
    if name in {"changes_apply", "changes_restore", "artifacts_save"}:
        cwd = _base(args, hook_cwd)
        if args.get("path"):
            entries.append((_join_with_cwd(args["path"], cwd), args.get("delete") is True))
        for item in args.get("files", []):
            entries.append((_join_with_cwd(item["path"], cwd), item.get("delete") is True))
        return entries
    raw_args = inp.get("Arguments") if tool == "call_mcp_tool" else None
    if isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args)
            inner = parsed if isinstance(parsed, dict) else inp
        except Exception:
            inner = inp
    elif isinstance(raw_args, dict):
        inner = raw_args
    else:
        inner = inp

    base_cwd = inner.get("cwd") if isinstance(inner.get("cwd"), str) and inner.get("cwd").strip() else hook_cwd
    tool_low = tool.lower()
    mcp_tool_low = str(inp.get("ToolName") or "").lower()

    is_mcp_write = (
        tool == "call_mcp_tool"
        and any(tok in mcp_tool_low for tok in ("write", "edit", "append", "apply", "patch", "delete", "remove", "unlink", "move", "rename", "copy", "create"))
    ) or (
        tool.startswith(("mcp_", "mcp__"))
        and any(tok in tool_low for tok in ("write", "edit", "append", "apply_edits", "patch", "delete", "remove", "unlink", "move", "rename"))
    )

    is_move_or_delete = any(
        tok in tool_low or tok in mcp_tool_low
        for tok in ("move", "rename", "delete", "remove", "unlink", "rmdir")
    )

    if tool in WRITE_TOOLS or is_mcp_write:
        dst_keys = ("Path", "path", "TargetFile", "file_path", "notebook_path", "destination", "dst", "dest", "new_path", "newPath", "to", "target_path")
        src_keys = ("source", "src", "source_path", "old_path", "oldPath", "from", "target")
        keys = dst_keys + (src_keys if is_move_or_delete else ("new_path", "destination", "dst"))
        seen_keys: set[str] = set()
        for k in keys:
            if k in seen_keys:
                continue
            seen_keys.add(k)
            v = inner.get(k)
            if isinstance(v, str) and v.strip():
                joined = _join_with_cwd(v, base_cwd)
                if joined:
                    entries.append((joined, is_move_or_delete))
        list_paths = inner.get("paths")
        if isinstance(list_paths, list):
            for item in list_paths:
                if isinstance(item, str) and item.strip():
                    joined = _join_with_cwd(item, base_cwd)
                    if joined:
                        entries.append((joined, is_move_or_delete))
        for pk in ("command", "patch", "input", "raw"):
            v = inner.get(pk)
            if isinstance(v, str) and "*** " in v:
                for m in PATCH_HEADER_RE.finditer(v):
                    action = m.group(1).strip().lower()
                    joined = _join_with_cwd(m.group(2), base_cwd)
                    if joined:
                        entries.append((joined, action in ("delete file", "move to")))
        edits = inner.get("edits")
        if isinstance(edits, str):
            try:
                edits = json.loads(edits)
            except Exception:
                edits = []
        if isinstance(edits, list):
            for e in edits:
                if isinstance(e, dict):
                    for ek in ("path", "Path", "new_path", "destination"):
                        ep = e.get(ek)
                        if isinstance(ep, str) and ep.strip():
                            joined = _join_with_cwd(ep, base_cwd)
                            if joined:
                                entries.append((joined, is_move_or_delete))
    return entries


def extract_write_paths(tool: str, inp: dict[str, Any], hook_cwd: str = "") -> list[str]:
    return [p for p, _ in extract_write_entries(tool, inp, hook_cwd)]


def extract_command_entries(tool: str, inp: dict[str, Any], hook_cwd: str = "") -> list[dict[str, Any]]:
    """Extract command entries with metadata: `cmd`, `cwd`, `engine`, `is_batch_or_dag`, `is_fastsh_batch`, `has_dag_refs`."""
    results: list[dict[str, Any]] = []

    def _add(cmd_str: str, eff_cwd: str, engine: str, is_batch_or_dag: bool, is_fastsh_batch: bool, has_after: bool = False) -> None:
        has_refs = bool(has_after or FASTSH_DAG_REF_RE.search(cmd_str))
        results.append({
            "cmd": cmd_str,
            "cwd": eff_cwd,
            "engine": engine,
            "is_batch_or_dag": bool(is_batch_or_dag or has_refs),
            "is_fastsh_batch": bool(is_fastsh_batch),
            "has_dag_refs": has_refs,
        })

    name, args = crossnode_call(tool, inp)
    if name == "commands_exec":
        exe, argv = args["executable"], args.get("args", [])
        if not isinstance(exe, str) or not exe.strip() or not isinstance(argv, list):
            raise ValueError("Invalid Crossnode command")
        cmd = subprocess.list2cmdline([exe, *argv])
        _add(cmd, _base(args, hook_cwd), "mcp_shell", False, False)
        return results

    if tool in RUN_TOOLS:
        base_cwd = _base(inp, hook_cwd)
        tl = tool.lower()
        if tl == "powershell" or (tl == "run_command" and os.name == "nt"):
            eng = "powershell"
        elif tl == "bash":
            eng = "bash"
        elif "run_checks" in tl:
            eng = "run_checks"
        else:
            eng = "shell"
        for k in ("CommandLine", "command", "cmd"):
            v = inp.get(k)
            if isinstance(v, str) and v.strip():
                _add(v, base_cwd, eng, False, False)
            elif k == "command" and isinstance(v, list) and v:
                _add(subprocess.list2cmdline(v), base_cwd, eng, False, False)
        arr = inp.get("commands")
        if isinstance(arr, list):
            multi = len(arr) > 1
            for item in arr:
                if isinstance(item, dict) and isinstance(item.get("command"), str):
                    icwd = item.get("cwd") if isinstance(item.get("cwd"), str) and item.get("cwd").strip() else base_cwd
                    _add(item["command"], icwd, eng, multi, False)
                elif isinstance(item, str) and item.strip():
                    _add(item, base_cwd, eng, multi, False)

    tool_low = tool.lower()
    mcp_srv_low = str(inp.get("ServerName") or "").lower()
    mcp_tool_low = str(inp.get("ToolName") or "").lower()

    is_fastsh = (
        "fastsh" in tool_low
        or (tool == "call_mcp_tool" and mcp_srv_low == "fastsh")
    )
    is_fastsh_batch = is_fastsh and (
        "run_batch" in tool_low
        or (tool == "call_mcp_tool" and mcp_tool_low == "run_batch")
    )
    is_mcp_shell = tool in MCP_SHELL_TOOLS or tool_low.startswith("fastsh/") or (
        tool == "call_mcp_tool"
        and mcp_srv_low in ("fastsh", "shell", "bash", "terminal")
    ) or (
        tool.startswith(("mcp_", "mcp__"))
        and any(tok in tool_low for tok in ("fastsh", "run_checks", "shell", "exec"))
    )

    if is_mcp_shell:
        raw_args = inp.get("Arguments") if tool == "call_mcp_tool" else None
        if isinstance(raw_args, str):
            try:
                parsed_args = json.loads(raw_args)
                inner = parsed_args if isinstance(parsed_args, dict) else inp
            except Exception:
                inner = inp
        elif isinstance(raw_args, dict):
            inner = raw_args
        else:
            inner = inp
        base_cwd = inner.get("cwd") if isinstance(inner.get("cwd"), str) and inner.get("cwd").strip() else hook_cwd
        eng = "fastsh" if is_fastsh else "mcp_shell"
        has_batch_shape = is_fastsh_batch or isinstance(inner.get("cmds"), list) or isinstance(inner.get("jobs"), list)
        eff_fastsh_batch = bool(is_fastsh and has_batch_shape)

        for k in ("cmd", "command", "input", "data"):
            v = inner.get(k)
            if isinstance(v, str) and v.strip():
                _add(v, base_cwd, eng, eff_fastsh_batch, eff_fastsh_batch)
        for list_key in ("cmds", "commands"):
            arr = inner.get(list_key)
            if isinstance(arr, list):
                is_batch = eff_fastsh_batch or len(arr) > 1
                for item in arr:
                    if isinstance(item, str) and item.strip():
                        _add(item, base_cwd, eng, is_batch, eff_fastsh_batch)
                    elif isinstance(item, dict):
                        icmd = item.get("cmd") or item.get("command")
                        if isinstance(icmd, str) and icmd.strip():
                            icwd = item.get("cwd") if isinstance(item.get("cwd"), str) and item.get("cwd").strip() else base_cwd
                            _add(icmd, icwd, eng, is_batch, eff_fastsh_batch)
        jobs = inner.get("jobs")
        if isinstance(jobs, list):
            for j in jobs:
                if isinstance(j, dict) and isinstance(j.get("cmd"), str) and j["cmd"].strip():
                    jcwd = j.get("cwd") if isinstance(j.get("cwd"), str) and j["cwd"].strip() else base_cwd
                    has_after = bool(j.get("after") or j.get("after_any"))
                    _add(j["cmd"], jcwd, eng, True, True if is_fastsh else eff_fastsh_batch, has_after=has_after)

    if tool == "manage_task" and str(inp.get("Action") or "").lower() == "send_input":
        val = inp.get("Input")
        if isinstance(val, str) and val.strip():
            _add(val, hook_cwd, "manage_task", False, False)

    return results


def extract_commands_with_cwd(tool: str, inp: dict[str, Any], hook_cwd: str = "") -> list[tuple[str, str]]:
    return [(e["cmd"], e["cwd"]) for e in extract_command_entries(tool, inp, hook_cwd)]
