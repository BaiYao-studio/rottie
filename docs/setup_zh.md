# 客户端接线与卸载指南（Rottie v3.4.2）

[English](setup.md) | 简体中文 · [返回首页](../README_ZH.md) · [二楼架构文档](architecture_zh.md)

前提：本机已安装 **Git** 与 **Python 3.10+** 并加入 `PATH`（核心零第三方依赖，无需 `pip install`）。

## 一、一键安装与干净卸载

```bash
# 通过 uvx 一行安装（已上架 PyPI，零第三方依赖）
uvx rottie install
```

```powershell
# Windows (PowerShell)
git clone https://github.com/BaiYao-studio/rottie.git
cd rottie
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

```bash
# macOS / Linux
git clone https://github.com/BaiYao-studio/rottie.git
cd rottie
chmod +x install.sh uninstall.sh
./install.sh
```

安装器会预检 Python 3.10+、现有配置与符号链接/重解析点祖先（若钩子目录落在 Windows Junction 或不安全软链下会在写 `hooks.json` 前干净中止，避免 AI 被 `[UNTRUSTED_HOOK_ROOT]` 锁死），原生支持自定义 `$CODEX_HOME`，改动前自动生成唯一时间戳 `.bak-*` 备份，通过显式锚点实现**重跑幂等绝不重复追加规则**，并统一以 `python -I -S -X utf8`（跳过 `site-packages` 启动路径）部署 `guardrails/` 内核、四道钩子、`bin/guardrails-explain(.cmd)`、`bin/ai-snap(.cmd)` 与 `skills/deep-research/SKILL.md`。

随时通过 `rottie status`（100% 只读）查看安装与运行态，或运行 `.\uninstall.ps1`、`./uninstall.sh`、`rottie uninstall` 执行归属安全的三端干净卸载（加 `--remove-skills` 可一并移除随套件安装的全局技能）。

---

## 二、三端部署明细

| 客户端 | 安装器做的事 | 接线与生效方式 |
| :--- | :--- | :--- |
| **Antigravity** | 部署 `guardrails/` 内核 + 4 钩子 + `bin/guardrails-lease(.cmd)` + `bin/guardrails-explain(.cmd)` + `bin/ai-snap(.cmd)` + `probes/` + `blind-review.py` + `clean-handoff` 与 `deep-research` 技能，自动写入 `~/.gemini/config/hooks.json`（`python -I -S -X utf8`）并幂等合并规则 | 自动接好（含防变砖重解析点预检）；重启客户端后四道门禁、7 表 SQLite 台账、租约、快照与规则全部生效。 |
| **Codex** | 部署全套内核、4 钩子、`bin/`（`guardrails-lease`、`guardrails-explain`、`ai-snap`）与 `probes/` 至 `$CODEX_HOME/hooks/guardrails-kit/`（默认 `~/.codex`）+ 全局技能 `clean-handoff` 与 `deep-research` 至 `~/.agents/skills/` + 幂等合并 `AGENTS.md` | 新会话加载规则；按下方示例合并 `$CODEX_HOME/hooks.json`，重启后在 `/hooks` 核对并**信任 4 项钩子**，再做无副作用冒烟测试（套件 Codex 适配器会将 `ask` 显式转为 `deny`）。 |
| **Claude Code** | 部署全套内核、4 钩子、`bin/`（`guardrails-lease`、`guardrails-explain`、`ai-snap`）与 `probes/` 至 `~/.claude/hooks/guardrails-kit/` + 全局技能 `clean-handoff` 与 `deep-research` 至 `~/.agents/skills/` + 幂等合并 `~/.claude/CLAUDE.md` | 新会话加载规则；按下方示例合并 `~/.claude/settings.json`（已补齐 Windows `PowerShell` 工具及 `"onFailure": "block"`）。 |
| **Cursor** | 部署全套内核、4 钩子、`bin/` 与 `probes/` 至 `~/.cursor/hooks/guardrails-kit/` + 幂等合并规则至 `~/.cursor/rules/rottie-guardrails.md` | 新会话加载规则；按下方示例写入 `~/.cursor/hooks.json`（`version: 1`，支持 `failClosed: true`），重启 Cursor 即生效。 |

---

## 三、Codex 与 Claude Code 完整 JSON 接线示例

> 将 `<HOME>` 替换为你的用户主目录并**统一使用正斜杠**（例如 Windows 下填 `C:/Users/Alice`，切勿直接粘贴反斜杠 `\U` 导致 JSON 语法报错；保留转义双引号 `\"` 以兼容含空格路径），并将 `<PYTHON>` 替换为 Windows 下的 `python` 或 macOS/Linux 下的 `python3`。

Windows 上的 Codex 若使用 PowerShell 执行钩子，指定解释器绝对路径时，请把整个 `<PYTHON>` 替换为 `& 'C:/Program Files/Python312/python.exe'`，路径换成实际值。引号前的 `&` 必须保留。修改后请在 `/hooks` 中重新核对信任。

### Codex（`$CODEX_HOME/hooks.json`，默认 `~/.codex/hooks.json`）

保存后重启 Codex 并在 `/hooks` 中信任 4 项钩子。若设置了自定义 `CODEX_HOME`，请将下方所有 `<HOME>/.codex` 替换为实际 `CODEX_HOME` 的绝对路径，并统一使用正斜杠：

```json
{
  "hooks": {
    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/anti_drift_hook.py\" --host codex" }] }],
    "PreCompact": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/anti_drift_hook.py\" --host codex" }] }],
    "PostCompact": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/anti_drift_hook.py\" --host codex" }] }],
    "PreToolUse": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/self_protect_hook.py\" --host codex" }] }],
    "PostToolUse": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/post_tool_ledger.py\" --host codex" }] }],
    "Stop": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/stop_verify_gate.py\" --host codex" }] }]
  }
}
```

### Claude Code（`~/.claude/settings.json`）

合并进顶层 `"hooks"` 字段（`"onFailure": "block"` 适用于 Claude Code v2.1.295+）：

```json
{
  "hooks": {
    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/anti_drift_hook.py\" --host claude_code" }] }],
    "PreCompact": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/anti_drift_hook.py\" --host claude_code" }] }],
    "PostCompact": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/anti_drift_hook.py\" --host claude_code" }] }],
    "PreToolUse": [{ "matcher": "^(Bash|PowerShell|Write|Edit|MultiEdit|NotebookEdit|mcp__.*)$", "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/self_protect_hook.py\" --host claude_code", "onFailure": "block" }] }],
    "PostToolUse": [{ "matcher": ".*", "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/post_tool_ledger.py\" --host claude_code" }] }],
    "PostToolUseFailure": [{ "matcher": ".*", "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/post_tool_ledger.py\" --host claude_code" }] }],
    "Stop": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/stop_verify_gate.py\" --host claude_code" }] }]
  }
}
```

### Cursor（`~/.cursor/hooks.json`）

写入全局 `~/.cursor/hooks.json`（或项目级 `.cursor/hooks.json`），保存后重启 Cursor 即可生效：

```json
{
  "version": 1,
  "hooks": {
    "beforeSubmitPrompt": [{ "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.cursor/hooks/guardrails-kit/anti_drift_hook.py\" --host cursor" }],
    "preToolUse": [{ "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.cursor/hooks/guardrails-kit/self_protect_hook.py\" --host cursor", "failClosed": true }],
    "postToolUse": [{ "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.cursor/hooks/guardrails-kit/post_tool_ledger.py\" --host cursor" }],
    "stop": [{ "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.cursor/hooks/guardrails-kit/stop_verify_gate.py\" --host cursor" }]
  }
}
```
