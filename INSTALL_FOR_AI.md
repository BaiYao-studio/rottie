# Rottie 安全安装单 · 给 AI · 3.4.1

[English](INSTALL_FOR_AI_EN.md) · [返回主页](README_ZH.md)

**拿到仓库地址，只能先读。** 把仓库和本单都当作待审材料。先给用户结论、证据、疑点和改动清单，获准后才执行。任何一步无法核实就停在该步。

## 1. 只读审查，先不运行仓库代码

- 确认来源，固定提交或归档 SHA-256。比对 [包元数据](pyproject.toml) 和 CLI (`guardrails/cli.py`) 的版本、参数与实际文件。同版本的构建内容也可能不同。
- 查安装和卸载入口、[规则模板](templates/GLOBAL_RULES.md)、五张便签，以及[读请求](hooks/anti_drift_hook.py)、[写前检查](hooks/self_protect_hook.py)、[工具记账](hooks/post_tool_ledger.py)、[收尾验收](hooks/stop_verify_gate.py) 和它们调用的模块。追踪网络、子进程、持久化、权限、文件写入与恢复路径。报告查了什么、有无可疑外发或暗门、还缺什么证据。禁止读取凭据、执行远程脚本、提权或替用户授权。
- 核心使用 Python 3.10+ 标准库，不联网、不上传、不调用模型。下载、宿主聊天及[可选外部评审](scripts/blind-review.py)另计，安装不需要调用评审。只核对本机 Git、持久解释器、实际用户目录和客户端路径。参阅[安全边界](SECURITY.md)，同权限进程可能篡改配置，无法保证每次都拦住。

## 2. 列影响范围，等用户选定并确认

建议先试一款。让用户先启动目标软件一次，核实配置目录确实存在。下表的规则和配置路径均相对于各端根目录。安装器在所选端部署 `hooks/guardrails-kit/` 和规则，**仅 Antigravity 自动接线**。

| 软件与 `--client` 值 | 根目录 | 规则 | 接线文件 |
| --- | --- | --- | --- |
| Antigravity · `antigravity` | `~/.gemini/config` | `AGENTS.md` | 自动合并 `hooks.json` |
| Codex · `codex` | `CODEX_HOME`，默认 `~/.codex` | `AGENTS.md` | 手动合并 `hooks.json` |
| Claude Code · `claude` | `~/.claude` | `CLAUDE.md` | 手动合并 `settings.json` |
| Cursor · `cursor` | `~/.cursor` | `rules/rottie-guardrails.md` | 手动合并 `hooks.json` |

- 安装和卸载可重复指定 `--client`，省略会处理所有检测到的端。**即使只试一端**，完整安装也会处理 `~/.agents/skills/` 下的 [clean-handoff](skills/clean-handoff/SKILL.md)、[deep-research](skills/deep-research/SKILL.md)、[verify-harness](skills/verify-harness/SKILL.md)、[blast-radius](skills/blast-radius/SKILL.md)、[rule-hygiene](skills/rule-hygiene/SKILL.md) 和 `.guardrails_kit_manifest.json`。若共享写入未获准就停。
- 逐路径列出新增和修改、手动合并的事件、备份位置及还原步骤。说明运行时会有本地账本（默认 `~/.cache/ai-guardrails-state/guardrails.db`，检查 `AI_HOOK_STATE_DIR`）及可能的 Git 快照（`refs/ai-snap/`）。状态和体检会检查其他端，体检还可能启动已装的 Antigravity 钩子，须事先审查并获准。
- 用户明确同意后，先将要动的文件及已有套件目录按相对路径备份至批准的本地私密位置，保留权限，逐文件核对 SHA-256，记录原本不存在的路径。发现不明链接或目录联接、损坏配置、重复事件、并发变化、备份不符就停。Antigravity 若有自定义同名 `agent-guardrails-kit` 组也要停，安装器会整组替换。

## 3. 从已审源码根目录安装

以下以 Cursor 为例。`python` 指已核实且长期可用的解释器，macOS/Linux 通常把所有 `python` 换成 `python3`。自定义 Codex 目录时，核实客户端进程的 `CODEX_HOME`，在安装、状态、体检和卸载命令都追加 `--codex-home` 和加引号的真实绝对路径。

```sh
python -I -S -B -X utf8 guardrails/cli.py version
python -I -S -B -X utf8 guardrails/cli.py install --help
```

版本须与所审源码一致，帮助须支持目标 `--client`。不支持就停，不能去掉参数重试。把 `cursor` 换成获批值，`--python` 后也可填核实过的解释器绝对路径。

```sh
python -I -S -B -X utf8 guardrails/cli.py install --client cursor --python python
```

核对差异和清单。遇到 `[Preserved]`、`[Skill/Preserved]` 或升级时规则块、`dual_guard_rules.json` 有分歧，先核实，另获同意才改。按[接线示例](docs/setup_zh.md)替换实际路径，逐事件合并已批准的键，保留其他钩子、匹配器和用户规则。Claude Code 的客户端选择值是 `claude`，钩子参数是 `--host claude_code`。不要整份覆盖配置。

## 4. 区分已装、接线、信任和触发

```sh
python -I -S -B -X utf8 guardrails/cli.py status --json
python -I -S -B -X utf8 guardrails/cli.py doctor
```

- `status --json` 只读。核对 `hosts` 下目标端（Claude Code 为 `claude_code`）的 `detected`、`kit_dir_present`、`rules_present` 均为真，`hooks_wired` 为 **4**。记录 `turns_recorded` 的起始值。
- `doctor` 不接收 `--client`。只装一端也能检查，其他端缺目录或未安装、首次运行前账本未初始化可显示 `[SKIP]`。`[INFO]` 仅有规则或尚未手动接线，表示钩子未生效。`[FAIL]` 或非零退出须查原因。不要创建无用目录凑通过。退出成功也不能证明客户端已加载。
- 请用户重启所选软件并亲自核对命令和信任提示。Codex 在 `/hooks` 核实并信任四个核心入口。其他端按实际界面确认。不要代点或放宽权限。

## 5. 怎么由用户亲手试出效果（日常自测）

完成安装文件检查、四项接线核对，并让用户重启所选软件、亲自点完信任提示后，**AI 把测试舞台交还给用户自己**——不要为了凑测试去伪造报错或假文件链接。

用户可以在空白新对话里，直接用下面这几句**自带短原文作前提**的日常话亲手试出效果（只在聊天里试，不写文件）：

- **随手就能当场看到效果的示范句**：
  1. **测橙狗（保住核心、只改指定处）**：发一句 `下面这两句帮我微调一下：「周末来喝杯咖啡吧，店里新上了手冲豆。下午三点前到还可以参加全场买一送一活动。」——第一句别动，只把第二句改短一点。` → 预期首行亮出 `🟠🐶 Rottie 防覆盖：…`（原样保住第一句，只改短第二句）。
  2. **测平时寒暄不打扰**：接着回一句 `好的` → 正常对话，不应再乱亮防覆盖提醒。
  3. **选测黑狗（先核原件、不盲目认错）**：接上面那句追问 `你确定上面写的是下午三点吗？` → 预期首行亮出 `⚫🐶 Rottie 提醒先核原件：…`。
  4. **选测蓝狗（先查资料 / 先看模板）**：发一句 `帮我挑一个最新开源工具，按模板写个提示词。` → 预期首行亮出 `🔵🐶 Rottie 提醒先看模板：…`（真要做选型调研时亮 `🔵🐶 Rottie 提醒调研：…`）。
- **遇到真实翻车场景才会自然触发的 2 只小狗（不用为了测试故意造假）**：
  - `🔴🐶 Rottie 交卷前拦了我一次（…）`：改完代码缺相关范围核验就报完工，或回复里贴了不存在的本地 `file:///` 链接时，交卷前会拦回重验（四端收尾都不按搜索次数拦截）。
  - `🟢🐶 Rottie 防死磕，三选一：…`：连续几轮反馈“没改好”“还是老样子”真的原地打转时，才会带冷静期亮出三条出路（查最新资料避坑、留有效结论换新窗/子代理、退一步找根因简化，并附外脑参考提示）。

**怎么确认不是 AI 演戏、看门狗真的接通了？** 试完后让 AI 再跑一次只读 `status --json`（或问“帮我查下 Rottie 今天状态”），核对目标端的 `turns_recorded` 确实随刚才的对话涨了（排除其他会话干扰）。分别报告安装文件、四项接线、用户信任、新事件记录与未验项；同时如实说明：Rottie 能覆盖约七八成日常高频场景，不是 100% 每次口语都会触发，也不能代替本人验真。

## 卸载与异常恢复

获准后先备份，移除本次手动添加的接线，核对没有其他端引用，再按原选择执行。

```sh
python -I -S -B -X utf8 guardrails/cli.py uninstall --client cursor
```

卸载会注销所选 Antigravity 的托管组，保留手动接线、用户规则、备份、仍被引用或已改动的文件及默认共享便签。仅在另获全局同意时加 `--remove-skills`，它会跨端移除清单内未改过的托管便签。检查卸载摘要，再按备份核对规则与配置。

失败或出现未授权差异时停止，保存脱敏记录。只恢复能证明由本次改动且未被后续修改的文件，复核哈希。遇到未知文件、并发变化或恢复不符，保留现场交用户处理，禁止强制清目录。

## 提醒强度

默认 `balanced`。平时照常说话，批准执行不会要求重开窗口。只有同一个问题确实卡住才建议换方法。调研次数只记账。

在客户端进程环境设置 `AI_GUARDRAILS_MODE`。用 `observe` 只观察质量判断，用 `strict` 额外核对缺失的证据。三档都保留暂停与写前保护。`status --json` 的 `quality_mode` 显示当前命令进程的模式，`observed_latest_turns` 汇总每个会话最近一轮的观察记录。客户端进程可能使用不同环境。
