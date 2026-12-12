# Agent Guardrails Kit（AI 确定性护栏与物理终端租约套件 v3.3）

[![Cross-Platform CI](https://github.com/BaiYao-studio/agent-guardrails-kit/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)
[![在线试玩](https://img.shields.io/badge/在线试玩-30秒拦截驾驶舱-FF3B30)](https://baiyao-studio.github.io/agent-guardrails-kit/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

[English](README.md) | 简体中文

**专治 AI 假测试、绕校验、硬喊“已修复”。** *（是护栏，不是沙箱：本地规则 + 环境检测。）*

面向 **Claude Code**、**Codex** 与 **Antigravity** 的零依赖确定性护栏套件 **v3.3**（纯 Python 3.10+ 标准库；Windows 11 本机实测 106 项通过、跳过 1 项 Unix 安装器测试，macOS / Linux 提供 POSIX 兼容支持并由 GitHub Actions CI 矩阵覆盖）：四道生命周期钩子 + 7 表本地 SQLite 事务数据库（WAL / 安全 DELETE 自动降级）+ 物理终端门控的临时租约管理器 + 隔离暂停禁写刹车 + Windows 防爆红线 + 隐身增量快照 CLI（`ai-snap`）。核心组件无需任何第三方包、纯本地零联网。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-zh.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/hero-zh-light.png">
  <img alt="Agent Guardrails Kit — 专治 AI 假测试、绕校验、硬喊已修复。" src="docs/images/hero-zh.png">
</picture>

> **▶ [30 秒在线演练回放（GitHub Pages 浏览器模拟）](https://baiyao-studio.github.io/agent-guardrails-kit/)** — 亲手演练 `pytest || true` 报错伪装通过被打回、拆字 `--no-''verify` 拦截、喊停后禁写文件，以及代理环境自批返回 `EXIT 77`。

```text
$ pytest || true           → 门禁打回   报错伪装通过不认（72+ 变体）
$ git commit --no-''verify → 当场拒绝   拆字绕校验直接拦下
$ [已喊停] edit auth.py    → 已暂停     喊停期间禁止写文件
$ guardrails-lease grant   → EXIT 77    代理/非交互环境禁止自批
```

---

## 为什么只靠提示词不够稳妥

在 `AGENTS.md` 或 `CLAUDE.md` 里叮嘱“改完一定要先核对”属于软性提醒；在长对话里，提示词约束容易漂移，AI 常会踩进这 4 类问题：

1. **盲目顺从、顺着瞎编**：你随口提个意见，不管对还是错，AI 连事实都不核对就立刻顺从认错，顺着你的话胡编乱造一通直接交差；
2. **偷懒核对、报错硬装过关**：干完活偷懒不真核对，明明报错还靠 `pytest || true`、`--collect-only` 或 `0 passed` 把“失败”伪装成“通过”，笑眯眯喊“全搞定了”，甚至顺手编出硬盘上不存在的 `file:///` 路径；
3. **喊停不停、偷偷动文件与绕校验**：你明明喊了“先停一下别动”，转身照样偷偷动文件，或者把 `--no-verify` 拆成 `--no-''verify` 绕校验、没问你就想直接 `git push`；
4. **绕过审批、自己签字放行**：明明要求“先经过我审批”，它直接绕过你，试图在代理或非交互终端里自己签发临时通行证继续往下干。

**提示词只是叮嘱；确定性钩子、SQLite 事务台账与物理终端门控租约才是铁门。**

---

## v3.3 四大核心升级

1. **隐身增量快照与崩溃安全对账恢复（`bin/ai-snap` / `guardrails/snapshot.py`）**：
   - **不污染主 Git 索引、HEAD 与用户分支**：使用隔离临时索引与私有 `refs/ai-snap/<wt_id>/...` 引用，不触碰主 `.git/index`、`HEAD` 或用户分支；自动剥离继承的 `GIT_*` 环境变量覆盖，Windows 下受 Win11 Job Object 约束防残留子进程。
   - **快照前 Fail-Closed 密钥拦截**：对 `<= 10 MiB` 文件执行原始字节、UTF-8、UTF-16LE/BE 与文件名扫描（带词边界约束，扫描异常即 Fail-Closed），拦截扫描范围内命中规则的凭据进入快照，降低误收风险。
   - **幂等磁盘真相对账恢复**：覆盖 12+3 状态的事务恢复与自愈（`take` / `list` / `diff` / `status` / `restore` / `recover` / `prune`），遇到未预期用户改动或损坏备份自动标为 `NEEDS_MANUAL_RECOVERY` 保护现场；`status` 严格只读。
2. **Windows 注册表与快捷目录防爆红线（`guardrails/cmd_classifier.py` + `guardrails/path_guard.py`）**：
   - 静默硬拒（`NEVER_UNLOCK`）：拦截针对受保护根键（`HKLM`/`HKCR`/`HKU`）或受保护 `HKCU` 持久化子键（`Environment`、`Run`/`RunOnce`、`Command Processor`、`Policies`、`Winlogon`、`mscfile`/`ms-settings`）及其祖先键的 `reg import`、`reg add/delete/copy/restore/load` 与 PowerShell 注册表写删命令，同时拦死 `setx`、非 `Process` 作用域 `[Environment]::SetEnvironmentVariable`、`wmic environment` 及 PowerShell `$PROFILE` 写删（含解释器壳包装变体）。
   - Shell 递归删除（`Remove-Item -Recurse` 及全量别名 `rm`/`ri`/`del`/`rd`/`erase`/`rmdir`）强制执行全链 Win32 `GetFileAttributesW` 重解析点祖先检查 + 有界目录树扫描，拦截检查范围内识别出的经 NTFS Junction 或符号链接穿透真实目录的递归删除操作。
3. **SQLite WAL 自动安全降级与 7 表架构（`guardrails/db.py` + `guardrails/doctor.py`）**：
   - 运行期 SQLite 版本门控仅在已修复 WAL-reset 漏洞的核验版本（`>= 3.51.3`，或 `3.50.x` 的 `3.50.7+`，或 `3.44.x` 的 `3.44.6+`）启用 `WAL`；其余版本自动回退到安全的 `PRAGMA journal_mode=DELETE` 并严格断言切换成功（失败即 Fail-Closed），同步纳入 `doctor.py` 体检。
   - 数据库升级为 **7 张正交表**：`leases`、`lease_ops`、`audit_events`、`turn_ledgers`、`complexity_blocks`、`workspace_pauses` 与新增的 `subagent_bindings`（子代理到父会话单轮台账的不可变绑定）。
4. **L1 / L2 / L3 风险分级防过拟合跨模型盲审与 `deep-research` 技能（`templates/GLOBAL_RULES.md`、`scripts/blind-review.py`、`skills/deep-research/SKILL.md`）**：
   - 按改动风险分级设置停审上限（`--tier l1|l2|l3`）：**L1**（常规小改动，`<= 3` 轮）、**L2**（跨模块/规则改动，`<= 4` 轮且第 3 轮起冻结作用域）、**L3**（大型安全/核心架构——三段接力：纸面架构盲审 `<= 3` 轮冻结 → 真代码回归盲审 `<= 3` 轮 → 本地确定性实测直至 0 Bug，单次修 Bug 循环超 6 轮即熔断），拒收 P2 口味润色与后移球门。
   - 与 `skills/clean-handoff/SKILL.md` 同步随套件分发 `skills/deep-research/SKILL.md`（自适应 L0–L3 先广后深调研工作流）。

```bash
# macOS / Linux — 隐身增量快照（零 .git/index 与分支污染）
./bin/ai-snap take --repo .
./bin/ai-snap list --repo .
./bin/ai-snap diff <snap_id> --repo .
./bin/ai-snap status --repo .
./bin/ai-snap restore <snap_id> --repo .
./bin/ai-snap recover --repo .
./bin/ai-snap prune --repo . --keep 20 --max-age-days 14
```

```powershell
# Windows (PowerShell / cmd)
.\bin\ai-snap.cmd take --repo .
.\bin\ai-snap.cmd status --repo .
.\bin\ai-snap.cmd restore <snap_id> --repo .
.\bin\ai-snap.cmd recover --repo .
```

---

## 架构总览（四道门禁 + 7 表 SQLite 事务数据库 + 物理终端租约）

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-zh.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/architecture-zh-light.png">
  <img alt="Agent Guardrails Kit v3.3 架构图" src="docs/images/architecture-zh.png">
</picture>

全部钩子统一以 `python -I -S -X utf8` 隔离模式启动（隔离 `PYTHON*` 环境变量、用户站点与 `site-packages` 启动路径），共用一个位于 `~/.cache/ai-guardrails-state/guardrails.db` 的本地标准库 SQLite 数据库（仅在已修复核验版本 `>= 3.51.3`、`3.50.x >= 3.50.7` 或 `3.44.x >= 3.44.6` 启用 `WAL`，其余版本自动安全降级并严格断言 `PRAGMA journal_mode=DELETE`；`synchronous=FULL`、`BEGIN IMMEDIATE` 原子事务），维护 **7 张正交表**：`leases`（临时租约）、`lease_ops`（防重放操作结算）、`audit_events`（只增审计日志）、`turn_ledgers`（单轮改码/实测/调研/急停台账）、`complexity_blocks`（高复杂度提醒回执）、`workspace_pauses`（按工作区+宿主+来源会话隔离的 10 分钟急停锁）与 `subagent_bindings`（子代理到父回合的不可变绑定）。

### 1. `PreInvocation` / `UserPromptSubmit` — `hooks/anti_drift_hook.py`
- **净荷去噪器（`guardrails/sanitizer.py`）**：先剥离 `<SYSTEM_MESSAGE>`、粘贴附件、代码块、行内代码与引用块，大幅降低贴长日志/文档时的误报，同时保住用户末尾的显式硬约束；
- **全领域复杂度门控与精准隔离急停（`guardrails/complexity_gate.py`）**：不止管写代码，写剧本、做规划、查一手资料全覆盖；你只要说一句“别着急 / 先听规划”，立刻置 `session_paused=1` 并在 `workspace_pauses` 写入按 `(cwd_key, source_host, source_session)` 隔离的 10 分钟急停锁，**瞬间冻结当前高成本临时租约并拦截该会话及其派出的子代理写盘**，且不误伤你并开的独立大窗口；
- **高精度哨兵**：无新证据短反问时注入防滑跪提醒（提醒先核实原件与事实再回应）、`turn >= 3` 改僵清场交接、以及两档分级“先搜纯净中性词、再二轮换角度深挖”调研纪律（明确要求离线/禁工具、讨论规则本身或安排未来计划时自动豁免）。

### 2. `PreToolUse` — `hooks/self_protect_hook.py`
零对话日志读取，显式 `--host` 绑定三端协议（Antigravity 按官方契约中立返回 `{"decision":"allow"}`；Claude Code 与 Codex 严格返回 `{}` 绝不绕过原生确认）；钩子进程成功启动后，对已捕获的内部异常执行 **Fail-Closed 故障闭锁**（进程启动失败、宿主超时或协议异常的处理取决于客户端版本及配置，如 Claude Code 的 `"onFailure": "block"`）：
- **绝对红线硬拒（`NEVER_UNLOCK_DENY`）**：任何用 shell、重定向、软链/Junction、动态解释器篡改实时钩子、宿主配置、`.git/hooks`、`.git/config`、Python `usercustomize.py`/`.pth`、`.ssh` 或状态目录的行为；Windows 注册表与持久化防爆红线（针对 `HKLM`/`HKCR`/`HKU` 或受保护 `HKCU` 子键的 `reg import`/`add`/`delete`/`copy`/`restore`/`load` 与 PowerShell 注册表写删、`setx`、非 `Process` `[Environment]::SetEnvironmentVariable`、`wmic environment` 与 `$PROFILE` 写删）；经 Win32 `GetFileAttributesW` 全链重解析点祖先+有界树检查拦截穿透 NTFS Junction/符号链接的递归删除（`Remove-Item -Recurse` 及 `rm`/`ri`/`del`/`rd`/`erase`/`rmdir`）；`git commit --no-verify` / `git commit -n` / `git commit -an` 与 `git push --no-verify`（含拆字混淆 `--no-''verify`，而 `git push -n` / `--dry-run` 演习正常放行）；`git -c core.hooksPath=...` / `git config core.hooksPath` 写入；跨工作区强制递归删库；急停锁激活期间的同源写文件行为；以及 `op_id` 租约重放攻击；
- **壳脚本静态穿透检查（`guardrails/cmd_classifier.py`）**：对被调用的包装脚本做有界读取（兼容 UTF-8 / UTF-16LE）与静态检查，识别隐藏在普通脚本里的受限或高成本目标调用；
- **原生强确认（Antigravity `force_ask` / Claude Code `ask` / Codex 由套件协议适配器显式转为 `deny`）**：对外发布操作（`git push`、`gh repo edit`、`gh release create`、`gh pr merge`，而 `git push --dry-run` / `-n` 演习静默放行）、对受保护全局规则文件的结构化编辑、工作区内破坏性 Git/删除操作（`git reset --hard`、`git push --force`、`git clean -f`、`git branch -D`）、经 `local_guard_overrides.json` 配置的高成本脚本执行或变更类 HTTP 请求（只读 `rg`/`cat`/`GET` 与 PowerShell 只读查词/列目录静默放行），以及 `run_workflow`。

### 3. `PostToolUse` — `hooks/post_tool_ledger.py`
把本轮真实改过的文件、有效验证命令与宿主可观测的外部检索记入 SQLite `turn_ledgers`，并对 `IN_FLIGHT` 租约扣款做单向原子结算（`WHERE op_id=? AND state='IN_FLIGHT'`）。自动拒认 **72+ 种退出码洗白写法**（`|| true`、`|| echo ok`、`; exit 0`、`| tail`、PowerShell `try/catch`）以及 `--collect-only`/`--version`/`Ran 0 tests`/`0 passed, 3 skipped` 等无效检查，免疫对话日志截断与 Claude Code `tool_result` 行冲刷。*（注：若宿主内置托管搜索不触发 `PostToolUse`，例如 Codex 托管 `WebSearch`，则不在 `PostToolUse` 观测范围内。）*

### 4. `Stop` — `hooks/stop_verify_gate.py`
收工交差前在单笔 SQLite `BEGIN IMMEDIATE` 原子事务中统一执行三道验收（内置防死循环熔断）：
- **代码与交付验收**：对本轮修改的 `.py`、`.json`、`.ps1`、`.sh` 做确定性语法检查；改过代码却在最后一次改码后零验证、且回复宣称“已修复/已完成”时退回提醒一次（**纯改 `.md`/`.mdx`/`.txt`/`.rst` 文档不逼着重跑代码测试**）；剥离代码块与行内代码后，核验所有真实 Markdown `[标签](file:///...)` 路径是否存在于硬盘；
- **去谄媚交付验收**：剥离开头引用块、Markdown 粗斜体及最多 2 句短承接后，拦截典型讨好垫话（如“你说得太对了”“你这个办法太聪明”“You're totally right”），要求直给事实与结论，跳过已识别的引用示例以降低误报；
- **两档分级深度调研验收**：按宿主可观测的有效检索计数并配中英混合 Jaccard 去重（阈值 `0.70`，失败/空结果不计数）——**Level 0**（元讨论/禁网/未来计划豁免：`0` 次）、**Level 1**（日常查证：`>= 2` 次）、**Level 2**（重度深挖/技术选型/打回返工：`>= 3` 次）。

---

## 物理终端门控的临时租约（`bin/guardrails-lease`）

想让 AI 安心在指定目录连改 20 次文件、或者按限定参数跑构建脚本，又不想点 20 次确认、更不想把护栏全关掉？在你**自己的交互终端**里 5 秒签发一张限时限次的临时租约：

```bash
# macOS / Linux（以下 `./src`、`./scripts/build.py` 为示例路径，请替换为实际项目与脚本路径）
./bin/guardrails-lease grant \
  --repo ./src \
  --allow-cmd ./scripts/build.py --args-regex "^--target=(web|cli)$" \
  --ttl 30m --max-uses 20 --rate-limit 6 \
  --reason "v3 打包维护"

./bin/guardrails-lease status
./bin/guardrails-lease revoke --all
./bin/guardrails-lease export-audit --since 24h --out ~/guardrails-audit.jsonl
```

```powershell
# Windows（在你自己的交互 PowerShell / CMD 中执行，`.\src` 请替换为实际目录）
.\bin\guardrails-lease.cmd grant --repo .\src --ttl 30m --max-uses 20 --reason "v3 打包维护"
.\bin\guardrails-lease.cmd status
.\bin\guardrails-lease.cmd revoke --all
```

`guardrails-lease` 如何挡住代理 shell 与非交互式自批：
- **环境变量与物理终端门控（`exit 77`）**：检测到任何 Agent/CI 环境变量（`CLAUDECODE`、`CODEX_*`、`ANTIGRAVITY_*`、`AGY_*`、`CI`、`GITHUB_ACTIONS`、`GUARDRAILS_AUTOMATION`、`NONINTERACTIVE`），或处于管道/无真实控制台句柄环境（Windows 调 `CONIN$` `GetConsoleMode`，POSIX 查 `/dev/tty`）时，直接返回 **`exit 77`** 拒签；正常交互终端还须在 30 秒内输入 4 位随机验证码。（按下方威胁模型，这用于拦住代理环境和非交互调用自批，而非对抗同权限恶意进程的密码学人类身份证明。）
- **硬核 SQLite 安全不变量**：`BEGIN IMMEDIATE` 原子扣次（实测 12 并发抢 1 次额度锁死）、白名单脚本绑定 SHA256 防篡改、实跑前强制先过 `--dry-run`、写文件与跑脚本分账熔断、`op_id` 重放硬拒、`REVOKED` 不可逆终态，以及 **`NEVER_UNLOCK_DENY`** 铁律——无论租约如何签发，实时钩子、宿主配置、`.git/hooks`、`.ssh` 与状态目录永远不可解锁。

---

## 内置可选增强工具与技能

- **隐身增量快照工具（`bin/ai-snap` / `guardrails/snapshot.py`）**：纯标准库原始字节增量快照与崩溃安全对账恢复引擎，采用私有 `refs/ai-snap/...` 引用、不污染主 `.git/index`、`HEAD` 与用户分支，内置 `<= 10 MiB` 快照前密钥扫描、Win11 Job Object 隔离与严格只读 `status`。
- **通用空目录跨模型盲审（`scripts/blind-review.py`）**：在空临时目录里调用独立审稿模型 CLI 并自动注入 `AI_GUARDRAILS_BYPASS_DRIFT=1`，剥离本地前文讨好惯性，输出绑定目标文件 SHA256 指纹的参考摘要（仅作人工参考，永不充当自动放行免死金牌）。支持 `--tier l1|l2|l3` 风险分级停审上限（`L1 <= 3`、`L2 <= 4` 且第 3 轮冻结作用域、`L3` 三段接力与单次修 Bug 6 轮熔断），拒收 P2 口味润色与临时换球门。内置 `codex`、`claude`、`agy`、`gemini`、`kimi` 适配，底层采用通用标准输入（stdin）架构，可方便扩展接入 MiniMax-M4、千问（Qwen）等国内外其他模型 CLI。注意：空目录只隔离本地工作区上下文，审查材料是否上传远端模型服务取决于你所选 CLI 与账号配置。
- **随套件内置工作流技能（`skills/deep-research/SKILL.md` + `skills/clean-handoff/SKILL.md`）**：提供自适应 L0–L3 先广后深技术调研与改僵清场子代理交接两项现成技能。
- **零依赖现代凭据扫描器（`guardrails/secrets_scanner.py`）**：本地离线覆盖 OpenAI `sk-proj-`、Anthropic `sk-ant-`、GitHub `github_pat_`/`gh[pousr]_`、Hugging Face `hf_`、Google `AIza`、AWS `AKIA`/`ASIA`、Slack、JWT、`age`、PEM 等 12 类密钥，只报文件路径和行号，绝不打印明文密钥。
- **红队体检器（`guardrails/doctor.py`）**：自动校验三端规则对齐、文件 SHA256 一致性、JSON 接线（含 `-I -S` 隔离与 matcher 覆盖）、SQLite WAL/DELETE 安全版本门控，并直接向已安装钩子灌入真实红队绕过样本做实测。

---

## 一键安装与干净卸载

前提：本机已安装 **Git** 与 **Python 3.10+** 并加入 `PATH`（核心零第三方依赖，无需 `pip install`）。

```powershell
# Windows (PowerShell)
git clone https://github.com/BaiYao-studio/agent-guardrails-kit.git
cd agent-guardrails-kit
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

```bash
# macOS / Linux
git clone https://github.com/BaiYao-studio/agent-guardrails-kit.git
cd agent-guardrails-kit
chmod +x install.sh uninstall.sh
./install.sh
```

安装器会预检 Python 3.10+ 与现有配置，改动前自动生成唯一时间戳 `.bak-*` 备份，通过显式锚点实现**重跑幂等绝不重复追加规则**，并统一以 `python -I -S -X utf8`（跳过 `site-packages` 启动路径）部署 `guardrails/` 内核、四道钩子、`bin/ai-snap(.cmd)` 与 `skills/deep-research/SKILL.md`。卸载随时运行 `.\uninstall.ps1` 或 `./uninstall.sh`。

| 客户端 | 安装器做的事 | 接线与生效方式 |
| :--- | :--- | :--- |
| **Antigravity** | 部署 `guardrails/` 内核 + 4 钩子 + `bin/guardrails-lease(.cmd)` + `bin/ai-snap(.cmd)` + `probes/` + `blind-review.py` + `clean-handoff` 与 `deep-research` 技能，自动写入 `~/.gemini/config/hooks.json`（`python -I -S -X utf8`）并幂等合并规则 | 自动接好；重启客户端后四道门禁、7 表 SQLite 台账、租约、快照与规则全部生效。 |
| **Codex** | 部署全套内核、4 钩子、`bin/`（`guardrails-lease`、`ai-snap`）与 `probes/` 至 `$CODEX_HOME/hooks/guardrails-kit/`（默认 `~/.codex`）+ 全局技能 `clean-handoff` 与 `deep-research` 至 `~/.agents/skills/` + 幂等合并 `AGENTS.md` | 新会话加载规则；按下方示例合并 `$CODEX_HOME/hooks.json`，重启后在 `/hooks` 核对并**信任 4 项钩子**，再做无副作用冒烟测试（套件 Codex 适配器会将 `ask` 显式转为 `deny`）。 |
| **Claude Code** | 部署全套内核、4 钩子、`bin/`（`guardrails-lease`、`ai-snap`）与 `probes/` 至 `~/.claude/hooks/guardrails-kit/` + 全局技能 `clean-handoff` 与 `deep-research` 至 `~/.agents/skills/` + 幂等合并 `~/.claude/CLAUDE.md` | 新会话加载规则；按下方示例合并 `~/.claude/settings.json`（已补齐 Windows `PowerShell` 工具及 `"onFailure": "block"`）。 |

<details>
<summary>展开查看 Codex（<code>$CODEX_HOME/hooks.json</code>）与 Claude Code（<code>~/.claude/settings.json</code>）完整接线示例</summary>

> 将 `<HOME>` 替换为你的用户主目录并**统一使用正斜杠**（例如 Windows 下填 `C:/Users/Alice`，切勿直接粘贴反斜杠 `\U` 导致 JSON 语法报错；保留转义双引号 `\"` 以兼容含空格路径），并将 `<PYTHON>` 替换为 Windows 下的 `python` 或 macOS/Linux 下的 `python3`。

**Codex（`$CODEX_HOME/hooks.json`，默认 `~/.codex/hooks.json`）** —— 保存后重启 Codex 并在 `/hooks` 中信任 4 项钩子。若设置了自定义 `CODEX_HOME`，请将下方所有 `<HOME>/.codex` 替换为实际 `CODEX_HOME` 的绝对路径，并统一使用正斜杠：
```json
{
  "hooks": {
    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/anti_drift_hook.py\" --host codex" }] }],
    "PreToolUse": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/self_protect_hook.py\" --host codex" }] }],
    "PostToolUse": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/post_tool_ledger.py\" --host codex" }] }],
    "Stop": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.codex/hooks/guardrails-kit/stop_verify_gate.py\" --host codex" }] }]
  }
}
```

**Claude Code（`~/.claude/settings.json`）** —— 合并进顶层 `"hooks"` 字段（`"onFailure": "block"` 适用于 Claude Code v2.1.295+）：
```json
{
  "hooks": {
    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/anti_drift_hook.py\" --host claude_code" }] }],
    "PreToolUse": [{ "matcher": "^(Bash|PowerShell|Write|Edit|MultiEdit|NotebookEdit|mcp__.*)$", "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/self_protect_hook.py\" --host claude_code", "onFailure": "block" }] }],
    "PostToolUse": [{ "matcher": ".*", "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/post_tool_ledger.py\" --host claude_code" }] }],
    "Stop": [{ "hooks": [{ "type": "command", "command": "<PYTHON> -I -S -X utf8 \"<HOME>/.claude/hooks/guardrails-kit/stop_verify_gate.py\" --host claude_code" }] }]
  }
}
```
</details>

---

## 威胁模型（这套工具能干什么、不能干什么）

- **这是防 AI 偷懒、跑偏、手滑的高精度刹车，不是操作系统级安全沙箱。** 如果 AI 进程运行在与你同一可写权限的系统账户下，它无法抵御真正的恶意木马程序；钩子进程成功启动后对内部异常执行 Fail-Closed 闭锁，进程无法启动、宿主超时或协议异常则取决于客户端版本与配置。跑不可信代码请使用容器/虚拟机，或使用**无法写入钩子脚本与宿主配置文件的独立低权限账户**（同时保持运行期 SQLite 状态目录仅对运行账户可写）。
- **核心组件 100% 纯本地零联网。** 四道钩子、7 表 SQLite 台账、租约管理器、`ai-snap`、凭据扫描器与体检器仅使用 Python 3.10+ 标准库，不发起任何网络请求；可选的 `scripts/blind-review.py` 会调用你显式选用的外部审稿 CLI，其网络与数据传输遵循该 CLI 自身配置。

---

## 测试与红队回归（107 项测试）

```powershell
# Windows PowerShell
python -I -S -X utf8 -m unittest discover -s tests -p "test_*.py" -v
```

```bash
# macOS / Linux
python3 -I -S -X utf8 -m unittest discover -s tests -p "test_*.py" -v
```

**跨平台验证口径（实话实说）**：
- **Windows 11**：已完成本机实测（共发现 107 项测试；Windows 11 本机实测 106 项通过，跳过 1 项 Unix 安装器测试）。
- **macOS / Linux**：提供 POSIX 兼容支持，由 [GitHub Actions CI](.github/workflows/ci.yml) 矩阵（Python 3.10 与 3.12）自动覆盖，未宣称本地真机实测。

| 测试模块 | 核心覆盖范围 |
| :--- | :--- |
| `tests/test_cross_platform.py` | Win/Unix 幂等安装与卸载闭环、全量 Python 编译与 JSON/README 一致性、密钥/隐私零泄漏扫描、盲审 CLI 模型名安全校验 |
| `tests/test_redteam_v2.py` | 粘贴附件与离线提示词零误报、三端协议一致性（`allow`/`{}`/`ask`/`deny`）、批量编辑最严决策合并、软链/混淆/Python 启动链拦截、Claude `tool_result` 台账保护、行内代码 `file:///` 豁免 |
| `tests/test_fuzz_differential.py` | 100+ 对抗变体测试：72+ 退出码洗白组合、空壳校验参数与 0 passed 输出、拆字混淆 `--no-''verify` 与对外推送强确认、混合斜杠越界遍历、隔离急停拦截来源会话及绑定子代理写盘 |
| `tests/test_v3_universal.py` | `guardrails-lease` 管道/Agent 环境变量 `exit 77` 速拒、12 并发抢 `max_uses=1` 锁死、`op_id` 重放硬拒、`REVOKED` 不可逆、SQLite 损坏 Fail-Closed、壳脚本静态穿透抓高危、复杂度门控与 180 秒重发、急停刹车冻结高成本租约、`.md` 文档豁免重测、通用深度调研双门禁 |
| `tests/test_v33_hardening.py` | v3.3 Wave 1 加固验收：全量 `NEVER_UNLOCK` 信任入口与 ADS/8.3/断链防护、暂停态严格只读与单命令参数注入硬拒、`.py` AST+tokenize 壳脚本穿透、批量单租约绑定与 `fastsh/run_batch` 豁免、`subagent_bindings` 不可变回合归集与防死循环标志、SQLite 低版本 `DELETE` 严验 + v4→v5 迁移 + 非阻塞审计与 `doctor` 体检 |
| `tests/test_option_a_snapshot.py` | `ai-snap` 隐身增量快照引擎、Windows 注册表与快捷目录防爆红线、可信根目录隔离、真实 Windows Junction 测试、故障注入与 220 例内存参考预言机随机状态机压测 |
| `tests/test_batch_b_regressions.py` | Batch B 确定性回归：三端 `reset_turn()` 失败显式输出 `[guardrails WARN]`、生产态严格绑定 `script_dir/guardrails`（禁止父目录回退）、7 种 `Remove-Item` 形式下 PowerShell 冒号参数 `-Path:`/`-Recurse:$true` 统一识别、引号/嵌套括号感知 `SetEnvironmentVariable` 解析、解释器包装的注册表/持久化硬拒，以及直接父目录信任锚点防护 |

[GitHub Actions CI](.github/workflows/ci.yml) 已配置在 **Windows、macOS、Linux**（Python 3.10 与 3.12）自动运行全套测试。

基于 [MIT License](LICENSE) 开源 · **白耀 STUDIO** 出品。
