# Rottie v3.4.2 架构、持续演进与 252 项隔离实测

[English](architecture.md) | 简体中文 · [返回首页](../README_ZH.md) · [客户端接线指南](setup_zh.md) · [安全与隐私说明](../SECURITY.md)

## Rottie 如何检查一次修改？

你说「只改网页标题，保留原来的配色。」

```mermaid
---
config:
  flowchart:
    wrappingWidth: 640
---
flowchart TB
    A("①　收到要求<br/>提醒只改网页标题") -.-> L
    B("②　动手之前<br/>检查高风险的操作") -.-> L
    C("③　改完以后<br/>记下改动和测试项") -.-> L
    D("④　交卷之前<br/>缺验证就退回补测") -.-> L
    L("本地账本 · SQLite　｜　记录本轮改动、验证结果和暂停状态")
    classDef orange fill:#fff4e6,stroke:#e58a37,stroke-width:1.6px,color:#843e10
    classDef blue fill:#eaf4ff,stroke:#5197e1,stroke-width:1.6px,color:#164a84
    classDef green fill:#e6f8f1,stroke:#37a881,stroke-width:1.6px,color:#095c46
    classDef red fill:#fff0ee,stroke:#eb6d61,stroke-width:1.6px,color:#982f2c
    classDef ledger fill:#f6f8fa,stroke:#8795a5,color:#252d38
    class A orange
    class B blue
    class C green
    class D red
    class L ledger
```

> Rottie 核对的是本地改动与测试记录，能覆盖七八成左右的日常高频场景；页面配色和最终效果，还得你打开亲眼看一眼。

## 从 v3.0 到 v3.4.2，一步步升级了什么？

| 版本 | 这代做了什么 | 大白话讲讲升级了啥 | 对你有什么用 |
| --- | --- | --- | --- |
| `v3.0.0` | **先把账本和铁规矩立起来** | • 在你电脑建一本不会丢的本地小账本，记下改动、检查和喊停<br>• 高危操作必须你本人在窗口输 4 位码限时放行，硬禁区直接锁死<br>• 喊“先停一下”立刻按住 AI 的手 10 分钟；反复卡壳提醒换路<br>• 没真检查就喊“修好了”当场拦回，识破 70 多种把报错伪装成通过的小把戏 | 不再听 AI 空口说“都改好了”，危险动作和糊弄人的把戏从底层先拦住。 |
| `v3.3.0` | **改坏能找回 + 护住电脑命门** | • AI 改文件前悄悄留本地底稿（先排掉账号密码，不弄乱原记录）<br>• 拦住乱改 Windows 系统设置，以及删快捷方式顺带删空真实文件夹的惨剧<br>• 认全各类正经检查，识破“题目全跳过、一题没做却报 0 报错”的假通过<br>• 装前先防误锁，经过 150 多种模拟捣乱自测才发版 | 改崩随时能吃“后悔药”找回原版，高危误删和“交白卷假通过”都混不过去。 |
| `v3.4.2` | **五只小狗上岗，更准也不烦人** | • 升级成黑/橙/红/绿/蓝五只机械小狗分头盯梢，放开正常打招呼寒暄<br>• 只在真卡壳时喊停（带冷静期和三条出路），支持只观察/默认/严格三档自调，打回有上限不死循环<br>• 开始核对“查的是不是刚改的那处”，贴网址和大段参考资料大幅减少误报<br>• 新增 Cursor 凑齐四款软件，支持先挑一款试装，配《给 AI 的安全安检单》<br>• 新增纯本地可视化小仪表盘，随时看今天拦了多少次、各软件是否正常 | 拿别的检查糊弄这次改动再也混不过去；聊天自然少打扰，一眼看得清护栏状态。 |

> **给开发者与 AI 审查的技术锚点**：核心纯 Python 3.10+ 标准库（0 第三方依赖、0 联网、0 上传）· 本地 SQLite 8 表事务库 · 物理终端 4 位码租约（`guardrails-lease`，Agent/非交互环境 `exit 77` 拒放行）· 72+ 种退出码洗白与全跳过测试拒认 · `ai-snap` 零分支污染增量快照与凭据扫描 · Windows 注册表持久化与重解析点删除防爆红线 · 四端支持（Antigravity / Codex / Claude Code / Cursor，`--client` 单端试装）· 只读本机回环面板（`rottie dashboard`）与三档强度（`AI_GUARDRAILS_MODE`）· Windows 隔离实测：`v3.3.0` 通过 153 项（跳 2），`v3.4.2` 公开包通过 **252 项**（16 模块共 254 项，失败 0，跳 2）。

---

## 内核机制详述

面向 **Claude Code**、**Codex**、**Antigravity** 与 **Cursor** 的零依赖确定性本地护栏内核（原名 *Agent Guardrails Kit*，现对外统一品牌为 **Rottie**）：纯 Python 3.10+ 标准库，四道生命周期钩子 + 8 表本地 SQLite 事务数据库（WAL / 安全 DELETE 自动降级）+ 物理终端门控的临时租约管理器 + 隔离暂停禁写刹车 + Windows 防爆红线 + 隐身增量快照 CLI（`ai-snap`）。核心组件无需任何第三方包、纯本地零联网。

```text
$ pytest || true           → 门禁打回   报错伪装通过不认（72+ 变体）
$ git commit --no-''verify → 当场拒绝   拆字绕校验直接拦下
$ [已喊停] edit auth.py    → 已暂停     喊停期间禁止写文件
$ guardrails-lease grant   → EXIT 77    代理/非交互环境禁止自批
```

---

## v3.4.2 核心升级

1. **统一精简全局规则模板（`templates/GLOBAL_RULES.md`）**：
   - 将全局规则瘦身至约 **4.5 KB**（`4,564` 字节）的通用防漂移规则基线，剔除私有路径与冗余条目。
   - 在 `guardrails/cli.py` 与 `guardrails/client_doctor.py` 中启用新旧规则锚点双兼容校验（同时识别旧版 `RULE_ANCHORS` / `先广后深` 与新版 `RULE_ANCHORS_V342`），避免规则升级过渡期误报缺失。
2. **5 套核心技能同步升级与脱敏（`skills/`）**：
   - 重点升级 `skills/deep-research/SKILL.md`：精简自适应 L0–L3 调研流程、反假星 5 查核验、登录态/反爬社区抓取约定及只读子代理分工接力机制，并随包新增 `skills/deep-research/references/source-freshness-table.md`。
   - 同步刷新并脱敏 `verify-harness`、`rule-hygiene`、`blast-radius` 与 `clean-handoff`，移除私有相对链接与本机硬编码路径。
3. **Stop 交卷门禁加固（`guardrails/ledger.py` + `research_freshness_gate.py` + `real_e2e_gate.py` + `skill_regression_gate.py` + `hooks/anti_drift_hook.py`）**：
   - **`ledger.py`**：修复 Windows CRLF 行尾下 `SKILL_AB_RECEIPT` 识别正则（`\r?$`），支持纯技能/规则改动按同题 A/B 回执放行，同时不削弱混合改代码回合的测试门槛。
   - **`research_freshness_gate.py`**：封堵口语化未查证完工自夸（如「全网都查/搜/扒了一遍」等）与否定/可选伪装缺口（收紧 `_GAP_NEG_OR_OPT_RE`、`_HISTORICAL_OPTIONAL_SMUGGLE_RE` 与 `_GAP_SMUGGLE_RE` 匹配边界）。
   - **公开包完整性与脱敏对齐**：随公开版补齐 `real_e2e_gate.py`（脱敏且宿主无关的 GUI 自动化表述）、`research_freshness_gate.py`、`skill_regression_gate.py` 与 `client_doctor.py` 打包及安装校验，配合 `hooks/anti_drift_hook.py` 边界检查与脱敏调整，确保 `hooks/stop_verify_gate.py` 与 `rottie doctor` 零缺内部模块运行。
4. **诊断闭环校验（`guardrails/doctor.py`）**：
   - 新增启动器内嵌 `CATALOG` 清单安全 AST 字面量闭环校验（`_check_launcher_catalog`）：不导入执行启动器脚本，严格拒绝歧义绑定、重复字面量键与清单不一致，杜绝半更新漂移。
   - 剔除开源构建中的本机私有观测路径，保持跨环境诊断一致。

<details>
<summary><strong>v3.3 底层安全基座（已完整保留 · 点击展开）</strong></summary>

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

</details>

---

## 架构总览（四道门禁 + 7 表 SQLite 事务数据库 + 物理终端租约）

全部钩子统一以 `python -I -S -X utf8` 隔离模式启动（隔离 `PYTHON*` 环境变量、用户站点与 `site-packages` 启动路径），共用一个位于 `~/.cache/ai-guardrails-state/guardrails.db` 的本地标准库 SQLite 数据库（仅在已修复核验版本 `>= 3.51.3`、`3.50.x >= 3.50.7` 或 `3.44.x >= 3.44.6` 启用 `WAL`，其余版本自动安全降级并严格断言 `PRAGMA journal_mode=DELETE`；`synchronous=FULL`、`BEGIN IMMEDIATE` 原子事务），维护 **7 张正交表**：`leases`（临时租约）、`lease_ops`（防重放操作结算）、`audit_events`（只增审计日志）、`turn_ledgers`（单轮改码/实测/调研/急停台账）、`complexity_blocks`（高复杂度提醒回执）、`workspace_pauses`（按工作区+宿主+来源会话隔离的 10 分钟急停锁）与 `subagent_bindings`（子代理到父回合的不可变绑定）。

### 1. `PreInvocation` / `UserPromptSubmit` — `hooks/anti_drift_hook.py`
- **净荷去噪器（`guardrails/sanitizer.py`）**：先剥离 `<SYSTEM_MESSAGE>`、粘贴附件、代码块、行内代码与引用块，大幅降低贴长日志/文档时的误报，同时保住用户末尾的显式硬约束；
- **全领域复杂度门控与精准隔离急停（`guardrails/complexity_gate.py`）**：不止管写代码，写剧本、做规划、查一手资料全覆盖；你只要说一句“别着急 / 先听规划”，立刻置 `session_paused=1` 并在 `workspace_pauses` 写入按 `(cwd_key, source_host, source_session)` 隔离的 10 分钟急停锁，**瞬间冻结当前高成本临时租约并拦截该会话及其派出的子代理写盘**，且不误伤你并开的独立大窗口；
- 对话分成指令和材料。按同题证据在 `NORMAL → WATCH → STUCK → OFFERED` 之间转换。新窗前两轮默认不主动劝重开。用户明确报告多次失败或主动交接可立即响应。

### 2. `PreToolUse` — `hooks/self_protect_hook.py`
零对话日志读取，显式 `--host` 绑定三端协议（Antigravity 按官方契约中立返回 `{"decision":"allow"}`；Claude Code 与 Codex 严格返回 `{}` 绝不绕过原生确认）；钩子进程成功启动后，对已捕获的内部异常执行 **Fail-Closed 故障闭锁**（进程启动失败、宿主超时或协议异常的处理取决于客户端版本及配置，如 Claude Code 的 `"onFailure": "block"`）：
- **绝对红线硬拒（`NEVER_UNLOCK_DENY`）**：任何用 shell、重定向、软链/Junction、动态解释器篡改实时钩子、宿主配置、`.git/hooks`、`.git/config`、Python `usercustomize.py`/`.pth`、`.ssh` 或状态目录的行为；Windows 注册表与持久化防爆红线（针对 `HKLM`/`HKCR`/`HKU` 或受保护 `HKCU` 子键的 `reg import`/`add`/`delete`/`copy`/`restore`/`load` 与 PowerShell 注册表写删、`setx`、非 `Process` `[Environment]::SetEnvironmentVariable`、`wmic environment` 与 `$PROFILE` 写删）；经 Win32 `GetFileAttributesW` 全链重解析点祖先+有界树检查拦截穿透 NTFS Junction/符号链接的递归删除（`Remove-Item -Recurse` 及 `rm`/`ri`/`del`/`rd`/`erase`/`rmdir`）；`git commit --no-verify` / `git commit -n` / `git commit -an` 与 `git push --no-verify`（含拆字混淆 `--no-''verify`，而 `git push -n` / `--dry-run` 演习正常放行）；`git -c core.hooksPath=...` / `git config core.hooksPath` 写入；跨工作区强制递归删库；急停锁激活期间的同源写文件行为；以及 `op_id` 租约重放攻击；
- **壳脚本静态穿透检查（`guardrails/cmd_classifier.py`）**：对被调用的包装脚本做有界读取（兼容 UTF-8 / UTF-16LE）与静态检查，识别隐藏在普通脚本里的受限或高成本目标调用；
- **原生强确认（Antigravity `force_ask` / Claude Code `ask` / Codex 由套件协议适配器显式转为 `deny`）**：对外发布操作（`git push`、`gh repo edit`、`gh release create`、`gh pr merge`，而 `git push --dry-run` / `-n` 演习静默放行）、对受保护全局规则文件的结构化编辑、工作区内破坏性 Git/删除操作（`git reset --hard`、`git push --force`、`git clean -f`、`git branch -D`）、经 `local_guard_overrides.json` 配置的高成本脚本执行或变更类 HTTP 请求（只读 `rg`/`cat`/`GET` 与 PowerShell 只读查词/列目录静默放行），以及 `run_workflow`。

### 3. `PostToolUse` — `hooks/post_tool_ledger.py`
把本轮真实改过的文件、有效验证命令与宿主可观测的外部检索记入 SQLite `turn_ledgers`，并对 `IN_FLIGHT` 租约扣款做单向原子结算（`WHERE op_id=? AND state='IN_FLIGHT'`）。原生识别跨生态主流验证命令（`pytest`、`uv run` / `poetry run`、`npx vitest`、`bun test`、`deno test`、`make test`、`dotnet test`、`mvn test`、`./gradlew test`、`cargo test`、`go test`、`rspec` 等），并支持在 `local_guard_overrides.json` 中通过 `extra_verify_commands` 自定义项目专属验证命令。自动拒认 **72+ 种退出码洗白写法**（`|| true`、`|| echo ok`、`; exit 0`、`| tail`、PowerShell `try/catch`）以及 `--collect-only`/`--version`/`Ran 0 tests`/`0 passed, 3 skipped` 与全跳过结果（`OK (skipped=1)`、pytest 全跳过、Go `[no tests to run]` 与 `-json` 空/全跳过输出）等无效检查，免疫对话日志截断与 Claude Code `tool_result` 行冲刷。*（注：若宿主内置托管搜索不触发 `PostToolUse`，例如 Codex 托管 `WebSearch`，则不在 `PostToolUse` 观测范围内。）*

### 4. `Stop` — `hooks/stop_verify_gate.py`

收尾按独立陈述检查本轮证据。计划、引用和未来验收条件不算实际运行结果。明确的当前结果单独检查，包括报告中夹带的实际完成声明。

- `balanced` 默认检查可定位的失效本地链接、相关代码修改后的验证、失败测试及窄测范围。调研计数仅用于去重、归属和诊断。
- `observe` 记录候选提醒与收尾原因类别，不新增质量阻断。暂停、租约、写前保护和独立宿主策略照常执行。
- `strict` 还检查缺失的测试、通读和交付证据以及可疑测试改动。旧版开场风格检查可独立选择 `AI_GUARDRAILS_SYCOPHANCY=strict`。
- SQLite 账本按会话和轮次保存有限的状态。同一证据的重复阻断会被抑制，每个有效账本回合最多两次。抑制不会产生成功记录。旧版数据库首次打开时增加 `quality_json` 列。

---

## 物理终端门控的临时租约（`bin/guardrails-lease`）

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
- **环境变量与物理终端门控（`exit 77`）**：检测到任何 Agent/CI 环境变量（`CLAUDECODE`、`CODEX_*`、`ANTIGRAVITY_*`、`AGY_*`、`CI`、`GITHUB_ACTIONS`、`GUARDRAILS_AUTOMATION`、`NONINTERACTIVE`），或处于管道/无真实控制台句柄环境（Windows 调 `CONIN$` `GetConsoleMode`，POSIX 查 `/dev/tty`）时，直接返回 **`exit 77`** 拒签；正常交互终端还须在 30 秒内输入 4 位随机验证码。（按 [SECURITY.md](../SECURITY.md) 威胁模型，这用于拦住代理环境和非交互调用自批，而非对抗同权限恶意进程的密码学人类身份证明。）
- **硬核 SQLite 安全不变量**：`BEGIN IMMEDIATE` 原子扣次（实测 12 并发抢 1 次额度锁死）、白名单脚本绑定 SHA256 防篡改、实跑前强制先过 `--dry-run`、写文件与跑脚本分账熔断、`op_id` 重放硬拒、`REVOKED` 不可逆终态，以及 **`NEVER_UNLOCK_DENY`** 铁律——无论租约如何签发，实时钩子、宿主配置、`.git/hooks`、`.ssh` 与状态目录永远不可解锁。

---

## 内置可选增强工具与技能

- **只读策略诊断器与状态总览（`bin/guardrails-explain` / `rottie status`）**：`guardrails-explain`（或 `rottie explain`）秒查任意命令（`--cmd`）或路径（`--path`）在 Antigravity、Codex、Claude Code 下的真实判定（`ALLOW` / `ASK` / `DENY`）、命中规则与放行建议；`rottie status` 提供跨三端（含自定义 `$CODEX_HOME`）、SQLite 健康度与有效租约/急停锁的 100% 只读总览——两者均零 SQLite 写入、不消耗租约。
- **隐身增量快照工具（`bin/ai-snap` / `guardrails/snapshot.py`）**：纯标准库原始字节增量快照与崩溃安全对账恢复引擎，采用私有 `refs/ai-snap/...` 引用、不污染主 `.git/index`、`HEAD` 与用户分支，内置 `<= 10 MiB` 快照前密钥扫描、Win11 Job Object 隔离与严格只读 `status`。
- **通用空目录跨模型盲审（`scripts/blind-review.py`）**：在空临时目录里调用独立审稿模型 CLI 并自动注入 `AI_GUARDRAILS_BYPASS_DRIFT=1`，剥离本地前文讨好惯性，输出绑定目标文件 SHA256 指纹的参考摘要（仅作人工参考，永不充当自动放行免死金牌）。支持 `--tier l1|l2|l3` 风险分级停审上限（`L1 <= 3`、`L2 <= 4` 且第 3 轮冻结作用域、`L3` 三段接力与单次修 Bug 6 轮熔断），拒收 P2 口味润色与临时换球门。内置 `codex`、`claude`、`agy`、`gemini`、`kimi` 适配，底层采用通用标准输入（stdin）架构，可方便扩展接入 MiniMax-M4、千问（Qwen）等国内外其他模型 CLI。注意：空目录只隔离本地工作区上下文，审查材料是否上传远端模型服务取决于你所选 CLI 与账号配置。
- **随套件内置工作流技能（`skills/deep-research/SKILL.md` + `skills/clean-handoff/SKILL.md`）**：提供自适应 L0–L3 先广后深技术调研与改僵清场子代理交接两项现成技能。
- **零依赖现代凭据扫描器（`guardrails/secrets_scanner.py`）**：本地离线覆盖 OpenAI `sk-proj-`、Anthropic `sk-ant-`、GitHub `github_pat_`/`gh[pousr]_`、Hugging Face `hf_`、Google `AIza`、AWS `AKIA`/`ASIA`、Slack、JWT、`age`、PEM 等 12 类密钥，只报文件路径和行号，绝不打印明文密钥。
- **红队体检器（`guardrails/doctor.py`）**：自动校验三端规则对齐、文件 SHA256 一致性、JSON 接线（含 `-I -S` 隔离与 matcher 覆盖）、SQLite WAL/DELETE 安全版本门控，并直接向已安装钩子灌入真实红队绕过样本做实测。

---

## 威胁模型（这套工具能干什么、不能干什么）

完整安全边界与私密漏洞上报通道请见 [SECURITY.md](../SECURITY.md)：
- **这是防 AI 偷懒、跑偏、手滑的高精度本地看门狗，不是操作系统级安全沙箱。** 跑不可信代码请使用容器/虚拟机，或使用无法写入钩子脚本与宿主配置文件的独立低权限账户。
- **核心组件 100% 纯本地零联网。** 四道钩子、8 表 SQLite 台账、租约管理器、`ai-snap`、`guardrails-explain`、凭据扫描器与体检器仅使用 Python 3.10+ 标准库，不发起任何网络请求。

---

## 测试与红队回归（16 模块 · 254 项测试）

```powershell
# Windows PowerShell
python -I -S -X utf8 -m unittest discover -s tests -p "test_*.py" -v
```

```bash
# macOS / Linux
python3 -I -S -X utf8 -m unittest discover -s tests -p "test_*.py" -v
```

**跨平台验证口径（实话实说）**：
- **Windows 11**：已完成本机隔离实测（共发现 **16 个模块 254 项测试**；Windows 11 本机隔离实测 **252 项通过、0 失败**，跳过 2 项 macOS/Linux 专用安装器测试，并完成零依赖 Wheel 解包与校验和核验）。
- **macOS / Linux**：提供 POSIX 兼容支持，由 [GitHub Actions CI](../.github/workflows/ci.yml) 矩阵（Python 3.10 与 3.12）自动覆盖，未宣称本地真机实测。

| 测试模块 | 核心覆盖范围 |
| :--- | :--- |
| `tests/test_cross_platform.py` | Win/Unix 幂等安装与卸载闭环、全量 Python 编译与 JSON/文档一致性、密钥/隐私零泄漏扫描、盲审 CLI 模型名安全校验 |
| `tests/test_redteam_v2.py` | 粘贴附件与离线提示词零误报、三端协议一致性（`allow`/`{}`/`ask`/`deny`）、批量编辑最严决策合并、软链/混淆/Python 启动链拦截、Claude `tool_result` 台账保护、行内代码 `file:///` 豁免 |
| `tests/test_fuzz_differential.py` | 100+ 对抗变体测试：72+ 退出码洗白组合、空壳校验参数与 0 passed 输出、拆字混淆 `--no-''verify` 与对外推送强确认、混合斜杠越界遍历、隔离急停拦截来源会话及绑定子代理写盘 |
| `tests/test_v3_universal.py` | `guardrails-lease` 管道/Agent 环境变量 `exit 77` 速拒、12 并发抢 `max_uses=1` 锁死、`op_id` 重放硬拒、`REVOKED` 不可逆、SQLite 损坏 Fail-Closed、壳脚本静态穿透抓高危、复杂度门控与 180 秒重发、急停刹车冻结高成本租约、`.md` 文档豁免重测、通用深度调研双门禁 |
| `tests/test_v33_hardening.py` | v3.3 Wave 1 加固验收：全量 `NEVER_UNLOCK` 信任入口与 ADS/8.3/断链防护、暂停态严格只读与单命令参数注入硬拒、`.py` AST+tokenize 壳脚本穿透、批量单租约绑定与 `fastsh/run_batch` 豁免、`subagent_bindings` 不可变回合归集与防死循环标志、SQLite 低版本 `DELETE` 严验 + v4→v5 迁移 + 非阻塞审计与 `doctor` 体检 |
| `tests/test_option_a_snapshot.py` | `ai-snap` 隐身增量快照引擎、Windows 注册表与快捷目录防爆红线、可信根目录隔离、真实 Windows Junction 测试、故障注入与 220 例内存参考预言机随机状态机压测 |
| `tests/test_batch_b_regressions.py` | Batch B 确定性回归：三端 `reset_turn()` 失败显式输出 `[guardrails WARN]`、生产态严格绑定 `script_dir/guardrails`（禁止父目录回退）、7 种 `Remove-Item` 形式下 PowerShell 冒号参数 `-Path:`/`-Recurse:$true` 统一识别、引号/嵌套括号感知 `SetEnvironmentVariable` 解析、解释器包装的注册表/持久化硬拒，以及直接父目录信任锚点防护 |
| `tests/test_explain_and_cli.py` | `guardrails-explain` 严格只读策略诊断（三端 `ALLOW`/`ASK`/`DENY`、零 SQLite 写入）、统一 `rottie` / `agent-guardrails-kit` CLI（`install`/`status`/归属安全三端 `uninstall --remove-skills`/`version`/`explain`）、防变砖重解析点预检、自定义 `$CODEX_HOME` 与零依赖 `pyproject.toml` 打包校验 |
| `tests/test_verify_whitelist.py` | 跨生态验证命令白名单（`uv run`、`poetry run`、`npx vitest`、`bun test`、`deno test`、`make test`、`dotnet test`、`mvn test`、`./gradlew test`、`cargo test`、`go test`、`rspec` 等）、`local_guard_overrides.json` 自定义 `extra_verify_commands`，以及全跳过与 Go `[no tests to run]`/`-json` 假通过拒认 |
| `tests/test_v34_phase1.py` / `test_v34_phase2.py` | v3.4.2 Cursor 四端支持、`rottie dashboard` 回环状态页、每日统计表（第 8 表）与三档模式（`AI_GUARDRAILS_MODE`）回归 |
| `tests/test_client_selection.py` / `test_execution_receipts.py` | `--client` 单端试装/卸载隔离、改动与测试范围核对、区分语法检查/构建/测试回执 |
| `tests/test_rottie_feedback.py` / `test_revision_advice.py` / `test_skill_route_hints.py` | 五只机械小狗分色提醒、自然寒暄放行、防死磕冷静期与精简三选一、反误判负样本与便签路由提示 |
