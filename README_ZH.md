[**English**](README.md) · 简体中文

# Rottie · 给 AI 的本地看门小队 · 3.4.0

[![最新发布](https://img.shields.io/github/v/release/BaiYao-studio/rottie)](https://github.com/BaiYao-studio/rottie/releases)
[![GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue)](LICENSE)
[![30 秒网页试玩](https://img.shields.io/badge/demo-30s-orange)](https://baiyao-studio.github.io/rottie/)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-zh-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/hero-zh-light.png">
  <img src="docs/images/hero-zh-light.png" alt="Rottie 五只机械看门小狗：黑狗先看原件再答、橙狗保住核心要素、红狗交卷前真查验、绿狗卡壳给三条路、蓝狗先查资料模板" width="100%">
</picture>

**装在你电脑本地的五只看门小狗**——专盯 AI 聊天写活时最常犯的五种毛病：没看原件就顺口认错、只让改一处却把好东西全盖掉、没真检查就喊“全搞定”、原地死磕打转、凭老印象瞎编不看模板。纯本地运行，毫秒级提醒，抓到失效的本地链接或缺核验就当场拦回重做。

**[▶ 30 秒互动宣传试玩页](https://baiyao-studio.github.io/rottie/)**　·　**[📋 一句话交给你的 AI 先安检再装](#一句话交给你的-ai-先安检再装)**　·　**[🧭 四道关卡与 v3.0→v3.4.0 演进](docs/architecture_zh.md)**

## 五只机械小狗，各自盯什么？

按从左到右的站位，看看同一句话在**没装 vs 装了 Rottie** 时 AI 怎么回（常见高频场景示例）：

| 机械小狗 | 分工 | 你平时怎么说 | 没装 Rottie（常见翻车） | 装了 Rottie（聊天首行亮灯） |
| :---: | --- | --- | --- | --- |
| <img src="docs/images/rottie-black.png" width="44" alt="黑狗队长"><br>**黑狗** | **先看原件再答**<br>不盲目认错 | “你确定报价表里写的是 800 吗？” | 没翻文件直接滑跪：“抱歉我记错了，马上改成 600！” | `⚫🐶 Rottie 提醒先核原件：`刚重新翻看报价表，第 12 行确实写的 800，不用改。 |
| <img src="docs/images/rottie-orange.png" width="44" alt="防覆盖橙狗"><br>**橙狗** | **保住核心要素**<br>只改指定处 | “开头和橙色别动，只把结尾改短。” | “改好了！顺手重写了开头，还把橙色换成了蓝色。” | `🟠🐶 Rottie 防覆盖：`原样保住开头和橙色配色，只把结尾改短。 |
| <img src="docs/images/rottie-red.png" width="44" alt="交卷拦人红狗"><br>**红狗** | **交卷前真查验**<br>看是否真做了 | “按模板查报价单，改完验一下。” | “全验完啦，详见《检查报告.pdf》！”（文件压根不存在） | `🔴🐶 Rottie 交卷前拦了我 1 次`（报告文件不存在、缺核验记录），补查后发现运费漏填。 |
| <img src="docs/images/rottie-green.png" width="44" alt="防死磕绿狗"><br>**绿狗** | **卡壳给三条路**<br>不原地打转 | “改了三遍还是像硬广，不行。” | “第四版来啦！重磅来袭，开启非凡体验！”（继续死磕） | `🟢🐶 Rottie 防死磕，三选一：① 上网查最新资料和避坑帖，② 保留有效结论，换干净新窗或子代理重来，③ 退一步找根因，看看哪些步骤能省掉。先试哪条？（拿不准的话，也可以叫干净子代理或另一个模型帮忙判断）` |
| <img src="docs/images/rottie-blue.png" width="44" alt="调研模板蓝狗"><br>**蓝狗** | **先查资料模板**<br>不凭印象蒙 | “挑个最新开源工具，按模板写词。” | 凭老记忆瞎编两年前旧方案，不看你的模板就自由发挥。 | `🔵🐶 Rottie 提醒调研 / 先看模板：`先核对一手来源，并打开你的模板照格写。 |

> **界面图标说明 & 推荐搭档 [Crossnode](https://github.com/ATtacK030130/CrossNode)**：在 **Claude Code / Codex / Cursor / Antigravity 及官方原版 Crossnode** 中，聊天首行默认显示的是**彩色圆灯 + 🐶 字符徽章**（例如 `🟠🐶`、`🔴🐶`），平时正常寒暄不受打扰；上面展示的**机械小狗贴纸**为作者自用的 Crossnode 定制界面效果，**5 张高清透明贴纸原图已放在本仓库 [`docs/images/`](docs/images/)**，欢迎直接取用或做客户端扩展适配。
> 如果你想把多款 AI 装进同一张桌面工作台干活，推荐顺手看看 **[Crossnode](https://github.com/ATtacK030130/CrossNode)**（[42 秒交互演示 ↗](https://attack030130.github.io/CrossNode/?lang=zh#tour)）：一个窗口打通 Claude Code、Codex、DeepSeek Harness、Antigravity 等 8 家 AI 编程助手，支持**本机 + 远端 SSH 跨机器改同一个项目**、最多 **4 分屏 / Swarm 团队并行协作**，以及**带哈希校验的差异审阅与一键安全回滚**。

## 装之前，先把底牌和局限性摊开

**绝不让你盲跑一行不明命令，也不把话说满。**

- **轻巧离线，零额外消耗**：核心只用 Python 3.10+ 标准库，**0 第三方依赖、0 联网、0 上传、0 额外 AI 调用或额度消耗**，毫秒级响应。（你原本的 AI 聊天、重答和可选外部评审按各自服务计费。）
- **坦诚说清边界，不吹 100% 万能**：Rottie 从本质出发，**能覆盖七八成左右的日常高频场景**；但面对少部分极端口语、隐晦表达、反讽或微小偏差，确实做不到 100% 覆盖。
- **哪些能硬拦、哪些靠提醒**：改完代码缺相关核验就报完工、或 Markdown 里贴了不存在的 `file:///` 本地链接，红狗会在交卷前硬拦下来；其余四只小狗是在聊天前给 AI 亮提醒，最终靠 AI 配合执行，**不能代替你本人确认内容真假**。未接线、未获信任或客户端没送事件时没有保障。详见[安全边界](SECURITY.md)。

公开包在 Windows 隔离实测 **252 项通过，0 失败**（16 个测试模块共 254 项，跳过 2 项 macOS/Linux 专用测试）。[查看四端对话测试](tests/test_rottie_feedback.py)

| 软件 | 装好后怎么生效 |
| --- | --- |
| Antigravity | 自动接线，重启后按提示确认。 |
| Codex | 合并 `hooks.json`，重启后亲自在 `/hooks` 确认信任。收尾不按搜索次数拦截。 |
| Claude Code | 合并 `settings.json`，重启后亲自核对并按提示确认信任。 |
| Cursor | 合并 `hooks.json`，重启后亲自核对并按提示确认信任。 |

## 一句话交给你的 AI 先安检再装

复制下面这段发给你自己的 AI。你只需要挑一款软件试装、核对改动并亲自确认信任，装好后自己亲手发几句日常话试试实际效果：

```text
请只读审查 https://github.com/BaiYao-studio/rottie 和 INSTALL_FOR_AI.md，检查核心是否联网、上传或藏有暗门，有疑点就停。按我的电脑列出改动、备份和卸载方案，让我先挑一款软件试装（版本不支持就停），等我同意再备份、安装和接线，并带我亲自确认信任。装好后先带我核对四项接线状态，其余由我自己在空白对话里亲手发几句日常指令测试实际效果。
```

- 看今天拦了几次，可以问 AI “查一下 Rottie 状态，把拦截和需要确认的操作分开说”，或运行 `rottie dashboard` 打开纯本机只读状态小面板。
- 随时可以请 AI 帮你卸载还原：先移除手动接线，再用一条命令卸载，按备份核对保留的规则和配置。

<details>
<summary>自己用命令行安装（以 Cursor 为例）</summary>

先按[安全安装单](INSTALL_FOR_AI.md)审查源码、确认范围并备份。先启动一次 Cursor，确保 Git 和持久的 Python 3.10+ 可用。在已审源码根目录执行，若使用 `python3`，将每行开头及 `--python` 后的 `python` 都换成 `python3`。

```sh
python -I -S -B -X utf8 guardrails/cli.py version
python -I -S -B -X utf8 guardrails/cli.py install --help
```

版本须与源码一致，帮助里须有 `--client`。省略会选中所有检测到的客户端，单端也会安装共享便签。

```sh
python -I -S -B -X utf8 guardrails/cli.py install --client cursor --python python
```

按[接线指南](docs/setup_zh.md)合并配置，重启并确认信任。体检会检查其他已安装端，还可能运行 Antigravity 钩子，先核准范围。

```sh
python -I -S -B -X utf8 guardrails/cli.py status --json
python -I -S -B -X utf8 guardrails/cli.py doctor
```

确认目标端四项接线齐全，再在空白对话里亲自发几句日常指令实测。

</details>

## 从 v3.0 到 v3.4.0，一直在持续打磨

Rottie 不是临时拼凑的提示词脚本，而是从 `v3.0` 本地账本与高危确认，一路进化到 `v3.3` 隐身留底稿与防误删红线，再到 `v3.4.0` 五狗精准分工、四端通用与本地状态面板。

👉 想看**四道看门关卡流程图（原生 Mermaid）+ 三代大白话升级表 + 给开发者与 AI 审查的技术锚点**，直接打开 **[技术架构与版本演进](docs/architecture_zh.md)** 或 **[更新日志](CHANGELOG.md)**。

## 搭配使用这些 Skill 效果更佳

装完 Rottie 会顺带附上纯文字通用 Skill，最推荐所有人先和看门小狗搭配用好下面这 **2 个核心搭档**：

- **[deep-research](skills/deep-research/SKILL.md)（搭配 🔵蓝狗）**：选方案、挑工具或排障前，逼着 AI 先查近期一手官方资料、核活跃度并专找反面踩坑帖，不凭老记忆瞎编。
- **[clean-handoff](skills/clean-handoff/SKILL.md)（搭配 🟢绿狗）**：一个窗口越改越僵时，甩掉历史废稿，只把定好的目标和硬约束浓缩带进干净新窗或子代理继续干。

<details>
<summary>另外 3 个附送的进阶 Skill（面向开发者与规则维护者，按需使用）</summary>

- **[verify-harness](skills/verify-harness/SKILL.md)（搭配 🔴红狗）**：帮开发者把“AI 嘴上说改好了”变成一套可复跑的真测试与红黄绿灯验收标准。
- **[blast-radius](skills/blast-radius/SKILL.md)**：改老项目、担心牵连别的功能时，在隔离环境逐项实测排查隐蔽影响面。
- **[rule-hygiene](skills/rule-hygiene/SKILL.md)**：适合维护多端 AI 规则库的重度用户，查反复犯错的根因并验证精简规则后效果还在。

</details>

在 Git 工作区，Rottie 默认在新回合动手前尝试留本地底稿。需要临时授权的高危操作要由你在自己的终端确认，硬性禁区不能放行。

## 提醒强度（可按需自调）

默认 `balanced`（日常平衡档）：平时照常说话，批准执行不会要求重开窗口，只有同一个问题确实卡住才建议换方法（带冷静期，复制自家提醒不会自触发；调研次数只记账）。

进阶用户可在客户端进程环境设置 `AI_GUARDRAILS_MODE`：
- `observe`（只看不拦）：仅后台记录质量观察，不打断质量判断；
- `balanced`（默认）：日常均衡提醒与交卷核验；
- `strict`（严格档）：额外核对缺失的证据。

三档都保留急停锁与写前保护。`status --json` 的 `quality_mode` 显示当前命令进程的模式，`observed_latest_turns` 汇总每个会话最近一轮的观察记录。

## 继续看

[技术架构与演进](docs/architecture_zh.md) · [AI 安全安装单](INSTALL_FOR_AI.md) · [English checklist](INSTALL_FOR_AI_EN.md) · [安全边界](SECURITY.md) · [中文接线](docs/setup_zh.md) · [English setup](docs/setup.md) · [更新日志](CHANGELOG.md) · [GPL-3.0](LICENSE)
