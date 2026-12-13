# 🐶 Rottie（罗威纳）— 给 AI 装的本地看门狗

[![Cross-Platform CI](https://github.com/BaiYao-studio/rottie/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)
[![在线试玩](https://img.shields.io/badge/在线试玩-30秒看狗拆台-FF3B30)](https://baiyao-studio.github.io/rottie/)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

[English](README.md) | 简体中文

> **光靠嘴劝 AI 别偷懒，就像让猫自己管小鱼干。**
> **得请条看门狗盯着它——Rottie 就守在你电脑里，AI 敢偷懒、撒谎、乱动文件，它当场拦住。**

支持 **Claude Code**、**Codex**、**Antigravity** · 纯本地免费跑 · 不联网、不多花一分钱 AI 额度。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-zh.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/hero-zh-light.png">
  <img alt="Rottie（罗威纳）— 给 AI 装的本地看门狗" src="docs/images/hero-zh.png">
</picture>

> **▶ [30 秒在线试玩（浏览器直接体验）](https://baiyao-studio.github.io/rottie/)** — 亲眼看 Rottie 怎么把 AI 的小聪明一个个当场按住。

---

## AI 最爱耍的 4 个花招，Rottie 怎么治？

| AI 的小聪明 | 🐶 Rottie 的治法 |
| :--- | :--- |
| **嘴上干完活**<br>东西改完了压根没检查（或把报错偷偷藏起来），笑眯眯喊“全搞定啦！” | **“证据呢？拿出来我闻闻。”**<br>没真验证过别想下班；顺手把拿报错装通过、瞎编电脑里不存在的文件这些小把戏当场戳穿。 |
| **先滑跪再瞎编**<br>你随口问一句“是不是这里弄错了？”，它连看都不看就狂夸“您说得太对了！” | **“少拍马屁，先看原件。”**<br>当场掐断空口彩虹屁，按着它先去核对真实文件再开口，别顺着杆子往上爬。 |
| **喊停还手贱**<br>你都喊“先停一下”了，它背地还在偷改文件，甚至想自己批权限去删文件夹、擅自把东西发出去 | **直接叼走键盘 10 分钟。**<br>喊停立刻锁死不让改；删东西、对外发布这种大事必须你亲手同意，AI 自己签的放行条一律当假条撕掉。 |
| **一通操作全改崩**<br>改到一半彻底用不了了，想退回改之前，发现原来的东西早被它弄得一团糟 | **嘴里早就叼着后悔药。**<br>它动手前 Rottie 已经悄悄留了干净底稿，一键时光倒流回改之前，还不把你原本的记录弄乱。 |

---

## 养这条狗，你完全不用担心的 3 件事

- **平时不乱叫**：你正常让 AI 读文件、改文章、查资料，它就趴在门口打盹，不瞎打断你。
- **免费不吃粮**：纯跑在你自己电脑上（只需本机自带的 Python 3.10+），不联网、不上传你的任何文件，**也不会多扣你一分钱 AI 额度**。
- **随时能送走**：哪天觉得不需要了，一条命令干干净净卸载，把原来的设置原样还给你。

---

## 30 秒把 Rottie 领回家

### 1. 领养（安装）

*（直接从 GitHub 一行安装；发布至 PyPI 后将支持更短的 `uvx rottie install`）*

```bash
# 一行领养（通过 uvx，零第三方依赖）
uvx --from git+https://github.com/BaiYao-studio/rottie.git rottie install
```

或者下载到本地跑一键脚本：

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

> 装完重启一下你的 AI 客户端即可：
> - **Antigravity**：安装器会自动接好，重启立刻上岗。
> - **Codex / Claude Code**：安装器已备好全部文件与规则，按 [客户端接线指南](docs/setup_zh.md) 勾选信任即可上岗。

### 2. 叫一声试试（看看狗醒着没 & 问问为啥拦）

装完别凭感觉猜它生没生效，一条只读命令直接看三端谁在岗；万一哪天有操作被拦了不知道为啥，直接问 Rottie 一秒出答案（零副作用、不改任何数据）：

```bash
# 看看狗醒着没（三端状态总览，100% 只读）
rottie status

# 问问狗为啥汪这一声（100% 只读，不消耗额度）
./bin/guardrails-explain --cmd "git commit --no-''verify" --json
```

### 3. 送走（干净卸载）

不想用了随时撤，运行 `rottie uninstall`（或 Windows `.\uninstall.ps1` / macOS & Linux `./uninstall.sh`）。安装器改动前都会自动留 `.bak-*` 备份，方便一键恢复原样。

---

## 平时怎么遛这条狗？（记住 3 个口令就够）

- **喊「别动！」** → 聊天里直接说“先停一下”，Rottie 立马叼走键盘 10 分钟——AI 跟它派出去的小弟谁都别想动你的文件，还不耽误你旁边开着的另一个窗口。
- **喊「松一下绳！」** → 想让 AI 痛快连干一串活、别老弹窗问你？在你自己窗口里给它松 15 分钟绳（只许动这一个文件夹），到点自动拴紧；AI 想自己偷偷解绳？门儿都没有。
  ```powershell
  # Windows 示例（把 .\my-folder 换成你要放行的文件夹）
  .\bin\guardrails-lease.cmd grant --repo .\my-folder --ttl 15m --max-uses 20 --reason "集中整理文件"
  ```
- **喊「叼回来！」** → 改崩了或者反悔了？一句命令让它把动手前的干净原版叼回你脚边，先对比哪儿动过、想退随时退。
  ```powershell
  # 存底稿 / 看改了哪儿 / 一键叼回原版
  .\bin\ai-snap.cmd take --repo .
  .\bin\ai-snap.cmd diff <快照编号> --repo .
  .\bin\ai-snap.cmd restore <快照编号> --repo .
  ```

---

## 想看看这条狗嘴里到底装了多少颗钢牙？

一楼只讲人话。如果你是开发者、安全较真党，或者想知道它到底靠什么识破 AI 那些花式偷懒的小聪明，欢迎直接上二楼看完整技术底细：

- 👉 **[二楼：架构、防绕过机制与 156 项实测报告](docs/architecture_zh.md)** — 4 道拦截门怎么配合、7 表本地防篡改账本、72+ 种报错伪装识别、跨生态测试白名单、Windows 防误删保护、跨模型盲审与完整测试矩阵。
- 👉 **[客户端接线指南](docs/setup_zh.md)** — Antigravity / Codex / Claude Code 三端安装明细、JSON 接线示例与 Codex `/hooks` 信任核对步骤。
- 👉 **[安全与隐私说明](SECURITY.md)** — 它是高精度的本地看门狗，不是系统级虚拟机沙箱；说明安全边界、零联网承诺与漏洞私密上报方式。

---

基于 [GPL-3.0 开源协议](LICENSE) 开源 · [更新日志](CHANGELOG.md) · [贡献指南](CONTRIBUTING.md) · **白耀 STUDIO** 出品。
