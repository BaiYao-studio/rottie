---
doc_checked_at: 2026-12-26
freshness_days: 60
---
# Deep Research 参考附录：60 天保鲜信源表与宿主回退明细

> 本附表配合 [SKILL.md](../SKILL.md) 按需翻阅；超过 60 天须先做 1 步中性检索确认当前活跃池，再把失活站点移出主力表。

## 1. 常用领域 60 天保鲜权威信源索引（2026-12-26 实核）

| 领域 | 中文一线活跃源 | 英文官方与垂直主力源 | 已知低活跃/慎用提醒 |
| :--- | :--- | :--- | :--- |
| **新模型能力与工程实测** | `linux.do`、`知乎`（高赞近 60 天实测长答） | 官方 Release Notes / Docs、GitHub `openai/codex` & `anthropics/claude-code` Issues、`r/LocalLLaMA`、`r/ClaudeAI`、`r/ChatGPTCoding` | 仅看跑分聚合站首页不算一手；`>90` 天旧论文只可作历史对照、禁冒充新模型定论 |
| **中文网文 / 角色扮演 / 对话创作** | `知乎`、`linux.do` | `r/SillyTavernAI`、垂直创作者实测帖 | `NGA 漩涡书院`（fid=524）近 60 天 AI 相关实操帖已显冷，已移出主力池 |
| **AI 视频 / 动画 / 编剧工作流** | `知乎`、`linux.do`（垂直创作者实测视频仅归工作流类） | 官方模型/工具文档、GitHub 高星工作流仓库与 Issues | `r/Screenwriting`、`aionthelot.com` 等近 60 天缺 AI 实操新帖，不作主力 |
| **前端 UI / 审美 / 3D / 开源工具** | `linux.do`、`知乎` | GitHub 近 60 天活跃高星仓库（核 Stars/Commit/Issues 防假星）、官方文档与 Demo | 禁只看营销榜单或匿名博客，必查真实源码与 Issues |

## 2. 常见宿主只读回退映射

- **支持平台级只读 Swarm 的宿主**：以 `permission="read_only"`（或等价沙箱选项）派发 2–3 路独立视角。
- **Antigravity 原客户端**：使用原生只读 `research` 子代理。
- **Claude Code**：使用只读 `Explore` 子代理。
- **Codex CLI 隔离环境**：使用 `codex exec --sandbox read-only --ephemeral`（若配置了多账号/隔离包装器，须严格经该隔离入口执行，严禁跨账号读取或混用目录）。
- **通用兜底**：无法确认底端存在平台级强制只读沙箱时，禁止静默退回可写代理直派，改由主窗口分步检索或走 `clean-handoff` 确认门禁。
