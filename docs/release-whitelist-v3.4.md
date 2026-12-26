# Rottie v3.4.2 开源发布白名单

此清单限定公开源码树。只收下列相对路径，新增文件须先审阅再逐项列入。打包时再按 `pyproject.toml` 取子集。

## 对照公开 v3.3.0

以 [v3.3.0 标签](https://github.com/BaiYao-studio/rottie/tree/v3.3.0) 为基线。该版本已有终端 `status`、策略解释、快照、租约和七张业务表。

- v3.4.2 的 Python CLI 在检测到 Cursor 配置目录时部署内核和规则，识别其四种事件，支持状态查询、策略解释与卸载。手动接线见[客户端指南](setup_zh.md)。四个独立脚本转交 Python CLI，默认处理已检测到的客户端，可重复指定 `--client`。共享技能全局安装，`--remove-skills` 全局生效。
- `guardrails.cli.collect_status(home=..., codex_home=...)` 汇总四端、数据库健康度及当日检查、耗时和拦截记录。终端 JSON 和本机看板共用这一读接口。看板仅监听 `127.0.0.1`，提供 `GET /health` 和 `GET /api/status`。保留独立离线试玩页。
- 账本增记验证等级、命令与相关性，并用 `hook_daily_metrics` 汇总耗时。收工检查区分语法、构建、单测及相关回归，拒认空壳验证和无关窄测。命令解析减少网址、切片和端口号的误报。提示钩子可按宿主已安装的技能给出建议。
- 清除本地专用集成、依赖和测试。公开回归套件在原九个模块上增加命令解析与看板、验证分级与 Cursor、技能提示和纠偏四个模块。

## 本次候选差异

- 保留彩色提醒、旧词表兼容和收尾狗牌。八份独立 SVG 和双语安装单、llms.txt 随源码、wheel 和源码包分发。合并匿名四协议回放、命令回执和 Shell 语法回归测试。
- Crossnode 的进程退出码与实际运行摘要共同作为 Python 测试证据。只识别能静态确认退出码传递的有限包装形式。Shell 检查用正反样例确认解释器可用，无可用解释器报告未检查。
- 仅在独立脱敏树构建。以公开体检模块生成下表的 doctor.py，移除本机专用桥接、巡检、接线清单和专项测试。公开文档、示例与独立脚本沿用已脱敏版本。

- 新增三个纯文字技能和客户端选择回归测试，见下表。五个技能均逐文件进入 wheel 和源码包。未列出的技能不得打包。
- 公开版体检仅使用本地客户端、安装包资源和可选运行库。保留私有巡检的独立入口，禁止将其实现带入公开包。
- 本清单沿用历史版本号作对照。构建前仍须核对实际版本和全量文件，不能直接发布本地工作树。

## 允许的源码文件

清单每行一个文件。目录名只表示层级，不包含其他文件。

```text
.gitattributes
.github/ISSUE_TEMPLATE/bug_report.yml
.github/ISSUE_TEMPLATE/config.yml
.github/ISSUE_TEMPLATE/feature_request.yml
.github/workflows/ci.yml
.github/workflows/publish-pypi.yml
.gitignore
CHANGELOG.md
CONTRIBUTING.md
INSTALL_FOR_AI.md
INSTALL_FOR_AI_EN.md
llms.txt
LICENSE
README.md
README_ZH.md
SECURITY.md
bin/ai-snap
bin/ai-snap.cmd
bin/guardrails-explain
bin/guardrails-explain.cmd
bin/guardrails-lease
bin/guardrails-lease.cmd
docs/architecture.md
docs/architecture_zh.md
docs/assets/cast/01_hakimi.png
docs/assets/cast/02_dafeiyu.png
docs/assets/cast/03_claude.png
docs/assets/cast/04_gpt.png
docs/images/hero-en-dark.png
docs/images/hero-en-light.png
docs/images/hero-zh-dark.png
docs/images/hero-zh-light.png
docs/images/rottie-black.png
docs/images/rottie-blue.png
docs/images/rottie-green.png
docs/images/rottie-logo.jpg
docs/images/rottie-orange.png
docs/images/rottie-red.png
docs/index.html
docs/release-whitelist-v3.4.md
docs/setup.md
docs/setup_zh.md
guardrails/__init__.py
guardrails/cli.py
guardrails/client_doctor.py
guardrails/cmd_classifier.py
guardrails/complexity_gate.py
guardrails/dashboard.py
guardrails/db.py
guardrails/doctor.py
guardrails/explain_cli.py
guardrails/lease.py
guardrails/lease_cli.py
guardrails/ledger.py
guardrails/path_guard.py
guardrails/policy.py
guardrails/protocol.py
guardrails/real_e2e_gate.py
guardrails/research_freshness_gate.py
guardrails/sanitizer.py
guardrails/secrets_scanner.py
guardrails/skill_regression_gate.py
guardrails/snapshot.py
hooks/anti_drift_hook.py
hooks/audit_ai_bypasses.py
hooks/dual_guard_evolve.py
hooks/dual_guard_rules.json
hooks/local_guard_overrides.example.json
hooks/post_tool_ledger.py
hooks/self_protect_hook.py
hooks/stop_verify_gate.py
install.ps1
install.sh
probes/probe_hosts.py
pyproject.toml
scripts/blind-review.py
skills/blast-radius/SKILL.md
skills/clean-handoff/SKILL.md
skills/deep-research/SKILL.md
skills/deep-research/references/source-freshness-table.md
skills/rule-hygiene/SKILL.md
skills/verify-harness/SKILL.md
templates/GLOBAL_RULES.md
templates/MULTI_MODEL_ROLES.md
tests/test_batch_b_regressions.py
tests/test_client_selection.py
tests/test_execution_receipts.py
tests/test_rottie_feedback.py
tests/test_cross_platform.py
tests/test_explain_and_cli.py
tests/test_fuzz_differential.py
tests/test_option_a_snapshot.py
tests/test_redteam_v2.py
tests/test_revision_advice.py
tests/test_skill_route_hints.py
tests/test_v33_hardening.py
tests/test_v34_phase1.py
tests/test_v34_phase2.py
tests/test_v3_universal.py
tests/test_verify_whitelist.py
uninstall.ps1
uninstall.sh
```

## 分发边界

- Wheel 只打包清单中的 `guardrails/` 模块、构建元数据及 `wheel.force-include` 逐项映射到 `guardrails/_kit_data/` 的公开资源。
- 源码包只包含清单与 `sdist.include` 的交集及构建元数据。随包保留接线指南和架构文档引用的 CI 文件。其他仓库配置只在源码仓库分发。制作公开源码副本时也按上表取文件，禁止直接压缩整个工作目录。
- 始终排除任何内部项目标识、专用桥接与测试、机器路径、真实凭据、用户配置、运行日志、数据库及附属文件、模型会话、截图草稿和未选定的界面资源。
- 排除 `report/`、`audit-reports/`、`.git/`、`.state/`（含 `hooks/.state/`）、`hooks/local_guard_overrides.json`、`.env*`、虚拟环境、`__pycache__/`、字节码、备份、临时文件、构建产物、未经审查的链接或重解析点。

## 发布前检查

- [ ] 枚举隐藏文件，对照上表核实缺失和额外文件。检查安装器的必需文件、模块清单及打包映射。
- [ ] 比对已审内核，复查四个钩子的安全判定、数据库结构和只读接口。核实包版本、CLI、测试断言和变更记录。
- [ ] 隔离用户目录、宿主配置、状态库和系统临时目录，执行 `python -I -S -X utf8 -m unittest discover -s tests -p "test_*.py" -v`。记录发现、通过、跳过及原因。另核对跨平台 CI。
- [ ] 用临时库验证 `collect_status` 成功读到样本，核对调用前后 SHA-256 和附属文件。检查本机 HTTP 只读约束。
- [ ] 在干净源码树执行 `python -I -S -B -X utf8 guardrails/secrets_scanner.py .`，覆盖所有测试。同时扫描文件名、内容、图片元数据中的私有标识与机器路径，命中须处置。
- [ ] 构建后解包核对 wheel 和源码包，复扫内容。在隔离环境验证安装、查询与卸载。确认界面选择、发布说明与发布授权后再发布。
