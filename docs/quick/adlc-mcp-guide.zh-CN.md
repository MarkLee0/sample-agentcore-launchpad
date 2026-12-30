# Launchpad ADLC MCP 使用指南

作者：Lin Li　｜　适用代码：`feat/mcp-generic` @ `ca0041b8` 及以后　｜　最后核对：2026-12-29（测试环境实测）

> [!NOTE]
> 这份指南给两类读者：在 Quick / Kiro 里通过 MCP 操作 Launchpad 的人，以及"Launchpad 小助手"agent。原则只有一句：**尺子归人，平台执行**——判据、黄金集准入、发布这些决定由人在控制台签字；MCP 只做准备工作、跑评估、给出链接。

## 1. 两个入口

| 入口 | 地址（`<host>` 换成你的控制台域名） | 管什么 | 工具数 |
|---|---|---|---|
| Platform | `https://<host>/mcp/platform` | agent、对话、知识库、注册表、记忆、观测、预算 | 39 |
| Agent-DLC | `https://<host>/mcp/adlc` | 诊断、判据、黄金集、评估、校准、门禁、发布、监测 | 31 |
| 合并 | `https://<host>/mcp` | 两套都在一个入口 | 70 |

Quick 里建议**一个入口一个连接器**（单个连接器最多 100 个工具，两套分开更清楚）。登录方式是 OAuth：Quick 自动注册客户端，你在 Launchpad 自己的登录页用**角色账号**登录。

## 2. 身份规则

| 规则 | 说明 |
|---|---|
| 每次调用都是"你本人" | MCP 给后端签一个 60 秒、一次性的断言，后端按你的项目权限放行 |
| admin、steward 不能登录 | 登录时返回 `auth.mcp_privileged`；在控制台退出后换角色账号 |
| 人工决策永远不经 MCP | `criteria.sign`、`release.sign`、`waiver.approve`、`golden.admit`、`judge.calibrate`、`promotion.approve`、`mcp.approve`、`agents.delete`、`identity.manage` 这 9 项权限在 MCP 会话里被拿掉 |
| 审计能看出走了 MCP | 经 MCP 的写操作，审计行的 `via` 列写 `mcp tool:<工具名> request:<请求号>` |

## 3. ADLC 九站

```mermaid
flowchart LR
    S1[1 诊断] --> S2[2 判据] --> S3[2 黄金集] --> S4[3 候选版] --> S5[4 评估]
    S5 --> S6[5 校准] --> S7[6 门禁] --> S8[7 发布] --> S9[8 监测]
    S2 -. biz-owner 签字 .-> S2
    S3 -. biz-owner 播种 .-> S3
    S4 -. release-ops 切 live .-> S4
    S8 -. release-ops 签发布 .-> S8
```

| 站 | 目标 | MCP 能做（工具） | 只能在控制台做（谁） | 常见坑 |
|---|---|---|---|---|
| 1 诊断 | 用鱼骨图找出上线障碍 | `save_fishbone`、`get_fishbone` | — | 别跳过：数据缺字段这类问题要在这里发现，不要等上线后 |
| 2 判据 | 写清"什么算好"：红线 / 门禁 / 观察 | `manage_criteria` create、update、publish、new_version | 签判据（biz-owner） | 五个维度（cognition、quality、responsibility、cost、performance）都要有，不适用就在备注写 `n/a:<维度> 原因`；至少一条红线；红线不能用 LLM 评委；cost、performance 只能用 metric |
| 2 黄金集 | 准备回归和留出（holdout）题目 | `manage_golden_set` create、add_items（dev / regression）、retire、move | 播种 / 封存（biz-owner，唯一能写 holdout 的路径） | 每条要有 `scenario_id`、`turns[].input`、`turns[].expected_response` |
| 3 候选版 | 部署新版本到 candidate endpoint | `update_agent` redeploy（Platform） | 切到 live endpoint（release-ops，只需一次） | default 模式下 redeploy 会直接替换线上版本，不进门禁 |
| 4 评估 | 在开发集上跑评估 | `estimate_eval_cost`、`run_evaluation`、`get_evaluation_results` | — | `dataset_id` / `cloud_dataset_id` / `session_ids` / `lookback_hours` 只能填一个；超过 $5 要先报费用、等用户确认 |
| 5 校准 | 让 LLM 评委和人对齐（κ ≥ 0.6） | `manage_calibration`（准备）、`submit_labels` | 判定校准结论（sme / biz-owner） | 没有 LLM 评委判据时可以跳过 |
| 6 门禁 | 在 regression + holdout 上跑判据 | `run_release_gate` evaluate、gate、scorecard | — | 候选版部署完要等 candidate endpoint 建好（约 4 分钟）才有待决记录；之前调用返回 `release.nothing_pending` |
| 7 发布 | 门禁 PASS 后上线 | `run_release_gate` 返回签字链接；`prepare_release` records | 签发布（release-ops，发起人不能自签） | 签完 live endpoint 切换约 3.5 分钟 |
| 8 监测 | 线上质量、漂移、告警 | `manage_watch`、`manage_online_eval`、`search_traces` | 告警规则（管理员） | — |

## 4. 一次完整流程（测试环境实测时长）

| 步骤 | 谁 | 经由 | 实测 |
|---|---|---|---|
| 建 Harness agent | developer | MCP | 约 4 分钟到 active |
| 写判据并发布 | developer | MCP | 秒级 |
| 签判据 | biz-owner | 控制台 | 秒级 |
| 切 live endpoint | release-ops | 控制台 | 约 3.5 分钟 |
| 建黄金集 → 播种 | developer → biz-owner | MCP → 控制台 | 秒级 |
| 部署候选版 | developer | MCP | 约 8 分钟（部署 4 分钟 + candidate endpoint 4 分钟） |
| 跑门禁 | developer | MCP | 约 7 分钟（5 条题目） |
| 签发布 | release-ops | 控制台 | 约 3.5 分钟 |

## 5. 查进度时要交叉确认

`get_adlc_progress` 是参考值，目前有两处已知误判（黄金集未建时显示已完成；发布后门禁、校准仍显示未完成）。给出结论前，用下面的工具再核对一次：

| 想知道 | 用这个 |
|---|---|
| 判据签了没 | `manage_criteria` get → `signed_by` |
| 黄金集有没有、播种了没 | `manage_golden_set` list / get → 三组条目数 |
| 有没有待决候选版、门禁结论 | `run_release_gate` status / gate |
| 发布了没、谁签的 | `prepare_release` records / record → `decision`、`decided_by` |
| endpoint 状态 | `get_agent` versions（`query.refresh=true`） |
