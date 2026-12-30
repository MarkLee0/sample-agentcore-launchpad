# Launchpad ADLC MCP 常见问题

作者：Lin Li　｜　来源：2026-12-29 测试环境端到端验证

## 登录

| 现象 | 原因 | 怎么办 |
|---|---|---|
| `auth.mcp_privileged`：Administrator and steward accounts cannot sign in | 浏览器里 Launchpad 正登着 admin 或 steward | 在控制台点退出，回 Quick 重新点登录，用 developer 等角色账号登录 |
| "This sign-in expired or was started in another browser" | 授权流程绑定发起它的浏览器 | 在同一个浏览器里从 Quick 重新点登录 |
| 登录后看不到工具 | Quick 同步新连接器的工具需要几分钟 | 等 3–5 分钟再试 |
| `whoami` 要我批准 | Quick 把它当成需要用户批准的动作 | 点批准；或用 `list_projects` 看自己的权限 |

## 建 agent

| 现象 | 原因 | 怎么办 |
|---|---|---|
| `agent.project_default_not_allowed` | Default 项目不允许新建 agent | 先 `list_projects`，选业务项目 |
| 部署要很久 | Harness 从提交到 active 约 4 分钟（含 IAM 生效重试） | 用 `get_job_status` 看进度 |

## 判据与黄金集

| 现象 | 原因 | 怎么办 |
|---|---|---|
| `criteria.dimension_missing` | 五个维度缺了某个 | 补一条，或在备注里写 `n/a:<维度> 原因` |
| `criteria.no_redline` | 没有红线 | 至少加一条 tier=redline 的判据 |
| 发布判据后仍显示未签 | 发布 ≠ 签字 | 把签字链接发给 biz-owner |
| 播种报 `golden.duplicate_scenario`，场景名为空 | 条目缺 `scenario_id` | 每条加唯一的 `scenario_id` |
| 想经 MCP 往 holdout 加题 | holdout 只能在控制台播种一次，之后封存 | 这是设计；新题放 dev 或 regression |

## 评估与门禁

| 现象 | 原因 | 怎么办 |
|---|---|---|
| `run.scope_required` | 评估范围参数填了不止一个 | `dataset_id` / `cloud_dataset_id` / `session_ids` / `lookback_hours` 只留一个 |
| `release.nothing_pending` | ① agent 还在 default endpoint 模式；② candidate endpoint 还没建好 | ① 请 release-ops 在控制台切 live；② 等约 4 分钟再试，不是故障 |
| `release.no_golden` | 判据还没有黄金集 | developer 建，biz-owner 播种 |
| 门禁一直 `invoking` / `waiting` | 先调用 agent，再等遥测入库后打分 | 5 条题目约 7 分钟；期间不要重启后端 |
| 签发布报 `release.gate_not_passed`，但门禁刚跑完 | 门禁结论可能还没落定 | 先读一次门禁结果（`run_release_gate` gate），确认 PASS 再签 |
| 签发布后线上没变 | live endpoint 切换约 3.5 分钟 | 用 `get_agent` versions（refresh）看 live 状态 |

## 权限与审计

| 现象 | 原因 | 怎么办 |
|---|---|---|
| developer 读项目审计返回 403 | 审计只对有审计权限的人开放 | 正常行为，找项目管理员 |
| 想知道某个操作是不是经 MCP 做的 | 审计行的 `via` 列 | 值为 `mcp tool:<工具> request:<请求号>`；控制台操作为空 |
