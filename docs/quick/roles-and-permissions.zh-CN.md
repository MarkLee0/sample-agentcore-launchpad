# Launchpad 角色与权限（MCP 视角）

作者：Lin Li　｜　来源：`backend/app/services/access.py`（`ROLE_TEMPLATES`）、`backend/app/services/mcp_assertion.py`（`MCP_FORBIDDEN`）、`backend/app/services/agent_story.py`（`AGENT_STEPS`）@ `ca0041b8`

## 1. 项目角色模板

| 模板（工作坊叫法） | 控制台里拥有的权限 | 经 MCP 时被拿掉的 | 典型任务 |
|---|---|---|---|
| developer（developer） | project.use、project.write、agents.deploy、agents.import、agents.delete、agents.convert、eval.run、promotion.request、identity.manage、identity.grant、memory.manage、criteria.manage | agents.delete、identity.manage | 建 agent、写判据草稿、建黄金集、跑评估、部署候选版、跑门禁 |
| biz_owner（biz-owner） | project.use、project.write、eval.run、criteria.manage、criteria.sign、golden.admit、judge.calibrate、identity.grant | criteria.sign、golden.admit、judge.calibrate | 签判据、播种 / 准入黄金集、判定校准 |
| release_ops（release-ops） | project.use、project.write、mcp.approve、eval.run、promotion.request、promotion.approve、identity.grant、criteria.manage、waiver.approve、release.sign | mcp.approve、promotion.approve、waiver.approve、release.sign | 切 live endpoint、签发布、批豁免、批晋升 |
| sme（sme） | project.use、identity.grant | — | 标注、参与校准 |
| tool_steward | project.use、mcp.approve | mcp.approve | 审 MCP 服务器的工具清单（只在控制台） |
| project_owner | 成员管理和全部构建权限（不含任何签字权限） | agents.delete、identity.manage | 管项目成员 |
| viewer | 无 | — | 只看 |

> [!WARNING]
> 管理员（admin）和 steward 账号**整体**不能经 MCP 登录，返回 `auth.mcp_privileged`。这不是权限表的一部分，是登录时就拦下的。

## 2. MCP 永远拿不到的 9 项权限

`criteria.sign`、`release.sign`、`waiver.approve`、`golden.admit`、`judge.calibrate`、`promotion.approve`、`mcp.approve`、`agents.delete`、`identity.manage`

这些动作经 MCP 调用时，工具会返回控制台链接（`console_links`），由有权限的人在控制台完成。

## 3. 九站分工

| 站 | 人工决策 | 谁 |
|---|---|---|
| 2 判据 | 签判据 | biz-owner |
| 2 黄金集 | 播种 / 封存 holdout | biz-owner |
| 3 候选版 | 切到 live endpoint（只需一次） | release-ops |
| 5 校准 | 判定校准结论 | sme、biz-owner |
| 7 发布 | 签发布（发起人不能自签） | release-ops |
| 8 监测 | 告警规则 | 管理员 |
