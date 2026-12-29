# Launchpad MCP 服务器

[English](mcp.md)

## 这是什么

`mcp-server/` 是一个独立的 Python 进程，通过 Streamable HTTP 把 Launchpad 控制台 API
暴露为两个远程 [Model Context Protocol](https://modelcontextprotocol.io/) 服务器
（`mcp-server/launchpad_mcp/server.py`）：

| 入口 | 服务器名 | 范围 |
|---|---|---|
| `/mcp/platform` | `launchpad-platform` | 日常平台操作：Agent、对话、知识库、注册表、记忆、可观测性、预算、用户问题 |
| `/mcp/adlc` | `launchpad-adlc` | Agent-DLC 流程，从第 1 阶段鱼骨图诊断到发布和持续观察，按 `agent_id` 跟踪 |
| `/mcp` | `/mcp/adlc` 的别名 | 为向后兼容保留 |

两个入口合计列出 70 个工具（`tests/test_oauth.py::test_tools_list_is_70_over_both_entries_with_a_base_token`）。

每个调用方都是一个拥有控制台账号的人。支持 OAuth 的客户端让这个人通过控制台登录一次
（OAuth 2.1 + PKCE）；只能发送请求头的客户端则使用个人访问令牌（PAT）。之后服务器**以这个人的身份**
调用控制台 API，使用这个人的项目和权限，但去掉必须由人在控制台里做的决定。主机上不存在共享密钥、
服务账号或管理员凭证（`mcp-server/README.md`，“Security model”一节）。

工具目录、路由分类和配置参考见 [mcp-server/README.md](../mcp-server/README.md)。
控制台一侧的交接（`/api/auth/mcp-authorize`、`X-Launchpad-Assertion`）见
[api.zh-CN.md](api.zh-CN.md) 和 [api.md → Console Accounts API](api.md#console-accounts-api)。

## 架构

```mermaid
flowchart LR
  subgraph Clients
    Q[AWS Quick]
    K[Kiro IDE / CLI]
    W[Kiro Web, CI, scripts]
    B[Person's browser]
  end
  CF[CloudFront<br/>TLS, origin key header]
  subgraph Host[Launchpad host]
    N[nginx :80]
    M[launchpad-mcp<br/>127.0.0.1:8100<br/>store.db, audit.jsonl]
    BE[launchpad-backend<br/>127.0.0.1:8000]
    FE[console frontend]
  end
  Q -- OAuth bearer --> CF
  K -- OAuth bearer --> CF
  W -- PAT bearer --> CF
  B -- consent, console sign-in, PAT page --> CF
  CF --> N
  N -- "/mcp*, /.well-known/oauth-*" --> M
  N -- "/api/*, /v1/* (X-Launchpad-Assertion cleared)" --> BE
  N -- "/" --> FE
  M -- "X-Launchpad-Assertion per call, sign-in exchange" --> BE
```

- nginx 按前缀路由。`location /mcp` 和 `location /.well-known/oauth-` 转到 MCP 服务器；
  控制台的 `location ~ ^/(api|v1)/` 转到后端。这个正则 location 不匹配任何 MCP 前缀，所以 `/api/*` 不受影响。
- MCP 服务器只通过本机回环地址访问后端（`LAUNCHPAD_MCP_BACKEND_URL`，默认 `http://127.0.0.1:8000`）。
  它的 systemd 单元只允许 `localhost`，拒绝其他所有地址（`deploy/launchpad-mcp.service.in`），因此访问不到实例元数据端点。
- MCP 服务器从不把客户端的请求头转发给后端：每个后端请求的请求头都由它自己构造
  （`launchpad_mcp/backend.py` 的 `request()`）。

### 脚本生成的 nginx 配置

`deploy/install.sh` 在 `client_max_body_size 64m;` 之后加入两个 MCP location；
`deploy/assertion-setup.sh` 在每个提供 `/api` 的 location 里加入清除请求头的那一行。
对于和 workshop 模板（`docs/workshop3/static/infrastructure/workshop-ec2.yaml`）结构相同的站点，结果如下：

```nginx
server {
  listen 80 default_server;
  if ($http_x_launchpad_origin_key != "<origin key>") { return 403; }
  client_max_body_size 64m;
  location /.well-known/oauth- {
    proxy_pass http://127.0.0.1:8100;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_read_timeout 300s;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $remote_addr;
  }
  location /mcp {
    proxy_pass http://127.0.0.1:8100;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_read_timeout 300s;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $remote_addr;
  }
  location ~ ^/(api|v1)/ {
    proxy_set_header X-Launchpad-Assertion "";
    proxy_pass http://127.0.0.1:8000;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_read_timeout 3600s;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
  }
  location / {
    root /home/ubuntu/agentcore_launchpad/frontend/dist;
    try_files $uri /index.html;
  }
}
```

| 请求路径 | nginx location | 到达 |
|---|---|---|
| `/mcp`、`/mcp/platform`、`/mcp/adlc` | `/mcp` | MCP 服务器（MCP 入口） |
| `/mcp/oauth/register`、`/authorize`、`/callback`、`/token`、`/revoke` | `/mcp` | MCP 服务器（OAuth） |
| `/mcp/tokens` | `/mcp` | MCP 服务器（PAT 页面） |
| `/.well-known/oauth-authorization-server` | `/.well-known/oauth-` | MCP 服务器（RFC 8414 元数据） |
| `/.well-known/oauth-protected-resource[/mcp/platform\|/mcp/adlc\|/mcp]` | `/.well-known/oauth-` | MCP 服务器（RFC 9728 元数据） |
| `/api/*`、`/v1/*` | `~ ^/(api\|v1)/` | 后端，`X-Launchpad-Assertion` 已清除 |
| 其他 | `/` | 控制台前端文件 |

> [!NOTE]
> 只有自身没有设置任何 `proxy_set_header` 的 location 才会继承 server 级别的 `proxy_set_header`，
> 而这里每个代理 location 都设置了。所以清除请求头的那一行必须写在每个 location 里，
> `deploy/nginx-assertion-strip.awk` 负责检查并补上。

## 每一跳的身份

| 一跳 | 调用方 | 凭证 | 由谁检查 | 失败时 |
|---|---|---|---|---|
| 客户端 → MCP 入口（`/mcp/platform`、`/mcp/adlc`、`/mcp`） | 代表某个人的 MCP 客户端 | `Authorization: Bearer <token>`：OAuth 访问令牌（1 小时）或 PAT（最长 90 天）；不透明令牌，只保存其 sha256 | `launchpad_mcp/identity.py` 的 `authenticate()`：已知、未吊销、未过期、签发给本公开 URL 和本入口的资源 | `401`，带 `WWW-Authenticate: Bearer resource_metadata="<origin>/.well-known/oauth-protected-resource<entry>"`；发送了令牌时再加 `error="invalid_token"`。错误码：`auth.missing_token`、`auth.bad_token`、`auth.revoked_token`、`auth.expired_token`、`auth.wrong_audience` |
| 浏览器 → MCP 登录（`/mcp/oauth/authorize`、`/mcp/oauth/callback`） | 本人 | 绑定到一次待完成登录的 `lp_mcp_flow` Cookie（`Path=/mcp/oauth`、HttpOnly、SameSite=Lax） | `launchpad_mcp/oauth.py`：已注册的客户端和回调 URI、PKCE `S256`、同意点击、回调时是同一个浏览器 | `400` 页面，或带 `error=access_denied` / `invalid_request` / `invalid_target` 重定向回客户端 |
| 浏览器 → PAT 页面（`/mcp/tokens`） | 本人 | `lp_mcp_page` Cookie（`Path=/mcp/tokens`）和每个表单里的 CSRF 令牌 | `launchpad_mcp/oauth.py` | 重定向到控制台登录；缺少 CSRF 令牌时 `403` |
| 浏览器 → 控制台（`/api/auth/mcp-authorize`） | 本人 | 控制台会话 Cookie（密码或 SSO 登录） | 后端 `routers/auth.py` 的 `mcp_authorize_start()`：`request_id` 格式、`redirect_uri` 精确匹配、角色 | 未登录时 `302` 到 `/login?next=…`；`400 auth.mcp_authorize_invalid`；`admin` / `steward` 返回 `403 auth.mcp_privileged`；交接未开启时 `404` |
| MCP 服务器 → 控制台兑换（`POST /api/auth/mcp-authorize/exchange`） | MCP 服务器 | 携带一次性 `lp_code` 的 EdDSA JWT（`typ: launchpad-mcp-exchange+jwt`，60 秒）；不带 Cookie | 后端 `services/mcp_assertion.py` 的 `verify_exchange()` 和 `lp_code` 存储（`services/mcp_authorize.py`） | `400 auth.mcp_exchange_invalid`（第一次尝试即作废该 code）；`403 auth.mcp_privileged` |
| MCP 服务器 → 控制台 API（每次工具调用） | 指明某个人的 MCP 服务器 | `X-Launchpad-Assertion`：EdDSA JWT（`typ: launchpad-mcp+jwt`，最长 60 秒，`jti` 只能用一次），本地账号写 `uid`，SSO 账号写 `idp` + `sub` | 后端 `services/mcp_assertion.py` 的 `verify()`、`routers/auth.py` 的 `_assertion_identity()`、`core/route_policy.py` | `401 auth.required`（断言无效、被重放或伪造，账号不存在或已停用，`admin` / `steward`）；仅限控制台的路由返回 `403 auth.mcp_console_only` |
| 互联网 → 带 `X-Launchpad-Assertion` 的 `/api/*` | 任何人 | 对方自己发送的请求头 | 在后端看到之前由 nginx 清除 | 按没有断言处理（没有会话时 `401 auth.required`） |

## 登录时序

MCP 客户端只需要 URL，下面的一切都从服务器自动发现。

```mermaid
sequenceDiagram
  autonumber
  participant C as MCP client
  participant B as Person's browser
  participant M as MCP server
  participant L as Console (backend + login page)
  C->>M: POST /mcp/platform (no token)
  M-->>C: 401 WWW-Authenticate: Bearer resource_metadata=...
  C->>M: GET /.well-known/oauth-protected-resource/mcp/platform
  C->>M: GET /.well-known/oauth-authorization-server
  C->>M: POST /mcp/oauth/register (DCR, RFC 7591)
  M-->>C: client_id
  C->>B: open /mcp/oauth/authorize (PKCE S256, resource, state)
  B->>M: GET /mcp/oauth/authorize
  M-->>B: consent page (client name, redirect host) + lp_mcp_flow cookie
  B->>M: POST /mcp/oauth/authorize (approve)
  M-->>B: redirect to /api/auth/mcp-authorize?request_id&redirect_uri
  B->>L: GET /api/auth/mcp-authorize
  L-->>B: 302 /login?next=... (when signed out)
  B->>L: console sign-in (password or SSO), then the same URL again
  L-->>B: 302 <origin>/mcp/oauth/callback?lp_code&request_id
  B->>M: GET /mcp/oauth/callback (with lp_mcp_flow cookie)
  M->>L: POST /api/auth/mcp-authorize/exchange (signed exchange JWT)
  L-->>M: uid, username, role, email, SSO link
  M-->>B: redirect to the client's redirect_uri?code&state
  B->>C: authorization code
  C->>M: POST /mcp/oauth/token (code + code_verifier)
  M-->>C: access token (1 h) + refresh token (30 d, rotating)
  C->>M: POST /mcp/platform (Bearer)
  M->>L: /api/... with X-Launchpad-Assertion (per backend call)
```

细节：`lp_code` 有效期 60 秒，只能用一次；一次待完成的登录最多等待 600 秒（`LAUNCHPAD_MCP_LOGIN_TTL`）；
刷新令牌每用一次就轮换，再次出示已用过的刷新令牌会吊销它所在的整个令牌族
（`mcp-server/README.md`，“Security model”一节）。`admin` 或 `steward` 账号在控制台一步和回调一步都会被拒绝，
提示“使用角色（member）账号”。

## 安装与升级

前提：控制台以 prod 模式运行在 systemd 下、nginx 之后
（[agent-runbook-prod.md §3](agent-runbook-prod.md#3-shape-b--systemd-reference-the-us-east-1-box)），
公开源站是 HTTPS。脚本使用自己所在的代码目录，路径不限（参考主机：`/home/ubuntu/agentcore_launchpad`）；
可用 `sudo LAUNCHPAD_APP=<path> bash ...` 覆盖。脚本优先使用 `PATH` 中的 uv，其次 `/usr/local/bin/uv`，
再次 `/home/ubuntu/.local/bin/uv`；都不存在时给出提示并停止。

```bash
cd /home/ubuntu/agentcore_launchpad   # the reference host's checkout
# 1. dependencies, system user, /etc/launchpad-mcp.env, systemd unit, nginx locations
sudo bash mcp-server/deploy/install.sh https://<public-host> https://<public-host>
# 2. signing key, nginx strip, backend trust; restarts the backend, then the MCP server
sudo bash mcp-server/deploy/assertion-setup.sh [<sso-provider-id> ...]
# 3. from any machine: PASS/FAIL per check, no credentials
bash mcp-server/deploy/verify.sh https://<public-host>
```

`install.sh` 的第一个参数是 MCP 服务器的公开基础 URL（OAuth 签发方和令牌受众，`https://host`，不带路径）；
第二个参数是浏览器看到的控制台 URL。同一个 nginx 之后两者是同一个源站。

各脚本写入的内容：

| 文件 | 写入者 | 内容 |
|---|---|---|
| `/etc/launchpad-mcp.env`（0600，root） | `install.sh`、`assertion-setup.sh` | `LAUNCHPAD_MCP_PUBLIC_URL`、`LAUNCHPAD_MCP_CONSOLE_URL`、`LAUNCHPAD_MCP_BACKEND_URL=http://127.0.0.1:8000`、`LAUNCHPAD_MCP_STATE_DIR=/var/lib/launchpad-mcp`、`LAUNCHPAD_MCP_HOST=127.0.0.1`、`LAUNCHPAD_MCP_PORT=8100`，之后是 `LAUNCHPAD_MCP_ASSERTION_KEY_FILE=/etc/launchpad-mcp/assertion.key`、`LAUNCHPAD_MCP_ASSERTION_KID=<kid>` |
| `/etc/launchpad-mcp/assertion.key`（root:launchpad-mcp 0640） | `assertion-setup.sh` | Ed25519 私钥，在主机上生成，从不打印。kid 是公钥 sha256 的前 12 个十六进制字符 |
| `/etc/launchpad-backend-mcp.env`（0600） | `assertion-setup.sh` | `LAUNCHPAD_MCP_ASSERTION_KEYS={"<kid>":"<public key>"}`、`LAUNCHPAD_MCP_ASSERTION_IDPS=[…]`、`LAUNCHPAD_MCP_AUTHORIZE_REDIRECT_URIS=["<public-url>/mcp/oauth/callback"]` |
| `/etc/systemd/system/launchpad-backend.service.d/mcp-assertion.conf` | `assertion-setup.sh` | `EnvironmentFile=/etc/launchpad-backend-mcp.env`：与运维手册里 `public-base-url.conf`、`models.conf` 相同的 drop-in 做法 |
| `/etc/systemd/system/launchpad-mcp.service`、`/etc/logrotate.d/launchpad-mcp` | `install.sh` | 每次运行时用代码路径渲染 `mcp-server/deploy/launchpad-mcp.service.in`；`deploy/launchpad-mcp.logrotate` 的副本 |
| `/etc/nginx/sites-available/launchpad` | 两个脚本 | 两个 MCP location；每个 `/api` location 中清除请求头的那一行。每次改动前保留一份 `.bak-<UTC 时间戳>` |

两个脚本都是幂等的：第二次运行不改变任何文件（在两次运行之间对站点文件和两个 env 文件做哈希比较，见 U4 交接报告）。
`assertion-setup.sh` 会保留已有密钥，所以重复运行不会改变 kid。当 `scripts/inflight.py` 报告有会被重启打断的任务时，
它拒绝重启后端（退出码 `67`；等任务结束后重新运行）。

`assertion-setup.sh` 先改 nginx，**再**写后端的信任文件：只要还有公开的 `/api` location 会把这个请求头传过去，
后端就不会信任密钥。如果某个提供 `/api` 的 location 无法自动修改（例如写在一行里的 `location … { … }`），
脚本以退出码 `65` 停止并指出是哪一行。密钥已配置时，`install.sh` 会再检查一次，
所以重建后丢了这一行的站点文件会让升级停下，而不是悄悄放过。

`LAUNCHPAD_MCP_ASSERTION_IDPS` 列出允许被断言指明的控制台 SSO 提供方。把每个提供方的 id 传给 `assertion-setup.sh`；
id 就是提供方 SP entity ID `https://<console>/api/auth/saml/<id>/metadata` 里的 `<id>`
（[sso-identity-center.zh-CN.md](sso-identity-center.zh-CN.md)）。本地控制台账号不需要提供方 id。

**升级。** 控制台的更新流程把代码快进之后，如果改动涉及 `mcp-server/`，用同样的两个 URL 重新运行 `install.sh`。
它会执行 `uv sync --frozen --no-dev`、重新安装单元、检查 nginx 清除行并重启 MCP 服务器。
重启顺序和回滚见运维手册的 [MCP server 一节](agent-runbook-prod.md#8-mcp-server)。

### `verify.sh` 检查什么

| 检查 | 通过条件 | 证明 |
|---|---|---|
| 不带令牌 `POST` 每个 MCP 入口 | `401`，且 `WWW-Authenticate` 指向该入口的元数据 URL | `/mcp*` 到达 MCP 服务器；RFC 9728 发现正常 |
| 带无效令牌 `GET /mcp/platform` | `401`，带 `error="invalid_token"` | `GET` 请求的 `Authorization` 头经过 CloudFront 和 nginx 后仍在 |
| `GET` 两份元数据（四个 protected-resource 路径） | `200`，`resource` 和 `issuer` 等于源站 | `/.well-known/oauth-*` 到达 MCP 服务器，且 `LAUNCHPAD_MCP_PUBLIC_URL` 与源站一致 |
| 第二次 `GET` 元数据 | `X-Cache` 不是 `Hit…` | 边缘没有缓存它 |
| 不带客户端 `GET /mcp/oauth/authorize` | `400` “Unknown client_id” | OAuth 路径到达 MCP 服务器 |
| `PUT` `/mcp/oauth/{register,callback,token,revoke}` 和 `/mcp/tokens` | MCP 服务器的 `404 {"error": "not_found"}` | 每个路径都到达 MCP 服务器（且 CloudFront 允许 `PUT`） |
| `GET /api/health` | `200` | `/api` 仍到达后端 |
| 未登录时带回调 URL `GET /api/auth/mcp-authorize` | `302` 到 `/login?next=…` | 交接已开启，回调地址在允许列表里，查询字符串能到达后端 |
| 带伪造的 `X-Launchpad-Assertion` `GET /api/me/access` | `401`，与不带时相同 | 伪造的请求头不会被采信 |
| 在主机上以 root 运行：把 `nginx -T` 交给 `nginx-assertion-strip.awk` | 每个提供 `/api` 的 location 都清除该请求头 | 请求头确实被清除，而不只是被拒绝 |

脚本不需要凭证，也不在后端写任何东西；MCP 入口每返回一次 `401`，`audit.jsonl` 就多一行 `refused`。
不在主机上以 root 运行时，最后一项是 `SKIP`：从外部看，“被清除”和“被拒绝”都是 `401`。

## CloudFront

MCP 路径的需求和控制台 `/api` 路径一样：不在边缘缓存，转发所有查看器请求头（MCP 客户端会发送 `Authorization`），
允许所有 HTTP 方法，转发查询字符串（`/mcp/oauth/authorize`、`/mcp/oauth/callback`）。

| 设置 | 值 | 来源 |
|---|---|---|
| 路径模式 | `/mcp*` 和 `/.well-known/oauth-*` | [CacheBehavior](https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CacheBehavior.html) |
| 缓存策略 | `Managed-CachingDisabled`，`4135ea2d-6df8-44a3-9df3-4b5a84be39ad`（TTL 为 0；缓存键里没有任何内容） | [托管缓存策略](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-cache-policies.html) |
| 源请求策略 | `Managed-AllViewer`，`216adef6-5c7f-47e4-b989-5492eafa07d3`（所有请求头、Cookie 和查询字符串） | [托管源请求策略](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-origin-request-policies.html) |
| 允许的方法 | `GET, HEAD, OPTIONS, PUT, POST, PATCH, DELETE` | [CacheBehavior](https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CacheBehavior.html) |
| 查看器协议策略 | `redirect-to-https` | 与 workshop 模板的默认行为相同 |
| 源 | 现有的 Launchpad 源，这样会带上它的源站密钥请求头 | [自定义源请求头](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/add-origin-custom-headers.html) |

为什么用 `AllViewer` 而不是 `AllViewerExceptHostHeader`：CloudFront 默认会去掉 `Authorization` 请求头。
AWS 列出的三种保留方法之一是“Use an origin request policy that forwards all viewer headers to the origin.
CloudFront provides a managed origin request policy for this use case, called **Managed-AllViewer**”
（[Configure CloudFront to forward the Authorization header](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/add-origin-custom-headers.html#add-origin-custom-headers-forward-authorization)）。
`AllViewerExceptHostHeader` 也转发除 `Host` 以外的所有请求头，但 AWS 说明它“intended for use with Amazon API Gateway,
AWS Lambda function URL, and Lambda Web Function origins”，并且会把 `Host` 换成源站域名。
MCP 服务器的所有 URL 都由 `LAUNCHPAD_MCP_PUBLIC_URL` 生成，所以两者对它都可用；但如果设置了
`LAUNCHPAD_MCP_ALLOWED_HOSTS`，源站域名就不再匹配。与默认行为保持一致，整个站点就只有一条规则：
workshop 模板使用 `Managed-AllViewer`；为了客户端 IP 请求头而使用 `Managed-AllViewerAndCloudFrontHeaders-2022-06`
的主机（[运维手册](agent-runbook-prod.md#registration-and-sign-in-hardening-public-console)）在这里也可以用它，
因为它同样转发所有查看器请求头。

> [!NOTE]
> 如果分配的默认行为（`*`）已经使用 `CachingDisabled` 和转发所有查看器请求头的源请求策略，并允许所有方法
> （workshop 模板就是这样），`/mcp*` 和 `/.well-known/oauth-*` 已经得到正确处理，不需要新增行为。先只读检查：

```bash
aws cloudfront get-distribution-config --id <DISTRIBUTION_ID> \
  --query 'DistributionConfig.{default:DefaultCacheBehavior.{cache:CachePolicyId,origin:OriginRequestPolicyId,methods:AllowedMethods.Items},behaviors:CacheBehaviors.Items[].{path:PathPattern,cache:CachePolicyId,origin:OriginRequestPolicyId}}'
```

需要新增行为时，可以用控制台或 CLI。编写本页时这两种做法都没有在任何分配上执行过。

控制台：打开分配，**Behaviors → Create behavior**，设置 **Path pattern** 为 `/mcp*`，**Origin** 选现有源，
**Viewer protocol policy** 选 Redirect HTTP to HTTPS，**Allowed HTTP methods** 选 GET, HEAD, OPTIONS, PUT, POST, PATCH, DELETE，
**Cache policy** 选 CachingDisabled，**Origin request policy** 选 AllViewer。保存后对 `/.well-known/oauth-*` 再做一次。

CLI（需要 `jq`；它会先删除路径模式相同的旧行为再添加，所以第二次运行得到相同配置）：

```bash
DIST=<DISTRIBUTION_ID>
aws cloudfront get-distribution-config --id "$DIST" > dist.json
ETAG="$(jq -r .ETag dist.json)"
jq '
  .DistributionConfig as $d
  | def b(p): {PathPattern: p, TargetOriginId: $d.DefaultCacheBehavior.TargetOriginId,
      ViewerProtocolPolicy: "redirect-to-https",
      AllowedMethods: {Quantity: 7,
        Items: ["GET","HEAD","OPTIONS","PUT","POST","PATCH","DELETE"],
        CachedMethods: {Quantity: 2, Items: ["GET","HEAD"]}},
      CachePolicyId: "4135ea2d-6df8-44a3-9df3-4b5a84be39ad",
      OriginRequestPolicyId: "216adef6-5c7f-47e4-b989-5492eafa07d3",
      Compress: false};
    $d
  | .CacheBehaviors.Items = ([b("/mcp*"), b("/.well-known/oauth-*")]
      + [(.CacheBehaviors.Items // [])[]
         | select(.PathPattern != "/mcp*" and .PathPattern != "/.well-known/oauth-*")])
  | .CacheBehaviors.Quantity = (.CacheBehaviors.Items | length)' dist.json > new-config.json
# review new-config.json, then:
aws cloudfront update-distribution --id "$DIST" --if-match "$ETAG" \
  --distribution-config file://new-config.json
aws cloudfront wait distribution-deployed --id "$DIST"
bash mcp-server/deploy/verify.sh https://<public-host>
```

> [!WARNING]
> 源站响应超时同样作用于 MCP 工具调用。workshop 模板设置了 `OriginReadTimeout: 60`，所以超过 60 秒的工具调用会收到
> CloudFront 的 `504`，而 nginx 允许 300 秒，AWS Quick 允许 5 分钟
> （[Quick 限制](https://docs.aws.amazon.com/quick/latest/userguide/mcp-integration.md)）。参考主机上的值：TBD。

## 从 AWS Quick 连接

Quick 从 `401` 质询（RFC 9728）中发现授权服务器；授权服务器提供动态客户端注册（DCR）时，Quick 会自动注册，
“regardless of the authentication method that you choose”
（[MCP integration](https://docs.aws.amazon.com/quick/latest/userguide/mcp-integration.md)）。
本服务器提供 DCR，所以不需要填写客户端 ID 或密钥。

1. 在 AWS Quick 控制台选择 **Customize**，再选择 **Connectors** 选项卡。
2. 选择 **Create**，然后 **Cloud connector**，再选 **Model Context Protocol (MCP)**。
3. 填写 **Name**，**MCP server endpoint** 填 `https://<public-host>/mcp/platform`（或 `https://<public-host>/mcp/adlc`）。
   **Connection type** 选 Public network。
4. 选择 **Next**，选择 **User authentication** 并继续。浏览器会先显示同意页面，再显示控制台登录。
5. 检查发现的操作并发布。需要时共享连接器；每个使用者都以自己的身份登录。

每个入口建一个连接器。Quick 每个连接最多注册 100 个工具；两个入口合计 70 个工具。

## 从 Kiro 连接

**Kiro IDE 和 Kiro CLI** 用 OAuth 登录。Kiro “handles the browser-based OAuth flow automatically”，并且
“most servers use Dynamic Client Registration (DCR) and need no extra configuration”
（[Kiro MCP configuration](https://kiro.dev/docs/mcp/configuration/)）。在 `~/.kiro/settings/mcp.json`（用户级）
或 `.kiro/settings/mcp.json`（工作区级）中：

```json
{
  "mcpServers": {
    "launchpad-platform": { "url": "https://<public-host>/mcp/platform" },
    "launchpad-adlc": { "url": "https://<public-host>/mcp/adlc" }
  }
}
```

不设置 `oauthScopes` 时，Kiro 请求 `openid, email, profile, offline_access`；本服务器只记录请求的 scope，
不按 scope 限制工具（`launchpad_mcp/oauth.py` 的 `authorize()`）。在 Kiro CLI 中，`/mcp auth` 强制重新登录，
`/mcp logout` 删除保存的凭证（同一页面）。

**Kiro Web、CI 和脚本** 发送 PAT。Kiro Web 连接远程服务器时使用“a URL and optional headers, such as an Authorization
header that uses a secret. The oauth settings in mcp.json aren't used”（[Kiro MCP](https://kiro.dev/docs/mcp/)）。
在 [PAT 页面](#pat-页面) 创建 PAT 后：

```json
{
  "mcpServers": {
    "launchpad-platform": {
      "url": "https://<public-host>/mcp/platform",
      "headers": { "Authorization": "Bearer ${LAUNCHPAD_MCP_PAT}" }
    }
  }
}
```

使用 `${VARIABLE}` 引用而不是令牌本身，也不要提交写有令牌的文件（同一页面的安全建议）。Kiro Web 在哪里保存这个密钥：TBD。

## PAT 页面

`https://<public-host>/mcp/tokens` 先通过控制台让本人登录（与 OAuth 相同的交接），然后列出此人的 PAT，
包括名称、创建日期和到期日期。可以新建（名称和有效天数，最多 `LAUNCHPAD_MCP_PAT_MAX_DAYS`，默认 90，且永远不超过 90），
也可以吊销自己的任何一个。新令牌只显示一次。PAT 在所有入口上都可用。`admin` 和 `steward` 账号会看到带“使用角色账号”
说明的 `403` 页面（`tests/test_oauth.py::test_pat_page_refuses_an_admin_with_a_clear_message`）。

## 安全边界

- **人的决定留在控制台。** 通过 MCP 的请求永远不持有 `criteria.sign`、`release.sign`、`waiver.approve`、`golden.admit`、
  `judge.calibrate`、`promotion.approve`、`mcp.approve`、`agents.delete` 或 `identity.manage`
  （后端 `services/mcp_assertion.py` 的 `MCP_FORBIDDEN`）。这些步骤对应的工具只返回控制台链接
  （`launchpad_mcp/engine.py` 的 `console_links`），`run_release_gate` 只在结论为 `PASS` 时返回签字链接。
  仅限控制台的路由返回 `403 auth.mcp_console_only`。
- **拒绝管理员和 steward**：登录时（控制台和 MCP 回调）以及每个断言（`401`，记入日志 `auth.mcp_privileged_refused`）。请使用 member 账号。
- **每个请求只有一种凭证。** 同时带 `X-Launchpad-Assertion` 和会话 Cookie 的请求会被后端拒绝
  （`routers/auth.py` 的 `resolve_identity()`），登录兑换也忽略 Cookie。
- **令牌有绑定**：绑定到 `LAUNCHPAD_MCP_PUBLIC_URL` 和 RFC 8707 资源。为 `/mcp/platform` 签发的令牌在 `/mcp/adlc` 上会被拒绝；
  为基础 URL 签发的令牌两个入口都能用。
- **断言不可能来自外部。** nginx 在每个提供 `/api` 的 location 清除 `X-Launchpad-Assertion`；断言最长 60 秒、只能用一次，
  签名密钥只存在于主机上。
- **实时权限。** 每次工具调用都从 `GET /api/me/access` 读取此人的项目，所以停用或提升账号在下一次调用时生效。
- **客户端注册开放但有界。** DCR 不需要凭证，所以 MCP 服务器按客户端 IP 限制 `POST /mcp/oauth/register`
  （`LAUNCHPAD_MCP_DCR_RATE`，默认 `10/600`：每 10 分钟 10 次，滑动窗口；超出时返回 `429 too_many_requests` 和 `Retry-After`），
  并限制已注册客户端的总数（`LAUNCHPAD_MCP_DCR_MAX_CLIENTS`，默认 5000）。达到上限时，先在一个事务里删除注册时间早于
  `LAUNCHPAD_MCP_DCR_PRUNE_DAYS`（默认 30 天）且没有任何有效令牌、未使用的授权码或待完成登录引用的客户端；仍然已满时返回
  `503 temporarily_unavailable`。只有直接对端是回环地址（本机 nginx）时，才把 `X-Forwarded-For` 的第一跳当作客户端 IP，
  否则使用对端地址。`install.sh` 写入的 nginx location 设置 `X-Forwarded-For $remote_addr`（旧安装留下的块会补上这一行），
  所以客户端无法自选计数键。在 CloudFront 之后，这个地址是边缘节点的地址，同一边缘节点后的调用方共用一个计数。
  限流计数保存在进程内存中，服务器重启后清零。

## 审计

| 位置 | 内容 | 来源 |
|---|---|---|
| `/var/lib/launchpad-mcp/audit.jsonl` | 每次工具调用一行 JSON（令牌 id 和类型、OAuth 客户端、控制台 uid 和用户名、工作区、项目、工具、脱敏后的参数、后端调用、结果、耗时），每个被拒绝的请求一行，每个登录或令牌事件一行：`oauth.client_registered`、`oauth.register_refused`（原因 `rate_limited` 或 `client_cap`，客户端 IP，`client_name` 截断为 64 个字符）、`oauth.clients_pruned`、`signin.completed`、`signin.refused`、`token.issued`、`token.refresh_reuse`、`token.revoked`、`pat.created`、`pat.revoked`。从不记录令牌或 code 的值 | `launchpad_mcp/audit.py`、`launchpad_mcp/oauth.py` |
| 轮转 | 每周一次，保留 26 份，压缩（`deploy/launchpad-mcp.logrotate`） | |
| 控制台审计日志 | `auth.mcp_authorize_issued`、`auth.mcp_authorize_refused`、`auth.mcp_exchange_ok`、`auth.mcp_exchange_refused`、`auth.mcp_privileged_refused`；工具调用造成的每个改动都记在本人账号名下 | 后端 `routers/auth.py` |

工具调用期间写入的控制台日志行带有本人的姓名和 id，但没有标记说明调用来自 MCP：这个分支上没有任何审计写入方读取断言的
`act` 声明。需要时按用户、时间和路由与 `audit.jsonl` 对照。

```bash
sudo tail -n 20 /var/lib/launchpad-mcp/audit.jsonl | python3 -m json.tool --json-lines
sudo journalctl -u launchpad-mcp --since "10 min ago" -q
```

## 故障排查

| 现象 | 原因 | 处理 |
|---|---|---|
| `launchpad-mcp` 启动失败，日志显示 `LAUNCHPAD_MCP_ASSERTION_KEY_FILE is not set` | 没有运行 `assertion-setup.sh` | 运行它 |
| `verify.sh`：`/api/auth/mcp-authorize -> 404` | 后端没有加载 `/etc/launchpad-backend-mcp.env`（没有密钥或回调地址） | `systemctl cat launchpad-backend \| grep mcp-assertion`，然后重启后端 |
| `verify.sh`：`/api/auth/mcp-authorize -> 400` | `LAUNCHPAD_MCP_PUBLIC_URL` 与用户实际访问的源站不同，回调地址不在允许列表中（精确匹配，不容忍末尾斜杠） | 用正确的 URL 重新运行 `install.sh`，再运行 `assertion-setup.sh` |
| 元数据里的 `resource` / `issuer` 是另一个主机 | 同上 | 同上 |
| 登录在 `/mcp/oauth/callback` 显示“Sign-in failed” | 在一个浏览器开始、在另一个浏览器完成，或同一浏览器同时进行两次登录（每个浏览器只有一个 `lp_mcp_flow` Cookie） | 在同一个浏览器里重新开始 |
| “Use a role (member) account” | 账号是 `admin` 或 `steward` | 用 member 账号登录 |
| SSO 账号登录后工具调用立即返回 401 | 它的提供方 id 不在 `LAUNCHPAD_MCP_ASSERTION_IDPS` 中 | `assertion-setup.sh <provider-id> …` |
| 后端重启后，待完成的登录失败 | `lp_code` 保存在后端进程里 | 重新登录 |
| 通过 CloudFront 带令牌的 `GET` 请求返回 401 `auth.missing_token` | 该行为丢掉了 `Authorization` | 使用转发所有查看器请求头的源请求策略（[CloudFront](#cloudfront)） |
| 耗时长的工具调用以 `504` 结束 | CloudFront 源站响应超时 | 见 [CloudFront](#cloudfront) 中的警告 |
| Quick：发布时 “Creation failed” | 某个工具的 `inputSchema` 不是 JSON Schema Draft 7（Quick 的检查） | 本服务器的 schema 通过 Draft 7 检查（`tests/test_contract.py::test_input_schema_is_json_schema_draft_7`）；schema 改动后删除并重建连接器 |
| 直接访问实例的所有请求都返回 403 | nginx 要求只有 CloudFront 才会加上的源站密钥请求头 | 通过 CloudFront 的 URL 测试 |
| `install.sh` 以 65 退出，提示 “public /api forwards X-Launchpad-Assertion” | 站点文件丢了清除行（例如被重新生成） | 重新运行 `assertion-setup.sh` |

## 已知限制

- `lp_code` 和断言 `jti` 缓存都在后端进程内（`services/mcp_authorize.py` 的 `CODES`、`services/mcp_assertion.py`），
  所以重启后端会丢掉待完成的登录，需要重新登录。
- MCP 令牌存储是 SQLite（`/var/lib/launchpad-mcp/store.db`），所以只能运行一个 MCP 服务器实例。
- SSO 账号需要把它的 IdP id 加入 `LAUNCHPAD_MCP_ASSERTION_IDPS`。
- `backend/tests/test_greenlight_isolation.py` 和 `test_webhook_safety.py::test_odd_numeric_hosts_are_judged_by_what_they_resolve_to`
  的一个用例只在 macOS 上失败（Linux 的 `/proc` 和 `getaddrinfo` 行为不同），在 `main` 上也一样。
- 在不区分大小写的文件系统上，前端 `tsc` 会报告上游 `A2ADemo.tsx` / `a2aDemo.ts` 文件名大小写冲突。
- DCR 限流计数保存在 MCP 服务器的进程内存中：按进程计算，重启后清零。
- 回环地址的回调 URI 按精确值匹配，包括端口。
