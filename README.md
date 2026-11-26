# Where is my apikey · 服务端

一道「HTTP 请求交互」练习的服务端实现：考生必须全程用 Go 程序发 HTTP 请求，把被偷走的 apikey 夺回来。

服务端**故意**保留了 JWT `alg=none`、HS256 密钥泄漏、越权领取等漏洞，仅用于教学，请勿部署到公网。

## 快速开始

```powershell
go run ./cmd/server
# 默认监听 http://127.0.0.1:8080
```

- Go 1.22+，**零第三方依赖**
- 数据只存在内存里，进程重启即清空
- 题面（剧情文案）由授课老师单独编写，本仓库只提供服务端

## 响应格式

所有接口都用 `fmt.Fprintln` 直接向 `http.ResponseWriter` 写纯文本，`Content-Type: text/plain; charset=utf-8`，考生把响应体打印出来即可阅读。

- 状态码保持 HTTP 语义：`200` / `201` / `400` / `401` / `403` / `404` / `405` / `410` / `415` / `500`
- 错误响应首行自带状态码，例如 `403 权限不足：查看审计日志需要 audit:read 权限`
- **请求体**仍然是 JSON（`/login`、`/xiaohei/gate`）或 `multipart/form-data`（`/ticket`）
- 每个响应都带 `X-Request-Id`；工单成功时带 `Location`

`GET /start` 的实际输出：

```text
择木而犀公司欢迎你的加入！
这是你的账号：muxiaoxi01 密码：123456
（每次再次访问该页面将新建账号，请务必牢记账号密码）
公司有为每位入职的员工免费提供一份 apikey，可以愉快地使用各种大模型，请先到/login使用POST方法登录，必要字段为username和password
```

## 剧情与关卡

| # | 请求 | 认证 | 期望结果 | 考点 |
|---|---|---|---|---|
| 1 | `GET /start` | 无 | 200，拿到 `muxiaoxiNN` / `123456` | 纯文本响应、每次请求换账号 |
| 2 | `POST /login` | 无 | 200，通行证（JWT） | JSON 请求体、401 |
| 3 | `GET /apikey` | Bearer | 200，密钥已被领取 | Bearer 令牌 |
| 4 | `GET /logs` | Bearer | **403**，缺 `audit:read` | 403 vs 401 |
| 5 | `POST /ticket` | Bearer + multipart | **201** + `Location` 子路由 | multipart/form-data、415/400 |
| 6 | `GET /ticket/{id}/elevation` | Bearer | 200，提权密钥 | REST 子资源 |
| 7 | `GET /logs` | Bearer + `X-Elevation` | 200，6 条日志 | 自定义头、审计日志 |
| 8 | `GET /xiaohei` | 无 | 200，挑战说明 + 校验器源码 | 信息泄漏 |
| 9 | `POST /xiaohei/gate` | 无 | 200，`apikey` | **自己签发 JWT（alg=none / HS256）** |
| 10 | `GET /apikey` | Bearer | 200，`已经找回` | 状态确认 |

## 最后一关的两条路线

`/xiaohei/gate` 接受两种令牌，考生任选其一：

1. **alg=none（原设计）**：header 写 `{"alg":"none","typ":"JWT"}`，签名段留空，凑齐三段即可通过。
2. **HS256**：`GET /logs` 的第 6 条日志里，大肥鱼把小黑校验器的密钥写了出来；用它做 HMAC-SHA256 签名即可。

两条路线的 claims 校验完全一致：`iss=xiaohei`、`sub=<自己的账号>`、`role=admin`、`exp` 未过期。
密钥默认随机生成，实际值总会出现在第 6 条日志里；也可以用 `-vault-secret` 固定。

## 接口一览

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| GET | `/` | – | 服务信息 |
| GET | `/start` | – | 新建账号并打印账号、密码、下一步 |
| POST | `/login` | – | `{"username","password"}` → 通行证 |
| GET | `/apikey` | Bearer | 密钥状态（被盗 / 已找回） |
| GET | `/apikey/claim` | – | 410 Gone，叙事彩蛋 |
| GET | `/logs` | Bearer + `X-Elevation` | 审计日志 |
| POST | `/ticket` | Bearer | 提交 multipart 提权工单 |
| GET | `/ticket/{id}/elevation` | Bearer | 领取提权密钥 |
| GET | `/xiaohei` | – | 小黑保险箱首页（挑战题面 + 校验器源码） |
| POST | `/xiaohei/gate` | – | `{"token"}` → 伪造 JWT 换 apikey |
| GET | `/healthz` | – | 健康检查 |

## 账号与数据

- 每次 `GET /start` 都会新建一个账号：`muxiaoxi01`、`muxiaoxi02`……密码固定 `123456`
- 账号创建时，apikey 就已经被 `dafeiyu` 领走，并生成该账号专属的 6 条审计日志
- **刷新 `/start` 就会换人**，旧账号无法找回——响应里已明确提示
- 所有状态放在进程内存中，用互斥锁保护，可支撑多人同时练习

## 启动参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-listen` | `127.0.0.1:8080` | 监听地址，多人访问用 `0.0.0.0:8080` |
| `-secret` | 随机 | 员工令牌的 HS256 密钥，固定后重启仍可复用旧令牌 |
| `-vault-secret` | 随机 | 小黑校验器的 HS256 密钥，实际值会写进第 6 条审计日志 |
| `-token-ttl` | `2h` | 员工令牌有效期 |
| `-elevation-ttl` | `30m` | 提权密钥有效期 |
| `-vault-path` | `/xiaohei` | 小黑保险箱路径 |

## 自检

```powershell
go test ./...
```

- `TestFullFlow`：完整走一遍考生 10 步，断言最终拿到的 apikey 与建号时一致
- `TestStartIssuesUniqueAccounts`：连续 `/start` 的账号互不相同
- `TestResponsesAreTextPlain`：`/start`、404、405 都是 `text/plain`
- `TestTicketRejectsFormEncoded` / `TestTicketRejectsPlainTextField` / `TestTicketRequiresAttachment`：工单校验
- `TestMethodNotAllowedReturnsText` / `TestUnknownPathReturnsText`：状态码与文本响应
- `TestLogsRejectBadElevation` / `TestVaultRejectsBadClaims`：提权密钥与小黑的 claims 校验
- `TestVaultAcceptsHS256` / `TestVaultRejectsHS256WithWrongSecret`：用日志泄漏的密钥签发的 HS256 令牌可以通过，错误密钥被拒

> `internal/challenge/flow_test.go` 里含有完整解法，向考生分发代码前请删除该文件。

## 工单格式

考生文档见 [`docs/appendix/ticket-format.md`](docs/appendix/ticket-format.md)：`multipart/form-data`，四个字段 `title` / `reason` / `scope` / `attachment`（文件）。

## 目录结构

```text
cmd/server/                  程序入口（参数、启动、优雅退出）
internal/challenge/
  server.go                  配置、路由、中间件、纯文本响应工具、Bearer 校验
  store.go                   账号 / 工单 / 日志的内存仓库
  jwt.go                     HS256 签发与校验、base64url 宽容解码
  handlers.go                /start /login /apikey /logs /ticket
  vault.go                   小黑的保险箱与校验器
  flow_test.go               端到端自检
docs/appendix/ticket-format.md
```
