# Where is my apikey · 服务端

一道「HTTP 请求交互」练习的服务端实现：考生必须全程用 Go 程序发 HTTP 请求，把被偷走的 apikey 夺回来。

服务端**故意**保留了 JWT `alg=none`、越权领取等漏洞，仅用于教学，请勿部署到公网。

## 快速开始

```powershell
go run ./cmd/server
# 默认监听 http://127.0.0.1:8080
```

- Go 1.22+，**零第三方依赖**
- 数据只存在内存里，进程重启即清空
- 题面（剧情文案）由授课老师单独编写，本仓库只提供服务端

## 剧情与关卡

| # | 请求 | 认证 | 期望结果 | 考点 |
|---|---|---|---|---|
| 1 | `GET /start` | 无 | 200，拿到 `muxiaoxiNN` / `123456` | JSON 响应、每次请求换账号 |
| 2 | `POST /login` | 无 | 200，`token` | JSON 请求体、401 |
| 3 | `GET /apikey` | Bearer | 200，密钥已被领取 | Bearer 令牌 |
| 4 | `GET /logs` | Bearer | **403**，缺 `audit:read` | 403 vs 401 |
| 5 | `POST /ticket` | Bearer + multipart | **201** + `elevation_url` | multipart/form-data、415/400 |
| 6 | `GET /ticket/{id}/elevation` | Bearer | 200，提权密钥 | REST 子资源 |
| 7 | `GET /logs` | Bearer + `X-Elevation` | 200，5 条日志 | 自定义头、审计日志 |
| 8 | `GET /xiaohei` | 无 | 200，挑战说明 + 校验器源码 | 信息泄漏 |
| 9 | `POST /xiaohei/gate` | 无 | 200，`apikey` | **自己签发 alg=none 的 JWT** |
| 10 | `GET /apikey` | Bearer | 200，`reclaimed` | 状态确认 |

## 接口一览

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| GET | `/` | – | 服务信息 |
| GET | `/start` | – | 新建账号并返回剧情、账号、密码 |
| POST | `/login` | – | `{"username","password"}` → `token` |
| GET | `/apikey` | Bearer | 密钥状态（被盗 / 已找回） |
| GET | `/apikey/claim` | – | 410 Gone，叙事彩蛋 |
| GET | `/logs` | Bearer + `X-Elevation` | 审计日志 |
| POST | `/ticket` | Bearer | 提交 multipart 提权工单 |
| GET | `/ticket/{id}/elevation` | Bearer | 领取提权密钥 |
| GET | `/xiaohei` | – | 小黑保险箱首页（挑战题面 + 校验器源码） |
| POST | `/xiaohei/gate` | – | `{"token"}` → 伪造 JWT 换 apikey |
| GET | `/healthz` | – | 健康检查 |

所有响应（含 404 / 405 / 500）都是 `application/json; charset=utf-8`，并带 `X-Request-Id`。

## 账号与数据

- 每次 `GET /start` 都会新建一个账号：`muxiaoxi01`、`muxiaoxi02`……密码固定 `123456`
- 账号创建时，apikey 就已经被 `dafeiyu` 领走，并生成该账号专属的 5 条审计日志
- **刷新 `/start` 就会换人**，旧账号无法找回——响应里的 `notice` 已明确提示
- 所有状态放在进程内存中，用互斥锁保护，可支撑多人同时练习

## 启动参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-listen` | `127.0.0.1:8080` | 监听地址，多人访问用 `0.0.0.0:8080` |
| `-secret` | 随机 | 员工令牌的 HS256 密钥，固定后重启仍可复用旧令牌 |
| `-vault-secret` | 随机 | 小黑校验器的 HS256 密钥 |
| `-token-ttl` | `2h` | 员工令牌有效期 |
| `-elevation-ttl` | `30m` | 提权密钥有效期 |
| `-vault-path` | `/xiaohei` | 小黑保险箱路径 |

## 自检

```powershell
go test ./...
```

- `TestFullFlow`：完整走一遍考生 10 步，断言最终拿到的 apikey 与建号时一致
- `TestStartIssuesUniqueAccounts`：连续 `/start` 的账号互不相同
- `TestTicketRejectsFormEncoded` / `TestTicketRejectsPlainTextField` / `TestTicketRequiresAttachment`：工单校验
- `TestMethodNotAllowedReturnsJSON` / `TestUnknownPathReturnsJSON`：全 JSON 响应
- `TestLogsRejectBadElevation` / `TestVaultRejectsBadClaims`：提权密钥与小黑的 claims 校验

> `internal/challenge/flow_test.go` 里含有完整解法，向考生分发代码前请删除该文件。

## 工单格式

考生文档见 [`docs/appendix/ticket-format.md`](docs/appendix/ticket-format.md)：`multipart/form-data`，四个字段 `title` / `reason` / `scope` / `attachment`（文件）。

## 目录结构

```text
cmd/server/                  程序入口（参数、启动、优雅退出）
internal/challenge/
  server.go                  配置、路由、中间件、JSON 工具、Bearer 校验
  store.go                   账号 / 工单 / 日志的内存仓库
  jwt.go                     HS256 签发与校验、base64url 宽容解码
  handlers.go                /start /login /apikey /logs /ticket
  vault.go                   小黑的保险箱与校验器
  flow_test.go               端到端自检
docs/appendix/ticket-format.md
```
