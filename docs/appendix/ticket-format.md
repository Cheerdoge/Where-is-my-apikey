# 提权工单格式说明

`POST /ticket` 只接受 `multipart/form-data`，必须是真正的多部分表单，不能用 `application/x-www-form-urlencoded`，也不能把附件塞进普通文本字段。

## 请求头

```http
POST /ticket HTTP/1.1
Host: 127.0.0.1:8080
Authorization: Bearer <登录拿到的 token>
Content-Type: multipart/form-data; boundary=<随机 boundary>
Content-Length: <自动计算>
```

`boundary` 由客户端生成，必须与报文里的分隔行一致。用 Go 的 `multipart.Writer` 时会自动处理。

## 字段

| 字段 | 类型 | 必填 | 规则 |
|---|---|---|---|
| `title` | 文本 | 是 | 4~60 个字符 |
| `reason` | 文本 | 是 | 10~500 个字符 |
| `scope` | 文本 | 是 | 固定为 `audit:read` |
| `attachment` | **文件** | 是 | 必须带 `filename`，大小 1B~1MB |

`attachment` 必须是 `file part`。如果写成普通文本字段，服务端会返回 `400` 并提示「attachment 必须以文件（file part）提交」。

## 原始报文示例

```http
--X9kQ2fLm
Content-Disposition: form-data; name="title"

申请查看审计日志
--X9kQ2fLm
Content-Disposition: form-data; name="reason"

我的 apikey 被他人领取，需要审计日志定位来源
--X9kQ2fLm
Content-Disposition: form-data; name="scope"

audit:read
--X9kQ2fLm
Content-Disposition: form-data; name="attachment"; filename="badge.png"
Content-Type: image/png

<二进制内容>
--X9kQ2fLm--
```

## Go 写法提示

```go
var body bytes.Buffer
writer := multipart.NewWriter(&body)

_ = writer.WriteField("title", "申请查看审计日志")
_ = writer.WriteField("reason", "我的 apikey 被他人领取，需要审计日志定位来源")
_ = writer.WriteField("scope", "audit:read")

part, err := writer.CreateFormFile("attachment", "badge.png")
if err != nil {
    log.Fatal(err)
}
if _, err := part.Write(badgeBytes); err != nil {
    log.Fatal(err)
}
_ = writer.Close()

req, err := http.NewRequest(http.MethodPost, base+"/ticket", &body)
if err != nil {
    log.Fatal(err)
}
req.Header.Set("Content-Type", writer.FormDataContentType())
req.Header.Set("Authorization", "Bearer "+token)

resp, err := http.DefaultClient.Do(req)
```

`writer.FormDataContentType()` 会生成带 `boundary` 的 `Content-Type`，不要手写。

## 成功响应

```http
HTTP/1.1 201 Created
Location: /ticket/T-5b1c9e/elevation
Content-Type: application/json; charset=utf-8

{
  "message": "工单提交成功，主管已审批",
  "ticket_id": "T-5b1c9e",
  "elevation_url": "/ticket/T-5b1c9e/elevation"
}
```

拿到 `elevation_url` 后，**仍然带上同一个 Bearer 令牌**再发一次 GET，即可领取提权密钥：

```json
{
  "message": "提权成功，请在请求头 X-Elevation 中携带该密钥访问 /logs",
  "elevation": "eyJhbGciOiJIUzI1NiIs...",
  "header": "X-Elevation",
  "scope": ["audit:read"],
  "expires_in": 1800
}
```

之后访问 `GET /logs` 时要带两个头：

```http
Authorization: Bearer <员工令牌>
X-Elevation: <提权密钥>
```

注意 `X-Elevation` 直接填令牌本身，不要再加 `Bearer ` 前缀。

## 常见错误对照

| 状态码 | 响应里的线索 | 原因 |
|---|---|---|
| 401 | `unauthorized` | 没带 `Authorization`，或令牌过期 |
| 415 | `got: application/x-www-form-urlencoded` | Content-Type 不是 multipart |
| 400 | `fields.attachment: 缺少文件部分` | 没有 `attachment` 文件字段 |
| 400 | `fields.attachment: 必须以文件（file part）提交` | 用 `WriteField` 传了附件 |
| 400 | `fields.scope` | `scope` 不是 `audit:read` |
| 400 | `fields.reason` | 理由少于 10 个字符 |
| 400 | `fields.title` | 标题长度不在 4~60 之间 |
| 404 | `not_found` | 工单编号不存在 |
| 403 | `这不是你的工单` | 用了别人的 `elevation_url` |
