# 提权工单格式说明

`POST /ticket` 只接受 `multipart/form-data`，必须是真正的多部分表单，不能用 `application/x-www-form-urlencoded`，也不能把附件塞进普通文本字段。

接口返回的都是**纯文本**，直接打印响应体即可。

## 请求头

```http
POST /ticket HTTP/1.1
Host: 127.0.0.1:8080
Authorization: Bearer <登录拿到的通行证>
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
Content-Type: text/plain; charset=utf-8

工单提交成功，主管已审批
工单号：T-5b1c9e
请携带你的 Bearer 通行证访问：GET /ticket/T-5b1c9e/elevation
```

拿到子路由后，**仍然带上同一个木犀通行证**再发一次 GET，即可领取提权密钥：

```text
提权成功！
提权密钥：eyJhbGciOiJIUzI1NiIs...
请在请求头 X-Elevation 中携带该密钥访问 /logs（不要加 Bearer 前缀）
有效期：1800 秒
```

之后访问 `GET /logs` 时要带两个头：

```http
Authorization: Bearer <员工通行证>
X-Elevation: <提权密钥>
```

注意 `X-Elevation` 直接填令牌本身，不要再加 `Bearer ` 前缀。

## 常见错误对照

| 状态码 | 响应首行 | 原因 |
|---|---|---|
| 401 | `401 缺少 Authorization 请求头` | 没带令牌，或令牌过期 |
| 415 | `415 工单必须使用 multipart/form-data 提交` | Content-Type 不是 multipart |
| 400 | `400 工单格式错误，请重新提交` | 见下面逐字段的 `- 字段：原因` |
| 400 | `- attachment：缺少文件部分（file part，需要 filename）` | 没有 `attachment` 文件字段 |
| 400 | `- attachment：attachment 必须以文件（file part）提交` | 用 `WriteField` 传了附件 |
| 400 | `- scope：scope 必须为 audit:read` | `scope` 值不对 |
| 400 | `- reason：reason 长度需在 10~500 个字符之间` | 理由太短或太长 |
| 400 | `- title：title 长度需在 4~60 个字符之间` | 标题太短或太长 |
| 404 | `404 工单不存在：T-xxxxxx` | 工单编号不存在 |
| 403 | `403 这不是你的工单` | 用了别人的 `elevation_url` |

一次失败的完整响应示例：

```text
400 工单格式错误，请重新提交
- title：缺少 title
- attachment：attachment 必须以文件（file part）提交，不能是普通文本字段
请按照《工单格式说明》修改后重新提交
```
