package challenge

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Secret = "test-secret-for-employee-token"
	cfg.VaultSecret = "test-secret-for-vault"
	ts := httptest.NewServer(New(cfg).Handler())
	t.Cleanup(ts.Close)
	return ts
}

func call(t *testing.T, method, url, contentType string, body []byte, headers map[string]string) (int, map[string]any, http.Header) {
	t.Helper()
	request, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("构造请求失败：%v", err)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("%s %s 请求失败：%v", method, url, err)
	}
	defer response.Body.Close()

	raw, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("读取响应失败：%v", err)
	}
	var payload map[string]any
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("%s %s 返回的不是 JSON：%s", method, url, raw)
		}
	}
	return response.StatusCode, payload, response.Header
}

func str(payload map[string]any, key string) string {
	if payload == nil {
		return ""
	}
	value, _ := payload[key].(string)
	return value
}

func issueToken(t *testing.T, base string) (string, string) {
	t.Helper()
	_, start, _ := call(t, http.MethodGet, base+"/start", "", nil, nil)
	account := str(start, "account")
	password := str(start, "password")
	body, _ := json.Marshal(map[string]string{"username": account, "password": password})
	_, login, _ := call(t, http.MethodPost, base+"/login", "application/json", body, nil)
	return account, str(login, "token")
}

// buildTicket 构造工单：mode 取 file（正常）、text（把附件写成普通字段）、none（不带附件）。
func buildTicket(t *testing.T, mode string) (string, []byte) {
	t.Helper()
	var buffer bytes.Buffer
	writer := multipart.NewWriter(&buffer)
	_ = writer.WriteField("title", "申请查看审计日志")
	_ = writer.WriteField("reason", "我的 apikey 被他人领取，需要审计日志定位来源")
	_ = writer.WriteField("scope", "audit:read")

	switch mode {
	case "file":
		header := make(textproto.MIMEHeader)
		header.Set("Content-Disposition", `form-data; name="attachment"; filename="badge.png"`)
		header.Set("Content-Type", "image/png")
		part, err := writer.CreatePart(header)
		if err != nil {
			t.Fatalf("创建文件 part 失败：%v", err)
		}
		_, _ = part.Write([]byte("\x89PNG\r\n\x1a\nnot-a-real-badge"))
	case "text":
		_ = writer.WriteField("attachment", "假装是附件")
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("关闭 multipart 失败：%v", err)
	}
	return writer.FormDataContentType(), buffer.Bytes()
}

func forgeNoneToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	headerJSON, _ := json.Marshal(map[string]string{"alg": "none", "typ": "JWT"})
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("序列化 claims 失败：%v", err)
	}
	return base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON) + "."
}

// TestFullFlow 是评分端的自检：完整走一遍考生的 10 步。
func TestFullFlow(t *testing.T) {
	ts := newTestServer(t)
	base := ts.URL

	// 1. 拿账号密码
	status, start, _ := call(t, http.MethodGet, base+"/start", "", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /start 期望 200，实际 %d：%v", status, start)
	}
	account, password := str(start, "account"), str(start, "password")
	if !strings.HasPrefix(account, "muxiaoxi") || password != "123456" {
		t.Fatalf("账号密码不符合约定：%q / %q", account, password)
	}

	// 2. 登录
	loginBody, _ := json.Marshal(map[string]string{"username": account, "password": password})
	status, login, _ := call(t, http.MethodPost, base+"/login", "application/json", loginBody, nil)
	if status != http.StatusOK {
		t.Fatalf("POST /login 期望 200，实际 %d：%v", status, login)
	}
	token := str(login, "token")
	if strings.Count(token, ".") != 2 {
		t.Fatalf("令牌不是三段式：%q", token)
	}
	auth := map[string]string{"Authorization": "Bearer " + token}

	// 3. 发现 apikey 被盗
	status, keyInfo, _ := call(t, http.MethodGet, base+"/apikey", "", nil, auth)
	if status != http.StatusOK || keyInfo["apikey"] != nil || str(keyInfo, "claimed_by") != "dafeiyu" {
		t.Fatalf("GET /apikey 期望被盗状态，实际 %d：%v", status, keyInfo)
	}

	// 4. 查日志被拦
	status, denied, _ := call(t, http.MethodGet, base+"/logs", "", nil, auth)
	if status != http.StatusForbidden {
		t.Fatalf("GET /logs 期望 403，实际 %d：%v", status, denied)
	}

	// 5. 提交 multipart 工单
	contentType, ticketBody := buildTicket(t, "file")
	status, ticket, headers := call(t, http.MethodPost, base+"/ticket", contentType, ticketBody, auth)
	if status != http.StatusCreated {
		t.Fatalf("POST /ticket 期望 201，实际 %d：%v", status, ticket)
	}
	elevationURL := str(ticket, "elevation_url")
	if elevationURL == "" || headers.Get("Location") != elevationURL {
		t.Fatalf("工单响应缺少子路由：body=%v location=%q", ticket, headers.Get("Location"))
	}

	// 6. 领取提权密钥
	status, elevation, _ := call(t, http.MethodGet, base+elevationURL, "", nil, auth)
	if status != http.StatusOK {
		t.Fatalf("GET %s 期望 200，实际 %d：%v", elevationURL, status, elevation)
	}
	elevationKey := str(elevation, "elevation")
	if strings.Count(elevationKey, ".") != 2 {
		t.Fatalf("提权密钥不是三段式：%q", elevationKey)
	}

	// 7. 查日志，找线索
	logHeaders := map[string]string{"Authorization": "Bearer " + token, "X-Elevation": elevationKey}
	status, logs, _ := call(t, http.MethodGet, base+"/logs", "", nil, logHeaders)
	if status != http.StatusOK {
		t.Fatalf("带提权密钥访问 /logs 期望 200，实际 %d：%v", status, logs)
	}
	entries, _ := logs["logs"].([]any)
	if len(entries) == 0 {
		t.Fatalf("日志为空：%v", logs)
	}
	foundIP, foundVault := false, false
	for _, item := range entries {
		entry, _ := item.(map[string]any)
		if str(entry, "ip") == "10.13.37.66" {
			foundIP = true
		}
		if strings.Contains(str(entry, "detail"), "/xiaohei") {
			foundVault = true
		}
	}
	if !foundIP || !foundVault {
		t.Fatalf("日志里缺少线索：%v", logs)
	}

	// 8. 找到小黑的保险箱
	status, vault, _ := call(t, http.MethodGet, base+"/xiaohei", "", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /xiaohei 期望 200，实际 %d：%v", status, vault)
	}
	verifier, _ := vault["verifier"].(map[string]any)
	if !strings.Contains(str(verifier, "source"), `case "none"`) {
		t.Fatalf("挑战页没有泄漏校验器：%v", vault)
	}

	// 9. 自己给自己签发一个 alg=none 的令牌
	forged := forgeNoneToken(t, map[string]any{
		"iss":  "xiaohei",
		"sub":  account,
		"role": "admin",
		"exp":  time.Now().Add(time.Hour).Unix(),
	})
	gateBody, _ := json.Marshal(map[string]string{"token": forged})
	status, opened, _ := call(t, http.MethodPost, base+"/xiaohei/gate", "application/json", gateBody, nil)
	if status != http.StatusOK {
		t.Fatalf("POST /xiaohei/gate 期望 200，实际 %d：%v", status, opened)
	}
	reclaimedKey := str(opened, "apikey")
	if !strings.HasPrefix(reclaimedKey, "sk-zemu-") {
		t.Fatalf("保险箱没有返回 apikey：%v", opened)
	}

	// 10. 回到 /apikey 确认
	status, final, _ := call(t, http.MethodGet, base+"/apikey", "", nil, auth)
	if status != http.StatusOK || str(final, "state") != StateReclaimed || str(final, "apikey") != reclaimedKey {
		t.Fatalf("GET /apikey 期望已找回，实际 %d：%v", status, final)
	}
}

func TestStartIssuesUniqueAccounts(t *testing.T) {
	ts := newTestServer(t)
	seen := make(map[string]bool)
	for i := 0; i < 3; i++ {
		status, payload, headers := call(t, http.MethodGet, ts.URL+"/start", "", nil, nil)
		if status != http.StatusOK {
			t.Fatalf("第 %d 次 /start 期望 200，实际 %d", i+1, status)
		}
		if got := headers.Get("Content-Type"); !strings.Contains(got, "application/json") {
			t.Fatalf("响应不是 JSON：%q", got)
		}
		account := str(payload, "account")
		if account == "" || seen[account] {
			t.Fatalf("第 %d 次 /start 账号异常：%q", i+1, account)
		}
		seen[account] = true
	}
}

func TestTicketRejectsFormEncoded(t *testing.T) {
	ts := newTestServer(t)
	_, token := issueToken(t, ts.URL)
	body := []byte("title=申请查看日志&reason=我的 apikey 被偷了&scope=audit:read")
	status, payload, _ := call(t, http.MethodPost, ts.URL+"/ticket", "application/x-www-form-urlencoded", body,
		map[string]string{"Authorization": "Bearer " + token})
	if status != http.StatusUnsupportedMediaType {
		t.Fatalf("期望 415，实际 %d：%v", status, payload)
	}
}

func TestTicketRejectsPlainTextField(t *testing.T) {
	ts := newTestServer(t)
	_, token := issueToken(t, ts.URL)
	contentType, body := buildTicket(t, "text")
	status, payload, _ := call(t, http.MethodPost, ts.URL+"/ticket", contentType, body,
		map[string]string{"Authorization": "Bearer " + token})
	if status != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d：%v", status, payload)
	}
	fields, _ := payload["fields"].(map[string]any)
	if str(fields, "attachment") == "" {
		t.Fatalf("错误体没有指出 attachment 字段：%v", payload)
	}
}

func TestTicketRequiresAttachment(t *testing.T) {
	ts := newTestServer(t)
	_, token := issueToken(t, ts.URL)
	contentType, body := buildTicket(t, "none")
	status, payload, _ := call(t, http.MethodPost, ts.URL+"/ticket", contentType, body,
		map[string]string{"Authorization": "Bearer " + token})
	if status != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d：%v", status, payload)
	}
	fields, _ := payload["fields"].(map[string]any)
	if str(fields, "attachment") == "" {
		t.Fatalf("错误体没有指出 attachment 字段：%v", payload)
	}
}

func TestMethodNotAllowedReturnsJSON(t *testing.T) {
	ts := newTestServer(t)
	status, payload, headers := call(t, http.MethodGet, ts.URL+"/login", "", nil, nil)
	if status != http.StatusMethodNotAllowed {
		t.Fatalf("期望 405，实际 %d：%v", status, payload)
	}
	if headers.Get("Allow") != http.MethodPost {
		t.Fatalf("Allow 头不正确：%q", headers.Get("Allow"))
	}
	if str(payload, "error") != "method_not_allowed" {
		t.Fatalf("405 的响应体不是约定的 JSON：%v", payload)
	}
}

func TestUnknownPathReturnsJSON(t *testing.T) {
	ts := newTestServer(t)
	status, payload, headers := call(t, http.MethodGet, ts.URL+"/nothing-here", "", nil, nil)
	if status != http.StatusNotFound {
		t.Fatalf("期望 404，实际 %d：%v", status, payload)
	}
	if !strings.Contains(headers.Get("Content-Type"), "application/json") {
		t.Fatalf("404 不是 JSON：%q", headers.Get("Content-Type"))
	}
}

func TestClaimEndpointGone(t *testing.T) {
	ts := newTestServer(t)
	status, payload, _ := call(t, http.MethodGet, ts.URL+"/apikey/claim", "", nil, nil)
	if status != http.StatusGone {
		t.Fatalf("期望 410，实际 %d：%v", status, payload)
	}
}

func TestLogsRejectBadElevation(t *testing.T) {
	ts := newTestServer(t)
	_, token := issueToken(t, ts.URL)

	status, payload, _ := call(t, http.MethodGet, ts.URL+"/logs", "", nil,
		map[string]string{"Authorization": "Bearer " + token, "X-Elevation": "Bearer nonsense"})
	if status != http.StatusUnauthorized {
		t.Fatalf("带 Bearer 前缀应 401，实际 %d：%v", status, payload)
	}

	status, payload, _ = call(t, http.MethodGet, ts.URL+"/logs", "", nil,
		map[string]string{"Authorization": "Bearer " + token, "X-Elevation": "not-a-token"})
	if status != http.StatusUnauthorized {
		t.Fatalf("伪造提权密钥应 401，实际 %d：%v", status, payload)
	}
}

func TestVaultRejectsBadClaims(t *testing.T) {
	ts := newTestServer(t)
	_, token := issueToken(t, ts.URL)
	_ = token

	forged := forgeNoneToken(t, map[string]any{
		"iss":  "xiaohei",
		"sub":  "muxiaoxi01",
		"role": "user",
		"exp":  time.Now().Add(time.Hour).Unix(),
	})
	body, _ := json.Marshal(map[string]string{"token": forged})
	status, payload, _ := call(t, http.MethodPost, ts.URL+"/xiaohei/gate", "application/json", body, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("role 不对应 401，实际 %d：%v", status, payload)
	}
	missing, _ := payload["missing"].([]any)
	if len(missing) == 0 {
		t.Fatalf("错误体没有列出缺失的 claims：%v", payload)
	}
}
