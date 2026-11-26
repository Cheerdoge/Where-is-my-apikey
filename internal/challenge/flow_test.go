package challenge

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	testEmployeeSecret = "test-secret-for-employee-token"
	testVaultSecret    = "test-secret-for-vault"
)

var (
	accountPattern   = regexp.MustCompile(`这是你的账号：(\S+) 密码：(\S+)`)
	tokenPattern     = regexp.MustCompile(`这是你的木犀通行证：(?:Bearer )?([A-Za-z0-9._-]+)`)
	elevationPattern = regexp.MustCompile(`提权密钥：([A-Za-z0-9._-]+)`)
	apikeyPattern    = regexp.MustCompile(`sk-zemu-[0-9a-f]{32}`)
)

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Secret = testEmployeeSecret
	cfg.VaultSecret = testVaultSecret
	ts := httptest.NewServer(New(cfg).Handler())
	t.Cleanup(ts.Close)
	return ts
}

func call(t *testing.T, method, url, contentType string, body []byte, headers map[string]string) (int, string, http.Header) {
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
	return response.StatusCode, string(raw), response.Header
}

func assertTextPlain(t *testing.T, headers http.Header) {
	t.Helper()
	if got := headers.Get("Content-Type"); !strings.Contains(got, "text/plain") {
		t.Fatalf("响应不是纯文本：%q", got)
	}
}

func issueToken(t *testing.T, base string) (string, string) {
	t.Helper()
	status, body, headers := call(t, http.MethodGet, base+"/start", "", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /start 期望 200，实际 %d：\n%s", status, body)
	}
	assertTextPlain(t, headers)
	match := accountPattern.FindStringSubmatch(body)
	if match == nil {
		t.Fatalf("无法从 /start 解析账号：\n%s", body)
	}
	account, password := match[1], match[2]

	loginBody, _ := json.Marshal(map[string]string{"username": account, "password": password})
	status, body, _ = call(t, http.MethodPost, base+"/login", "application/json", loginBody, nil)
	if status != http.StatusOK {
		t.Fatalf("POST /login 期望 200，实际 %d：\n%s", status, body)
	}
	tokenMatch := tokenPattern.FindStringSubmatch(body)
	if tokenMatch == nil {
		t.Fatalf("无法从 /login 解析令牌：\n%s", body)
	}
	return account, tokenMatch[1]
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
	status, start, headers := call(t, http.MethodGet, base+"/start", "", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /start 期望 200，实际 %d：\n%s", status, start)
	}
	assertTextPlain(t, headers)
	if !strings.Contains(start, "择木而犀公司欢迎你的加入！") || !strings.Contains(start, "每次再次访问该页面将新建账号") {
		t.Fatalf("/start 文案不完整：\n%s", start)
	}
	match := accountPattern.FindStringSubmatch(start)
	if match == nil {
		t.Fatalf("无法解析账号：\n%s", start)
	}
	account, password := match[1], match[2]
	if !strings.HasPrefix(account, "muxiaoxi") || password != "123456" {
		t.Fatalf("账号密码不符合约定：%q / %q", account, password)
	}

	// 2. 登录
	loginBody, _ := json.Marshal(map[string]string{"username": account, "password": password})
	status, login, _ := call(t, http.MethodPost, base+"/login", "application/json", loginBody, nil)
	if status != http.StatusOK || !strings.Contains(login, "欢迎你！木小犀同学！") {
		t.Fatalf("POST /login 结果异常（%d）：\n%s", status, login)
	}
	tokenMatch := tokenPattern.FindStringSubmatch(login)
	if tokenMatch == nil || strings.Count(tokenMatch[1], ".") != 2 {
		t.Fatalf("登录响应里的令牌不可用：\n%s", login)
	}
	token := tokenMatch[1]
	auth := map[string]string{"Authorization": "Bearer " + token}

	// 3. 发现 apikey 被盗
	status, keyInfo, _ := call(t, http.MethodGet, base+"/apikey", "", nil, auth)
	if status != http.StatusOK {
		t.Fatalf("GET /apikey 期望 200，实际 %d：\n%s", status, keyInfo)
	}
	if !strings.Contains(keyInfo, "你的 apikey 已经被领取了！") || !strings.Contains(keyInfo, "dafeiyu") {
		t.Fatalf("/apikey 没有体现被盗状态：\n%s", keyInfo)
	}
	if apikeyPattern.MatchString(keyInfo) {
		t.Fatalf("/apikey 提前泄漏了密钥：\n%s", keyInfo)
	}

	// 4. 查日志被拦
	status, denied, _ := call(t, http.MethodGet, base+"/logs", "", nil, auth)
	if status != http.StatusForbidden || !strings.Contains(denied, "audit:read") {
		t.Fatalf("GET /logs 期望 403，实际 %d：\n%s", status, denied)
	}

	// 5. 提交 multipart 工单
	contentType, ticketBody := buildTicket(t, "file")
	status, ticket, ticketHeaders := call(t, http.MethodPost, base+"/ticket", contentType, ticketBody, auth)
	if status != http.StatusCreated {
		t.Fatalf("POST /ticket 期望 201，实际 %d：\n%s", status, ticket)
	}
	elevationURL := ticketHeaders.Get("Location")
	if !strings.HasPrefix(elevationURL, "/ticket/") || !strings.HasSuffix(elevationURL, "/elevation") {
		t.Fatalf("Location 头不正确：%q\n%s", elevationURL, ticket)
	}
	if !strings.Contains(ticket, "工单提交成功") || !strings.Contains(ticket, elevationURL) {
		t.Fatalf("工单响应缺少子路由：\n%s", ticket)
	}

	// 6. 领取提权密钥
	status, elevation, _ := call(t, http.MethodGet, base+elevationURL, "", nil, auth)
	if status != http.StatusOK {
		t.Fatalf("GET %s 期望 200，实际 %d：\n%s", elevationURL, status, elevation)
	}
	elevationMatch := elevationPattern.FindStringSubmatch(elevation)
	if elevationMatch == nil || strings.Count(elevationMatch[1], ".") != 2 {
		t.Fatalf("提权密钥不可用：\n%s", elevation)
	}

	// 7. 查日志，找线索
	logHeaders := map[string]string{"Authorization": "Bearer " + token, "X-Elevation": elevationMatch[1]}
	status, logs, _ := call(t, http.MethodGet, base+"/logs", "", nil, logHeaders)
	if status != http.StatusOK {
		t.Fatalf("带提权密钥访问 /logs 期望 200，实际 %d：\n%s", status, logs)
	}
	for _, want := range []string{"10.13.37.66", "/xiaohei", "共 6 条"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("日志里缺少 %q：\n%s", want, logs)
		}
	}
	if !strings.Contains(logs, testVaultSecret) {
		t.Fatalf("第 6 条日志没有写出校验器密钥 %q：\n%s", testVaultSecret, logs)
	}

	// 8. 找到小黑的保险箱
	status, vault, _ := call(t, http.MethodGet, base+"/xiaohei", "", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /xiaohei 期望 200，实际 %d：\n%s", status, vault)
	}
	for _, want := range []string{"iss=xiaohei", `case "none"`, "/xiaohei/gate"} {
		if !strings.Contains(vault, want) {
			t.Fatalf("挑战页缺少 %q：\n%s", want, vault)
		}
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
		t.Fatalf("POST /xiaohei/gate 期望 200，实际 %d：\n%s", status, opened)
	}
	reclaimedKey := apikeyPattern.FindString(opened)
	if reclaimedKey == "" {
		t.Fatalf("保险箱没有返回 apikey：\n%s", opened)
	}

	// 10. 回到 /apikey 确认
	status, final, _ := call(t, http.MethodGet, base+"/apikey", "", nil, auth)
	if status != http.StatusOK || !strings.Contains(final, "已经找回") || !strings.Contains(final, reclaimedKey) {
		t.Fatalf("GET /apikey 期望已找回，实际 %d：\n%s", status, final)
	}
}

func TestStartIssuesUniqueAccounts(t *testing.T) {
	ts := newTestServer(t)
	seen := make(map[string]bool)
	for i := 0; i < 3; i++ {
		status, body, headers := call(t, http.MethodGet, ts.URL+"/start", "", nil, nil)
		if status != http.StatusOK {
			t.Fatalf("第 %d 次 /start 期望 200，实际 %d", i+1, status)
		}
		assertTextPlain(t, headers)
		match := accountPattern.FindStringSubmatch(body)
		if match == nil || seen[match[1]] {
			t.Fatalf("第 %d 次 /start 账号异常：\n%s", i+1, body)
		}
		seen[match[1]] = true
	}
}

func TestResponsesAreTextPlain(t *testing.T) {
	ts := newTestServer(t)

	_, _, headers := call(t, http.MethodGet, ts.URL+"/start", "", nil, nil)
	assertTextPlain(t, headers)

	status, _, headers := call(t, http.MethodGet, ts.URL+"/nothing-here", "", nil, nil)
	if status != http.StatusNotFound {
		t.Fatalf("未知路径期望 404，实际 %d", status)
	}
	assertTextPlain(t, headers)

	status, body, headers := call(t, http.MethodGet, ts.URL+"/login", "", nil, nil)
	if status != http.StatusMethodNotAllowed {
		t.Fatalf("GET /login 期望 405，实际 %d", status)
	}
	assertTextPlain(t, headers)
	if !strings.Contains(body, "405") {
		t.Fatalf("405 响应体不正确：\n%s", body)
	}
}

func TestTicketRejectsFormEncoded(t *testing.T) {
	ts := newTestServer(t)
	_, token := issueToken(t, ts.URL)
	body := []byte("title=申请查看日志&reason=我的 apikey 被偷了&scope=audit:read")
	status, response, _ := call(t, http.MethodPost, ts.URL+"/ticket", "application/x-www-form-urlencoded", body,
		map[string]string{"Authorization": "Bearer " + token})
	if status != http.StatusUnsupportedMediaType {
		t.Fatalf("期望 415，实际 %d：\n%s", status, response)
	}
	if !strings.Contains(response, "multipart/form-data") {
		t.Fatalf("提示里没有指明正确的 Content-Type：\n%s", response)
	}
}

func TestTicketRejectsPlainTextField(t *testing.T) {
	ts := newTestServer(t)
	_, token := issueToken(t, ts.URL)
	contentType, body := buildTicket(t, "text")
	status, response, _ := call(t, http.MethodPost, ts.URL+"/ticket", contentType, body,
		map[string]string{"Authorization": "Bearer " + token})
	if status != http.StatusBadRequest || !strings.Contains(response, "attachment") {
		t.Fatalf("附件写成文本字段时期望 400 并点名 attachment，实际 %d：\n%s", status, response)
	}
}

func TestTicketRequiresAttachment(t *testing.T) {
	ts := newTestServer(t)
	_, token := issueToken(t, ts.URL)
	contentType, body := buildTicket(t, "none")
	status, response, _ := call(t, http.MethodPost, ts.URL+"/ticket", contentType, body,
		map[string]string{"Authorization": "Bearer " + token})
	if status != http.StatusBadRequest || !strings.Contains(response, "attachment") {
		t.Fatalf("缺少附件时期望 400 并点名 attachment，实际 %d：\n%s", status, response)
	}
}

func TestMethodNotAllowedReturnsText(t *testing.T) {
	ts := newTestServer(t)
	status, body, headers := call(t, http.MethodGet, ts.URL+"/login", "", nil, nil)
	if status != http.StatusMethodNotAllowed {
		t.Fatalf("期望 405，实际 %d：\n%s", status, body)
	}
	if headers.Get("Allow") != http.MethodPost {
		t.Fatalf("Allow 头不正确：%q", headers.Get("Allow"))
	}
}

func TestUnknownPathReturnsText(t *testing.T) {
	ts := newTestServer(t)
	status, body, headers := call(t, http.MethodGet, ts.URL+"/nothing-here", "", nil, nil)
	if status != http.StatusNotFound {
		t.Fatalf("期望 404，实际 %d：\n%s", status, body)
	}
	assertTextPlain(t, headers)
	if !strings.Contains(body, "404") {
		t.Fatalf("404 响应体不正确：\n%s", body)
	}
}

func TestClaimEndpointGone(t *testing.T) {
	ts := newTestServer(t)
	status, body, _ := call(t, http.MethodGet, ts.URL+"/apikey/claim", "", nil, nil)
	if status != http.StatusGone || !strings.Contains(body, "日志不会说谎") {
		t.Fatalf("期望 410，实际 %d：\n%s", status, body)
	}
}

func TestLogsRejectBadElevation(t *testing.T) {
	ts := newTestServer(t)
	_, token := issueToken(t, ts.URL)

	status, body, _ := call(t, http.MethodGet, ts.URL+"/logs", "", nil,
		map[string]string{"Authorization": "Bearer " + token, "X-Elevation": "Bearer nonsense"})
	if status != http.StatusUnauthorized || !strings.Contains(body, "Bearer 前缀") {
		t.Fatalf("带 Bearer 前缀应 401 并点明原因，实际 %d：\n%s", status, body)
	}

	status, body, _ = call(t, http.MethodGet, ts.URL+"/logs", "", nil,
		map[string]string{"Authorization": "Bearer " + token, "X-Elevation": "not-a-token"})
	if status != http.StatusUnauthorized {
		t.Fatalf("伪造提权密钥应 401，实际 %d：\n%s", status, body)
	}
}

func TestVaultRejectsBadClaims(t *testing.T) {
	ts := newTestServer(t)
	account, _ := issueToken(t, ts.URL)

	forged := forgeNoneToken(t, map[string]any{
		"iss":  "xiaohei",
		"sub":  account,
		"role": "user",
		"exp":  time.Now().Add(time.Hour).Unix(),
	})
	body, _ := json.Marshal(map[string]string{"token": forged})
	status, response, _ := call(t, http.MethodPost, ts.URL+"/xiaohei/gate", "application/json", body, nil)
	if status != http.StatusUnauthorized || !strings.Contains(response, "role=admin") {
		t.Fatalf("role 不对应 401 并提示缺失项，实际 %d：\n%s", status, response)
	}
}

// signHS256Token 模拟考生用日志里泄漏的密钥，自己签一张 HS256 令牌。
func signHS256Token(t *testing.T, claims map[string]any, secret string) string {
	t.Helper()
	headerJSON, err := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	if err != nil {
		t.Fatalf("序列化 header 失败：%v", err)
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("序列化 claims 失败：%v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestVaultAcceptsHS256(t *testing.T) {
	ts := newTestServer(t)
	account, _ := issueToken(t, ts.URL)

	token := signHS256Token(t, map[string]any{
		"iss":  "xiaohei",
		"sub":  account,
		"role": "admin",
		"exp":  time.Now().Add(time.Hour).Unix(),
	}, testVaultSecret)
	body, _ := json.Marshal(map[string]string{"token": token})
	status, response, _ := call(t, http.MethodPost, ts.URL+"/xiaohei/gate", "application/json", body, nil)
	if status != http.StatusOK || apikeyPattern.FindString(response) == "" {
		t.Fatalf("泄漏的密钥应能签出可用的 HS256 令牌，实际 %d：\n%s", status, response)
	}
}

func TestVaultRejectsHS256WithWrongSecret(t *testing.T) {
	ts := newTestServer(t)
	account, _ := issueToken(t, ts.URL)

	token := signHS256Token(t, map[string]any{
		"iss":  "xiaohei",
		"sub":  account,
		"role": "admin",
		"exp":  time.Now().Add(time.Hour).Unix(),
	}, "not-the-real-secret")
	body, _ := json.Marshal(map[string]string{"token": token})
	status, response, _ := call(t, http.MethodPost, ts.URL+"/xiaohei/gate", "application/json", body, nil)
	if status != http.StatusUnauthorized || !strings.Contains(response, "签名不对") {
		t.Fatalf("错误密钥应 401，实际 %d：\n%s", status, response)
	}
}
