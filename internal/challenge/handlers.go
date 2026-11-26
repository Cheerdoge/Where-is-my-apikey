package challenge

import (
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

// maxAttachment 是工单附件的大小上限。
const maxAttachment = 1 << 20

// handleStart 每次调用都会新建一个考生账号，并把账号密码直接打印出来。
func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	acc := s.store.CreateAccount()

	writeText(w, http.StatusOK)
	fmt.Fprintln(w, "择木而犀公司欢迎你的加入！")
	fmt.Fprintf(w, "这是你的账号：%s 密码：%s\n", acc.Username, acc.Password)
	fmt.Fprintln(w, "（每次再次访问该页面将新建账号，请务必牢记账号密码）")
	fmt.Fprintln(w, "公司有为每位入职的员工免费提供一份 apikey，可以愉快地使用各种大模型，请先到/login使用POST方法登录，必要字段为username和password")
}

// handleLogin 校验账号密码并签发员工令牌。
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodPost) {
		return
	}
	if !requireJSON(w, r) {
		return
	}

	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		fail(w, http.StatusBadRequest,
			`400 请求体必须是 JSON：{"username":"...","password":"..."}`,
			"解析失败："+err.Error())
		return
	}
	body.Username = strings.TrimSpace(body.Username)
	if body.Username == "" || body.Password == "" {
		fail(w, http.StatusBadRequest,
			"400 username 与 password 都不能为空")
		return
	}

	acc, ok := s.store.Account(body.Username)
	if !ok || acc.Password != body.Password {
		fail(w, http.StatusUnauthorized,
			"401 账号或密码错误",
			"账号密码由 GET /start 生成，重复访问 /start 会换一个新账号")
		return
	}

	now := time.Now()
	token, err := NewToken(map[string]any{
		"iss":  "zemu-auth",
		"sub":  acc.Username,
		"role": "employee",
		"iat":  now.Unix(),
		"exp":  now.Add(s.cfg.TokenTTL).Unix(),
		"jti":  randomHex(8),
	}, s.secret)
	if err != nil {
		fail(w, http.StatusInternalServerError, "500 通行证签发失败")
		return
	}

	writeText(w, http.StatusOK)
	fmt.Fprintln(w, "欢迎你！木小犀同学！")
	fmt.Fprintf(w, "这是你的木犀通行证：Bearer %s\n", token)
	fmt.Fprintln(w, "要领取公司apikey，请前往/apikey")
	fmt.Fprintln(w, "请求头示例：Authorization: <你的木犀通行证>")
}

// handleAPIKey 返回 apikey 的当前状态。
func (s *Server) handleAPIKey(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	acc := s.requireAccount(w, r)
	if acc == nil {
		return
	}

	writeText(w, http.StatusOK)
	if acc.KeyState == StateStolen {
		fmt.Fprintln(w, "你的 apikey 已经被领取了！")
		fmt.Fprintf(w, "领取人：%s\n", acc.ClaimedBy)
		fmt.Fprintf(w, "领取时间：%s\n", acc.ClaimedAt.Format("2006-01-02 15:04:05"))
		fmt.Fprintln(w, "如有异常，请查看审计日志：GET /logs")
		return
	}
	fmt.Fprintln(w, "恭喜，你的 apikey 已经找回：")
	fmt.Fprintln(w, acc.APIKey)
}

// handleClaimGone 是叙事彩蛋：当年大肥鱼用的越权接口已经下线。
func (s *Server) handleClaimGone(w http.ResponseWriter, r *http.Request) {
	fail(w, http.StatusGone,
		"410 该接口已在安全整改中下线，但日志不会说谎",
		"去 GET /logs 看看吧")
}

// handleLogs 返回审计日志：必须同时带 Bearer 令牌和提权密钥。
func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	acc := s.requireAccount(w, r)
	if acc == nil {
		return
	}

	elevation := strings.TrimSpace(r.Header.Get("X-Elevation"))
	if elevation == "" {
		fail(w, http.StatusForbidden,
			"403 权限不足：刚入职员工无权查看日志，查看审计日志需要 audit:read 权限",
			"如需查看，请先提交提权工单：POST /ticket（multipart/form-data）",
			"提交工单的相关标准请参考《择木而犀员工手册——工单篇》",
			"工单提交成功后会返回一个领取提权密钥的地址")
		return
	}
	if strings.HasPrefix(strings.ToLower(elevation), "bearer ") {
		fail(w, http.StatusUnauthorized,
			"401 X-Elevation 直接填令牌，不要加 Bearer 前缀")
		return
	}

	claims, err := VerifyHS256(elevation, s.secret, "zemu-auth")
	if err != nil {
		fail(w, http.StatusUnauthorized,
			"401 提权密钥无效："+err.Error(),
			"请重新领取提权密钥")
		return
	}
	if subject, _ := claims["sub"].(string); subject != acc.Username {
		fail(w, http.StatusUnauthorized, "401 提权密钥不属于当前账号")
		return
	}
	if !hasScope(claims, "audit:read") {
		fail(w, http.StatusForbidden, "403 提权密钥不含 audit:read 权限")
		return
	}

	entries := s.store.Logs(acc.Username)
	writeText(w, http.StatusOK)
	for _, entry := range entries {
		fmt.Fprintf(w, "%s  %-12s %-16s %-14s %s\n",
			entry.Time.Format("2006-01-02 15:04:05"),
			entry.Actor, entry.Action, entry.IP, entry.Detail)
	}
	fmt.Fprintf(w, "—— 共 %d 条\n", len(entries))
}

func hasScope(claims map[string]any, want string) bool {
	list, ok := claims["scope"].([]any)
	if !ok {
		return false
	}
	for _, item := range list {
		if scope, _ := item.(string); scope == want {
			return true
		}
	}
	return false
}

// handleTicket 校验 multipart 工单，通过后返回领取提权密钥的子路由。
func (s *Server) handleTicket(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodPost) {
		return
	}
	acc := s.requireAccount(w, r)
	if acc == nil {
		return
	}

	contentType := r.Header.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.EqualFold(mediaType, "multipart/form-data") {
		fail(w, http.StatusUnsupportedMediaType,
			"415 工单必须使用 multipart/form-data 提交",
			"你发送的 Content-Type："+contentType,
			"请修改后重新提交")
		return
	}
	if params["boundary"] == "" {
		fail(w, http.StatusBadRequest,
			"400 multipart 报文缺少 boundary",
			"请用 multipart.Writer 生成 Content-Type")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseMultipartForm(maxAttachment); err != nil {
		fail(w, http.StatusBadRequest,
			"400 无法解析 multipart 表单",
			"解析失败："+err.Error())
		return
	}
	defer func() { _ = r.MultipartForm.RemoveAll() }()

	fields := make(map[string]string)
	title := strings.TrimSpace(r.FormValue("title"))
	reason := strings.TrimSpace(r.FormValue("reason"))
	scope := strings.TrimSpace(r.FormValue("scope"))

	switch n := utf8.RuneCountInString(title); {
	case n == 0:
		fields["title"] = "缺少 title"
	case n < 4 || n > 60:
		fields["title"] = "title 长度需在 4~60 个字符之间"
	}
	switch n := utf8.RuneCountInString(reason); {
	case n == 0:
		fields["reason"] = "缺少 reason"
	case n < 10 || n > 500:
		fields["reason"] = "reason 长度需在 10~500 个字符之间"
	}
	if scope != "audit:read" {
		fields["scope"] = "scope 必须为 audit:read"
	}

	var attachmentName string
	var attachmentSize int64
	if files := r.MultipartForm.File["attachment"]; len(files) > 0 {
		file := files[0]
		attachmentName = file.Filename
		attachmentSize = file.Size
		switch {
		case strings.TrimSpace(file.Filename) == "":
			fields["attachment"] = "file part 缺少 filename"
		case file.Size == 0:
			fields["attachment"] = "附件不能是空文件"
		case file.Size > maxAttachment:
			fields["attachment"] = "附件不能超过 1MB"
		}
	} else if _, asText := r.MultipartForm.Value["attachment"]; asText {
		fields["attachment"] = "attachment 必须以文件（file part）提交，不能是普通文本字段"
	} else {
		fields["attachment"] = "缺少文件部分（file part，需要 filename）"
	}

	if len(fields) > 0 {
		lines := []string{"400 工单格式错误，请重新提交"}
		for _, key := range []string{"title", "reason", "scope", "attachment"} {
			if message, ok := fields[key]; ok {
				lines = append(lines, "- "+key+"："+message)
			}
		}
		lines = append(lines, "请按照《工单格式说明》修改后重新提交")
		fail(w, http.StatusBadRequest, lines...)
		return
	}

	now := time.Now()
	ticketID := "T-" + randomHex(3)
	elevation, err := NewToken(map[string]any{
		"iss":    "zemu-auth",
		"sub":    acc.Username,
		"scope":  []string{"audit:read"},
		"ticket": ticketID,
		"iat":    now.Unix(),
		"exp":    now.Add(s.cfg.ElevationTTL).Unix(),
	}, s.secret)
	if err != nil {
		fail(w, http.StatusInternalServerError, "500 提权密钥签发失败")
		return
	}

	s.store.AddTicket(Ticket{
		ID:         ticketID,
		Username:   acc.Username,
		Title:      title,
		Reason:     reason,
		Scope:      scope,
		Attachment: attachmentName,
		Size:       attachmentSize,
		CreatedAt:  now,
		Elevation:  elevation,
	})

	elevationURL := "/ticket/" + ticketID + "/elevation"
	w.Header().Set("Location", elevationURL)
	writeText(w, http.StatusCreated)
	fmt.Fprintln(w, "工单提交成功，主管已审批")
	fmt.Fprintf(w, "工单号：%s\n", ticketID)
	fmt.Fprintf(w, "要领取提权密钥，请携带你的木犀通行证访问：GET %s\n", elevationURL)
}

// handleTicketSub 处理 /ticket/{id}/elevation。
func (s *Server) handleTicketSub(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/ticket/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[1] != "elevation" {
		fail(w, http.StatusNotFound, "404 接口不存在："+r.URL.Path)
		return
	}

	acc := s.requireAccount(w, r)
	if acc == nil {
		return
	}
	ticket, ok := s.store.Ticket(parts[0])
	if !ok {
		fail(w, http.StatusNotFound, "404 工单不存在："+parts[0])
		return
	}
	if ticket.Username != acc.Username {
		fail(w, http.StatusForbidden, "403 这不是你的工单")
		return
	}

	writeText(w, http.StatusOK)
	fmt.Fprintln(w, "提权成功！")
	fmt.Fprintf(w, "提权密钥：%s\n", ticket.Elevation)
	fmt.Fprintln(w, "请在请求头 X-Elevation 中携带该密钥访问 /logs（不要加 Bearer 前缀）")
	fmt.Fprintf(w, "有效期：%d 秒\n", int(s.cfg.ElevationTTL.Seconds()))
}
