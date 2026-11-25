package challenge

import (
	"encoding/json"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

// maxAttachment 是工单附件的大小上限。
const maxAttachment = 1 << 20

// handleStart 每次调用都会新建一个考生账号。
func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	acc := s.store.CreateAccount()
	writeJSON(w, http.StatusOK, map[string]any{
		"story":    storyText,
		"account":  acc.Username,
		"password": acc.Password,
		"notice":   "请牢记账号和密码！本接口每被请求一次都会生成一个新账号，旧账号无法找回。",
		"next":     "POST /login",
	})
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
		writeError(w, http.StatusBadRequest, "bad_json",
			`请求体必须是 JSON：{"username":"...","password":"..."}`,
			map[string]any{"detail": err.Error()})
		return
	}
	body.Username = strings.TrimSpace(body.Username)
	if body.Username == "" || body.Password == "" {
		writeError(w, http.StatusBadRequest, "bad_json", "username 与 password 都不能为空", nil)
		return
	}

	acc, ok := s.store.Account(body.Username)
	if !ok || acc.Password != body.Password {
		writeError(w, http.StatusUnauthorized, "login_failed", "账号或密码错误",
			map[string]any{"hint": "账号密码由 GET /start 生成，重复访问 /start 会换一个新账号"})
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
		writeError(w, http.StatusInternalServerError, "internal", "令牌签发失败", nil)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"message":    "登录成功",
		"token":      token,
		"token_type": "Bearer",
	})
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

	if acc.KeyState == StateStolen {
		writeJSON(w, http.StatusOK, map[string]any{
			"message":    "你的 apikey 已被领取，如有异常请查看 /logs",
			"apikey":     nil,
			"claimed_by": acc.ClaimedBy,
			"claimed_at": acc.ClaimedAt.Format(time.RFC3339),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"message": "apikey 已找回",
		"apikey":  acc.APIKey,
		"state":   acc.KeyState,
	})
}

// handleClaimGone 是叙事彩蛋：当年大肥鱼用的越权接口已经下线。
func (s *Server) handleClaimGone(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusGone, "gone", "该接口已在安全整改中下线，但日志不会说谎",
		map[string]any{"hint": "GET /logs（需要 audit:read 权限）"})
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
		writeError(w, http.StatusForbidden, "forbidden", "权限不足：查看审计日志需要 audit:read 权限",
			map[string]any{
				"required": "X-Elevation",
				"hint":     "请提交提权工单：POST /ticket（multipart/form-data），成功后访问返回的子路由领取密钥",
			})
		return
	}
	if strings.HasPrefix(strings.ToLower(elevation), "bearer ") {
		writeError(w, http.StatusUnauthorized, "invalid_elevation", "X-Elevation 直接填令牌，不要加 Bearer 前缀", nil)
		return
	}

	claims, err := VerifyHS256(elevation, s.secret, "zemu-auth")
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_elevation", "提权密钥无效",
			map[string]any{"detail": err.Error()})
		return
	}
	if subject, _ := claims["sub"].(string); subject != acc.Username {
		writeError(w, http.StatusUnauthorized, "invalid_elevation", "提权密钥不属于当前账号",
			map[string]any{"owner": subject})
		return
	}
	if !hasScope(claims, "audit:read") {
		writeError(w, http.StatusForbidden, "forbidden", "提权密钥不含 audit:read 权限", nil)
		return
	}

	entries := s.store.Logs(acc.Username)
	logs := make([]map[string]any, 0, len(entries))
	for _, entry := range entries {
		logs = append(logs, map[string]any{
			"time":   entry.Time.Format("2006-01-02 15:04:05"),
			"actor":  entry.Actor,
			"action": entry.Action,
			"ip":     entry.IP,
			"detail": entry.Detail,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"total": len(logs), "logs": logs})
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
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type",
			"工单必须使用 multipart/form-data 提交",
			map[string]any{"got": contentType, "want": "multipart/form-data"})
		return
	}
	if params["boundary"] == "" {
		writeError(w, http.StatusBadRequest, "invalid_ticket", "multipart 报文缺少 boundary",
			map[string]any{"content_type": contentType})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseMultipartForm(maxAttachment); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_ticket", "无法解析 multipart 表单",
			map[string]any{"detail": err.Error()})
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
		writeError(w, http.StatusBadRequest, "invalid_ticket", "工单格式错误，请重新提交",
			map[string]any{
				"fields": fields,
				"hint":   "请按《工单格式说明》构造 multipart/form-data：title、reason、scope 三个文本字段 + attachment 文件字段",
			})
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
		writeError(w, http.StatusInternalServerError, "internal", "提权密钥签发失败", nil)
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
	writeJSON(w, http.StatusCreated, map[string]any{
		"message":       "工单提交成功，主管已审批",
		"ticket_id":     ticketID,
		"elevation_url": elevationURL,
	})
}

// handleTicketSub 处理 /ticket/{id}/elevation。
func (s *Server) handleTicketSub(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/ticket/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[1] != "elevation" {
		writeError(w, http.StatusNotFound, "not_found", "接口不存在",
			map[string]any{"path": r.URL.Path})
		return
	}

	acc := s.requireAccount(w, r)
	if acc == nil {
		return
	}
	ticket, ok := s.store.Ticket(parts[0])
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "工单不存在",
			map[string]any{"ticket_id": parts[0]})
		return
	}
	if ticket.Username != acc.Username {
		writeError(w, http.StatusForbidden, "forbidden", "这不是你的工单", nil)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"message":    "提权成功，请在请求头 X-Elevation 中携带该密钥访问 /logs",
		"elevation":  ticket.Elevation,
		"header":     "X-Elevation",
		"scope":      []string{"audit:read"},
		"expires_in": int(s.cfg.ElevationTTL.Seconds()),
	})
}
