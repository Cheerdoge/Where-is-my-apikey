package challenge

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"mime"
	"net/http"
	"strings"
	"time"
)

// storyText 是 /start 返回的剧情。
const storyText = `你叫木小犀，刚通过择木而犀的后端面试。
公司有个福利：为每位入职的员工提供一份 apikey，可以愉快地使用各种大模型。
然而，就在你准备领取属于自己的 apikey 时，落选的小黑教唆大肥鱼，从公司系统里偷走了你的 apikey。
用你掌握的 HTTP 知识，把 apikey 夺回来。`

// Config 是挑战服务的运行参数。
type Config struct {
	Listen       string        // 监听地址
	Secret       string        // 员工令牌的 HS256 密钥，留空则随机生成
	VaultSecret  string        // 小黑校验器的 HS256 密钥，留空则随机生成
	TokenTTL     time.Duration // 员工令牌有效期
	ElevationTTL time.Duration // 提权密钥有效期
	VaultPath    string        // 小黑保险箱路径
}

// DefaultConfig 返回本地调试用的默认配置。
func DefaultConfig() Config {
	return Config{
		Listen:       "127.0.0.1:8080",
		TokenTTL:     2 * time.Hour,
		ElevationTTL: 30 * time.Minute,
		VaultPath:    "/xiaohei",
	}
}

// Server 承载全部 HTTP 路由。
type Server struct {
	cfg    Config
	store  *Store
	secret []byte
	vault  []byte
	mux    *http.ServeMux
}

// New 组装一个可用的挑战服务。
func New(cfg Config) *Server {
	if cfg.TokenTTL <= 0 {
		cfg.TokenTTL = 2 * time.Hour
	}
	if cfg.ElevationTTL <= 0 {
		cfg.ElevationTTL = 30 * time.Minute
	}
	vaultPath := "/" + strings.Trim(cfg.VaultPath, "/")
	if vaultPath == "/" {
		vaultPath = "/xiaohei"
	}
	cfg.VaultPath = vaultPath

	secret := []byte(cfg.Secret)
	if len(secret) == 0 {
		secret = randomBytes(32)
	}
	vaultSecret := []byte(cfg.VaultSecret)
	if len(vaultSecret) == 0 {
		vaultSecret = randomBytes(32)
	}

	s := &Server{
		cfg:    cfg,
		store:  NewStore(vaultPath),
		secret: secret,
		vault:  vaultSecret,
		mux:    http.NewServeMux(),
	}
	s.routes()
	return s
}

func randomBytes(n int) []byte {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return []byte(fmt.Sprintf("fallback-%d", time.Now().UnixNano()))
	}
	return buf
}

func randomHex(n int) string {
	return hex.EncodeToString(randomBytes(n))
}

func (s *Server) routes() {
	s.mux.HandleFunc("/", s.handleRoot)
	s.mux.HandleFunc("/start", s.handleStart)
	s.mux.HandleFunc("/login", s.handleLogin)
	s.mux.HandleFunc("/apikey", s.handleAPIKey)
	s.mux.HandleFunc("/apikey/claim", s.handleClaimGone)
	s.mux.HandleFunc("/logs", s.handleLogs)
	s.mux.HandleFunc("/ticket", s.handleTicket)
	s.mux.HandleFunc("/ticket/", s.handleTicketSub)
	s.mux.HandleFunc(s.cfg.VaultPath, s.handleVaultIndex)
	s.mux.HandleFunc(s.cfg.VaultPath+"/gate", s.handleVaultGate)
	s.mux.HandleFunc("/healthz", s.handleHealth)
}

// Handler 返回带 request-id、访问日志和 panic 兜底的完整处理器。
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		requestID := strings.TrimSpace(r.Header.Get("X-Request-Id"))
		if requestID == "" {
			requestID = "req-" + randomHex(4)
		}
		w.Header().Set("X-Request-Id", requestID)

		recorder := &statusWriter{ResponseWriter: w}
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Printf("[panic] rid=%s %v", requestID, recovered)
				if recorder.status == 0 {
					writeError(recorder, http.StatusInternalServerError, "internal", "服务内部错误，请稍后重试",
						map[string]any{"request_id": requestID})
				}
			}
			status := recorder.status
			if status == 0 {
				status = http.StatusOK
			}
			log.Printf("%s %s %d %dB %s rid=%s", r.Method, r.URL.RequestURI(), status, recorder.bytes,
				time.Since(started).Round(time.Millisecond), requestID)
		}()

		s.mux.ServeHTTP(recorder, r)
	})
}

// statusWriter 记录状态码与响应字节数，供访问日志使用。
type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status != 0 {
		return
	}
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += n
	return n, err
}

// writeJSON 是唯一的响应出口，保证所有响应都是 JSON。
func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string, extra map[string]any) {
	body := map[string]any{"error": code, "message": message}
	for key, value := range extra {
		body[key] = value
	}
	writeJSON(w, status, body)
}

func allowMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed",
		fmt.Sprintf("该接口只支持 %s 方法", method),
		map[string]any{"got": r.Method, "allow": method})
	return false
}

func requireJSON(w http.ResponseWriter, r *http.Request) bool {
	contentType := r.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type",
			"请求体必须是 application/json",
			map[string]any{"got": contentType, "want": "application/json"})
		return false
	}
	return true
}

// requireAccount 校验 Authorization: Bearer <token>，失败时已经写好响应。
func (s *Server) requireAccount(w http.ResponseWriter, r *http.Request) *Account {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if raw == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="zemu"`)
		writeError(w, http.StatusUnauthorized, "unauthorized", "缺少 Authorization 请求头",
			map[string]any{"hint": "格式：Authorization: Bearer <token>"})
		return nil
	}
	parts := strings.Fields(raw)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Authorization 格式不正确",
			map[string]any{"hint": "格式：Authorization: Bearer <token>", "got": raw})
		return nil
	}
	claims, err := VerifyHS256(parts[1], s.secret, "zemu-auth")
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "令牌无效",
			map[string]any{"detail": err.Error(), "hint": "请重新 POST /login 获取令牌"})
		return nil
	}
	username, _ := claims["sub"].(string)
	acc, ok := s.store.Account(username)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "令牌对应的账号不存在", nil)
		return nil
	}
	return &acc
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		writeError(w, http.StatusNotFound, "not_found", "接口不存在",
			map[string]any{"path": r.URL.Path, "hint": "从 GET /start 开始"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"service": "择木而犀 · 员工自助系统",
		"message": "请从 GET /start 开始，领取属于你的账号",
		"format":  "所有响应均为 JSON",
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}
