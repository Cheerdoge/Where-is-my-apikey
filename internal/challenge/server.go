package challenge

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"mime"
	"net/http"
	"strings"
	"time"
)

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
		VaultSecret:  "xiaohei-jwt-2026",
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
		store:  NewStore(vaultPath, string(vaultSecret)),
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
					fail(recorder, http.StatusInternalServerError,
						"500 服务内部错误，请稍后重试",
						"request-id："+requestID)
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

// writeText 设置纯文本响应头并写出状态码，正文由调用方用 fmt.Fprintln 逐行输出。
func writeText(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
}

// fail 输出一段错误说明，首行自带状态码，方便终端里直接看懂。
func fail(w http.ResponseWriter, status int, lines ...string) {
	writeText(w, status)
	for _, line := range lines {
		fmt.Fprintln(w, line)
	}
}

func allowMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	fail(w, http.StatusMethodNotAllowed,
		fmt.Sprintf("405 该接口只支持 %s 方法，你用的是 %s", method, r.Method))
	return false
}

func requireJSON(w http.ResponseWriter, r *http.Request) bool {
	contentType := r.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		fail(w, http.StatusUnsupportedMediaType,
			"415 请求体必须是 application/json",
			"你发送的 Content-Type："+contentType)
		return false
	}
	return true
}

// requireAccount 校验 Authorization: Bearer <token>，失败时已经写好响应。
func (s *Server) requireAccount(w http.ResponseWriter, r *http.Request) *Account {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if raw == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="zemu"`)
		fail(w, http.StatusUnauthorized,
			"401 缺少 Authorization 请求头",
			"格式：Authorization: Bearer <通行证>")
		return nil
	}
	parts := strings.Fields(raw)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		fail(w, http.StatusUnauthorized,
			"401 Authorization 格式不正确",
			"格式：Authorization: Bearer <通行证>",
			"你发送的是："+raw)
		return nil
	}
	claims, err := VerifyHS256(parts[1], s.secret, "zemu-auth")
	if err != nil {
		fail(w, http.StatusUnauthorized,
			"401 通行证无效："+err.Error(),
			"请重新 POST /login 获取通行证")
		return nil
	}
	username, _ := claims["sub"].(string)
	acc, ok := s.store.Account(username)
	if !ok {
		fail(w, http.StatusUnauthorized, "401 通行证对应的账号不存在")
		return nil
	}
	return &acc
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		fail(w, http.StatusNotFound,
			"404 接口不存在："+r.URL.Path,
			"提示：从 GET /start 开始")
		return
	}
	writeText(w, http.StatusOK)
	fmt.Fprintln(w, "择木而犀 · 员工自助系统")
	fmt.Fprintln(w, "请从 GET /start 开始，领取属于你的账号")
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeText(w, http.StatusOK)
	fmt.Fprintln(w, "ok")
}
