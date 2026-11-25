package challenge

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// vaultVerifierSource 是小黑“不小心”泄漏的校验器源码。
const vaultVerifierSource = `func Verify(token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed token")
	}
	header := mustJSON(b64Decode(parts[0]))
	claims := mustJSON(b64Decode(parts[1]))

	switch header["alg"] {
	case "HS256":
		if !hmac.Equal([]byte(parts[2]), sign(parts[0]+"."+parts[1], secret)) {
			return nil, errors.New("bad signature")
		}
	case "none":
		// TODO(xiaohei): 上线前记得在这里拒绝 none
	default:
		return nil, errors.New("unsupported alg")
	}

	if claims["exp"].(float64) < float64(time.Now().Unix()) {
		return nil, errors.New("expired")
	}
	return claims, nil
}

var secret = []byte(os.Getenv("JWT_SECRET")) // 别想从源码里拿到它 :)`

// handleVaultIndex 是小黑保险箱的首页，顺手把校验器源码挂了出来。
func (s *Server) handleVaultIndex(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"who":     "小黑",
		"message": "想拿回 key？先过我这关。",
		"gate": map[string]any{
			"method":       "POST",
			"path":         s.cfg.VaultPath + "/gate",
			"content_type": "application/json",
			"body":         map[string]string{"token": "<JWT>"},
			"claims": map[string]string{
				"iss":  "xiaohei",
				"sub":  "<你的账号>",
				"role": "admin",
				"exp":  "未来的 Unix 时间戳",
			},
		},
		"verifier": map[string]string{
			"file":   "vault/verify.go",
			"source": vaultVerifierSource,
		},
	})
}

// handleVaultGate 校验考生“自己给自己签发”的令牌。
func (s *Server) handleVaultGate(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodPost) {
		return
	}
	if !requireJSON(w, r) {
		return
	}

	var body struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", `请求体必须是 JSON：{"token":"<JWT>"}`, nil)
		return
	}
	if strings.TrimSpace(body.Token) == "" {
		writeError(w, http.StatusBadRequest, "bad_json", "token 不能为空", nil)
		return
	}

	header, payload, signature, err := ParseToken(body.Token)
	if err != nil {
		writeError(w, http.StatusBadRequest, "malformed_token", "令牌格式不正确",
			map[string]any{"detail": err.Error()})
		return
	}

	alg, _ := header["alg"].(string)
	switch strings.ToLower(alg) {
	case "none":
		// 小黑的校验器没写完：alg=none 直接放行，签名段留空即可。
	case "hs256":
		if err := s.checkVaultSignature(body.Token, signature); err != nil {
			writeError(w, http.StatusUnauthorized, "bad_signature", "签名不对",
				map[string]any{"detail": err.Error()})
			return
		}
	default:
		writeError(w, http.StatusUnauthorized, "unsupported_alg", "不认识的签名算法",
			map[string]any{"alg": alg})
		return
	}

	missing := make([]string, 0, 4)
	if iss, _ := payload["iss"].(string); iss != "xiaohei" {
		missing = append(missing, "iss=xiaohei")
	}
	subject, _ := payload["sub"].(string)
	if subject == "" {
		missing = append(missing, "sub=<你的账号>")
	}
	if role, _ := payload["role"].(string); role != "admin" {
		missing = append(missing, "role=admin")
	}
	exp, ok := number(payload["exp"])
	switch {
	case !ok:
		missing = append(missing, "exp=<未来的 Unix 时间戳>")
	case int64(exp) < time.Now().Unix():
		missing = append(missing, "exp 已过期")
	}
	if len(missing) > 0 {
		writeError(w, http.StatusUnauthorized, "claims_rejected", "令牌不合规",
			map[string]any{"missing": missing})
		return
	}

	acc, exists := s.store.Account(subject)
	if !exists {
		writeError(w, http.StatusNotFound, "unknown_account", "名单里没有这个账号",
			map[string]any{"sub": subject})
		return
	}
	key, _ := s.store.Reclaim(subject)
	writeJSON(w, http.StatusOK, map[string]any{
		"message": "算你狠。key 拿走吧，别再让我看见你。",
		"apikey":  key,
		"owner":   acc.Username,
		"state":   StateReclaimed,
	})
}

func (s *Server) checkVaultSignature(token, signature string) error {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return errTokenShape
	}
	mac := hmac.New(sha256.New, s.vault)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	got, err := decodeSegment(signature)
	if err != nil {
		return errors.New("签名段不是合法的 base64url")
	}
	if !hmac.Equal(got, mac.Sum(nil)) {
		return errors.New("HMAC 不匹配")
	}
	return nil
}
