package challenge

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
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
	writeText(w, http.StatusOK)
	fmt.Fprintln(w, "我是小黑。想拿回你的 apikey？接受我的挑战，让我看看你对JWT的理解吧。")
	fmt.Fprintf(w, "你需要自己签发一个 JWT，然后把你自己签发的 JWT POST 到 %s/gate，请求体是 JSON：{\"token\":\"<JWT>\"}\n", s.cfg.VaultPath)
	fmt.Fprintln(w, "我要的 claims：iss=xiaohei、sub=<你的账号>、role=admin、exp=<未来的 Unix 时间戳>")
	fmt.Fprintln(w, "我是个可爱又迷人的的反派角色，就让你看看我的校验器吧（vault/verify.go）：")
	fmt.Fprintln(w, "----------------------------------------")
	for _, line := range strings.Split(vaultVerifierSource, "\n") {
		fmt.Fprintln(w, line)
	}
	fmt.Fprintln(w, "----------------------------------------")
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
		fail(w, http.StatusBadRequest,
			`400 请求体必须是 JSON：{"token":"<JWT>"}`,
			"解析失败："+err.Error())
		return
	}
	if strings.TrimSpace(body.Token) == "" {
		fail(w, http.StatusBadRequest, "400 token 不能为空")
		return
	}

	header, payload, signature, err := ParseToken(body.Token)
	if err != nil {
		fail(w, http.StatusBadRequest, "400 令牌格式不正确："+err.Error())
		return
	}

	alg, _ := header["alg"].(string)
	switch strings.ToLower(alg) {
	case "none":
		// 小黑的校验器没写完：alg=none 直接放行，签名段留空即可。
	case "hs256":
		if err := s.checkVaultSignature(body.Token, signature); err != nil {
			fail(w, http.StatusUnauthorized, "401 签名不对："+err.Error())
			return
		}
	default:
		fail(w, http.StatusUnauthorized, "401 不认识的签名算法："+alg)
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
		fail(w, http.StatusUnauthorized, "401 令牌不合规，缺少："+strings.Join(missing, "、"))
		return
	}

	acc, exists := s.store.Account(subject)
	if !exists {
		fail(w, http.StatusNotFound, "404 名单里没有这个账号："+subject)
		return
	}
	key, _ := s.store.Reclaim(subject)

	writeText(w, http.StatusOK)
	fmt.Fprintln(w, "心服口服。拿走你的 apikey 吧。")
	fmt.Fprintf(w, "apikey：%s\n", key)
	fmt.Fprintf(w, "账号：%s\n", acc.Username)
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
