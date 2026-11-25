package challenge

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// errTokenShape 表示令牌不是标准的三段式。
var errTokenShape = errors.New("令牌必须是 header.payload.signature 三段")

func b64Encode(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

// decodeSegment 对 base64 变体保持宽容：考生可能用了带 padding 的标准编码。
func decodeSegment(segment string) ([]byte, error) {
	segment = strings.TrimSpace(segment)
	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	for _, enc := range encodings {
		if raw, err := enc.DecodeString(segment); err == nil {
			return raw, nil
		}
	}
	return nil, errors.New("不是合法的 base64url 编码")
}

// NewToken 用 HS256 签发一个令牌。
func NewToken(claims map[string]any, secret []byte) (string, error) {
	header := map[string]any{"alg": "HS256", "typ": "JWT"}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := b64Encode(headerJSON) + "." + b64Encode(payloadJSON)

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	return signingInput + "." + b64Encode(mac.Sum(nil)), nil
}

// ParseToken 只拆包、不验签，供小黑的校验器和测试使用。
func ParseToken(token string) (header, payload map[string]any, signature string, err error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil, nil, "", errTokenShape
	}
	headerJSON, err := decodeSegment(parts[0])
	if err != nil {
		return nil, nil, "", fmt.Errorf("header 解码失败：%w", err)
	}
	payloadJSON, err := decodeSegment(parts[1])
	if err != nil {
		return nil, nil, "", fmt.Errorf("payload 解码失败：%w", err)
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, nil, "", errors.New("header 不是合法 JSON")
	}
	if err := json.Unmarshal(payloadJSON, &payload); err != nil {
		return nil, nil, "", errors.New("payload 不是合法 JSON")
	}
	return header, payload, parts[2], nil
}

// VerifyHS256 校验签名、iss 与 exp。
func VerifyHS256(token string, secret []byte, wantIssuer string) (map[string]any, error) {
	header, payload, signature, err := ParseToken(token)
	if err != nil {
		return nil, err
	}
	alg, _ := header["alg"].(string)
	if !strings.EqualFold(alg, "HS256") {
		return nil, fmt.Errorf("签名算法不受支持：%q", alg)
	}

	parts := strings.Split(strings.TrimSpace(token), ".")
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	got, err := decodeSegment(signature)
	if err != nil || !hmac.Equal(got, mac.Sum(nil)) {
		return nil, errors.New("签名不正确")
	}

	if wantIssuer != "" {
		if iss, _ := payload["iss"].(string); iss != wantIssuer {
			return nil, fmt.Errorf("iss 不匹配：%q", iss)
		}
	}
	if exp, ok := number(payload["exp"]); ok && time.Now().Unix() > int64(exp) {
		return nil, errors.New("令牌已过期")
	}
	return payload, nil
}

// number 把 JSON 里的数字统一成 float64。
func number(value any) (float64, bool) {
	switch n := value.(type) {
	case float64:
		return n, true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case int64:
		return float64(n), true
	case int:
		return float64(n), true
	}
	return 0, false
}
