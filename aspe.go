package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	maxASPEProfileSize = 1 << 20
	aspeProfilePath    = "/.well-known/aspe/id/"
)

var (
	aspeDomainLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	aspeFingerprint = regexp.MustCompile(`^[A-Z2-7]{26}$`)
	aspeColor       = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
)

// ASPEURI 是规范中的 aspe:domain:fingerprint 标识符。
type ASPEURI struct {
	Raw         string
	Domain      string
	Fingerprint string
}

func (u ASPEURI) String() string {
	return "aspe:" + u.Domain + ":" + u.Fingerprint
}

func ParseASPEURI(raw string) (ASPEURI, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ASPEURI{}, errors.New("ASPE URI 不能为空")
	}
	parts := strings.Split(raw, ":")
	if len(parts) != 3 || !strings.EqualFold(parts[0], "aspe") {
		return ASPEURI{}, errors.New("ASPE URI 必须符合 aspe:域名:指纹格式")
	}

	domain := strings.ToLower(parts[1])
	fingerprint := strings.ToUpper(parts[2])
	if !validASPEDomain(domain) {
		return ASPEURI{}, errors.New("ASPE URI 包含无效域名")
	}
	if !aspeFingerprint.MatchString(fingerprint) {
		return ASPEURI{}, errors.New("ASPE 指纹必须是 26 位 Base32（A-Z、2-7）字符串")
	}

	return ASPEURI{Raw: raw, Domain: domain, Fingerprint: fingerprint}, nil
}

func validASPEDomain(domain string) bool {
	if len(domain) < 3 || len(domain) > 253 || net.ParseIP(domain) != nil {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !aspeDomainLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// KeyInfo 保存已验证的 ASP 公钥和指纹，供页面展示。
type KeyInfo struct {
	Algorithm   string
	KTY         string
	Curve       string
	X           string
	Y           string
	Fingerprint string
}

// ASPEProfile 是验证 JWS 后得到的最小 profile 模型。
type ASPEProfile struct {
	URI         ASPEURI
	Name        string
	Description string
	AvatarURL   string
	Email       string
	Color       string
	Claims      []string
	Key         KeyInfo
}

type jwsHeader struct {
	Typ string `json:"typ"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	JWK jwk    `json:"jwk"`
}

type jwk struct {
	KTY string `json:"kty"`
	Use string `json:"use,omitempty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y,omitempty"`
}

func (k jwk) fingerprint() (string, error) {
	var canonical string
	switch {
	case k.KTY == "OKP" && k.Crv == "Ed25519" && k.Y == "":
		x, err := decodeCanonicalBase64URL(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return "", errors.New("JWK x 参数无效")
		}
		canonical = fmt.Sprintf(`{"crv":"%s","kty":"%s","x":"%s"}`, k.Crv, k.KTY, k.X)
	case k.KTY == "EC" && k.Crv == "P-256":
		x, err := decodeCanonicalBase64URL(k.X)
		if err != nil || len(x) != 32 {
			return "", errors.New("JWK x 参数无效")
		}
		y, err := decodeCanonicalBase64URL(k.Y)
		if err != nil || len(y) != 32 {
			return "", errors.New("JWK y 参数无效")
		}
		canonical = fmt.Sprintf(`{"crv":"%s","kty":"%s","x":"%s","y":"%s"}`, k.Crv, k.KTY, k.X, k.Y)
	default:
		return "", errors.New("ASPE 只支持 Ed25519 或 P-256 公钥")
	}

	sum := sha512.Sum512([]byte(canonical))
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:16]), nil
}

func decodeCanonicalBase64URL(value string) ([]byte, error) {
	if value == "" || strings.Contains(value, "=") {
		return nil, errors.New("必须使用无填充 Base64URL 编码")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, err
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("不是规范化的 Base64URL 编码")
	}
	return decoded, nil
}

func decodeCompactPart(value string) ([]byte, error) {
	if value == "" || strings.Contains(value, "=") {
		return nil, errors.New("JWS 使用了无效的 Base64URL 分段")
	}
	return base64.RawURLEncoding.DecodeString(value)
}

// ParseAndVerifyASPEProfile 解析并验证 Compact JWS，同时检查 URI 指纹。
func ParseAndVerifyASPEProfile(rawJWS []byte, uri ASPEURI, now time.Time) (*ASPEProfile, error) {
	parts := bytes.Split(rawJWS, []byte("."))
	if len(parts) != 3 {
		return nil, errors.New("ASPE profile 不是有效的 Compact JWS")
	}
	for i := range parts {
		parts[i] = bytes.TrimSpace(parts[i])
		if len(parts[i]) == 0 {
			return nil, errors.New("ASPE profile 含有空的 JWS 分段")
		}
	}

	headerBytes, err := decodeCompactPart(string(parts[0]))
	if err != nil {
		return nil, fmt.Errorf("解码 JWS header 失败: %w", err)
	}
	payloadBytes, err := decodeCompactPart(string(parts[1]))
	if err != nil {
		return nil, fmt.Errorf("解码 JWS payload 失败: %w", err)
	}
	signature, err := decodeCompactPart(string(parts[2]))
	if err != nil {
		return nil, fmt.Errorf("解码 JWS signature 失败: %w", err)
	}

	var header jwsHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("解析 JWS header 失败: %w", err)
	}
	if header.Typ != "JWT" {
		return nil, errors.New("ASPE profile 的 typ 必须是 JWT")
	}
	if header.Kid == "" {
		return nil, errors.New("ASPE profile 缺少 kid")
	}

	fingerprint, err := header.JWK.fingerprint()
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(fingerprint, uri.Fingerprint) || !strings.EqualFold(fingerprint, header.Kid) {
		return nil, errors.New("ASPE profile 的公钥指纹与 URI 或 kid 不匹配")
	}
	if err := verifyJWSSignature(header, parts[0], parts[1], signature); err != nil {
		return nil, err
	}

	payload, err := parseProfilePayload(payloadBytes)
	if err != nil {
		return nil, err
	}
	if payload.hasExp && now.Unix() >= payload.exp {
		return nil, errors.New("ASPE profile 已过期")
	}
	return &ASPEProfile{
		URI:         uri,
		Name:        payload.name,
		Description: payload.description,
		AvatarURL:   payload.avatarURL,
		Email:       payload.email,
		Color:       payload.color,
		Claims:      payload.claims,
		Key: KeyInfo{
			Algorithm:   header.Alg,
			KTY:         header.JWK.KTY,
			Curve:       header.JWK.Crv,
			X:           header.JWK.X,
			Y:           header.JWK.Y,
			Fingerprint: fingerprint,
		},
	}, nil
}

func verifyJWSSignature(header jwsHeader, encodedHeader, encodedPayload, signature []byte) error {
	x, err := decodeCanonicalBase64URL(header.JWK.X)
	if err != nil {
		return fmt.Errorf("解析 JWK 公钥失败: %w", err)
	}

	signingInput := append(append([]byte{}, encodedHeader...), '.')
	signingInput = append(signingInput, encodedPayload...)
	switch header.Alg {
	case "EdDSA":
		if header.JWK.KTY != "OKP" || header.JWK.Crv != "Ed25519" || len(x) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
			return errors.New("EdDSA header 与 Ed25519 公钥不匹配")
		}
		if !ed25519.Verify(ed25519.PublicKey(x), signingInput, signature) {
			return errors.New("ASPE profile 签名验证失败")
		}
	case "ES256":
		if header.JWK.KTY != "EC" || header.JWK.Crv != "P-256" || len(x) != 32 || len(signature) != 64 {
			return errors.New("ES256 header 与 P-256 公钥不匹配")
		}
		y, err := decodeCanonicalBase64URL(header.JWK.Y)
		if err != nil || len(y) != 32 {
			return errors.New("ES256 JWK y 参数无效")
		}
		publicKey := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		r := new(big.Int).SetBytes(signature[:32])
		s := new(big.Int).SetBytes(signature[32:])
		sum := sha256.Sum256(signingInput)
		if !ecdsa.Verify(publicKey, sum[:], r, s) {
			return errors.New("ASPE profile 签名验证失败")
		}
	default:
		return errors.New("ASPE profile 只支持 EdDSA 或 ES256")
	}
	return nil
}

type profilePayload struct {
	name        string
	description string
	avatarURL   string
	email       string
	color       string
	claims      []string
	exp         int64
	hasExp      bool
}

func parseProfilePayload(payloadBytes []byte) (profilePayload, error) {
	var values map[string]json.RawMessage
	if err := json.Unmarshal(payloadBytes, &values); err != nil {
		return profilePayload{}, fmt.Errorf("解析 profile payload 失败: %w", err)
	}

	version, err := requiredInt(values, "http://ariadne.id/version")
	if err != nil {
		return profilePayload{}, err
	}
	if version != 0 {
		return profilePayload{}, errors.New("不支持的 Ariadne profile 版本")
	}
	profileType, err := requiredString(values, "http://ariadne.id/type")
	if err != nil {
		return profilePayload{}, err
	}
	if profileType != "profile" {
		return profilePayload{}, errors.New("Ariadne profile type 必须是 profile")
	}
	name, err := requiredString(values, "http://ariadne.id/name")
	if err != nil {
		return profilePayload{}, err
	}

	claimValue, ok := values["http://ariadne.id/claims"]
	if !ok {
		return profilePayload{}, errors.New("Ariadne profile 缺少 claims")
	}
	var claims []string
	if err := json.Unmarshal(claimValue, &claims); err != nil || claims == nil {
		return profilePayload{}, errors.New("Ariadne profile claims 必须是字符串数组")
	}
	for i := range claims {
		claims[i] = strings.TrimSpace(claims[i])
		if claims[i] == "" {
			return profilePayload{}, errors.New("Ariadne profile 不允许空 claim")
		}
	}

	result := profilePayload{name: name, claims: claims}
	optionalFields := map[string]*string{
		"http://ariadne.id/description": &result.description,
		"http://ariadne.id/avatar_url":  &result.avatarURL,
		"http://ariadne.id/email":       &result.email,
		"http://ariadne.id/color":       &result.color,
	}
	for key, target := range optionalFields {
		if value, exists := values[key]; exists {
			if err := json.Unmarshal(value, target); err != nil {
				return profilePayload{}, fmt.Errorf("profile 字段 %s 必须是字符串", key)
			}
		}
	}
	if result.avatarURL != "" {
		parsed, err := url.Parse(result.avatarURL)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
			return profilePayload{}, errors.New("avatar_url 必须是 HTTP(S) URL")
		}
	}
	if result.color != "" && !aspeColor.MatchString(result.color) {
		return profilePayload{}, errors.New("color 必须是六位十六进制颜色")
	}
	if value, exists := values["exp"]; exists {
		exp, err := parseJSONInt64(value)
		if err != nil {
			return profilePayload{}, errors.New("exp 必须是整数 Unix 时间戳")
		}
		result.exp = exp
		result.hasExp = true
	}
	return result, nil
}

func requiredString(values map[string]json.RawMessage, key string) (string, error) {
	value, ok := values[key]
	if !ok {
		return "", fmt.Errorf("Ariadne profile 缺少 %s", key)
	}
	var result string
	if err := json.Unmarshal(value, &result); err != nil {
		return "", fmt.Errorf("Ariadne profile 字段 %s 必须是字符串", key)
	}
	return result, nil
}

func requiredInt(values map[string]json.RawMessage, key string) (int64, error) {
	value, ok := values[key]
	if !ok {
		return 0, fmt.Errorf("Ariadne profile 缺少 %s", key)
	}
	result, err := parseJSONInt64(value)
	if err != nil {
		return 0, fmt.Errorf("Ariadne profile 字段 %s 必须是整数", key)
	}
	return result, nil
}

func parseJSONInt64(value []byte) (int64, error) {
	return strconv.ParseInt(string(bytes.TrimSpace(value)), 10, 64)
}

// FetchASPE 从规范要求的 GET endpoint 获取并验证 profile。
func FetchASPE(client *http.Client, rawURI string) (*ASPEProfile, error) {
	uri, err := ParseASPEURI(rawURI)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = NewASPEHTTPClient()
	}
	endpoint := "https://" + uri.Domain + aspeProfilePath + uri.Fingerprint
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("创建 ASPE 请求失败: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	req = req.WithContext(ctx)
	req.Header.Set("Accept", "application/asp+jwt, text/plain;q=0.9")
	response, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("获取 ASPE profile 失败: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ASPE server 返回 HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxASPEProfileSize+1))
	if err != nil {
		return nil, fmt.Errorf("读取 ASPE profile 失败: %w", err)
	}
	if len(body) > maxASPEProfileSize {
		return nil, errors.New("ASPE profile 超过 1 MiB 大小限制")
	}
	return ParseAndVerifyASPEProfile(body, uri, time.Now())
}

// NewASPEHTTPClient 默认拒绝跳转，并在连接前阻止解析到本机私网地址的域名。
func NewASPEHTTPClient() *http.Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			dialer := &net.Dialer{Timeout: 8 * time.Second}
			var lastErr error
			for _, ip := range ips {
				if blockedASPEIP(ip) {
					continue
				}
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errors.New("ASPE 域名解析到了不允许访问的地址")
		},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("ASPE 请求不允许重定向")
		},
	}
}

func blockedASPEIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}
