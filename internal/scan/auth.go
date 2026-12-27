package scan

import (
	"encoding/base64"
	"strings"
)

// 认证配置：作用于 nuclei 检测与回连注入
type Auth struct {
	Cookie    string
	Headers   []string // 原始 "Name: value"
	BasicUser string
	BasicPass string
	Bearer    string
}

func (a Auth) Enabled() bool {
	return strings.TrimSpace(a.Cookie) != "" || len(a.Headers) > 0 ||
		a.BasicUser != "" || a.Bearer != ""
}

// Lines 生成要带给目标与 nuclei 的请求头
func (a Auth) Lines() []string {
	var out []string
	if c := strings.TrimSpace(a.Cookie); c != "" {
		if !strings.HasPrefix(strings.ToLower(c), "cookie:") {
			c = "Cookie: " + c
		}
		out = append(out, c)
	}
	for _, h := range a.Headers {
		h = strings.TrimSpace(h)
		if h == "" || !strings.Contains(h, ":") {
			continue
		}
		out = append(out, h)
	}
	if a.BasicUser != "" || a.BasicPass != "" {
		tok := base64.StdEncoding.EncodeToString([]byte(a.BasicUser + ":" + a.BasicPass))
		out = append(out, "Authorization: Basic "+tok)
	}
	if b := strings.TrimSpace(a.Bearer); b != "" {
		if !strings.HasPrefix(strings.ToLower(b), "bearer ") {
			b = "Bearer " + b
		}
		out = append(out, "Authorization: "+b)
	}
	return out
}

// Summary 日志用，密码与令牌不回显
func (a Auth) Summary() string {
	var parts []string
	if a.Cookie != "" {
		parts = append(parts, "Cookie")
	}
	if len(a.Headers) > 0 {
		parts = append(parts, "Header×"+itoa(len(a.Headers)))
	}
	if a.BasicUser != "" {
		parts = append(parts, "Basic")
	}
	if a.Bearer != "" {
		parts = append(parts, "Bearer")
	}
	if len(parts) == 0 {
		return "未配置"
	}
	return strings.Join(parts, " + ")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
