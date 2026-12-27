package scan

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"vscan/internal/oast"
)

// 向目标注入回连 payload：URL 参数、请求头、表单体三个维度
func InjectOAST(ctx context.Context, targets []string, srv *oast.Server, timeout time.Duration,
	onLog func(string, ...interface{})) map[string]string {

	tokenToURL := map[string]string{}
	var mu sync.Mutex

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10},
			DisableKeepAlives: true,
			DialContext:       (&net.Dialer{Timeout: timeout}).DialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	var n int
	var nMu sync.Mutex

	for _, tgt := range targets {
		if ctx.Err() != nil {
			break
		}
		nMu.Lock()
		if n >= 120 { // 回连注入只做 HTTP 服务的前 120 个，避免把扫描拖长
			nMu.Unlock()
			break
		}
		n++
		nMu.Unlock()

		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			token := tokenOf(target)
			payload := srv.Payload(token)
			mu.Lock()
			tokenToURL[token] = target
			mu.Unlock()

			// 1) 查询参数
			if u := injectURL(target, payload); u != "" {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
				if err == nil {
					req.Header.Set("User-Agent", "Mozilla/5.0 vscan-oast")
					doQuiet(client, req)
				}
			}
			// 2) 头部注入
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
			if err == nil {
				req.Header.Set("User-Agent", "Mozilla/5.0 vscan-oast")
				req.Header.Set("Referer", payload)
				req.Header.Set("X-Forwarded-Host", hostOnly(payload))
				req.Header.Set("X-Original-URL", "/"+token)
				doQuiet(client, req)
			}
			// 3) 表单体
			form := url.Values{}
			for _, k := range []string{"url", "next", "redirect", "host", "file", "callback", "target"} {
				form.Set(k, payload)
			}
			req, err = http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(form.Encode()))
			if err == nil {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("User-Agent", "Mozilla/5.0 vscan-oast")
				doQuiet(client, req)
			}
		}(tgt)
	}
	wg.Wait()
	if onLog != nil {
		onLog("回连注入完成：%d 个 HTTP 服务，payload 前缀 %s", len(tokenToURL), srv.Payload("probe"))
	}
	return tokenToURL
}

func doQuiet(c *http.Client, req *http.Request) {
	resp, err := c.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	_ = resp.Body.Close()
}

func injectURL(raw, payload string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	q := u.Query()
	for _, k := range []string{"url", "next", "redirect", "host", "callback", "file", "image", "target"} {
		q.Set(k, payload)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func hostOnly(p string) string {
	p = strings.TrimPrefix(strings.TrimPrefix(p, "http://"), "https://")
	return strings.Split(p, "/")[0]
}

// tokenOf 由目标派生稳定 token，便于把回连映射回资产
func tokenOf(target string) string {
	h := fnv32(target)
	return fmt.Sprintf("vs%08x", h)
}

func fnv32(s string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return h
}
