package vdb

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Matcher 把库编译成正则，避免每个目标重复编译
type Matcher struct {
	items []compiled
}

type compiled struct {
	e      Entry
	body   []*regexp.Regexp
	hdr    []*regexp.Regexp
	title  []*regexp.Regexp
	server []*regexp.Regexp
}

// Hit 一条命中
type Hit struct {
	Entry    Entry
	URL      string
	Status   int
	Evidence []string
	Request  string
	Response string
}

func Compile(lib *Library) *Matcher {
	m := &Matcher{}
	if lib == nil {
		return m
	}
	for _, e := range lib.Entries {
		c := compiled{e: e}
		for _, p := range e.Match.BodyRegex {
			if re, err := regexp.Compile(p); err == nil {
				c.body = append(c.body, re)
			}
		}
		for _, p := range e.Match.HeaderRegex {
			if re, err := regexp.Compile(p); err == nil {
				c.hdr = append(c.hdr, re)
			}
		}
		for _, p := range e.Match.TitleRegex {
			if re, err := regexp.Compile(p); err == nil {
				c.title = append(c.title, re)
			}
		}
		for _, p := range e.Match.ServerRegex {
			if re, err := regexp.Compile(p); err == nil {
				c.server = append(c.server, re)
			}
		}
		m.items = append(m.items, c)
	}
	return m
}

func (m *Matcher) Len() int {
	if m == nil {
		return 0
	}
	return len(m.items)
}

// Run 对一个 HTTP 服务跑完整库；maxProbes 限制实际请求数（0 表示不限制）
func (m *Matcher) Run(ctx context.Context, baseURL string, timeout time.Duration,
	extraHeaders map[string]string, maxProbes int) []Hit {

	if m == nil || len(m.items) == 0 {
		return nil
	}
	sess := &session{
		base:    strings.TrimRight(baseURL, "/"),
		client:  dbClient(timeout),
		headers: extraHeaders,
		cache:   map[string]*dbResp{},
	}
	var hits []Hit
	probes := 0
	for _, it := range m.items {
		if ctx.Err() != nil {
			break
		}
		if maxProbes > 0 && probes >= maxProbes {
			break
		}
		path := "/"
		if len(it.e.Match.Path) > 0 && strings.TrimSpace(it.e.Match.Path[0]) != "" {
			path = it.e.Match.Path[0]
			if !strings.HasPrefix(path, "/") {
				path = "/" + path
			}
		}
		resp, cached := sess.get(ctx, path)
		if !cached {
			probes++
		}
		if resp == nil || resp.err != nil {
			continue
		}
		if h, ok := it.evaluate(resp); ok {
			hits = append(hits, h)
		}
	}
	return hits
}

type dbResp struct {
	url     string
	status  int
	headers http.Header
	body    string
	err     error
	rawHead string
	request string
}

type session struct {
	base    string
	client  *http.Client
	headers map[string]string
	cache   map[string]*dbResp
}

func (s *session) get(ctx context.Context, path string) (*dbResp, bool) {
	if r, ok := s.cache[path]; ok {
		return r, true
	}
	url := s.base + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		s.cache[path] = &dbResp{err: err}
		return s.cache[path], false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36")
	for k, v := range s.headers {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		s.cache[path] = &dbResp{err: err, request: "GET " + url}
		return s.cache[path], false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	r := &dbResp{
		url:     url,
		status:  resp.StatusCode,
		headers: resp.Header.Clone(),
		body:    string(body),
		rawHead: statusLine(resp),
		request: "GET " + url + " HTTP/1.1\r\nHost: " + req.Host + "\r\n" +
			"User-Agent: " + req.Header.Get("User-Agent") + "\r\n",
	}
	s.cache[path] = r
	return r, false
}

func statusLine(resp *http.Response) string {
	return fmt.Sprintf("%s %s", resp.Proto, resp.Status)
}

func (c compiled) evaluate(r *dbResp) (Hit, bool) {
	e := c.e
	var evidence []string

	// 状态码：同一条里的多个状态码是“或”，与其它条件仍是“与”
	if len(e.Match.Status) > 0 {
		ok := false
		for _, s := range e.Match.Status {
			if r.status == s {
				ok = true
				break
			}
		}
		if !ok {
			return Hit{}, false
		}
		evidence = append(evidence, fmt.Sprintf("响应状态码 = %d", r.status))
	}
	if len(e.Match.ServerRegex) > 0 {
		srv := r.headers.Get("Server")
		if !allMatch(c.server, srv) {
			return Hit{}, false
		}
		evidence = append(evidence, "Server 头匹配："+srv)
	}
	if len(e.Match.HeaderRegex) > 0 {
		flat := flattenHeaders(r.headers)
		if !allMatch(c.hdr, flat) {
			return Hit{}, false
		}
		evidence = append(evidence, "响应头匹配规则 "+strings.Join(e.Match.HeaderRegex, " / "))
	}
	if len(e.Match.TitleRegex) > 0 {
		title := titleOf(r.body)
		if !allMatch(c.title, title) {
			return Hit{}, false
		}
		evidence = append(evidence, "页面标题匹配："+title)
	}
	if len(e.Match.BodyContains) > 0 {
		for _, kw := range e.Match.BodyContains {
			if !strings.Contains(r.body, kw) {
				return Hit{}, false
			}
			evidence = append(evidence, "响应体包含："+shortest(kw, 120))
		}
	}
	if len(c.body) > 0 {
		if !allMatch(c.body, r.body) {
			return Hit{}, false
		}
		for _, re := range c.body {
			if loc := re.FindStringIndex(r.body); loc != nil {
				evidence = append(evidence, "响应体正则命中："+shortest(r.body[loc[0]:loc[1]], 160))
			}
		}
	}
	if len(evidence) == 0 {
		return Hit{}, false
	}
	return Hit{
		Entry:    e,
		URL:      r.url,
		Status:   r.status,
		Evidence: evidence,
		Request:  r.request,
		Response: r.rawHead + "\r\n" + headBlock(r.headers) + "\r\n\r\n" + shortest(r.body, 2048),
	}, true
}

func allMatch(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if !re.MatchString(s) {
			return false
		}
	}
	return true
}

func flattenHeaders(h http.Header) string {
	var b strings.Builder
	for k, vs := range h {
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(strings.Join(vs, ", "))
		b.WriteString("\n")
	}
	return b.String()
}

func headBlock(h http.Header) string {
	return strings.TrimRight(flattenHeaders(h), "\n")
}

func titleOf(body string) string {
	low := strings.ToLower(body)
	i := strings.Index(low, "<title")
	if i < 0 {
		return ""
	}
	j := strings.Index(low[i:], ">")
	if j < 0 {
		return ""
	}
	start := i + j + 1
	k := strings.Index(low[start:], "</title")
	if k < 0 {
		return ""
	}
	return strings.TrimSpace(body[start : start+k])
}

func shortest(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func dbClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10},
			DisableKeepAlives: false,
			MaxIdleConns:      8,
			DialContext:       (&net.Dialer{Timeout: timeout}).DialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}
