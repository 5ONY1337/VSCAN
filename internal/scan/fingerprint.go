package scan

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Service 一个开放端口的服务画像
type Service struct {
	Host       string
	Port       int
	Scheme     string // http / https / tcp
	IsHTTP     bool
	StatusCode int
	Server     string
	Title      string
	TLSDomain  string
	TLSIssuer  string
	Banner     string
	URL        string
	Error      string
}

const probeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func newHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10},
			DisableKeepAlives:   true,
			MaxIdleConns:        4,
			TLSHandshakeTimeout: timeout,
			DialContext: (&net.Dialer{
				Timeout: timeout,
			}).DialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// Fingerprint 判断端口上跑的是不是 HTTP/HTTPS，并尽量取出服务特征
func Fingerprint(ctx context.Context, host string, port int, timeout time.Duration) Service {
	svc := Service{Host: host, Port: port, Scheme: "tcp"}

	schemes := []string{"http", "https"}
	if TLSLikely(port) {
		schemes = []string{"https", "http"}
	}

	client := newHTTPClient(timeout)
	for _, scheme := range schemes {
		if ctx.Err() != nil {
			return svc
		}
		u := fmt.Sprintf("%s://%s/", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", probeUA)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
		req.Host = host

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
		resp.Body.Close()

		svc.IsHTTP = true
		svc.Scheme = scheme
		svc.StatusCode = resp.StatusCode
		svc.Server = resp.Header.Get("Server")
		svc.URL = fmt.Sprintf("%s://%s/", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
		if m := titleRe.FindSubmatch(body); len(m) > 1 {
			svc.Title = strings.TrimSpace(strings.Join(strings.Fields(string(m[1])), " "))
			if len(svc.Title) > 120 {
				svc.Title = svc.Title[:120]
			}
		}
		if scheme == "https" && resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			c := resp.TLS.PeerCertificates[0]
			svc.TLSDomain = c.Subject.CommonName
			svc.TLSIssuer = c.Issuer.CommonName
		}
		return svc
	}

	// 不是 HTTP，抓 banner
	svc.Banner = bannerGrab(host, port, timeout)
	if svc.Banner != "" {
		svc.Scheme = "tcp"
	}
	return svc
}

func bannerGrab(host string, port int, timeout time.Duration) string {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(900 * time.Millisecond))

	// 部分服务要收到请求才吐 banner
	switch port {
	case 80, 8080, 8000, 8008:
		_, _ = conn.Write([]byte("HEAD / HTTP/1.0\r\n\r\n"))
	case 6379:
		_, _ = conn.Write([]byte("PING\r\n"))
	case 22, 21, 25, 110, 143, 3306, 5432, 27017, 11211:
		// 主动发 banner 的居多，读就行
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil && n == 0 {
		return ""
	}
	s := strings.TrimSpace(string(buf[:n]))
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		if r < 32 {
			return -1
		}
		return r
	}, s)
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

// ReadBannerLine 供后续弱口令模块用的单行读取
func ReadBannerLine(conn net.Conn) string {
	_ = conn.SetReadDeadline(time.Now().Add(900 * time.Millisecond))
	r := bufio.NewReaderSize(conn, 1024)
	line, _ := r.ReadString('\n')
	return strings.TrimSpace(line)
}
