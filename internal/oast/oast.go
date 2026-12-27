package oast

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// 自建回连监听：HTTP（高位端口）+ 可选 DNS（53/UDP）
// 目标只要真的发起请求（SSRF、blind RCE、blind XSS、日志注入），这里就会留下带 token 的记录。
// 全本地，不依赖 interactsh 等外部服务。

type Hit struct {
	Time   time.Time
	Proto  string
	Token  string
	Remote string
	Detail string
}

type Config struct {
	ListenPort int    // HTTP 监听端口
	DNS        bool   // 同时监听 53/UDP
	Advertise  string // 回连域名或 IP:port，写进 payload
}

type Server struct {
	cfg   Config
	http  *http.Server
	ln    net.Listener
	udp   net.PacketConn
	hits  chan Hit
	mu    sync.Mutex
	seen  map[string]bool
	once  sync.Once
	start time.Time

	Warning string
}

func Start(cfg Config) (*Server, error) {
	if cfg.ListenPort <= 0 {
		cfg.ListenPort = 18989
	}
	s := &Server{cfg: cfg, hits: make(chan Hit, 256), seen: map[string]bool{}, start: time.Now()}

	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", cfg.ListenPort))
	if err != nil {
		return nil, fmt.Errorf("HTTP 回连端口 %d 无法监听：%v", cfg.ListenPort, err)
	}
	s.ln = ln

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleHTTP)
	s.http = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = s.http.Serve(ln) }()

	if cfg.DNS {
		pc, err := net.ListenPacket("udp", "0.0.0.0:53")
		if err != nil {
			s.Warning = fmt.Sprintf("DNS 53/UDP 无法监听（需管理员且端口空闲）：%v；已降级为仅 HTTP 回连", err)
		} else {
			s.udp = pc
			go s.serveDNS()
		}
	}
	return s, nil
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	token := firstSegment(r.URL.Path)
	ua := r.UserAgent()
	if ua == "" {
		ua = "-"
	}
	detail := fmt.Sprintf("%s %s", r.Method, r.URL.RequestURI())
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		detail += " ｜ XFF: " + v
	}
	if v := r.Header.Get("Referer"); v != "" {
		detail += " ｜ Referer: " + v
	}
	if r.Body != nil {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 512))
		if len(b) > 0 {
			detail += " ｜ Body: " + strings.TrimSpace(string(b))
		}
	}
	s.record(Hit{
		Time: time.Now(), Proto: "http", Token: token,
		Remote: remoteIP(r.RemoteAddr), Detail: detail + " ｜ UA: " + ua,
	})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) serveDNS() {
	buf := make([]byte, 1500)
	for {
		n, addr, err := s.udp.ReadFrom(buf)
		if err != nil {
			return
		}
		q := buf[:n]
		name := parseQName(q)
		if name != "" {
			token := firstSegment(strings.ReplaceAll(name, ".", "/"))
			s.record(Hit{
				Time: time.Now(), Proto: "dns", Token: token,
				Remote: remoteIP(addr.String()), Detail: "DNS 查询 " + name,
			})
		}
		if resp := buildDNSResponse(q); resp != nil {
			_, _ = s.udp.WriteTo(resp, addr)
		}
	}
}

func (s *Server) record(h Hit) {
	key := h.Proto + "|" + h.Remote + "|" + h.Detail
	s.mu.Lock()
	if s.seen[key] {
		s.mu.Unlock()
		return
	}
	s.seen[key] = true
	s.mu.Unlock()
	select {
	case s.hits <- h:
	default:
	}
}

func (s *Server) Hits() <-chan Hit { return s.hits }

func (s *Server) Payload(token string) string {
	host := s.cfg.Advertise
	if host == "" {
		host = fmt.Sprintf("%s:%d", LocalIP(), s.cfg.ListenPort)
	}
	if !strings.Contains(host, "://") {
		host = "http://" + host
	}
	return strings.TrimRight(host, "/") + "/" + token
}

func (s *Server) DNSName(token string) string {
	host := s.cfg.Advertise
	host = strings.TrimPrefix(strings.TrimPrefix(host, "http://"), "https://")
	host = strings.Split(host, ":")[0]
	if net.ParseIP(host) != nil {
		return token + "." + strings.ReplaceAll(host, ".", "-") + ".oast"
	}
	return token + "." + host
}

func (s *Server) Close() {
	s.once.Do(func() {
		if s.http != nil {
			_ = s.http.Close()
		}
		if s.ln != nil {
			_ = s.ln.Close()
		}
		if s.udp != nil {
			_ = s.udp.Close()
		}
	})
}

func firstSegment(p string) string {
	p = strings.Trim(p, "/")
	if i := strings.IndexAny(p, "/?."); i >= 0 {
		return p[:i]
	}
	if p == "" {
		return "-"
	}
	return p
}

func remoteIP(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// 最小 DNS 解析：只取 QNAME
func parseQName(pkt []byte) string {
	if len(pkt) < 13 {
		return ""
	}
	var sb strings.Builder
	i := 12
	for i < len(pkt) {
		l := int(pkt[i])
		if l == 0 {
			break
		}
		if l > 63 || i+1+l > len(pkt) {
			return ""
		}
		sb.Write(pkt[i+1 : i+1+l])
		sb.WriteByte('.')
		i += 1 + l
	}
	return strings.TrimSuffix(sb.String(), ".")
}

// 最小 DNS 应答：A 记录指向 127.0.0.1
func buildDNSResponse(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	// 找到问题段结束位置
	i := 12
	for i < len(q) && q[i] != 0 {
		if q[i] > 63 {
			return nil
		}
		i += int(q[i]) + 1
	}
	if i+5 > len(q) {
		return nil
	}
	qend := i + 5

	resp := make([]byte, qend+16)
	copy(resp, q[:qend])
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // RA=1
	resp[6], resp[7] = 0, 1
	resp[8], resp[9] = 0, 1
	// answer: 指针 + type A + class IN + ttl 60 + rdlength 4 + 127.0.0.1
	a := resp[qend:]
	a[0], a[1] = 0xC0, 0x0C
	binary.BigEndian.PutUint16(a[2:], 1)
	binary.BigEndian.PutUint16(a[4:], 1)
	binary.BigEndian.PutUint32(a[6:], 60)
	binary.BigEndian.PutUint16(a[10:], 4)
	a[12], a[13], a[14], a[15] = 127, 0, 0, 1
	return resp
}

// LocalIP 取本机对外的源地址（不实际发包）
func LocalIP() string {
	c, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return "127.0.0.1"
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String()
}
