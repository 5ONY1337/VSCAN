package scan

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- CIDR / 目标展开 ----------

type ExpandError struct {
	Target string
	Size   int
	Max    int
}

func (e *ExpandError) Error() string {
	return fmt.Sprintf("目标数量超过上限：%s 展开后 %d 台，上限 %d 台", e.Target, e.Size, e.Max)
}

// ExpandTargets 把域名、IP、CIDR 展开成主机列表
func ExpandTargets(in []string, maxHosts int) ([]string, error) {
	var hosts []string
	seen := map[string]struct{}{}

	add := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		if _, ok := seen[h]; ok {
			return
		}
		seen[h] = struct{}{}
		hosts = append(hosts, h)
	}

	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, ipnet, err := net.ParseCIDR(s); err == nil {
			ones, bits := ipnet.Mask.Size()
			count := 1 << uint(bits-ones)
			if count > maxHosts {
				return nil, &ExpandError{Target: s, Size: count, Max: maxHosts}
			}
			ip := make(net.IP, len(ipnet.IP))
			copy(ip, ipnet.IP.Mask(ipnet.Mask))
			for ipnet.Contains(ip) {
				add(ip.String())
				incIP(ip)
			}
			continue
		}
		add(s)
	}

	if len(hosts) > maxHosts {
		return nil, &ExpandError{Target: "(合计)", Size: len(hosts), Max: maxHosts}
	}
	sort.Strings(hosts)
	return hosts, nil
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// ---------- 端口探测 ----------

type PortState struct {
	Host string
	Port int
	RTT  time.Duration
}

// ScanPorts 对单台主机做 TCP connect 探测，回调按发现顺序串行触发
func ScanPorts(ctx context.Context, host string, ports []int, timeout time.Duration,
	conc int, onOpen func(PortState)) int {

	if conc <= 0 {
		conc = 200
	}
	if conc > len(ports) {
		conc = len(ports)
	}
	if conc <= 0 {
		return 0
	}

	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	var mu sync.Mutex
	count := 0

loop:
	for _, p := range ports {
		select {
		case <-ctx.Done():
			break loop
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			defer func() { <-sem }()

			addr := net.JoinHostPort(host, strconv.Itoa(port))
			start := time.Now()
			conn, err := net.DialTimeout("tcp", addr, timeout)
			if err != nil {
				return
			}
			_ = conn.Close()

			mu.Lock()
			count++
			if onOpen != nil {
				onOpen(PortState{Host: host, Port: port, RTT: time.Since(start)})
			}
			mu.Unlock()
		}(p)
	}

	wg.Wait()
	return count
}

// ---------- 端口类型判定 ----------

var tlsLikely = map[int]bool{
	443: true, 8443: true, 9443: true, 10443: true, 4443: true, 2083: true,
	2087: true, 2096: true, 993: true, 995: true, 465: true, 636: true, 990: true,
}

func TLSLikely(port int) bool { return tlsLikely[port] }

var webPortsHint = map[int]bool{
	80: true, 81: true, 443: true, 3000: true, 5000: true, 7001: true, 8000: true,
	8008: true, 8009: true, 8010: true, 8043: true, 8080: true, 8081: true, 8082: true,
	8088: true, 8090: true, 8091: true, 8161: true, 8180: true, 8181: true, 8443: true,
	8880: true, 8888: true, 9000: true, 9001: true, 9043: true, 9080: true, 9090: true,
	9443: true, 10000: true, 10443: true, 18080: true, 2082: true, 2083: true, 2086: true,
	2087: true, 2095: true, 2096: true,
}

func WebHint(port int) bool { return webPortsHint[port] }
