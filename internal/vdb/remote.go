package vdb

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 远程漏洞库同步：把第三方给的 URL（JSON / JSONL / YAML 条目）拉到本地，
// 只做只读拉取，不向对方发送任何扫描数据。

type SyncResult struct {
	Saved    []string
	Entries  int
	Failures []string
}

func SyncRemote(sources []string, dataDir string, emit func(string)) SyncResult {
	res := SyncResult{}
	if err := os.MkdirAll(RemoteDir(dataDir), 0o755); err != nil {
		res.Failures = append(res.Failures, "远程目录创建失败："+err.Error())
		return res
	}
	client := &http.Client{Timeout: 60 * time.Second}
	for _, src := range sources {
		src = strings.TrimSpace(src)
		if src == "" {
			continue
		}
		u, err := url.Parse(src)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			res.Failures = append(res.Failures, fmt.Sprintf("%s 不是 http/https 地址", src))
			continue
		}
		if emit != nil {
			emit("拉取 " + src)
		}
		body, err := fetchURL(client, src)
		if err != nil {
			res.Failures = append(res.Failures, fmt.Sprintf("%s：%v", src, err))
			continue
		}
		sum := sha256.Sum256(body)
		name := fmt.Sprintf("remote-%s-%s.%s", safeHost(u.Host), hex.EncodeToString(sum[:])[:8], sniffExt(body))
		dst := filepath.Join(RemoteDir(dataDir), name)
		if err := os.WriteFile(dst, body, 0o644); err != nil {
			res.Failures = append(res.Failures, fmt.Sprintf("%s 写入失败：%v", src, err))
			continue
		}
		entries, warns := LoadFile(dst)
		// 远程文件解析不出条目就没意义，删掉避免污染本地库
		if len(entries) == 0 {
			_ = os.Remove(dst)
			reason := "没有解析出条目"
			if len(warns) > 0 {
				reason = warns[0]
			}
			res.Failures = append(res.Failures, fmt.Sprintf("%s：%s", src, reason))
			continue
		}
		res.Saved = append(res.Saved, name)
		res.Entries += len(entries)
		if emit != nil {
			emit(fmt.Sprintf("  %s：%d 条", name, len(entries)))
		}
	}
	cfg := LoadConfig(dataDir)
	cfg.LastSync = time.Now().Format("2006-01-02 15:04:05")
	_ = cfg.Save(dataDir)
	return res
}

func fetchURL(c *http.Client, src string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, src, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vscan/0.9 (+vuln-db-sync)")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
}

func safeHost(h string) string {
	h = strings.ToLower(h)
	h = strings.NewReplacer(":", "-", "/", "-", "\\", "-", " ", "").Replace(h)
	if len(h) > 40 {
		h = h[:40]
	}
	return h
}

func sniffExt(body []byte) string {
	t := strings.TrimSpace(string(body))
	if strings.HasPrefix(t, "[") || strings.HasPrefix(t, "{") {
		if strings.Contains(t[:min(len(t), 200)], "\n{") && !strings.Contains(t[:min(len(t), 200)], "entries") {
			return "jsonl"
		}
		return "json"
	}
	return "yaml"
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
