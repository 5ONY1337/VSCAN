package scan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 模板库不依赖 nuclei 自带的 updater（它会静默失败、落盘位置不受控），
// 直接拉官方仓库 tarball：可控、可校验、能看到落了多少个模板。

var templatesTarballURLs = []string{
	"https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/heads/main",
	"https://ghproxy.net/https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.tar.gz",
	"https://gh-proxy.com/https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.tar.gz",
}

// UpdateTemplates 下载并解压官方模板库，返回写入的模板数量
func (n *Nuclei) UpdateTemplates() error {
	if err := os.MkdirAll(n.TemplateDir, 0o755); err != nil {
		return err
	}
	n.log("从官方仓库拉取模板库（约 30-60MB）…")

	var body []byte
	var lastErr error
	for _, u := range templatesTarballURLs {
		b, err := fetch(u)
		if err == nil && len(b) > 0 {
			body = b
			break
		}
		lastErr = err
		n.log("  镜像失败，换下一个：%v", err)
	}
	if body == nil {
		return fmt.Errorf("模板库下载失败: %v", lastErr)
	}

	sum := sha256.Sum256(body)
	n.log("压缩包 %d MB，sha256 %s", len(body)/(1<<20), hex.EncodeToString(sum[:])[:16])

	n.log("解压模板…")
	count, err := extractTemplates(body, n.TemplateDir)
	if err != nil {
		return err
	}
	n.log("模板库就绪：%d 个模板，目录 %s", count, n.TemplateDir)

	_ = os.WriteFile(filepath.Join(n.TemplateDir, ".vscan-updated"),
		[]byte(time.Now().Format(time.RFC3339)+"\n"+hex.EncodeToString(sum[:])+"\n"), 0o644)
	return nil
}

func extractTemplates(body []byte, dst string) (int, error) {
	gz, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("不是合法的 tar.gz: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	count := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return count, err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name := hdr.Name
		// 去掉仓库名这一层目录
		if i := strings.IndexByte(name, '/'); i >= 0 {
			name = name[i+1:]
		} else {
			continue
		}
		if name == "" || strings.Contains(name, "..") || strings.HasPrefix(name, "/") {
			continue
		}
		low := strings.ToLower(name)
		if !strings.HasSuffix(low, ".yaml") && !strings.HasSuffix(low, ".yml") {
			continue
		}
		if hdr.Size <= 0 || hdr.Size > 1<<20 {
			continue
		}
		out := filepath.Join(dst, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			continue
		}
		f, err := os.Create(out)
		if err != nil {
			continue
		}
		if _, err := io.CopyN(f, tr, hdr.Size); err != nil {
			f.Close()
			continue
		}
		f.Close()
		count++
	}
	if count < 100 {
		return count, fmt.Errorf("模板数量异常（只有 %d 个），疑似被墙或返回了错误页面", count)
	}
	return count, nil
}

// CountTemplates 统计本地模板数量
func (n *Nuclei) CountTemplates() int {
	c := 0
	_ = filepath.Walk(n.TemplateDir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		low := strings.ToLower(p)
		if strings.HasSuffix(low, ".yaml") || strings.HasSuffix(low, ".yml") {
			c++
			if c > 20000 {
				return io.EOF
			}
		}
		return nil
	})
	return c
}
