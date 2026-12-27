package vdb

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// Config 漏洞库配置，落在 dataDir/vdb/config.json
type Config struct {
	TemplateDirs     []string `json:"template_dirs"`       // 自定义 nuclei 模板目录/文件
	LibraryDirs      []string `json:"library_dirs"`        // 自建漏洞库目录/文件
	RemoteSources    []string `json:"remote_sources"`      // 第三方库 URL
	UseOnScan        bool     `json:"use_on_scan"`         // 扫描时是否跑自建库被动匹配
	MaxProbesPerHost int      `json:"max_probes_per_host"` // 每个 HTTP 服务最多发多少请求
	LastSync         string   `json:"last_sync"`
}

func VdbDir(dataDir string) string { return filepath.Join(dataDir, "vdb") }
func TemplatesDir(dataDir string) string {
	return filepath.Join(VdbDir(dataDir), "templates")
}
func LibraryDir(dataDir string) string {
	return filepath.Join(VdbDir(dataDir), "library")
}
func RemoteDir(dataDir string) string {
	return filepath.Join(VdbDir(dataDir), "remote")
}
func ConfigPath(dataDir string) string {
	return filepath.Join(VdbDir(dataDir), "config.json")
}

// LoadConfig 读配置；不存在时返回默认值（默认目录自动纳入）
func LoadConfig(dataDir string) Config {
	c := Config{
		TemplateDirs:     []string{TemplatesDir(dataDir)},
		LibraryDirs:      []string{LibraryDir(dataDir)},
		RemoteSources:    nil,
		UseOnScan:        true,
		MaxProbesPerHost: 200,
	}
	body, err := os.ReadFile(ConfigPath(dataDir))
	if err != nil {
		return c
	}
	var loaded Config
	if json.Unmarshal(body, &loaded) != nil {
		return c
	}
	if len(loaded.TemplateDirs) > 0 {
		c.TemplateDirs = dedupe(loaded.TemplateDirs)
	}
	if len(loaded.LibraryDirs) > 0 {
		c.LibraryDirs = dedupe(loaded.LibraryDirs)
	}
	c.RemoteSources = dedupe(loaded.RemoteSources)
	c.UseOnScan = loaded.UseOnScan
	if loaded.MaxProbesPerHost > 0 {
		c.MaxProbesPerHost = loaded.MaxProbesPerHost
	}
	c.LastSync = loaded.LastSync
	return c
}

func (c Config) Save(dataDir string) error {
	if err := os.MkdirAll(VdbDir(dataDir), 0o755); err != nil {
		return err
	}
	body, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := ConfigPath(dataDir) + ".tmp"
	if err := os.WriteFile(tmp, body, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, ConfigPath(dataDir))
}

func (c Config) EnsureDirs(dataDir string) error {
	for _, d := range []string{TemplatesDir(dataDir), LibraryDir(dataDir), RemoteDir(dataDir)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	return nil
}

// EffectiveTemplateDirs 返回实际要传给 nuclei 的目录（过滤不存在项）
func (c Config) EffectiveTemplateDirs() []string {
	var out []string
	for _, d := range c.TemplateDirs {
		if st, err := os.Stat(d); err == nil && (st.IsDir() || strings.HasSuffix(strings.ToLower(d), ".yaml") || strings.HasSuffix(strings.ToLower(d), ".yml")) {
			out = append(out, d)
		}
	}
	return out
}

// EffectiveLibraryDirs 自建库目录 + 远程目录
func (c Config) EffectiveLibraryDirs(dataDir string) []string {
	out := []string{}
	for _, d := range c.LibraryDirs {
		if st, err := os.Stat(d); err == nil && (st.IsDir() || !st.IsDir()) {
			out = append(out, d)
		}
	}
	remote := RemoteDir(dataDir)
	if st, err := os.Stat(remote); err == nil && st.IsDir() {
		out = append(out, remote)
	}
	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
