package vdb

import (
	"fmt"
	"regexp"
	"strings"
)

// Entry 一条自建 / 第三方漏洞库条目。
// 设计目标：不依赖 nuclei 模板语法，用户拿任意格式（JSON / YAML / JSONL）写清
// “打哪个路径、看到什么就算命中”即可参与扫描。
type Entry struct {
	ID          string   `json:"id" yaml:"id"`
	Name        string   `json:"name" yaml:"name"`
	Severity    string   `json:"severity" yaml:"severity"`
	CVE         string   `json:"cve" yaml:"cve"`
	CVSS        float64  `json:"cvss" yaml:"cvss"`
	Tags        []string `json:"tags" yaml:"tags"`
	Match       Match    `json:"match" yaml:"match"`
	Remediation string   `json:"remediation" yaml:"remediation"`
	References  []string `json:"references" yaml:"references"`
	Repro       string   `json:"repro" yaml:"repro"`
	Source      string   `json:"-" yaml:"-"` // 来源于哪个文件 / URL
	Origin      string   `json:"-" yaml:"-"` // user / remote
}

// Match 命中条件。所有字段都是“与”关系；同一个字段里多个值也是“与”，
// 需要“或”时请写成多条条目。
type Match struct {
	Path         []string `json:"path" yaml:"path"`                   // URL 路径关键字（含匹配，空则请求 /）
	Status       []int    `json:"status" yaml:"status"`               // 响应码
	BodyRegex    []string `json:"body_regex" yaml:"body_regex"`       // 响应体正则
	HeaderRegex  []string `json:"header_regex" yaml:"header_regex"`   // 响应头正则（name: value 形式）
	TitleRegex   []string `json:"title_regex" yaml:"title_regex"`     // 页面标题正则
	ServerRegex  []string `json:"server_regex" yaml:"server_regex"`   // Server 头正则
	BodyContains []string `json:"body_contains" yaml:"body_contains"` // 响应体纯文本包含（比正则简单）
}

func (m Match) Empty() bool {
	return len(m.Path) == 0 && len(m.Status) == 0 && len(m.BodyRegex) == 0 &&
		len(m.HeaderRegex) == 0 && len(m.TitleRegex) == 0 &&
		len(m.ServerRegex) == 0 && len(m.BodyContains) == 0
}

// normalize 统一等级写法：支持中文与 nuclei 英文等级
func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "严重", "critical", "crit":
		return "严重"
	case "高危", "high":
		return "高危"
	case "中危", "medium", "moderate":
		return "中危"
	case "低危", "low":
		return "低危"
	case "信息", "info", "informational", "unknown":
		return "信息"
	}
	return "中危"
}

func severityCVSS(s string) float64 {
	switch s {
	case "严重":
		return 9.5
	case "高危":
		return 8.0
	case "中危":
		return 5.5
	case "低危":
		return 3.1
	}
	return 0
}

// Validate 校验条目是否可执行：必须有标识与至少一个命中条件
func (e *Entry) Validate() error {
	e.ID = strings.TrimSpace(e.ID)
	e.Name = strings.TrimSpace(e.Name)
	if e.ID == "" {
		e.ID = slug(e.Name)
	}
	if e.ID == "" {
		return fmt.Errorf("条目缺少 id 与 name")
	}
	if e.Name == "" {
		e.Name = e.ID
	}
	e.Severity = normalizeSeverity(e.Severity)
	if e.CVSS <= 0 {
		e.CVSS = severityCVSS(e.Severity)
	}
	if e.Match.Empty() {
		return fmt.Errorf("%s 没有任何命中条件（path / status / body_regex / body_contains / header_regex）", e.ID)
	}
	for _, p := range e.Match.BodyRegex {
		if _, err := regexp.Compile(p); err != nil {
			return fmt.Errorf("%s 的 body_regex 非法：%v", e.ID, err)
		}
	}
	for _, p := range e.Match.HeaderRegex {
		if _, err := regexp.Compile(p); err != nil {
			return fmt.Errorf("%s 的 header_regex 非法：%v", e.ID, err)
		}
	}
	for _, p := range e.Match.TitleRegex {
		if _, err := regexp.Compile(p); err != nil {
			return fmt.Errorf("%s 的 title_regex 非法：%v", e.ID, err)
		}
	}
	for _, p := range e.Match.ServerRegex {
		if _, err := regexp.Compile(p); err != nil {
			return fmt.Errorf("%s 的 server_regex 非法：%v", e.ID, err)
		}
	}
	return nil
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func slug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = slugRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}
