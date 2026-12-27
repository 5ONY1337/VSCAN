package scan

import (
	"sort"
	"strings"
)

// 去重 + 三级确认 + 风险加权

var confirmTags = []string{
	"cve", "rce", "sqli", "sql-injection", "xss", "lfi", "rfi", "ssrf", "xxe",
	"upload", "deserialization", "injection", "default-login", "unauth",
	"exposure", "misconfig", "backdoor", "takeover", "traversal", "idor",
	"command-injection", "auth-bypass", "csrf", "open-redirect",
}

var infoTags = []string{
	"tech", "detect", "fingerprint", "wappalyzer", "discovery", "enumeration",
}

// Dedupe 同一模板在同一 URL 上的多次匹配合并为一条
func Dedupe(in []Finding) []Finding {
	seen := map[string]int{}
	out := make([]Finding, 0, len(in))
	for _, f := range in {
		key := strings.ToLower(f.TemplateID) + "|" + strings.TrimRight(f.URL, "/")
		if idx, ok := seen[key]; ok {
			// 保留信息更全的一条
			if len(f.Response) > len(out[idx].Response) {
				out[idx].Request = f.Request
				out[idx].Response = f.Response
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, f)
	}
	return out
}

// Triage 判定三级状态：确认 / 疑似 / 信息
func Triage(f *Finding) {
	// 自建库的命中状态由匹配器按“状态码 + 内容证据”判定，这里不再改写
	if strings.HasPrefix(f.TemplateID, "vdb:") {
		if f.State == "" {
			f.State = "疑似"
		}
		return
	}
	tags := strings.ToLower(f.Category)
	title := strings.ToLower(f.Title)
	sev := f.Severity

	// 纯信息类：技术识别、指纹、信息级模板
	if sev == "信息" {
		f.State = "信息"
		return
	}
	for _, t := range infoTags {
		if strings.Contains(tags, t) {
			f.State = "信息"
			return
		}
	}

	// 标题自带不确定性措辞：保守判疑似
	for _, w := range []string{"possible", "potential", "可能", "疑似", "潜在"} {
		if strings.Contains(title, w) {
			f.State = "疑似"
			return
		}
	}

	// 有 CVE 编号或明确高危标签：nuclei 已做响应级验证，判为确认
	hasCVE := strings.HasPrefix(strings.ToUpper(f.CVE), "CVE-")
	if hasCVE || sev == "严重" || sev == "高危" {
		f.State = "确认"
		return
	}
	for _, t := range confirmTags {
		if strings.Contains(tags, t) {
			f.State = "确认"
			return
		}
	}

	// 中低危且没有明确验证标签：保守判疑似
	if strings.Contains(title, "possible") || strings.Contains(title, "potential") ||
		strings.Contains(title, "detected") {
		f.State = "疑似"
		return
	}
	if sev == "中危" || sev == "低危" {
		f.State = "确认"
		return
	}
	f.State = "疑似"
}

// Score 风险分（0-100）：严重度 × CVSS × EPSS × KEV × 确认状态
func Score(f *Finding, feeds *Feeds) float64 {
	var sevW float64
	switch f.Severity {
	case "严重":
		sevW = 1.0
	case "高危":
		sevW = 0.82
	case "中危":
		sevW = 0.55
	case "低危":
		sevW = 0.3
	default:
		sevW = 0.08
	}

	cvss := f.CVSS
	if cvss <= 0 {
		cvss = cvssBySeverity(strings.ToLower(sevOf(f.Severity)))
	}

	epss := 0.0
	if hasCVE(f.CVE) {
		epss = feeds.EPSSOf(firstCVE(f.CVE))
		f.EPSS = epss
	}
	kev := false
	if hasCVE(f.CVE) {
		kev = feeds.KEVOf(firstCVE(f.CVE))
		f.KEV = kev
	}

	base := sevW*45 + (cvss/10)*25 + epss*20
	if kev {
		base += 10
	}

	mult := 1.0
	switch f.State {
	case "确认":
		mult = 1.0
	case "疑似":
		mult = 0.65
	case "信息":
		mult = 0.35
	}

	s := base * mult
	if s > 100 {
		s = 100
	}
	return float64(int(s*10+0.5)) / 10
}

func sevOf(cn string) string {
	switch cn {
	case "严重":
		return "critical"
	case "高危":
		return "high"
	case "中危":
		return "medium"
	case "低危":
		return "low"
	}
	return "info"
}

func hasCVE(s string) bool { return strings.HasPrefix(strings.ToUpper(s), "CVE-") }

func firstCVE(s string) string {
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if hasCVE(p) {
			return p
		}
	}
	return ""
}

// PostProcess 去重 → 定级 → 评分 → 排序
func PostProcess(in []Finding, feeds *Feeds) []Finding {
	out := Dedupe(in)
	for i := range out {
		Triage(&out[i])
		out[i].Score = Score(&out[i], feeds)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return sevRank(out[i].Severity) < sevRank(out[j].Severity)
	})
	return out
}

func sevRank(s string) int {
	switch s {
	case "严重":
		return 0
	case "高危":
		return 1
	case "中危":
		return 2
	case "低危":
		return 3
	}
	return 4
}
