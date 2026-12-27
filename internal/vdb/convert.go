package vdb

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// 第三方 POC 导入：识别 nuclei / xray / afrog 三种最常见格式。
// - nuclei：结构本身可用，直接拷进模板目录
// - xray / afrog：抽出请求与 expression，转成 nuclei 的 raw http 模板

type ImportResult struct {
	Nuclei    int      // 直接可用的 nuclei 模板
	Converted int      // 转换得到的 nuclei 模板
	Skipped   []string // 无法转换的原因
	Written   []string // 落盘文件名
}

// ImportPaths 接受目录、单个文件或 zip 包
func ImportPaths(srcs []string, nucleiOut string) ImportResult {
	res := ImportResult{}
	if err := os.MkdirAll(nucleiOut, 0o755); err != nil {
		res.Skipped = append(res.Skipped, "模板目录创建失败："+err.Error())
		return res
	}
	for _, src := range srcs {
		src = strings.TrimSpace(src)
		if src == "" {
			continue
		}
		st, err := os.Stat(src)
		if err != nil {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s 不可读：%v", src, err))
			continue
		}
		switch {
		case st.IsDir():
			_ = filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
				if err != nil || info == nil || info.IsDir() {
					return nil
				}
				importOne(p, nucleiOut, &res)
				return nil
			})
		case strings.EqualFold(filepath.Ext(src), ".zip"):
			importZip(src, nucleiOut, &res)
		default:
			importOne(src, nucleiOut, &res)
		}
	}
	return res
}

func importZip(zipPath, out string, res *ImportResult) {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		res.Skipped = append(res.Skipped, fmt.Sprintf("%s 不是合法 zip：%v", filepath.Base(zipPath), err))
		return
	}
	defer r.Close()
	tmp, err := os.MkdirTemp("", "vscan-import-*")
	if err != nil {
		res.Skipped = append(res.Skipped, "临时目录创建失败："+err.Error())
		return
	}
	defer os.RemoveAll(tmp)

	for _, f := range r.File {
		if f.FileInfo().IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(f.Name))
		if ext != ".yaml" && ext != ".yml" && ext != ".json" {
			continue
		}
		if f.UncompressedSize64 > 4<<20 {
			continue
		}
		base := filepath.Base(f.Name)
		if base == "" || strings.HasPrefix(base, ".") {
			continue
		}
		dst := filepath.Join(tmp, base)
		rc, err := f.Open()
		if err != nil {
			continue
		}
		outF, err := os.Create(dst)
		if err != nil {
			rc.Close()
			continue
		}
		_, _ = io.CopyN(outF, rc, 4<<20)
		outF.Close()
		rc.Close()
		importOne(dst, out, res)
	}
}

func importOne(path, nucleiOut string, res *ImportResult) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".yaml" && ext != ".yml" {
		if ext == ".json" {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s：JSON 不是 POC 格式，请加到“自建漏洞库”", filepath.Base(path)))
		}
		return
	}
	body, err := os.ReadFile(path)
	if err != nil {
		res.Skipped = append(res.Skipped, fmt.Sprintf("%s 读取失败：%v", filepath.Base(path), err))
		return
	}
	var doc map[string]interface{}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		res.Skipped = append(res.Skipped, fmt.Sprintf("%s YAML 解析失败：%v", filepath.Base(path), err))
		return
	}

	// 1) 已经是 nuclei 模板
	if _, ok := doc["info"]; ok {
		if _, ok := doc["http"]; ok {
			copyAsNuclei(path, body, nucleiOut, res, "nuclei")
			return
		}
		if _, ok := doc["requests"]; ok {
			copyAsNuclei(path, body, nucleiOut, res, "nuclei")
			return
		}
		if _, ok := doc["network"]; ok {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s：network 协议模板，vscan 只跑 HTTP，已跳过", filepath.Base(path)))
			return
		}
	}

	// 2) xray / afrog：都带 rules/rule -> request + expression
	rules, name, sev, refs := extractRules(doc)
	if len(rules) == 0 {
		res.Skipped = append(res.Skipped, fmt.Sprintf("%s：既不是 nuclei 模板，也没有可识别的 rule/expression 结构", filepath.Base(path)))
		return
	}

	tplID := "vscan-import-" + slug(name)
	if tplID == "vscan-import-" {
		tplID = "vscan-import-" + slug(strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)))
	}
	converted := 0
	for i, r := range rules {
		out, reason := buildNucleiTemplate(tplID, i, name, sev, refs, r, filepath.Base(path))
		if out == "" {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s rule#%d：%s", filepath.Base(path), i, reason))
			continue
		}
		fn := tplID
		if len(rules) > 1 {
			fn = fmt.Sprintf("%s-%d", tplID, i)
		}
		fn += ".template.yaml"
		dst := filepath.Join(nucleiOut, fn)
		if err := os.WriteFile(dst, []byte(out), 0o644); err != nil {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s 写入失败：%v", fn, err))
			continue
		}
		res.Written = append(res.Written, fn)
		converted++
	}
	res.Converted += converted
}

func copyAsNuclei(path string, body []byte, out string, res *ImportResult, kind string) {
	name := filepath.Base(path)
	dst := filepath.Join(out, name)
	if err := os.WriteFile(dst, body, 0o644); err != nil {
		res.Skipped = append(res.Skipped, fmt.Sprintf("%s 写入失败：%v", name, err))
		return
	}
	res.Nuclei++
	res.Written = append(res.Written, name)
	_ = kind
}

type ruleInfo struct {
	Method  string
	Path    string
	Headers map[string]string
	Body    string
	Expr    string
	Follow  bool
}

var (
	reStatus    = regexp.MustCompile(`response\.status\s*==\s*(\d{3})`)
	reContains  = regexp.MustCompile(`response\.body\.bcontains\(\s*b?["']([^"']+)["']\s*\)`)
	reMatches   = regexp.MustCompile(`response\.body\.bmatches\(\s*b?["']([^"']+)["']\s*\)`)
	reHeaderSub = regexp.MustCompile(`response\.headers\[["']([^"']+)["']\]\.(?:bcontains|contains)\(\s*b?["']([^"']+)["']\s*\)`)
)

func extractRules(doc map[string]interface{}) ([]ruleInfo, string, string, []string) {
	name := firstString(doc, "name", "id")
	sev := "high"
	refs := []string{}
	if info, ok := doc["info"].(map[string]interface{}); ok {
		if s := firstString(info, "name"); s != "" {
			name = s
		}
		if s := firstString(info, "severity"); s != "" {
			sev = s
		}
		refs = append(refs, stringList(info["reference"])...)
	}
	if d, ok := doc["detail"].(map[string]interface{}); ok {
		if s := firstString(d, "author", "name"); s != "" && name == "" {
			name = s
		}
	}
	refs = append(refs, stringList(doc["reference"])...)

	var raw map[string]interface{}
	if m, ok := doc["rules"].(map[string]interface{}); ok {
		raw = m
	} else if m, ok := doc["rule"].(map[string]interface{}); ok {
		raw = m
	}
	if raw == nil {
		return nil, name, sev, refs
	}

	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []ruleInfo
	for _, k := range keys {
		node, ok := raw[k].(map[string]interface{})
		if !ok {
			continue
		}
		req, ok := node["request"].(map[string]interface{})
		if !ok {
			continue
		}
		r := ruleInfo{
			Method: strings.ToUpper(firstString(req, "method")),
			Path:   firstString(req, "path"),
			Body:   firstString(req, "body"),
			Expr:   firstString(node, "expression"),
			Follow: false,
		}
		if r.Method == "" {
			r.Method = "GET"
		}
		if r.Path == "" {
			r.Path = "/"
		}
		if h, ok := req["headers"].(map[string]interface{}); ok {
			r.Headers = map[string]string{}
			for hk, hv := range h {
				r.Headers[hk] = fmt.Sprint(hv)
			}
		}
		out = append(out, r)
	}
	return out, name, sev, refs
}

// ---------- 生成 nuclei 模板 ----------

type nucTemplate struct {
	ID   string    `yaml:"id"`
	Info nucInfo   `yaml:"info"`
	HTTP []nucHTTP `yaml:"http"`
}

type nucInfo struct {
	Name        string   `yaml:"name"`
	Author      string   `yaml:"author"`
	Severity    string   `yaml:"severity"`
	Description string   `yaml:"description,omitempty"`
	Reference   []string `yaml:"reference,omitempty"`
	Tags        string   `yaml:"tags,omitempty"`
}

type nucHTTP struct {
	Method            string            `yaml:"method"`
	Path              []string          `yaml:"path"`
	Headers           map[string]string `yaml:"headers,omitempty"`
	Body              string            `yaml:"body,omitempty"`
	FollowRedirects   bool              `yaml:"redirects,omitempty"`
	MatchersCondition string            `yaml:"matchers-condition"`
	Matchers          []nucMatch        `yaml:"matchers"`
}

type nucMatch struct {
	Type     string   `yaml:"type"`
	Part     string   `yaml:"part,omitempty"`
	Status   []int    `yaml:"status,omitempty"`
	Words    []string `yaml:"words,omitempty"`
	Regex    []string `yaml:"regex,omitempty"`
	Negative bool     `yaml:"negative,omitempty"`
}

func buildNucleiTemplate(tplID string, idx int, name, sev string, refs []string,
	r ruleInfo, file string) (string, string) {

	var statuses []int
	var words, regexes []string
	var headerWords []string

	if m := reStatus.FindAllStringSubmatch(r.Expr, -1); len(m) > 0 {
		for _, g := range m {
			if n, err := strconv.Atoi(g[1]); err == nil {
				statuses = append(statuses, n)
			}
		}
	}
	for _, g := range reContains.FindAllStringSubmatch(r.Expr, -1) {
		w := unescapeB(g[1])
		if w != "" {
			words = append(words, w)
		}
	}
	for _, g := range reMatches.FindAllStringSubmatch(r.Expr, -1) {
		w := unescapeB(g[1])
		if w != "" {
			regexes = append(regexes, w)
		}
	}
	for _, g := range reHeaderSub.FindAllStringSubmatch(r.Expr, -1) {
		headerWords = append(headerWords, g[1]+": "+unescapeB(g[2]))
	}

	// 只靠状态码判定会把 200 的正常页面全部当命中，必须有内容层面的证据才转换
	if len(words) == 0 && len(regexes) == 0 && len(headerWords) == 0 {
		return "", "expression 只有状态码判定，缺少 bcontains / bmatches 内容证据，跳过以免误报"
	}

	var matchers []nucMatch
	if len(statuses) > 0 {
		matchers = append(matchers, nucMatch{Type: "status", Status: statuses})
	}
	if len(words) > 0 {
		matchers = append(matchers, nucMatch{Type: "word", Part: "body", Words: words})
	}
	if len(regexes) > 0 {
		matchers = append(matchers, nucMatch{Type: "regex", Part: "body", Regex: regexes})
	}
	if len(headerWords) > 0 {
		matchers = append(matchers, nucMatch{Type: "word", Part: "header", Words: headerWords})
	}

	hdrMap := map[string]string{}
	for k, v := range r.Headers {
		if strings.TrimSpace(k) != "" && !strings.EqualFold(k, "host") {
			hdrMap[k] = v
		}
	}

	desc := fmt.Sprintf("由 vscan 从 %s 转换；原始表达式：%s", file, strings.TrimSpace(r.Expr))
	id := tplID
	if idx > 0 {
		id = fmt.Sprintf("%s-%d", tplID, idx)
	}
	tpl := nucTemplate{
		ID: id,
		Info: nucInfo{
			Name:        nonEmpty(name, id),
			Author:      "vscan-import",
			Severity:    strings.ToLower(normalizeSeverity(sev)) + "",
			Description: desc,
			Reference:   refs,
			Tags:        "imported,vscan",
		},
		HTTP: []nucHTTP{{
			Method:            r.Method,
			Path:              []string{"{{BaseURL}}" + ensureLeadingSlash(r.Path)},
			Headers:           hdrMap,
			Body:              r.Body,
			FollowRedirects:   r.Follow,
			MatchersCondition: "and",
			Matchers:          matchers,
		}},
	}
	// nuclei 的 severity 用小写英文
	switch tpl.Info.Severity {
	case "严重":
		tpl.Info.Severity = "critical"
	case "高危":
		tpl.Info.Severity = "high"
	case "中危":
		tpl.Info.Severity = "medium"
	case "低危":
		tpl.Info.Severity = "low"
	default:
		tpl.Info.Severity = "info"
	}

	out, err := yaml.Marshal(&tpl)
	if err != nil {
		return "", "生成 YAML 失败：" + err.Error()
	}
	return "# 由 vscan 自动转换，源文件 " + file + "\n" + string(out), ""
}

func unescapeB(s string) string {
	s = strings.ReplaceAll(s, `\"`, `"`)
	s = strings.ReplaceAll(s, `\'`, `'`)
	return s
}

func ensureLeadingSlash(p string) string {
	if strings.HasPrefix(p, "/") {
		return p
	}
	return "/" + p
}

func firstString(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func stringList(v interface{}) []string {
	switch t := v.(type) {
	case []interface{}:
		var out []string
		for _, x := range t {
			if s, ok := x.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case []string:
		return t
	case string:
		if strings.TrimSpace(t) != "" {
			return []string{strings.TrimSpace(t)}
		}
	}
	return nil
}

func nonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
