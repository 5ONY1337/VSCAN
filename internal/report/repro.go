package report

import (
	"fmt"
	"regexp"
	"strings"

	"vscan/internal/scan"
)

// 六段式复现视图：概述 / 前置条件 / 请求 / 响应 / 判定依据 / 复现步骤 / 修复建议 / 参考
type ReproView struct {
	Title, Severity, State, Category, Asset, CVE, TemplateID string
	Source                                                   string
	CVSS, EPSS, Score                                        float64
	KEV                                                      bool
	Desc                                                     string
	Pre                                                      []string
	Curl                                                     string
	Req                                                      string
	Resp                                                     string
	Snippet                                                  string
	Judge                                                    []string
	Steps                                                    []string
	Fixes                                                    []string
	Refs                                                     []string
}

var snippetKeyRe = regexp.MustCompile(`(?i)(<title>[^<]{0,120}</title>|root:|uid=0|SQL syntax|syntax error|Index of /|admin|token|password|version|phpinfo|stack trace|exception)`)

func BuildRepro(f scan.Finding) ReproView {
	v := ReproView{
		Title: f.Title, Severity: f.Severity, State: f.State, Category: f.Category,
		Asset: f.URL, CVE: f.CVE, TemplateID: f.TemplateID, Source: f.Source,
		CVSS: f.CVSS, EPSS: f.EPSS, Score: f.Score, KEV: f.KEV,
		Desc: strings.TrimSpace(f.Description),
	}
	if v.Desc == "" {
		v.Desc = fmt.Sprintf("在 %s 上命中模板 %s，判定为%s风险。", v.Asset, v.TemplateID, v.Severity)
	}

	// 一、前置条件
	v.Pre = append(v.Pre, fmt.Sprintf("目标可达：%s 已完成 TCP 握手与 HTTP 响应验证", v.Asset))
	switch {
	case hasTag(f.Category, "default-login"):
		v.Pre = append(v.Pre, "存在登录入口且使用默认/弱口令，无需有效账号")
	case hasTag(f.Category, "unauth"):
		v.Pre = append(v.Pre, "接口未做鉴权，无需 Cookie / Token")
	default:
		v.Pre = append(v.Pre, "无需登录态；若目标要求会话，请在“认证设置”填入 Cookie / Header 后重扫")
	}
	if hasTag(f.Category, "cve") || v.CVE != "" {
		v.Pre = append(v.Pre, "目标版本落在受影响范围（版本信息见上方指纹与响应头）")
	}
	v.Pre = append(v.Pre, "操作在授权窗口内进行，单条复现只发 1～3 个请求，不做批量爆破")

	// 二、请求
	v.Curl = strings.TrimSpace(f.CurlCommand)
	if v.Curl == "" {
		v.Curl = curlFromRequest(f)
	}
	v.Req = strings.TrimSpace(f.Request)
	if v.Req == "" {
		v.Req = "GET " + pathOf(f.URL) + " HTTP/1.1\nHost: " + hostOf(f.URL) + "\n（原始请求未被模板保留，用上方 cURL 等价复现）"
	}

	// 三、响应与命中片段
	v.Resp = strings.TrimSpace(f.Response)
	v.Snippet = extractSnippet(v.Resp)
	if v.Snippet == "" {
		v.Snippet = "（模板未保留响应体，按 http 状态码与响应头判定）"
	}

	// 四、判定依据
	if strings.HasPrefix(v.TemplateID, "vdb:") {
		v.Judge = append(v.Judge, fmt.Sprintf("命中自建/第三方漏洞库条目 %s，判定依据来自实际响应内容（请求与响应原文见下）。",
			strings.TrimPrefix(v.TemplateID, "vdb:")))
	} else {
		v.Judge = append(v.Judge, fmt.Sprintf("模板 %s 的响应匹配器命中，非仅凭指纹猜测。", v.TemplateID))
	}
	if v.Source != "" {
		v.Judge = append(v.Judge, "结果来源："+v.Source)
	}
	if v.CVE != "" {
		v.Judge = append(v.Judge, "关联编号："+v.CVE)
	}
	v.Judge = append(v.Judge, fmt.Sprintf("CVSS %.1f；风险分 %.1f（严重度 45%% + CVSS 25%% + EPSS 20%% + KEV 10%%，乘状态系数）。", v.CVSS, v.Score))
	if v.EPSS > 0 {
		v.Judge = append(v.Judge, fmt.Sprintf("EPSS %.3f：未来 30 天被利用概率约 %.1f%%。", v.EPSS, v.EPSS*100))
	}
	if v.KEV {
		v.Judge = append(v.Judge, "已列入 CISA KEV，存在在野利用，优先级最高。")
	}
	if v.State == "疑似" {
		v.Judge = append(v.Judge, "当前标记为疑似：需在授权环境按下方步骤人工复述一次请求，排除自定义错误页导致的误报。")
	}
	if v.State == "信息" {
		v.Judge = append(v.Judge, "信息级：用于资产测绘与攻击面梳理，单独提交时通常不被 SRC 收录。")
	}

	// 五、复现步骤
	v.Steps = []string{
		fmt.Sprintf("访问 %s，确认页面/接口与报告指纹一致（Server、Title、跳转行为）。", v.Asset),
		"复制下方 cURL，在授权终端执行；Windows 用 PowerShell 7 或 curl.exe，Linux/macOS 直接 bash。",
		"对照“命中片段”检查响应：状态码、关键字、返回结构是否与判定依据一致。",
		"一致则漏洞成立；不一致先排查 WAF 拦截、CDN 缓存、需要特定 Header 或已修复。",
		"保存请求/响应原文（工具已随报告留存）与页面截图，作为提交附件。",
		"提交到补天 / 360 漏洞云时，把本节与“请求/响应”整段贴入复现过程，附件上传截图。",
	}

	// 六、修复建议
	v.Fixes = fixAdvice(f)
	if r := strings.TrimSpace(f.Remediation); r != "" {
		v.Fixes = append(v.Fixes, "模板官方建议："+oneLine(r, 300))
	}
	v.Refs = f.References

	return v
}

func hasTag(cat, kw string) bool {
	return strings.Contains(strings.ToLower(cat), kw)
}

func hostOf(u string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	return s
}

func pathOf(u string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		if s[i] == '/' {
			p := s[i:]
			if j := strings.IndexAny(p, "?#"); j >= 0 {
				return p[:j]
			}
			return p
		}
	}
	return "/"
}

func curlFromRequest(f scan.Finding) string {
	host := hostOf(f.URL)
	path := pathOf(f.URL)
	method := "GET"
	if f.Request != "" {
		if i := strings.IndexByte(f.Request, ' '); i > 0 {
			m := strings.ToUpper(strings.TrimSpace(f.Request[:i]))
			if isMethod(m) {
				method = m
			}
		}
	}
	u := f.URL
	if u == "" {
		u = "http://" + host + path
	}
	var b strings.Builder
	b.WriteString("curl -i -sS --max-time 15 ")
	if method != "GET" {
		b.WriteString("-X " + method + " ")
	}
	b.WriteString("'" + u + "'")
	b.WriteString("\n  -H 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) vscan-repro'")
	if strings.HasPrefix(strings.ToLower(u), "https://") {
		b.WriteString("\n  -H 'Accept: */*'")
	}
	return b.String()
}

func isMethod(s string) bool {
	switch s {
	case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE":
		return true
	}
	return false
}

// extractSnippet 从响应中挑出能证明命中的片段
func extractSnippet(resp string) string {
	if resp == "" {
		return ""
	}
	body := resp
	if i := strings.Index(resp, "\r\n\r\n"); i > 0 {
		body = resp[i+4:]
	} else if i := strings.Index(resp, "\n\n"); i > 0 {
		body = resp[i+2:]
	}
	var hits []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if snippetKeyRe.MatchString(line) && len(line) < 400 {
			hits = append(hits, line)
		}
		if len(hits) >= 5 {
			break
		}
	}
	if len(hits) > 0 {
		return strings.Join(hits, "\n")
	}
	return oneLine(body, 300)
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func fixAdvice(f scan.Finding) []string {
	cat := strings.ToLower(f.Category + "," + f.Title)
	pick := func(pairs ...[2]string) []string {
		for _, p := range pairs {
			if strings.Contains(cat, p[0]) {
				return []string{p[1]}
			}
		}
		return nil
	}

	if out := pick(
		[2]string{"sqli", "参数化查询/预编译语句改写全部拼接 SQL；对输入做类型与长度校验；数据库账号降权，关闭报错回显；WAF 侧加 SQL 注入规则。"},
		[2]string{"xss", "输出按上下文做 HTML/JS/URL 编码；启用 CSP（default-src 'self'）；Cookie 加 HttpOnly；富文本走白名单过滤。"},
		[2]string{"rce", "升级到修复版本或更换组件；禁用危险函数与反序列化入口；命令执行走白名单参数；以最小权限运行服务。"},
		[2]string{"command", "禁止把外部输入拼进系统命令；改用参数化 API；必要时用固定白名单校验。"},
		[2]string{"lfi", "路径拼接前做白名单校验与 filepath.Clean；禁止 ../ 穿越；把可读目录限制在业务目录内。"},
		[2]string{"traversal", "对路径参数规范化并限制根目录；拒绝包含 .. 与绝对路径的输入。"},
		[2]string{"ssrf", "对目标地址做协议与内网段黑名单校验；禁止跟随跳转；出网走统一代理并记录。"},
		[2]string{"upload", "校验扩展名与 MIME、重命名落盘、上传目录禁执行；文件头做魔数校验。"},
		[2]string{"deserial", "禁止反序列化不可信数据；升级组件；必要时改用 JSON 等无代码执行风险的格式。"},
		[2]string{"default-login", "立即修改默认口令并启用强口令策略；限制管理口来源 IP；开启登录失败锁定与 MFA。"},
		[2]string{"listing", "关闭 Web 服务器目录浏览（Nginx autoindex off / Apache Options -Indexes）。"},
		[2]string{"header", "补齐 HSTS、CSP、X-Frame-Options、X-Content-Type-Options、Referrer-Policy。"},
		[2]string{"git", "删除 .git 目录并禁止 Web 根目录访问隐藏文件；代码仓库与站点分离部署。"},
		[2]string{"backup", "清理 .bak/.zip/.sql 等备份文件；发布流程加产物白名单校验。"},
		[2]string{"env", "移除可访问的 .env/.ini 配置；密钥改由环境变量或密钥管理服务注入并轮换。"},
		[2]string{"phpinfo", "删除 phpinfo/test 等调试页面；生产环境关闭 display_errors。"},
		[2]string{"panel", "管理面板限制来源 IP、加二次认证、改默认路径。"},
		[2]string{"takeover", "删除失效的 CNAME/A 记录，或重新绑定该子域；上线前做接管检测。"},
		[2]string{"csrf", "引入 CSRF Token 并校验 Referer/Origin；敏感操作加二次确认。"},
		[2]string{"redirect", "跳转目标做白名单校验，禁止直接使用请求参数作为 Location。"},
		[2]string{"cve", "按 CVE 公告升级到修复版本；无法升级时用 WAF 虚拟补丁与访问控制临时缓解。"},
		[2]string{"exposure", "移除暴露的敏感文件/接口；对外发布前做一次目录与配置审计。"},
		[2]string{"misconfig", "按基线加固：关闭不必要的方法与目录浏览、收紧权限、去掉版本与调试信息。"},
	); out != nil {
		return append(out, "改完复测：用本报告 cURL 再发一次，确认命中片段消失。")
	}
	return []string{
		"按厂商公告升级或加固对应组件，关闭不必要的对外暴露。",
		"在边界设备上对该路径加访问控制或 WAF 规则作为临时缓解。",
		"改完复测：用本报告 cURL 再发一次，确认命中片段消失。",
	}
}
