package report

import (
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"vscan/internal/scan"
)

type Formats struct {
	HTML, PDF, DOCX, TXT, JSON bool
}

func (f Formats) Any() bool {
	return f.HTML || f.PDF || f.DOCX || f.TXT || f.JSON
}

// ---------- 脱敏 ----------

type maskRule struct {
	name string
	re   *regexp.Regexp
	repl string
}

var defaultMaskRules = []maskRule{
	{"手机号", regexp.MustCompile(`\b1[3-9]\d{9}\b`), "1**********"},
	{"身份证", regexp.MustCompile(`\b[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`), "******************"},
	{"银行卡", regexp.MustCompile(`\b(?:62|4|5[1-5])\d{14,17}\b`), "****"},
	{"邮箱", regexp.MustCompile(`[\w.+-]+@[\w-]+\.[\w.-]+`), "***@***"},
	{"令牌", regexp.MustCompile(`(?i)(token|secret|password|passwd|apikey|api_key|access_key)(["'\s:=]+)[^\s,;"'}]{6,}`), "$1=***"},
	{"Cookie", regexp.MustCompile(`(?i)(set-cookie|cookie)\s*:\s*[^\r\n]+`), "$1: ***"},
	{"授权头", regexp.MustCompile(`(?i)(authorization)\s*:\s*[^\r\n]+`), "$1: ***"},
}

func maskText(s string) string {
	for _, r := range defaultMaskRules {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

// maskFinding 视图层脱敏：数据库里的原始结果不动，只作用于导出
func maskFinding(f scan.Finding) scan.Finding {
	f.Title = maskText(f.Title)
	f.URL = maskText(f.URL)
	f.Category = maskText(f.Category)
	f.Request = maskText(f.Request)
	f.Response = maskText(f.Response)
	f.CurlCommand = maskText(f.CurlCommand)
	f.Description = maskText(f.Description)
	f.Remediation = maskText(f.Remediation)
	return f
}

// ---------- 纯文本（SRC 提交框直贴） ----------

func PlainText(findings []scan.Finding, masked bool) string {
	var b strings.Builder
	b.WriteString("vscan 漏洞报告\n")
	b.WriteString("生成时间：" + time.Now().Format("2006-01-02 15:04:05") + "\n")
	b.WriteString(fmt.Sprintf("漏洞数量：%d\n", len(findings)))
	b.WriteString(strings.Repeat("=", 64) + "\n\n")

	for i, f := range findings {
		v := BuildRepro(f)
		if masked {
			v = maskRepro(v)
		}
		b.WriteString(fmt.Sprintf("[%d] %s\n", i+1, v.Title))
		b.WriteString(fmt.Sprintf("  风险分  ：%.1f / 100\n", v.Score))
		b.WriteString(fmt.Sprintf("  危害等级：%s    确认状态：%s\n", v.Severity, v.State))
		b.WriteString(fmt.Sprintf("  漏洞类型：%s\n", v.Category))
		if v.Source != "" {
			b.WriteString(fmt.Sprintf("  结果来源：%s\n", v.Source))
		}
		b.WriteString(fmt.Sprintf("  影响资产：%s\n", v.Asset))
		if v.CVE != "" {
			b.WriteString(fmt.Sprintf("  关联编号：%s\n", v.CVE))
		}
		b.WriteString(fmt.Sprintf("  CVSS    ：%.1f    EPSS：%s    KEV：%v\n", v.CVSS, epssText(v.EPSS), v.KEV))
		b.WriteString("\n  【漏洞概述】\n  " + strings.ReplaceAll(v.Desc, "\n", "\n  ") + "\n")
		b.WriteString("\n  【前置条件】\n")
		for _, p := range v.Pre {
			b.WriteString("  - " + p + "\n")
		}
		b.WriteString("\n  【复现请求】\n")
		for _, ln := range strings.Split(v.Curl, "\n") {
			b.WriteString("  " + ln + "\n")
		}
		b.WriteString("\n  【命中片段】\n")
		for _, ln := range strings.Split(v.Snippet, "\n") {
			b.WriteString("  " + ln + "\n")
		}
		b.WriteString("\n  【判定依据】\n")
		for _, j := range v.Judge {
			b.WriteString("  - " + j + "\n")
		}
		b.WriteString("\n  【复现步骤】\n")
		for k, s := range v.Steps {
			b.WriteString(fmt.Sprintf("  %d. %s\n", k+1, s))
		}
		b.WriteString("\n  【修复建议】\n")
		for k, s := range v.Fixes {
			b.WriteString(fmt.Sprintf("  %d. %s\n", k+1, s))
		}
		if len(v.Refs) > 0 {
			b.WriteString("\n  【参考】\n")
			for _, r := range v.Refs {
				b.WriteString("  - " + r + "\n")
			}
		}
		b.WriteString("\n" + strings.Repeat("-", 64) + "\n\n")
	}
	return b.String()
}

// ---------- HTML（同时作为 PDF 的排版源） ----------

func HTML(findings []scan.Finding, masked bool) string {
	var sum strings.Builder
	for i, f := range findings {
		sum.WriteString(fmt.Sprintf(
			`<tr><td>%d</td><td class="num">%.1f</td><td class="sev sev-%s">%s</td><td>%s</td><td>%s</td><td>%s</td><td class="num">%.1f</td><td>%s</td></tr>`,
			i+1, f.Score, sevClass(f.Severity), html.EscapeString(f.Severity),
			html.EscapeString(f.Category), html.EscapeString(f.Title),
			html.EscapeString(f.URL), f.CVSS, html.EscapeString(f.State)))
	}

	var detail strings.Builder
	for i, f := range findings {
		v := BuildRepro(f)
		if masked {
			v = maskRepro(v)
		}
		e := html.EscapeString
		detail.WriteString(fmt.Sprintf(`<section class="vuln"><h2>漏洞 %d：%s</h2>`, i+1, e(v.Title)))
		detail.WriteString(`<table class="info"><tbody>`)
		for _, kv := range [][2]string{
			{"危害等级", v.Severity}, {"风险分", fmt.Sprintf("%.1f / 100", v.Score)},
			{"确认状态", v.State}, {"漏洞类型", v.Category}, {"影响资产", v.Asset},
			{"结果来源", v.Source},
			{"关联编号", valueOr(v.CVE, "无")}, {"CVSS", fmt.Sprintf("%.1f", v.CVSS)},
			{"EPSS", epssText(v.EPSS)}, {"在野利用", map[bool]string{true: "是（CISA KEV）", false: "未收录"}[v.KEV]},
			{"模板 ID", v.TemplateID},
		} {
			detail.WriteString(`<tr><th>` + e(kv[0]) + `</th><td>` + e(kv[1]) + `</td></tr>`)
		}
		detail.WriteString(`</tbody></table>`)

		detail.WriteString(`<h3>一、漏洞概述</h3><p>` + e(v.Desc) + `</p>`)

		detail.WriteString(`<h3>二、复现前置条件</h3><ul>`)
		for _, p := range v.Pre {
			detail.WriteString(`<li>` + e(p) + `</li>`)
		}
		detail.WriteString(`</ul>`)

		detail.WriteString(`<h3>三、复现请求</h3><pre>` + e(v.Curl) + `</pre>`)
		if v.Req != "" {
			detail.WriteString(`<p class="cap">原始 HTTP 请求</p><pre>` + e(v.Req) + `</pre>`)
		}

		detail.WriteString(`<h3>四、服务器响应与命中片段</h3><p class="cap">命中片段</p><pre class="hit">` + e(v.Snippet) + `</pre>`)
		if v.Resp != "" {
			detail.WriteString(`<p class="cap">响应原文（截断）</p><pre>` + e(v.Resp) + `</pre>`)
		}

		detail.WriteString(`<h3>五、判定依据</h3><ul>`)
		for _, j := range v.Judge {
			detail.WriteString(`<li>` + e(j) + `</li>`)
		}
		detail.WriteString(`</ul>`)

		detail.WriteString(`<h3>六、复现步骤</h3><ol>`)
		for _, s := range v.Steps {
			detail.WriteString(`<li>` + e(s) + `</li>`)
		}
		detail.WriteString(`</ol>`)

		detail.WriteString(`<h3>七、修复建议</h3><ol>`)
		for _, s := range v.Fixes {
			detail.WriteString(`<li>` + e(s) + `</li>`)
		}
		detail.WriteString(`</ol>`)

		if len(v.Refs) > 0 {
			detail.WriteString(`<h3>八、参考资料</h3><ul class="refs">`)
			for _, r := range v.Refs {
				detail.WriteString(`<li>` + e(r) + `</li>`)
			}
			detail.WriteString(`</ul>`)
		}
		detail.WriteString(`</section>`)
	}

	sevCount := map[string]int{}
	for _, f := range findings {
		sevCount[f.Severity]++
	}

	return `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>vscan 漏洞报告</title>
<style>
@page{size:A4;margin:14mm 12mm}
body{font-family:"Microsoft YaHei","PingFang SC",system-ui,sans-serif;margin:0 auto;max-width:900px;
     padding:24px 28px;color:#1f2328;font-size:13px;line-height:1.7;background:#fff}
h1{font-size:24px;margin:0 0 6px}
h2{font-size:17px;margin:26px 0 10px;padding-bottom:6px;border-bottom:2px solid #1f2328;page-break-after:avoid}
h3{font-size:14px;margin:18px 0 6px;color:#1f2328;page-break-after:avoid}
.sub{color:#666;font-size:12px;margin-bottom:18px}
table{border-collapse:collapse;width:100%;font-size:12px;margin:8px 0 14px}
th,td{border:1px solid #d0d7de;padding:5px 7px;text-align:left;vertical-align:top;word-break:break-all}
th{background:#f6f8fa;font-weight:600}
table.info th{width:110px;white-space:nowrap;background:#fafbfc}
.num{text-align:right}
.sev{font-weight:700;white-space:nowrap}
.sev-严重{color:#a8071a}.sev-高危{color:#d4380d}.sev-中危{color:#d48806}
.sev-低危{color:#096dd9}.sev-信息{color:#595959}
pre{background:#f6f8fa;border:1px solid #e2e6ea;border-left:3px solid #8c959f;border-radius:3px;
    padding:8px 10px;font-family:Consolas,"Courier New",monospace;font-size:11px;line-height:1.5;
    white-space:pre-wrap;word-break:break-all;margin:6px 0 12px;max-height:none}
pre.hit{border-left-color:#d4380d;background:#fff7f5}
.cap{color:#666;font-size:11px;margin:8px 0 2px}
ul,ol{margin:6px 0 12px;padding-left:22px}
li{margin:3px 0}
.vuln{page-break-before:always}
.vuln:first-of-type{page-break-before:auto}
.refs li{font-size:11px;color:#444}
.foot{margin-top:26px;padding-top:10px;border-top:1px solid #d0d7de;color:#666;font-size:11px}
</style></head><body>
<h1>漏洞扫描报告</h1>
<div class="sub">vscan · 公网资产自动化漏洞检测 ｜ 生成时间 ` + time.Now().Format("2006-01-02 15:04:05") +
		` ｜ 敏感信息：` + map[bool]string{true: "已脱敏", false: "原样保留"}[masked] + `</div>

<table class="info"><tbody>
<tr><th>报告编号</th><td>VSCAN-` + time.Now().Format("20060102-150405") + `</td></tr>
<tr><th>结果总数</th><td>` + fmt.Sprint(len(findings)) + ` 条</td></tr>
<tr><th>等级分布</th><td>严重 ` + fmt.Sprint(sevCount["严重"]) + ` ／ 高危 ` + fmt.Sprint(sevCount["高危"]) +
		` ／ 中危 ` + fmt.Sprint(sevCount["中危"]) + ` ／ 低危 ` + fmt.Sprint(sevCount["低危"]) +
		` ／ 信息 ` + fmt.Sprint(sevCount["信息"]) + `</td></tr>
<tr><th>授权说明</th><td>本次检测在目标方授权范围内进行，结果仅用于修复与 SRC 提交</td></tr>
</tbody></table>

<h2>结果汇总</h2>
<table><thead><tr><th>#</th><th>风险分</th><th>等级</th><th>类型</th><th>标题</th><th>影响资产</th><th>CVSS</th><th>状态</th></tr></thead>
<tbody>` + sum.String() + `</tbody></table>

` + detail.String() + `
<div class="foot">本报告由 vscan 自动生成，模板来自 nuclei-templates 社区库，提交前请人工复核并按要求脱敏。仅限授权范围内使用。</div>
</body></html>`
}

func sevClass(s string) string {
	switch s {
	case "严重", "高危", "中危", "低危", "信息":
		return s
	}
	return "信息"
}

// ---------- 导出 ----------

func Write(dataDir string, findings []scan.Finding, formats Formats,
	masked bool, rawCopy bool) (string, []string, error, []string) {

	ts := time.Now().Format("20060102-150405")
	outDir := filepath.Join(dataDir, "reports", ts)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", nil, err, nil
	}

	var written []string
	var warnings []string

	write := func(name string, data []byte) error {
		p := filepath.Join(outDir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			return err
		}
		written = append(written, name)
		return nil
	}

	export := func(suffix string, useMask bool) error {
		fs := make([]scan.Finding, len(findings))
		copy(fs, findings)
		if useMask {
			for i := range fs {
				fs[i] = maskFinding(fs[i])
			}
		}

		htmlName := "report" + suffix + ".html"
		htmlWritten := false
		if formats.HTML || formats.PDF {
			if err := write(htmlName, []byte(HTML(fs, useMask))); err != nil {
				return err
			}
			htmlWritten = true
			if !formats.HTML {
				written = written[:len(written)-1] // 仅作 PDF 中转，不交付
			}
		}
		if formats.TXT {
			if err := write("report"+suffix+".txt", []byte(PlainText(fs, useMask))); err != nil {
				return err
			}
		}
		if formats.JSON {
			buf, err := json.MarshalIndent(fs, "", "  ")
			if err != nil {
				return err
			}
			if err := write("report"+suffix+".json", buf); err != nil {
				return err
			}
		}
		if formats.DOCX {
			buf, err := buildDocx(fs, useMask)
			if err != nil {
				warnings = append(warnings, "DOCX 生成失败："+err.Error())
			} else if err := write("report"+suffix+".docx", buf); err != nil {
				return err
			}
		}
		if formats.PDF {
			src := filepath.Join(outDir, htmlName)
			pdfName := "report" + suffix + ".pdf"
			if err := htmlToPDF(src, filepath.Join(outDir, pdfName)); err != nil {
				warnings = append(warnings, "PDF 生成失败（"+err.Error()+"），HTML 可用浏览器打印为 PDF")
			} else {
				written = append(written, pdfName)
			}
			if htmlWritten && !formats.HTML {
				_ = os.Remove(src)
			}
		}
		return nil
	}

	if err := export("", masked); err != nil {
		return "", nil, err, warnings
	}
	if rawCopy && masked {
		if err := export("_raw", false); err != nil {
			return "", nil, err, warnings
		}
	}

	return outDir, written, nil, warnings
}
