package report

import (
	"archive/zip"
	"bytes"
	"fmt"
	"html"
	"strconv"
	"strings"
	"time"

	"vscan/internal/scan"
)

// 纯 Go 生成真正的 .docx（OOXML zip），不依赖 Word / LibreOffice，可在 Word、WPS 直接打开编辑

type docxWriter struct {
	body strings.Builder
}

func xmlEsc(s string) string {
	var b bytes.Buffer
	html.EscapeString(s)
	b.WriteString(html.EscapeString(s))
	// OOXML 不接受裸控制字符
	out := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' {
			return ' '
		}
		if r < 0x20 {
			return -1
		}
		return r
	}, b.String())
	return out
}

func wRun(text string, bold bool, size int, font string, color string) string {
	var rPr strings.Builder
	rPr.WriteString("<w:rPr>")
	if font != "" {
		rPr.WriteString(`<w:rFonts w:ascii="` + font + `" w:hAnsi="` + font + `" w:eastAsia="微软雅黑"/>`)
	} else {
		rPr.WriteString(`<w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="微软雅黑"/>`)
	}
	if bold {
		rPr.WriteString("<w:b/><w:bCs/>")
	}
	if color != "" {
		rPr.WriteString(`<w:color w:val="` + color + `"/>`)
	}
	if size > 0 {
		rPr.WriteString(fmt.Sprintf(`<w:sz w:val="%d"/><w:szCs w:val="%d"/>`, size, size))
	}
	rPr.WriteString("</w:rPr>")
	return "<w:r>" + rPr.String() + `<w:t xml:space="preserve">` + xmlEsc(text) + "</w:t></w:r>"
}

func (d *docxWriter) para(style, runs, shade string) {
	var pPr strings.Builder
	pPr.WriteString("<w:pPr>")
	if style != "" {
		pPr.WriteString(`<w:pStyle w:val="` + style + `"/>`)
	}
	if shade != "" {
		pPr.WriteString(`<w:shd w:val="clear" w:color="auto" w:fill="` + shade + `"/>`)
		pPr.WriteString(`<w:pBdr><w:left w:val="single" w:sz="12" w:space="6" w:color="D0D7DE"/></w:pBdr>`)
	}
	pPr.WriteString("</w:pPr>")
	d.body.WriteString("<w:p>" + pPr.String() + runs + "</w:p>")
}

func (d *docxWriter) h1(text string)    { d.para("Heading1", wRun(text, true, 32, "", "1F2328"), "") }
func (d *docxWriter) h2(text string)    { d.para("Heading2", wRun(text, true, 26, "", "1F2328"), "") }
func (d *docxWriter) h3(text string)    { d.para("Heading3", wRun(text, true, 22, "", "333333"), "") }
func (d *docxWriter) title(text string) { d.para("Title", wRun(text, true, 52, "", "1F2328"), "") }

func (d *docxWriter) text(text string) {
	d.para("", wRun(text, false, 21, "", "1F2328"), "")
}

func (d *docxWriter) kv(label, value string) {
	d.para("", wRun(label+"：", true, 21, "", "444444")+wRun(value, false, 21, "", "1F2328"), "")
}

// code 逐行输出成灰底等宽段
func (d *docxWriter) code(block string) {
	if strings.TrimSpace(block) == "" {
		block = "（空）"
	}
	lines := strings.Split(strings.ReplaceAll(block, "\r\n", "\n"), "\n")
	if len(lines) > 80 {
		lines = append(lines[:80], "… 已截断，完整内容见同目录 report.json")
	}
	for _, ln := range lines {
		if strings.TrimSpace(ln) == "" {
			d.para("", wRun(" ", false, 16, "Consolas", "1F2328"), "F6F8FA")
			continue
		}
		d.para("", wRun(ln, false, 16, "Consolas", "1F2328"), "F6F8FA")
	}
}

func (d *docxWriter) steps(items []string) {
	for i, s := range items {
		d.para("", wRun(fmt.Sprintf("%d. ", i+1), true, 21, "", "1F2328")+wRun(s, false, 21, "", "1F2328"), "")
	}
}

func (d *docxWriter) table(header []string, rows [][]string, widths []int) {
	col := func(v string) string {
		return `<w:tc><w:tcPr><w:tcW w:w="0" w:type="auto"/></w:tcPr><w:p><w:pPr><w:spacing w:before="20" w:after="20"/></w:pPr>` +
			wRun(v, false, 18, "", "1F2328") + `</w:p></w:tc>`
	}
	var b strings.Builder
	b.WriteString(`<w:tbl><w:tblPr><w:tblStyle w:val="TableGrid"/><w:tblW w:w="5000" w:type="pct"/>` +
		`<w:tblBorders><w:top w:val="single" w:sz="4" w:color="D0D7DE"/><w:left w:val="single" w:sz="4" w:color="D0D7DE"/>` +
		`<w:bottom w:val="single" w:sz="4" w:color="D0D7DE"/><w:right w:val="single" w:sz="4" w:color="D0D7DE"/>` +
		`<w:insideH w:val="single" w:sz="4" w:color="D0D7DE"/><w:insideV w:val="single" w:sz="4" w:color="D0D7DE"/></w:tblBorders></w:tblPr>`)
	if len(header) > 0 {
		b.WriteString("<w:tr><w:trPr><w:tblHeader/></w:trPr>")
		for i, h := range header {
			_ = i
			b.WriteString(`<w:tc><w:tcPr><w:tcW w:w="0" w:type="auto"/><w:shd w:val="clear" w:color="auto" w:fill="F6F8FA"/></w:tcPr>` +
				`<w:p><w:pPr><w:spacing w:before="20" w:after="20"/></w:pPr>` + wRun(h, true, 18, "", "1F2328") + `</w:p></w:tc>`)
		}
		b.WriteString("</w:tr>")
	}
	for _, r := range rows {
		b.WriteString("<w:tr>")
		for _, c := range r {
			b.WriteString(col(c))
		}
		b.WriteString("</w:tr>")
	}
	b.WriteString("</w:tbl>")
	d.body.WriteString(b.String())
}

func (d *docxWriter) pageBreak() {
	d.body.WriteString(`<w:p><w:r><w:br w:type="page"/></w:r></w:p>`)
}

func (d *docxWriter) bytes() ([]byte, error) {
	sect := `<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>` +
		`<w:pgMar w:top="1247" w:right="1134" w:bottom="1247" w:left="1134" w:header="851" w:footer="992" w:gutter="0"/></w:sectPr>`
	doc := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
		`<w:body>` + d.body.String() + sect + `</w:body></w:document>`

	styles := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="微软雅黑"/><w:sz w:val="21"/><w:szCs w:val="21"/></w:rPr></w:rPrDefault>
<w:pPrDefault><w:pPr><w:spacing w:before="60" w:after="60" w:line="300" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>
<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style>
<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:qFormat/>
<w:pPr><w:jc w:val="center"/><w:spacing w:before="480" w:after="240"/></w:pPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:qFormat/>
<w:pPr><w:keepNext/><w:spacing w:before="360" w:after="120"/><w:outlineLvl w:val="0"/></w:pPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:qFormat/>
<w:pPr><w:keepNext/><w:spacing w:before="280" w:after="100"/><w:outlineLvl w:val="1"/></w:pPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/><w:qFormat/>
<w:pPr><w:keepNext/><w:spacing w:before="200" w:after="80"/><w:outlineLvl w:val="2"/></w:pPr></w:style>
<w:style w:type="table" w:styleId="TableGrid"><w:name w:val="Table Grid"/><w:tblPr><w:tblCellMar>
<w:top w:w="60" w:type="dxa"/><w:left w:w="100" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/><w:right w:w="100" w:type="dxa"/>
</w:tblCellMar></w:tblPr></w:style>
</w:styles>`

	contentTypes := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
</Types>`

	rootRels := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>`

	docRels := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>`

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	files := []struct{ name, body string }{
		{"[Content_Types].xml", contentTypes},
		{"_rels/.rels", rootRels},
		{"word/_rels/document.xml.rels", docRels},
		{"word/document.xml", doc},
		{"word/styles.xml", styles},
	}
	for _, f := range files {
		w, err := zw.Create(f.name)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(f.body)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// buildDocx 生成补天 / 360 漏洞云风格报告
func buildDocx(findings []scan.Finding, masked bool) ([]byte, error) {
	d := &docxWriter{}
	now := time.Now().Format("2006-01-02 15:04:05")

	d.title("漏洞扫描报告")
	d.para("", wRun("vscan · 公网资产自动化漏洞检测", false, 20, "", "666666"), "")

	sevCount := map[string]int{}
	confirm := 0
	for _, f := range findings {
		sevCount[f.Severity]++
		if f.State == "确认" {
			confirm++
		}
	}

	d.h2("报告信息")
	d.table(nil, [][]string{
		{"报告编号", "VSCAN-" + time.Now().Format("20060102-150405")},
		{"生成时间", now},
		{"结果总数", strconv.Itoa(len(findings)) + " 条（确认 " + strconv.Itoa(confirm) + " 条）"},
		{"等级分布", fmt.Sprintf("严重 %d / 高危 %d / 中危 %d / 低危 %d / 信息 %d",
			sevCount["严重"], sevCount["高危"], sevCount["中危"], sevCount["低危"], sevCount["信息"])},
		{"敏感信息", map[bool]string{true: "已脱敏（手机号/证件/邮箱/令牌/Cookie/Authorization）", false: "原样保留"}[masked]},
		{"授权说明", "本次检测在目标方授权范围内进行，结果仅用于修复与提交"},
	}, nil)

	d.h2("结果汇总")
	rows := make([][]string, 0, len(findings))
	for i, f := range findings {
		rows = append(rows, []string{
			strconv.Itoa(i + 1),
			fmt.Sprintf("%.1f", f.Score),
			f.Severity,
			truncRunes(f.Title, 40),
			truncRunes(f.URL, 50),
			f.State,
		})
	}
	if len(rows) == 0 {
		d.text("本次扫描未产生结果。可能原因：目标无开放 Web 端口、模板未覆盖、WAF 拦截或已修复。")
	} else {
		d.table([]string{"#", "风险分", "等级", "标题", "影响资产", "状态"}, rows, nil)
	}

	for i, f := range findings {
		v := BuildRepro(f)
		if masked {
			v = maskRepro(v)
		}
		d.pageBreak()
		d.h1(fmt.Sprintf("漏洞 %d：%s", i+1, truncRunes(f.Title, 40)))
		d.table(nil, [][]string{
			{"漏洞名称", v.Title},
			{"危害等级", v.Severity},
			{"风险分", fmt.Sprintf("%.1f / 100", v.Score)},
			{"确认状态", v.State},
			{"漏洞类型", v.Category},
			{"影响资产", v.Asset},
			{"关联编号", valueOr(v.CVE, "无")},
			{"CVSS", fmt.Sprintf("%.1f", v.CVSS)},
			{"EPSS", epssText(v.EPSS)},
			{"在野利用", map[bool]string{true: "是（CISA KEV）", false: "未收录"}[v.KEV]},
			{"模板 ID", v.TemplateID},
			{"结果来源", valueOr(v.Source, "内置模板")},
		}, nil)

		d.h2("一、漏洞概述")
		d.text(v.Desc)

		d.h2("二、复现前置条件")
		for _, p := range v.Pre {
			d.para("", wRun("· ", false, 21, "", "1F2328")+wRun(p, false, 21, "", "1F2328"), "")
		}

		d.h2("三、复现请求")
		d.text("直接在授权终端执行（Windows PowerShell 7 / curl.exe 均可）：")
		d.code(v.Curl)
		if v.Req != "" {
			d.text("原始 HTTP 请求：")
			d.code(v.Req)
		}

		d.h2("四、服务器响应与命中片段")
		d.text("命中片段：")
		d.code(v.Snippet)
		if v.Resp != "" {
			d.text("响应原文（截断）：")
			d.code(v.Resp)
		}

		d.h2("五、判定依据")
		for _, j := range v.Judge {
			d.para("", wRun("· ", false, 21, "", "1F2328")+wRun(j, false, 21, "", "1F2328"), "")
		}

		d.h2("六、复现步骤")
		d.steps(v.Steps)

		d.h2("七、修复建议")
		d.steps(v.Fixes)

		if len(v.Refs) > 0 {
			d.h2("八、参考资料")
			for _, r := range v.Refs {
				if len(r) > 300 {
					r = r[:300]
				}
				d.text(r)
			}
		}
	}

	d.pageBreak()
	d.h2("检测说明与免责")
	d.text("1. 本报告由 vscan 自动化生成，检测模板来自 projectdiscovery/nuclei-templates 社区库，结果需人工复核后再提交或处置。")
	d.text("2. 疑似项表示模板命中但存在误报可能，请在授权环境按复现步骤确认。")
	d.text("3. 报告中的请求与响应原文可能包含业务数据，对外提交前请按需脱敏。")
	d.text("4. 仅可在获得目标方书面授权的范围内使用本工具。")

	return d.bytes()
}

func epssText(v float64) string {
	if v <= 0 {
		return "无数据"
	}
	return fmt.Sprintf("%.3f（%.1f%%）", v, v*100)
}

func valueOr(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

func truncRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// maskRepro 脱敏视图层
func maskRepro(v ReproView) ReproView {
	v.Title = maskText(v.Title)
	v.Asset = maskText(v.Asset)
	v.Desc = maskText(v.Desc)
	v.Curl = maskText(v.Curl)
	v.Req = maskText(v.Req)
	v.Resp = maskText(v.Resp)
	v.Snippet = maskText(v.Snippet)
	for i := range v.Judge {
		v.Judge[i] = maskText(v.Judge[i])
	}
	for i := range v.Pre {
		v.Pre[i] = maskText(v.Pre[i])
	}
	return v
}
