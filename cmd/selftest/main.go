// 引擎自测：不依赖界面，直接跑完整链路（端口 → 指纹 → nuclei）
// 用法：go run ./cmd/selftest <host> <ports> <dataDir>
package main

import (
	"fmt"
	"os"

	"vscan/internal/scan"
)

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "triage" {
		in := []scan.Finding{
			{Severity: "严重", Title: "远程命令执行", URL: "https://a.example.com/x", CVE: "CVE-2021-44228", CVSS: 10, Category: "cve,rce"},
			{Severity: "高危", Title: "SQL 注入", URL: "https://a.example.com/q?id=1", TemplateID: "sqli-error", CVSS: 8.6, Category: "sqli"},
			{Severity: "中危", Title: "可能的 XSS", URL: "https://a.example.com/s", TemplateID: "xss-possible", CVSS: 5.4, Category: "xss"},
			{Severity: "低危", Title: "目录列表", URL: "https://a.example.com/d/", TemplateID: "dir-listing", CVSS: 3.1, Category: "exposure,listing"},
			{Severity: "信息", Title: "Wappalyzer 技术识别", URL: "https://a.example.com/", TemplateID: "tech-detect", Category: "tech"},
			{Severity: "高危", Title: "SQL 注入", URL: "https://a.example.com/q?id=1", TemplateID: "sqli-error", CVSS: 8.6, Category: "sqli"},
		}
		feeds := &scan.Feeds{KEV: map[string]bool{"CVE-2021-44228": true}, EPSS: map[string]float64{"CVE-2021-44228": 0.97}}
		out := scan.PostProcess(in, feeds)
		fmt.Printf("输入 %d 条 -> 去重后 %d 条\n", len(in), len(out))
		for _, f := range out {
			fmt.Printf("  %5.1f  %s  %-6s  %-24s epss=%.2f kev=%v  %s\n",
				f.Score, f.Severity, f.State, f.Title, f.EPSS, f.KEV, f.URL)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "update" {
		n := scan.NewNuclei(os.Args[2], func(s string) { fmt.Println("[engine]", s) })
		if err := n.EnsureBinary(); err != nil {
			fmt.Println("引擎安装失败:", err)
			os.Exit(1)
		}
		if err := n.UpdateTemplates(); err != nil {
			fmt.Println("模板更新失败:", err)
			os.Exit(1)
		}
		fmt.Println("OK")
		return
	}
	if len(os.Args) < 4 {
		fmt.Println("用法: selftest <host> <ports> <dataDir> | selftest update <dataDir>")
		os.Exit(2)
	}
	host, portExpr, dataDir := os.Args[1], os.Args[2], os.Args[3]
	depth := "standard"
	if len(os.Args) >= 5 {
		depth = os.Args[4]
	}

	ports, err := scan.ParsePortExpr(portExpr)
	if err != nil {
		panic(err)
	}

	oa := os.Getenv("VSCAN_OAST") == "1"
	opts := scan.Options{
		Targets:     []string{host},
		Ports:       ports,
		Method:      "connect",
		TimeoutSec:  2,
		Concurrency: 16,
		MaxHosts:    16,
		RateLimit:   100,
		IncludeInfo: true,
		Depth:       depth,
		OASTEnabled: oa,
		OASTPort:    18989,
		OASTAddress: "127.0.0.1:18989",
	}
	eng, err := scan.NewEngine(opts, dataDir, func(s string) {
		fmt.Println("[engine]", s)
	})
	if err != nil {
		panic(err)
	}

	stop := make(chan struct{})
	eng.Run(func(ev scan.Event) {
		switch ev.Kind {
		case "log":
			fmt.Println(ev.Msg)
		case "phase":
			fmt.Printf("== 阶段 %s %d%%\n", ev.Phase, ev.Percent)
		case "port":
			fmt.Printf("   端口 %s:%d 开放\n", ev.Port.Host, ev.Port.Port)
		case "service":
			fmt.Printf("   服务 %s:%d scheme=%s http=%v status=%d server=%q title=%q\n",
				ev.Service.Host, ev.Service.Port, ev.Service.Scheme,
				ev.Service.IsHTTP, ev.Service.StatusCode, ev.Service.Server, ev.Service.Title)
		case "finding":
			fmt.Printf("   命中 [%s] %s -> %s (cvss %.1f, id %s)\n",
				ev.Finding.Severity, ev.Finding.Title, ev.Finding.URL, ev.Finding.CVSS, ev.Finding.TemplateID)
		case "results":
			fmt.Printf("=== 最终结果 %d 条（按风险分排序）===\n", len(ev.Findings))
			for i, f := range ev.Findings {
				if i >= 12 {
					break
				}
				fmt.Printf("  %5.1f %s/%s %s %s\n", f.Score, f.Severity, f.State, f.Title, f.URL)
			}
		case "done":
			fmt.Printf("DONE counts=%v\n", ev.Counts)
			if ev.Stats != nil {
				fmt.Printf("stats: hosts=%d ports=%d http=%d findings=%d nuclei=%v elapsed=%s\n",
					ev.Stats.Hosts, ev.Stats.OpenPorts, ev.Stats.HTTPService,
					ev.Stats.Findings, ev.Stats.NucleiUsed, ev.Stats.Elapsed)
			}
		}
	}, stop)
}
