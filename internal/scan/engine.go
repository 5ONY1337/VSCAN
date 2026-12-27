package scan

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"vscan/internal/oast"
	"vscan/internal/vdb"
)

// M2 引擎：资产展开 → 端口探测 → 服务指纹 → nuclei 模板检测

type Finding struct {
	Severity    string
	Category    string
	Title       string
	URL         string
	CVE         string
	CVSS        float64
	State       string
	Port        int
	TemplateID  string
	CurlCommand string
	Description string
	Remediation string
	References  []string
	Request     string
	Response    string
	Score       float64
	EPSS        float64
	KEV         bool
	Source      string // 结果来源：内置模板 / 自定义模板 / 自建库 / 远程库
}

type Options struct {
	Targets     []string
	Ports       []int
	Method      string // connect / syn（M2 只实现 connect）
	TimeoutSec  int
	Concurrency int
	UseAuth     bool
	UseOAST     bool
	MaxHosts    int
	RateLimit   int
	IncludeInfo bool
	Depth       string // fast / standard / full

	Auth        Auth
	OASTEnabled bool
	OASTPort    int
	OASTAddress string
	OASTDNS     bool

	LegacyOS bool // Win7/8：nuclei 内核不可用，只做资产发现

	// 用户自己的 / 第三方漏洞库
	UserTemplateDirs []string // 额外 nuclei 模板目录
	VDBEnabled       bool     // 扫描时是否跑自建库被动匹配
	VDBDirs          []string // 自建库 / 远程库目录
	VDBMaxProbes     int      // 每个 HTTP 服务最多发多少探测请求
}

func (o Options) validate() error {
	if runtime.GOARCH == "386" && o.Concurrency > 300 {
		o.Concurrency = 300
	}
	if len(o.Targets) == 0 {
		return fmt.Errorf("未填写目标")
	}
	if len(o.Ports) == 0 {
		return fmt.Errorf("端口列表为空")
	}
	if o.Concurrency <= 0 || o.Concurrency > 2000 {
		return fmt.Errorf("并发数需在 1-2000 之间")
	}
	if o.TimeoutSec <= 0 || o.TimeoutSec > 30 {
		return fmt.Errorf("超时需在 1-30 秒之间")
	}
	return nil
}

const (
	PhaseExpand      = "资产展开"
	PhasePort        = "端口探测"
	PhaseFingerprint = "服务指纹"
	PhaseVDB         = "漏洞库匹配"
	PhaseNuclei      = "漏洞检测"
	PhaseFinish      = "收尾"
)

type Stats struct {
	Hosts       int
	OpenPorts   int
	HTTPService int
	Findings    int
	NucleiUsed  bool
	Elapsed     time.Duration
}

type Event struct {
	Kind     string // log / phase / progress / port / service / finding / done
	Msg      string
	Percent  int
	Phase    string
	Finding  *Finding
	Port     *PortState
	Service  *Service
	Counts   map[string]int
	Stats    *Stats
	Findings []Finding
}

type Engine struct {
	opts    Options
	nuclei  *Nuclei
	dataDir string
}

// NewEngine 创建引擎；dataDir 用于存放 nuclei 引擎与模板库
func NewEngine(o Options, dataDir string, log func(string)) (*Engine, error) {
	if err := o.validate(); err != nil {
		return nil, err
	}
	if o.MaxHosts <= 0 {
		o.MaxHosts = 1024
	}
	if o.RateLimit <= 0 {
		o.RateLimit = 50
	}
	return &Engine{opts: o, nuclei: NewNuclei(dataDir, log), dataDir: dataDir}, nil
}

// 兼容 M1 的构造函数名
func New(o Options) (*Engine, error) {
	return NewEngine(o, "data", nil)
}

func (e *Engine) Run(emit func(Event), stop <-chan struct{}) {
	started := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// stop 通道关闭时取消 ctx
	done := make(chan struct{})
	go func() {
		select {
		case <-stop:
			cancel()
		case <-done:
		}
	}()
	defer close(done)

	say := func(format string, a ...interface{}) {
		emit(Event{Kind: "log", Msg: fmt.Sprintf(format, a...)})
	}
	phase := func(p string, pct int) {
		emit(Event{Kind: "phase", Phase: p, Percent: pct})
	}

	opts := e.opts
	counts := map[string]int{"严重": 0, "高危": 0, "中危": 0, "低危": 0, "信息": 0}
	stats := &Stats{}

	// ---------- 1. 资产展开 ----------
	phase(PhaseExpand, 0)
	hosts, err := ExpandTargets(opts.Targets, opts.MaxHosts)
	if err != nil {
		say("目标展开失败：%v", err)
		emit(Event{Kind: "done", Counts: counts, Stats: stats})
		return
	}
	stats.Hosts = len(hosts)
	say("资产展开完成：%d 个目标", len(hosts))
	say("端口策略：%s，超时 %ds，并发 %d", DescribePorts(opts.Ports), opts.TimeoutSec, opts.Concurrency)
	if opts.Method == "syn" {
		say("注意：SYN 半开将在 M5 接入，本次使用 TCP connect")
	}
	phase(PhasePort, 2)

	timeout := time.Duration(opts.TimeoutSec) * time.Second

	// ---------- 2. 端口探测 ----------
	var (
		mu        sync.Mutex
		openPorts []PortState
	)
	for i, host := range hosts {
		if ctx.Err() != nil {
			say("任务已停止")
			emit(Event{Kind: "done", Counts: counts, Stats: stats})
			return
		}
		say("[%d/%d] 探测 %s", i+1, len(hosts), host)
		n := ScanPorts(ctx, host, opts.Ports, timeout, opts.Concurrency, func(ps PortState) {
			mu.Lock()
			openPorts = append(openPorts, ps)
			mu.Unlock()
			p := ps
			emit(Event{Kind: "port", Port: &p, Msg: fmt.Sprintf("%s:%d 开放", ps.Host, ps.Port)})
		})
		if n == 0 {
			say("  %s 无开放端口", host)
		}
		pct := 2 + (i+1)*48/len(hosts)
		emit(Event{Kind: "progress", Percent: pct})
	}
	stats.OpenPorts = len(openPorts)
	say("端口探测完成：%d 个开放端口", len(openPorts))

	if len(openPorts) == 0 {
		say("没有开放端口，任务结束")
		stats.Elapsed = time.Since(started)
		emit(Event{Kind: "done", Counts: counts, Stats: stats})
		return
	}

	// ---------- 3. 服务指纹 ----------
	phase(PhaseFingerprint, 50)
	var services []Service
	fpConc := opts.Concurrency / 10
	if fpConc < 4 {
		fpConc = 4
	}
	if fpConc > 32 {
		fpConc = 32
	}

	sem := make(chan struct{}, fpConc)
	var wg sync.WaitGroup
	var svcMu sync.Mutex
	completed := 0

	for _, ps := range openPorts {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(ps PortState) {
			defer wg.Done()
			defer func() { <-sem }()
			svc := Fingerprint(ctx, ps.Host, ps.Port, timeout+time.Second)

			svcMu.Lock()
			services = append(services, svc)
			completed++
			cur := completed
			total := len(openPorts)
			svcMu.Unlock()

			s := svc
			emit(Event{Kind: "service", Service: &s})
			if svc.IsHTTP {
				emit(Event{Kind: "progress", Percent: 50 + cur*18/total})
			} else {
				emit(Event{Kind: "progress", Percent: 50 + cur*18/total})
			}
		}(ps)
	}
	wg.Wait()

	var urls []string
	for _, s := range services {
		if s.IsHTTP {
			stats.HTTPService++
			urls = append(urls, s.URL)
			say("  %s 是 HTTP 服务（%d，Server: %s，Title: %s）",
				s.URL, s.StatusCode, dash(s.Server), dash(s.Title))
		} else if s.Banner != "" {
			say("  %s:%d 非 HTTP，banner: %s", s.Host, s.Port, s.Banner)
		} else {
			say("  %s:%d 非 HTTP，无 banner", s.Host, s.Port)
		}
	}
	say("服务指纹完成：%d 个 HTTP 服务", len(urls))

	if len(urls) == 0 {
		say("没有可检测的 HTTP 服务，任务结束（非 HTTP 端口的弱口令检查在 M5 接入）")
		stats.Elapsed = time.Since(started)
		emit(Event{Kind: "done", Counts: counts, Stats: stats})
		return
	}

	if opts.LegacyOS {
		say("当前系统为 Windows 7/8：nuclei 检测内核要求 Win10 及以上，本次只做资产发现与指纹（结果仍可导出）")
		phase(PhaseFinish, 100)
		stats.Elapsed = time.Since(started)
		emit(Event{Kind: "done", Counts: counts, Stats: stats})
		return
	}

	// ---------- 4. 回连监听与注入（可选） ----------
	var oastSrv *oast.Server
	tokenURL := map[string]string{}
	var oastHits []oast.Hit
	if opts.OASTEnabled {
		cfg := oast.Config{ListenPort: opts.OASTPort, DNS: opts.OASTDNS, Advertise: opts.OASTAddress}
		srv, err := oast.Start(cfg)
		if err != nil {
			say("回连监听启动失败：%v（本次跳过回连检测）", err)
		} else {
			oastSrv = srv
			defer srv.Close()
			if srv.Warning != "" {
				say("! %s", srv.Warning)
			}
			say("回连监听已就绪：%s ｜ DNS 53/UDP：%v", srv.Payload("probe"), opts.OASTDNS && srv.Warning == "")
			tokenURL = InjectOAST(ctx, urls, srv, time.Duration(opts.TimeoutSec)*time.Second, say)
		}
	}

	// ---------- 4.5 自建 / 第三方漏洞库匹配 ----------
	var hitMu sync.Mutex
	var collected []Finding
	if opts.VDBEnabled && len(opts.VDBDirs) > 0 {
		phase(PhaseVDB, 66)
		lib := vdb.LoadDirs(opts.VDBDirs)
		for _, w := range lib.Warnings {
			say("  库警告：%s", w)
		}
		if len(lib.Entries) == 0 {
			say("漏洞库没有解析出可用条目，本次跳过库匹配")
		} else {
			m := vdb.Compile(lib)
			maxProbes := opts.VDBMaxProbes
			if maxProbes <= 0 {
				maxProbes = 200
			}
			say("漏洞库就绪：%d 条，开始对 %d 个 HTTP 服务做被动匹配（每服务最多 %d 个请求）",
				len(lib.Entries), len(urls), maxProbes)
			headers := authHeaderMap(opts.Auth)
			conc := 8
			vdbSem := make(chan struct{}, conc)
			var vdbWG sync.WaitGroup
			doneCnt := 0
			var vdbMu sync.Mutex
			for _, u := range urls {
				if ctx.Err() != nil {
					break
				}
				vdbSem <- struct{}{}
				vdbWG.Add(1)
				go func(target string) {
					defer vdbWG.Done()
					defer func() { <-vdbSem }()
					hits := m.Run(ctx, target, time.Duration(opts.TimeoutSec+2)*time.Second, headers, maxProbes)
					if len(hits) > 0 {
						found := vdbHitsToFindings(hits, target)
						hitMu.Lock()
						collected = append(collected, found...)
						hitMu.Unlock()
						for _, f := range found {
							say("  库命中：%s ｜ %s", f.Title, target)
						}
					}
					vdbMu.Lock()
					doneCnt++
					cur := doneCnt
					vdbMu.Unlock()
					emit(Event{Kind: "progress", Percent: 66 + cur*2/len(urls)})
				}(u)
			}
			vdbWG.Wait()
			say("库匹配完成：%d 条命中", countVDBFindings(collected))
		}
	}

	// ---------- 5. nuclei 漏洞检测 ----------
	phase(PhaseNuclei, 68)
	if err := e.nuclei.EnsureBinary(); err != nil {
		say("引擎准备失败：%v", err)
		say("本次仅完成资产发现，未做漏洞检测")
		stats.Elapsed = time.Since(started)
		emit(Event{Kind: "done", Counts: counts, Stats: stats})
		return
	}
	if !e.nuclei.TemplatesReady() {
		say("本地无模板库，开始首次拉取（约 50MB）…")
		if err := e.nuclei.UpdateTemplates(); err != nil {
			say("模板库拉取失败：%v", err)
			say("本次仅完成资产发现，未做漏洞检测")
			stats.Elapsed = time.Since(started)
			emit(Event{Kind: "done", Counts: counts, Stats: stats})
			return
		}
	}
	stats.NucleiUsed = true

	runOpt := NucleiRunOptions{
		TimeoutSec:   opts.TimeoutSec * 10,
		RateLimit:    opts.RateLimit,
		Concurrency:  50,
		ExcludeTags:  "dos,fuzz,intrusive",
		IncludeInfo:  opts.IncludeInfo,
		Headers:      opts.Auth.Lines(),
		TemplateDirs: opts.UserTemplateDirs,
	}
	if opts.Auth.Enabled() {
		say("认证已启用：%s（凭据不回显，仅随请求发送）", opts.Auth.Summary())
	}
	switch opts.Depth {
	case "fast":
		runOpt.Severity = "critical,high,medium"
		// imported：vscan 导入的第三方 POC 与用户模板，快速模式下也必须跑
		runOpt.Tags = "cve,exposure,misconfig,default-login,unauth,rce,sqli,lfi,ssrf,upload,backup,config,debug,git,svn,env,phpinfo,panel,takeover,imported"
		runOpt.IncludeInfo = false
		say("扫描深度：快速（只跑 medium 及以上 + 高风险标签）")
	case "full":
		runOpt.IncludeInfo = true
		say("扫描深度：完整（全模板 + 信息级）")
	default:
		say("扫描深度：标准（low 及以上，不含信息级）")
	}
	if runOpt.TimeoutSec > 20 {
		runOpt.TimeoutSec = 20
	}
	if runOpt.RateLimit < 50 {
		runOpt.RateLimit = 50
	}

	listFile := filepath.Join(e.dataDir, "runs", time.Now().Format("20060102-150405"), "targets.txt")
	say("模板检测：%d 个 HTTP 目标，单进程批量执行（模板只加载一次）", len(urls))

	lastPct := -1
	err = e.nuclei.ScanBatch(ctx, urls, listFile, runOpt, func(f Finding) {
		hitMu.Lock()
		collected = append(collected, f)
		n := len(collected)
		hitMu.Unlock()
		if n%10 == 0 || n < 5 {
			say("  命中 %d 条（去重与评分在收尾阶段统一做）", n)
		}
	}, func(bp BatchProgress) {
		pct := 68 + bp.Percent*30/100
		emit(Event{Kind: "progress", Percent: pct})
		if bp.Percent != lastPct && bp.Percent%10 == 0 {
			lastPct = bp.Percent
			say("  进度 %d%%｜请求 %d｜速率 %d rps｜命中 %d｜模板 %d/%d",
				bp.Percent, bp.Requests, bp.RPS, bp.Matched, bp.Templates, bp.Total)
		}
	})
	if err != nil && ctx.Err() == nil {
		say("模板检测出错：%v", err)
	}

	if oastSrv != nil {
		say("等待回连证据（最多 8 秒）…")
		deadline := time.After(8 * time.Second)
	drain:
		for {
			select {
			case h := <-oastSrv.Hits():
				oastHits = append(oastHits, h)
			case <-deadline:
				break drain
			}
		}
		for _, h := range oastHits {
			target := tokenURL[h.Token]
			if target == "" {
				continue
			}
			say("回连命中：%s ｜ %s ｜ %s", h.Proto, target, h.Remote)
			collected = append(collected, Finding{
				Severity:   "高危",
				Category:   "oast,ssrf,rce",
				Title:      "盲打型漏洞：目标向回连地址发起请求",
				URL:        target,
				CVSS:       8.0,
				State:      "确认",
				TemplateID: "vscan-oast",
				Description: "向目标注入回连 payload 后，目标服务器主动请求了监听地址（" + h.Proto +
					"），说明存在 SSRF / 盲 RCE / 服务端请求拼接等能力，来源 IP：" + h.Remote + "。",
				Remediation: "对出网请求做协议与内网段白名单校验；禁止把外部输入直接拼进 URL、命令或模板；出网统一走代理并记录。",
				Request:     "注入 payload：" + oastSrv.Payload(h.Token) + "\n请求目标：" + target,
				Response:    h.Detail,
			})
		}
		if len(oastHits) == 0 {
			say("回连窗口内未收到目标请求（不代表一定不存在盲打漏洞，可调大超时或换用带外方式）")
		}
	}

	phase(PhaseFinish, 96)
	say("收尾：去重 %d -> 处理中", len(collected))
	feeds := EnsureFeeds(e.dataDir, say)
	final := PostProcess(collected, feeds)

	counts = map[string]int{"严重": 0, "高危": 0, "中危": 0, "低危": 0, "信息": 0}
	confirm, suspect, info := 0, 0, 0
	for _, f := range final {
		counts[f.Severity]++
		switch f.State {
		case "确认":
			confirm++
		case "疑似":
			suspect++
		default:
			info++
		}
	}
	stats.Findings = len(final)
	say("去重后 %d 条：确认 %d / 疑似 %d / 信息 %d", len(final), confirm, suspect, info)
	if len(final) > 0 {
		say("风险最高：%.1f 分 %s", final[0].Score, final[0].Title)
	}

	emit(Event{Kind: "results", Findings: final, Counts: copyCounts(counts)})
	phase(PhaseFinish, 100)
	stats.Elapsed = time.Since(started)
	say("任务完成：%d 个目标 / %d 个开放端口 / %d 个 HTTP 服务 / %d 条结果",
		stats.Hosts, stats.OpenPorts, stats.HTTPService, stats.Findings)
	emit(Event{Kind: "done", Counts: copyCounts(counts), Stats: stats})
}

func copyCounts(c map[string]int) map[string]int {
	out := make(map[string]int, len(c))
	for k, v := range c {
		out[k] = v
	}
	return out
}

func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// authHeaderMap 把认证配置摊平成 header 映射，供库匹配请求使用
func authHeaderMap(a Auth) map[string]string {
	out := map[string]string{}
	for _, line := range a.Lines() {
		if i := strings.Index(line, ":"); i > 0 {
			k := strings.TrimSpace(line[:i])
			v := strings.TrimSpace(line[i+1:])
			if k != "" {
				out[k] = v
			}
		}
	}
	return out
}

// vdbHitsToFindings 把库命中转成统一结果结构，保留请求与响应作为复现证据
func vdbHitsToFindings(hits []vdb.Hit, target string) []Finding {
	out := make([]Finding, 0, len(hits))
	for _, h := range hits {
		source := "自建库"
		if strings.EqualFold(h.Entry.Origin, "remote") || strings.HasPrefix(h.Entry.Source, "remote-") {
			source = "远程库"
		}
		if h.Entry.Source != "" {
			source += "：" + h.Entry.Source
		}
		state := "疑似"
		hasStatus := len(h.Entry.Match.Status) > 0
		hasContent := len(h.Entry.Match.BodyRegex) > 0 || len(h.Entry.Match.BodyContains) > 0 ||
			len(h.Entry.Match.TitleRegex) > 0 || len(h.Entry.Match.HeaderRegex) > 0
		if hasStatus && hasContent {
			state = "确认"
		}
		cat := strings.Join(h.Entry.Tags, ",")
		if cat == "" {
			cat = "自建库"
		} else {
			cat = "自建库," + cat
		}
		cve := h.Entry.CVE
		tplID := "vdb:" + h.Entry.ID
		desc := fmt.Sprintf("命中用户/第三方漏洞库条目 %s（来源 %s）。判定依据：%s",
			h.Entry.ID, nonEmptyStr(h.Entry.Source, "本地库"), strings.Join(h.Evidence, "；"))
		if h.Entry.Repro != "" {
			desc += "\n复现提示：" + h.Entry.Repro
		}
		out = append(out, Finding{
			Severity:    h.Entry.Severity,
			Category:    cat,
			Title:       h.Entry.Name,
			URL:         h.URL,
			CVE:         cve,
			CVSS:        h.Entry.CVSS,
			State:       state,
			TemplateID:  tplID,
			CurlCommand: "curl -i -sS --max-time 15 '" + h.URL + "'",
			Description: desc,
			Remediation: h.Entry.Remediation,
			References:  h.Entry.References,
			Request:     h.Request,
			Response:    h.Response,
			Source:      source,
		})
	}
	return out
}

func countVDBFindings(all []Finding) int {
	n := 0
	for _, f := range all {
		if strings.HasPrefix(f.TemplateID, "vdb:") {
			n++
		}
	}
	return n
}

func nonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
