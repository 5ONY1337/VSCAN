package main

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vscan/internal/report"
	"vscan/internal/scan"
	"vscan/internal/vdb"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

type mainUI struct {
	mw   *walk.MainWindow
	tabs *walk.TabWidget

	acStart *walk.Action
	acStop  *walk.Action

	// 任务配置页
	teTargets  *walk.TextEdit
	cbPort     *walk.ComboBox
	leCustom   *walk.LineEdit
	cbMethod   *walk.ComboBox
	leTimeout  *walk.LineEdit
	leConc     *walk.LineEdit
	leMaxHosts *walk.LineEdit
	leRate     *walk.LineEdit
	lbPortHint *walk.Label
	ckInfo     *walk.CheckBox
	cbDepth    *walk.ComboBox

	// 认证 / 回连页
	teCookie    *walk.TextEdit
	teAuthHdr   *walk.TextEdit
	leBasicUser *walk.LineEdit
	leBasicPass *walk.LineEdit
	leBearer    *walk.LineEdit
	ckOAST      *walk.CheckBox
	leOASTPort  *walk.LineEdit
	leOASTAddr  *walk.LineEdit
	ckOASTDNS   *walk.CheckBox
	lbOASTHint  *walk.Label

	// 进度页
	pb       *walk.ProgressBar
	lbTask   *walk.Label
	lbCounts *walk.Label
	teLog    *walk.TextEdit

	// 结果页
	tv    *walk.TableView
	model *findingModel

	// 报告页
	cbRepHTML *walk.CheckBox
	cbRepPDF  *walk.CheckBox
	cbRepDOCX *walk.CheckBox
	cbRepTXT  *walk.CheckBox
	cbRepJSON *walk.CheckBox
	cbMask    *walk.ComboBox
	ckRaw     *walk.CheckBox
	ckShot    *walk.CheckBox
	tePreview *walk.TextEdit

	// 漏洞库页
	lbTplStat    *walk.Label
	lbLibStat    *walk.Label
	lbWarnStat   *walk.Label
	lbTplList    *walk.ListBox
	lbLibList    *walk.ListBox
	lbRemoteList *walk.ListBox
	ckVDB        *walk.CheckBox
	leVDBProbe   *walk.LineEdit
	leRemote     *walk.LineEdit
	lbSyncInfo   *walk.Label
	vdbCfg       vdb.Config

	// 状态栏
	lbStatus *walk.Label
	lbPath   *walk.Label

	dataDir      string
	dataFellBack bool
	admin        bool
	exeDir       string
	osText       string
	legacyOS     bool

	closing  int32
	mu       sync.Mutex
	stopCh   chan struct{}
	running  bool
	logs     []string
	rowCount int
}

func (ui *mainUI) create() error {
	win := MainWindow{
		AssignTo: &ui.mw,
		Title:    fmt.Sprintf("vscan %s · 公网资产漏洞扫描器", appVersion),
		Size:     Size{Width: 1200, Height: 800},
		MinSize:  Size{Width: 1000, Height: 660},
		Layout:   VBox{},
		Children: []Widget{
			ToolBar{
				ButtonStyle: ToolBarButtonTextOnly,
				Items: []MenuItem{
					Action{AssignTo: &ui.acStart, Text: "开始", OnTriggered: ui.onStart},
					Action{AssignTo: &ui.acStop, Text: "停止", Enabled: false, OnTriggered: ui.onStop},
					Action{Text: "重扫", OnTriggered: ui.onRescan},
					Action{Text: "导出报告", OnTriggered: ui.onExport},
					Action{Text: "库更新", OnTriggered: ui.onUpdateLib},
				},
			},
			TabWidget{
				AssignTo: &ui.tabs,
				Pages: []TabPage{
					ui.pageConfig(),
					ui.pageAuth(),
					ui.pageProgress(),
					ui.pageResults(),
					ui.pageReport(),
					ui.pageVDB(),
				},
			},
			Composite{
				Layout: HBox{},
				Children: []Widget{
					Label{AssignTo: &ui.lbStatus, Text: "就绪"},
					HSpacer{},
					Label{AssignTo: &ui.lbPath, Text: ""},
				},
			},
		},
	}
	if err := win.Create(); err != nil {
		return err
	}
	ui.lbPath.SetText("数据目录：" + ui.dataDir)
	ui.vdbCfg = vdb.LoadConfig(ui.dataDir)
	_ = ui.vdbCfg.EnsureDirs(ui.dataDir)
	ui.refreshVDB()
	ui.refreshPortHint()
	if ui.osText != "" {
		ui.setStatus("就绪 ｜ " + ui.osText + " ｜ 管理员：" + map[bool]string{true: "是", false: "否"}[ui.admin])
	}
	if ui.legacyOS {
		ui.logf("检测到系统为 %s：nuclei 内核要求 Win10 及以上，本机只做资产发现与指纹。", ui.osText)
	}

	// 关窗时先停扫描，避免子 goroutine 回写已销毁的控件
	ui.mw.Closing().Attach(func(canceled *bool, reason walk.CloseReason) {
		atomic.StoreInt32(&ui.closing, 1)
		ui.stopSilently()
	})
	return nil
}

func (ui *mainUI) pageConfig() TabPage {
	return TabPage{
		Title:  "任务配置",
		Layout: VBox{},
		Children: []Widget{
			GroupBox{
				Title:  "目标资产",
				Layout: VBox{},
				Children: []Widget{
					Label{Text: "每行一个目标，支持域名与 IP（CIDR 在 M2 展开）"},
					TextEdit{
						AssignTo: &ui.teTargets,
						VScroll:  true,
						MinSize:  Size{Height: 120},
						Text:     "example.com",
					},
				},
			},
			GroupBox{
				Title:  "扫描参数",
				Layout: Grid{Columns: 4},
				Children: []Widget{
					Label{Text: "端口策略"},
					ComboBox{
						AssignTo:              &ui.cbPort,
						Model:                 []string{"Web 常用端口（默认）", "Top 100", "Top 1000", "全端口 1-65535", "自定义"},
						CurrentIndex:          0,
						OnCurrentIndexChanged: ui.refreshPortHint,
					},
					Label{Text: "自定义端口"},
					LineEdit{AssignTo: &ui.leCustom, Text: "8080,9000-9100", OnTextChanged: ui.refreshPortHint},

					Label{Text: "扫描方式"},
					ComboBox{
						AssignTo:     &ui.cbMethod,
						Model:        []string{"TCP connect（推荐）", "SYN 半开（需管理员）"},
						CurrentIndex: 0,
					},
					Label{Text: "超时（秒）"},
					LineEdit{AssignTo: &ui.leTimeout, Text: "1"},

					Label{Text: "并发数"},
					LineEdit{AssignTo: &ui.leConc, Text: "1000"},
					Label{Text: "端口数量"},
					Label{AssignTo: &ui.lbPortHint, Text: "-"},

					Label{Text: "扫描深度"},
					ComboBox{
						AssignTo:     &ui.cbDepth,
						Model:        []string{"标准（low 及以上）", "快速（medium 及以上 + 高风险标签）", "完整（全模板 + 信息级）"},
						CurrentIndex: 0,
					},
					Label{Text: "最大主机数"},
					LineEdit{AssignTo: &ui.leMaxHosts, Text: "1024"},

					Label{Text: "请求速率（rps）"},
					LineEdit{AssignTo: &ui.leRate, Text: "150"},
					Label{Text: ""},
					Label{Text: ""},

					CheckBox{AssignTo: &ui.ckInfo, Text: "包含信息级结果", Checked: true},
					HSpacer{},
				},
			},
			VSpacer{},
			Label{Text: "提示：全端口与 SYN 半开会触发目标 IDS 告警，也会提高杀软对程序的敏感度。"},
		},
	}
}

func (ui *mainUI) pageAuth() TabPage {
	return TabPage{
		Title:  "认证 / 回连",
		Layout: VBox{},
		Children: []Widget{
			GroupBox{
				Title:  "认证凭据（仅随扫描请求发送，不回显、不入库）",
				Layout: Grid{Columns: 2},
				Children: []Widget{
					Label{Text: "Cookie"},
					TextEdit{AssignTo: &ui.teCookie, VScroll: true, MinSize: Size{Width: 400, Height: 56},
						Text: ""},
					Label{Text: "自定义 Header"},
					TextEdit{AssignTo: &ui.teAuthHdr, VScroll: true, MinSize: Size{Width: 400, Height: 56},
						Text: ""},
					Label{Text: "Basic 用户名 / 密码"},
					Composite{Layout: HBox{}, Children: []Widget{
						LineEdit{AssignTo: &ui.leBasicUser},
						LineEdit{AssignTo: &ui.leBasicPass, PasswordMode: true},
					}},
					Label{Text: "Bearer Token"},
					LineEdit{AssignTo: &ui.leBearer, PasswordMode: true},
				},
			},
			GroupBox{
				Title:  "本地回连监听（OAST / 带外检测，不依赖第三方平台）",
				Layout: Grid{Columns: 2},
				Children: []Widget{
					Label{Text: ""},
					CheckBox{AssignTo: &ui.ckOAST, Text: "启用回连检测（盲 SSRF / 盲 RCE / 盲 XSS 外带）"},
					Label{Text: "HTTP 监听端口"},
					LineEdit{AssignTo: &ui.leOASTPort, Text: "18989"},
					Label{Text: "回连地址"},
					LineEdit{AssignTo: &ui.leOASTAddr, Text: ""},
					Label{Text: ""},
					CheckBox{AssignTo: &ui.ckOASTDNS, Text: "同时监听 DNS 53/UDP（需管理员 + 端口空闲）"},
					Label{Text: ""},
					Label{AssignTo: &ui.lbOASTHint, Text: "回连地址留空则自动探测本机出口 IP；目标必须能访问该地址（公网扫描请填公网 IP 或映射域名）。"},
				},
			},
			VSpacer{},
		},
	}
}

func (ui *mainUI) pageProgress() TabPage {
	return TabPage{
		Title:  "扫描进度",
		Layout: VBox{},
		Children: []Widget{
			Composite{
				Layout: Grid{Columns: 2},
				Children: []Widget{
					Label{Text: "当前任务"},
					Label{AssignTo: &ui.lbTask, Text: "空闲"},
					Label{Text: "总进度"},
					ProgressBar{AssignTo: &ui.pb, MaxValue: 100},
				},
			},
			Label{AssignTo: &ui.lbCounts, Text: "严重 0 / 高危 0 / 中危 0 / 低危 0 / 信息 0"},
			TextEdit{
				AssignTo: &ui.teLog,
				ReadOnly: true,
				VScroll:  true,
				HScroll:  true,
				MinSize:  Size{Height: 400},
				Font:     Font{Family: "Consolas", PointSize: 9},
			},
		},
	}
}

func (ui *mainUI) pageResults() TabPage {
	return TabPage{
		Title:  "检测结果",
		Layout: VBox{},
		Children: []Widget{
			TableView{
				AssignTo:         &ui.tv,
				AlternatingRowBG: true,
				ColumnsOrderable: true,
				MultiSelection:   true,
				Columns: []TableViewColumn{
					{Title: "风险分", Width: 65},
					{Title: "等级", Width: 70},
					{Title: "类型", Width: 110},
					{Title: "标题", Width: 290},
					{Title: "资产", Width: 290},
					{Title: "CVE / 模板", Width: 170},
					{Title: "CVSS", Width: 60},
					{Title: "状态", Width: 70},
					{Title: "来源", Width: 150},
				},
				Model: ui.model,
			},
			Label{Text: "按风险分排序：严重度 45% + CVSS 25% + EPSS 20% + KEV 10%，再乘确认状态系数。"},
		},
	}
}

func (ui *mainUI) pageReport() TabPage {
	return TabPage{
		Title:  "漏洞报告",
		Layout: VBox{},
		Children: []Widget{
			GroupBox{
				Title:  "导出格式",
				Layout: HBox{},
				Children: []Widget{
					CheckBox{AssignTo: &ui.cbRepHTML, Text: "HTML", Checked: true},
					CheckBox{AssignTo: &ui.cbRepPDF, Text: "PDF"},
					CheckBox{AssignTo: &ui.cbRepDOCX, Text: "DOCX"},
					CheckBox{AssignTo: &ui.cbRepTXT, Text: "TXT（SRC 提交框直贴）", Checked: true},
					CheckBox{AssignTo: &ui.cbRepJSON, Text: "JSON"},
					HSpacer{},
				},
			},
			GroupBox{
				Title:  "敏感信息",
				Layout: Grid{Columns: 2},
				Children: []Widget{
					Label{Text: "脱敏档位"},
					ComboBox{
						AssignTo:     &ui.cbMask,
						Model:        []string{"替换为 ***（默认）", "不替换（原样保留）", "自定义规则（M4 提供）"},
						CurrentIndex: 0,
					},
					CheckBox{AssignTo: &ui.ckRaw, Text: "同时生成未脱敏副本（*_raw）"},
					CheckBox{AssignTo: &ui.ckShot, Text: "截图写入报告"},
				},
			},
			Composite{
				Layout: HBox{},
				Children: []Widget{
					PushButton{Text: "生成预览", OnClicked: ui.onPreview},
					PushButton{Text: "导出报告", OnClicked: ui.onExport},
					HSpacer{},
					Label{Text: "M4 起 PDF / DOCX 与 HTML 共用同一数据模型"},
				},
			},
			TextEdit{
				AssignTo: &ui.tePreview,
				ReadOnly: true,
				VScroll:  true,
				MinSize:  Size{Height: 300},
				Font:     Font{Family: "Consolas", PointSize: 9},
			},
		},
	}
}

func (ui *mainUI) pageVDB() TabPage {
	return TabPage{
		Title:  "漏洞库",
		Layout: VBox{},
		Children: []Widget{
			GroupBox{
				Title:  "自定义 nuclei 模板（自己的模板或第三方 POC 转换产物）",
				Layout: VBox{},
				Children: []Widget{
					Label{AssignTo: &ui.lbTplStat, Text: "-"},
					ListBox{AssignTo: &ui.lbTplList, MinSize: Size{Height: 70}},
					Composite{
						Layout: HBox{},
						Children: []Widget{
							PushButton{Text: "添加目录", OnClicked: ui.onAddTplDir},
							PushButton{Text: "添加文件", OnClicked: ui.onAddTplFile},
							PushButton{Text: "导入 POC 目录", OnClicked: ui.onImportPOCDir},
							PushButton{Text: "导入 POC 压缩包", OnClicked: ui.onImportPOCZip},
							PushButton{Text: "移除选中", OnClicked: ui.onRemoveTpl},
							PushButton{Text: "打开模板目录", OnClicked: ui.onOpenTplDir},
							HSpacer{},
						},
					},
				},
			},
			GroupBox{
				Title:  "自建漏洞库（JSON / YAML / JSONL，按路径与响应特征判定）",
				Layout: VBox{},
				Children: []Widget{
					Label{AssignTo: &ui.lbLibStat, Text: "-"},
					ListBox{AssignTo: &ui.lbLibList, MinSize: Size{Height: 70}},
					Composite{
						Layout: HBox{},
						Children: []Widget{
							PushButton{Text: "添加文件", OnClicked: ui.onAddLibFile},
							PushButton{Text: "添加目录", OnClicked: ui.onAddLibDir},
							PushButton{Text: "生成示例条目", OnClicked: ui.onGenSample},
							PushButton{Text: "移除选中", OnClicked: ui.onRemoveLib},
							PushButton{Text: "打开库目录", OnClicked: ui.onOpenLibDir},
							HSpacer{},
						},
					},
					Label{AssignTo: &ui.lbWarnStat, Text: ""},
				},
			},
			GroupBox{
				Title:  "远程 / 第三方漏洞库源",
				Layout: VBox{},
				Children: []Widget{
					Composite{
						Layout: HBox{},
						Children: []Widget{
							Label{Text: "地址"},
							LineEdit{AssignTo: &ui.leRemote, MinSize: Size{Width: 520}},
							PushButton{Text: "添加", OnClicked: ui.onAddRemote},
							PushButton{Text: "同步全部", OnClicked: ui.onSyncRemote},
							PushButton{Text: "移除选中", OnClicked: ui.onRemoveRemote},
						},
					},
					ListBox{AssignTo: &ui.lbRemoteList, MinSize: Size{Height: 54}},
					Label{AssignTo: &ui.lbSyncInfo, Text: ""},
				},
			},
			GroupBox{
				Title:  "扫描时行为",
				Layout: Grid{Columns: 2},
				Children: []Widget{
					CheckBox{AssignTo: &ui.ckVDB, Text: "启用自建库被动匹配（每服务最多发 N 个 GET，命中附证据）",
						OnCheckedChanged: func() { ui.vdbSave() }},
					LineEdit{AssignTo: &ui.leVDBProbe, Text: "200", OnEditingFinished: ui.vdbSave},
					Label{Text: "提示：库条目只做单次 GET 探测，不做破坏性验证；不确定的条目会被标为“疑似”。"},
					HSpacer{},
				},
			},
			VSpacer{},
		},
	}
}

// ---------- 辅助 ----------

func (ui *mainUI) setStatus(s string) {
	if ui.lbStatus != nil {
		ui.lbStatus.SetText(s)
	}
}

func (ui *mainUI) info(text string) {
	MsgBox("提示", text, MB_OK|MB_ICONINFORMATION)
}

func (ui *mainUI) logf(format string, a ...interface{}) {
	line := time.Now().Format("15:04:05") + "  " + fmt.Sprintf(format, a...)
	ui.logs = append(ui.logs, line)
	if len(ui.logs) > 2000 {
		ui.logs = ui.logs[len(ui.logs)-2000:]
	}
	if ui.teLog == nil {
		return
	}
	ui.teLog.SetText(strings.Join(ui.logs, "\r\n"))
	// 滚到底部
	ScrollToBottom(uintptr(ui.teLog.Handle()))
}

func (ui *mainUI) depthFromIndex(i int) string {
	switch i {
	case 1:
		return "fast"
	case 2:
		return "full"
	default:
		return "standard"
	}
}

func (ui *mainUI) presetFromIndex(i int) string {
	switch i {
	case 1:
		return scan.PresetTop100
	case 2:
		return scan.PresetTop1000
	case 3:
		return scan.PresetFull
	case 4:
		return scan.PresetCustom
	default:
		return scan.PresetWeb
	}
}

func (ui *mainUI) refreshPortHint() {
	if ui.cbPort == nil || ui.leCustom == nil || ui.lbPortHint == nil {
		return
	}
	ports, err := scan.ResolvePorts(ui.presetFromIndex(ui.cbPort.CurrentIndex()), ui.leCustom.Text())
	if err != nil {
		ui.lbPortHint.SetText("表达式错误")
		return
	}
	ui.lbPortHint.SetText(scan.DescribePorts(ports))
}

func (ui *mainUI) resetResults() {
	ui.model.Reset()
	ui.rowCount = 0
}

func (ui *mainUI) updateCounts(c map[string]int) {
	ui.lbCounts.SetText(fmt.Sprintf("严重 %d / 高危 %d / 中危 %d / 低危 %d / 信息 %d",
		c["严重"], c["高危"], c["中危"], c["低危"], c["信息"]))
}

// ---------- 动作 ----------

func (ui *mainUI) onStart() {
	if ui.running {
		ui.setStatus("任务正在运行")
		return
	}
	targets := parseTargets(ui.teTargets.Text())
	if len(targets) == 0 {
		ui.info("请先填写目标资产")
		return
	}
	ports, err := scan.ResolvePorts(ui.presetFromIndex(ui.cbPort.CurrentIndex()), ui.leCustom.Text())
	if err != nil {
		ui.info("端口配置错误：" + err.Error())
		return
	}
	timeout, err := strconv.Atoi(strings.TrimSpace(ui.leTimeout.Text()))
	if err != nil {
		ui.info("超时需为整数")
		return
	}
	conc, err := strconv.Atoi(strings.TrimSpace(ui.leConc.Text()))
	if err != nil {
		ui.info("并发需为整数")
		return
	}
	method := "connect"
	if ui.cbMethod.CurrentIndex() == 1 {
		method = "syn"
	}
	if method == "syn" && !ui.admin {
		ui.info("SYN 半开需要管理员权限：请用默认方式启动，或改用 TCP connect")
		return
	}

	maxHosts, _ := strconv.Atoi(strings.TrimSpace(ui.leMaxHosts.Text()))
	rate, _ := strconv.Atoi(strings.TrimSpace(ui.leRate.Text()))

	opts := scan.Options{
		Targets:     targets,
		Ports:       ports,
		Method:      method,
		TimeoutSec:  timeout,
		Concurrency: conc,
		Auth: scan.Auth{
			Cookie:    strings.TrimSpace(ui.teCookie.Text()),
			Headers:   splitHeaderLines(ui.teAuthHdr.Text()),
			BasicUser: strings.TrimSpace(ui.leBasicUser.Text()),
			BasicPass: ui.leBasicPass.Text(),
			Bearer:    strings.TrimSpace(ui.leBearer.Text()),
		},
		OASTEnabled: ui.ckOAST.Checked(),
		OASTPort:    atoiDefault(ui.leOASTPort.Text(), 18989),
		OASTAddress: strings.TrimSpace(ui.leOASTAddr.Text()),
		OASTDNS:     ui.ckOASTDNS.Checked(),
		LegacyOS:    ui.legacyOS,
		MaxHosts:    maxHosts,
		RateLimit:   rate,
		IncludeInfo: ui.ckInfo.Checked(),
		Depth:       ui.depthFromIndex(ui.cbDepth.CurrentIndex()),

		UserTemplateDirs: ui.vdbCfg.EffectiveTemplateDirs(),
		VDBEnabled:       ui.vdbCfg.UseOnScan && ui.ckVDB.Checked(),
		VDBDirs:          ui.vdbCfg.EffectiveLibraryDirs(ui.dataDir),
		VDBMaxProbes:     ui.vdbCfg.MaxProbesPerHost,
	}
	eng, err := scan.NewEngine(opts, ui.dataDir, func(s string) {
		if ui.mw != nil {
			ui.mw.Synchronize(func() { ui.logf("%s", s) })
		}
	})
	if err != nil {
		ui.info(err.Error())
		return
	}

	ui.resetResults()
	ui.running = true
	ui.acStart.SetEnabled(false)
	ui.acStop.SetEnabled(true)
	ui.pb.SetValue(0)
	ui.lbTask.SetText(fmt.Sprintf("%d 个目标 / %s", len(targets), scan.DescribePorts(ports)))
	ui.updateCounts(map[string]int{})
	ui.setStatus("扫描中…")
	ui.tabs.SetCurrentIndex(1)

	stop := make(chan struct{})
	ui.mu.Lock()
	ui.stopCh = stop
	ui.mu.Unlock()

	ui.logf("========================================")
	go func() {
		eng.Run(func(ev scan.Event) {
			if atomic.LoadInt32(&ui.closing) == 1 {
				return
			}
			ui.mw.Synchronize(func() {
				if atomic.LoadInt32(&ui.closing) == 1 {
					return
				}
				ui.handleEvent(ev)
			})
		}, stop)
		if atomic.LoadInt32(&ui.closing) == 0 {
			ui.mw.Synchronize(func() { ui.finishRun() })
		}
	}()
}

func (ui *mainUI) handleEvent(ev scan.Event) {
	switch ev.Kind {
	case "log":
		ui.logf("%s", ev.Msg)
	case "phase":
		ui.lbTask.SetText(ev.Phase)
		ui.pb.SetValue(ev.Percent)
		ui.setStatus("阶段：" + ev.Phase)
	case "port":
		if ev.Port != nil {
			ui.logf("  %s:%d 开放（%dms）", ev.Port.Host, ev.Port.Port, ev.Port.RTT.Milliseconds())
		}
	case "service":
		if ev.Service != nil && !ev.Service.IsHTTP && ev.Service.Banner == "" {
			ui.logf("  %s:%d 无响应特征", ev.Service.Host, ev.Service.Port)
		}
	case "progress":
		ui.pb.SetValue(ev.Percent)
		if ev.Counts != nil {
			ui.updateCounts(ev.Counts)
		}
	case "results":
		ui.model.SetAll(ev.Findings)
		ui.rowCount = len(ev.Findings)
		if len(ev.Findings) > 0 {
			ui.tabs.SetCurrentIndex(2)
		}
		if ev.Counts != nil {
			ui.updateCounts(ev.Counts)
		}
	case "finding":
		if ev.Finding != nil {
			ui.model.Add(*ev.Finding)
			ui.rowCount++
			if ui.rowCount == 1 {
				ui.tabs.SetCurrentIndex(2)
			}
		}
		if ev.Counts != nil {
			ui.updateCounts(ev.Counts)
		}
	case "done":
		if ev.Counts != nil {
			ui.updateCounts(ev.Counts)
		}
		if ev.Stats != nil {
			ui.logf("统计：%d 目标 / %d 开放端口 / %d HTTP 服务 / %d 条结果 / 耗时 %s / 引擎%s",
				ev.Stats.Hosts, ev.Stats.OpenPorts, ev.Stats.HTTPService, ev.Stats.Findings,
				ev.Stats.Elapsed.Round(time.Second), map[bool]string{true: "已使用", false: "未使用"}[ev.Stats.NucleiUsed])
		}
	}
}

func (ui *mainUI) finishRun() {
	ui.running = false
	ui.acStart.SetEnabled(true)
	ui.acStop.SetEnabled(false)
	ui.pb.SetValue(100)
	ui.setStatus(fmt.Sprintf("已完成，共 %d 条结果", ui.rowCount))
}

func (ui *mainUI) stopSilently() {
	ui.mu.Lock()
	defer ui.mu.Unlock()
	if ui.stopCh != nil {
		select {
		case <-ui.stopCh:
		default:
			close(ui.stopCh)
		}
	}
}

func (ui *mainUI) onStop() {
	ui.mu.Lock()
	defer ui.mu.Unlock()
	if ui.stopCh != nil {
		select {
		case <-ui.stopCh:
		default:
			close(ui.stopCh)
		}
	}
	ui.setStatus("正在停止…")
}

func (ui *mainUI) onRescan() {
	if ui.running {
		ui.info("任务进行中，请先停止")
		return
	}
	ui.onStart()
}

func (ui *mainUI) onUpdateLib() {
	if ui.running {
		ui.info("任务进行中，请先停止")
		return
	}
	n := scan.NewNuclei(ui.dataDir, func(s string) {
		if ui.mw != nil {
			ui.mw.Synchronize(func() { ui.logf("%s", s) })
		}
	})
	go func() {
		ui.mw.Synchronize(func() { ui.setStatus("检查 nuclei 引擎…") })
		if err := n.EnsureBinary(); err != nil {
			ui.mw.Synchronize(func() {
				ui.logf("引擎准备失败：%v", err)
				ui.setStatus("引擎准备失败")
			})
			return
		}
		ui.mw.Synchronize(func() { ui.setStatus("更新模板库…") })
		if err := n.UpdateTemplates(); err != nil {
			ui.mw.Synchronize(func() {
				ui.logf("模板更新失败：%v", err)
				ui.setStatus("模板更新失败")
			})
			return
		}
		if len(ui.vdbCfg.RemoteSources) > 0 {
			ui.mw.Synchronize(func() { ui.setStatus("同步远程漏洞库…") })
			res := vdb.SyncRemote(ui.vdbCfg.RemoteSources, ui.dataDir, func(s string) {
				ui.mw.Synchronize(func() { ui.logf("%s", s) })
			})
			for _, f := range res.Failures {
				ui.mw.Synchronize(func() { ui.logf("  ✗ %s", f) })
			}
			ui.mw.Synchronize(func() {
				ui.vdbCfg = vdb.LoadConfig(ui.dataDir)
				ui.refreshVDB()
				ui.logf("远程漏洞库同步：新增 %d 条", res.Entries)
			})
		}
		ui.mw.Synchronize(func() { ui.setStatus("引擎、模板库与漏洞库已就绪") })
	}()
}

func (ui *mainUI) onPreview() {
	findings := ui.model.Items()
	if len(findings) == 0 {
		ui.info("还没有扫描结果")
		return
	}
	masked := ui.cbMask.CurrentIndex() != 1
	ui.tePreview.SetText(report.PlainText(findings, masked))
}

func (ui *mainUI) onExport() {
	findings := ui.model.Items()
	if len(findings) == 0 {
		ui.info("还没有扫描结果，无法导出")
		return
	}
	formats := report.Formats{
		HTML: ui.cbRepHTML.Checked(),
		PDF:  ui.cbRepPDF.Checked(),
		DOCX: ui.cbRepDOCX.Checked(),
		TXT:  ui.cbRepTXT.Checked(),
		JSON: ui.cbRepJSON.Checked(),
	}
	if !formats.Any() {
		ui.info("请至少勾选一种导出格式")
		return
	}
	masked := ui.cbMask.CurrentIndex() != 1
	outDir, written, err, warns := report.Write(ui.dataDir, findings, formats, masked, ui.ckRaw.Checked())
	if err != nil {
		ui.info("导出失败：" + err.Error())
		return
	}
	for _, w := range warns {
		ui.logf("! %s", w)
	}
	ui.logf("报告已导出到 %s（%d 个文件）", outDir, len(written))
	for _, f := range written {
		ui.logf("  %s", f)
	}
	ui.setStatus("报告已导出：" + outDir)
	if ui.tePreview != nil {
		ui.tePreview.SetText(report.PlainText(findings, masked))
	}
}

func splitHeaderLines(raw string) []string {
	var out []string
	for _, ln := range strings.Split(raw, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") || !strings.Contains(ln, ":") {
			continue
		}
		out = append(out, ln)
	}
	return out
}

func atoiDefault(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func parseTargets(raw string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		s = strings.TrimPrefix(s, "https://")
		s = strings.TrimPrefix(s, "http://")
		if i := strings.IndexAny(s, "/?#"); i >= 0 {
			s = s[:i]
		}
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
