package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"vscan/internal/vdb"

	"github.com/lxn/walk"
)

// 漏洞库页的所有交互：配置持久化、目录/文件增删、POC 导入、远程同步。

func (ui *mainUI) vdbSave() {
	if ui.mw == nil {
		return
	}
	if ui.leVDBProbe != nil {
		ui.vdbCfg.MaxProbesPerHost = atoiDefault(ui.leVDBProbe.Text(), 200)
	}
	if ui.ckVDB != nil {
		ui.vdbCfg.UseOnScan = ui.ckVDB.Checked()
	}
	if err := ui.vdbCfg.Save(ui.dataDir); err != nil {
		ui.logf("! 漏洞库配置保存失败：%v", err)
	}
}

func (ui *mainUI) refreshVDB() {
	if ui.lbTplList == nil {
		return
	}
	ui.lbTplList.SetModel(append([]string{}, ui.vdbCfg.TemplateDirs...))
	ui.lbLibList.SetModel(append([]string{}, ui.vdbCfg.EffectiveLibraryDirs(ui.dataDir)...))
	ui.lbRemoteList.SetModel(append([]string{}, ui.vdbCfg.RemoteSources...))

	ui.ckVDB.SetChecked(ui.vdbCfg.UseOnScan)
	ui.leVDBProbe.SetText(strconv.Itoa(ui.vdbCfg.MaxProbesPerHost))

	tpl := 0
	for _, d := range ui.vdbCfg.TemplateDirs {
		tpl += countTemplateFiles(d)
	}
	ui.lbTplStat.SetText(fmt.Sprintf("自定义模板：%d 个 YAML 文件，%d 个来源位置（内置模板由 nuclei 模板库提供）",
		tpl, len(ui.vdbCfg.TemplateDirs)))

	st := vdb.StatsOf(ui.vdbCfg.EffectiveLibraryDirs(ui.dataDir))
	ui.lbLibStat.SetText(fmt.Sprintf("自建库：%d 条，%d 个文件 ｜ 严重 %d / 高危 %d / 中危 %d / 低危 %d / 信息 %d",
		st.Entries, st.Files,
		st.BySeverity["严重"], st.BySeverity["高危"], st.BySeverity["中危"],
		st.BySeverity["低危"], st.BySeverity["信息"]))
	if st.Warnings > 0 {
		ui.lbWarnStat.SetText(fmt.Sprintf("! %d 个文件解析失败或条目非法，详见日志", st.Warnings))
	} else {
		ui.lbWarnStat.SetText("")
	}
	if ui.vdbCfg.LastSync != "" {
		ui.lbSyncInfo.SetText("上次同步：" + ui.vdbCfg.LastSync)
	} else {
		ui.lbSyncInfo.SetText("尚未同步远程源")
	}
}

func countTemplateFiles(p string) int {
	n := 0
	st, err := os.Stat(p)
	if err != nil {
		return 0
	}
	if !st.IsDir() {
		low := strings.ToLower(p)
		if strings.HasSuffix(low, ".yaml") || strings.HasSuffix(low, ".yml") {
			return 1
		}
		return 0
	}
	_ = filepath.Walk(p, func(fp string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		low := strings.ToLower(fp)
		if strings.HasSuffix(low, ".yaml") || strings.HasSuffix(low, ".yml") {
			n++
		}
		return nil
	})
	return n
}

func appendUnique(in []string, s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return in
	}
	for _, x := range in {
		if strings.EqualFold(x, s) {
			return in
		}
	}
	return append(in, s)
}

func removeAt(in []string, i int) []string {
	if i < 0 || i >= len(in) {
		return in
	}
	out := make([]string, 0, len(in)-1)
	out = append(out, in[:i]...)
	out = append(out, in[i+1:]...)
	return out
}

// ---------- 模板 ----------

func (ui *mainUI) onAddTplDir() {
	dlg := new(walk.FileDialog)
	dlg.Title = "选择 nuclei 模板目录（可直接放自己的 *.yaml 模板）"
	ok, err := dlg.ShowBrowseFolder(ui.mw)
	if err != nil {
		ui.info("打开目录选择失败：" + err.Error())
		return
	}
	if !ok {
		return
	}
	ui.vdbCfg.TemplateDirs = appendUnique(ui.vdbCfg.TemplateDirs, dlg.FilePath)
	ui.vdbSave()
	ui.refreshVDB()
	ui.logf("已添加模板目录：%s", dlg.FilePath)
}

func (ui *mainUI) onAddTplFile() {
	dlg := new(walk.FileDialog)
	dlg.Title = "选择模板文件"
	dlg.Filter = "YAML 模板 (*.yaml;*.yml)|*.yaml;*.yml|所有文件 (*.*)|*.*"
	ok, err := dlg.ShowOpen(ui.mw)
	if err != nil {
		ui.info("打开文件选择失败：" + err.Error())
		return
	}
	if !ok {
		return
	}
	ui.vdbCfg.TemplateDirs = appendUnique(ui.vdbCfg.TemplateDirs, dlg.FilePath)
	ui.vdbSave()
	ui.refreshVDB()
	ui.logf("已添加模板文件：%s", dlg.FilePath)
}

func (ui *mainUI) onImportPOCDir() {
	dlg := new(walk.FileDialog)
	dlg.Title = "选择第三方 POC 所在目录（xray / afrog / nuclei 均可）"
	ok, err := dlg.ShowBrowseFolder(ui.mw)
	if err != nil {
		ui.info("打开目录选择失败：" + err.Error())
		return
	}
	if !ok {
		return
	}
	ui.importPOC([]string{dlg.FilePath})
}

func (ui *mainUI) onImportPOCZip() {
	dlg := new(walk.FileDialog)
	dlg.Title = "选择 POC 压缩包"
	dlg.Filter = "压缩包 (*.zip)|*.zip|所有文件 (*.*)|*.*"
	ok, err := dlg.ShowOpen(ui.mw)
	if err != nil {
		ui.info("打开文件选择失败：" + err.Error())
		return
	}
	if !ok {
		return
	}
	ui.importPOC([]string{dlg.FilePath})
}

func (ui *mainUI) importPOC(srcs []string) {
	out := vdb.TemplatesDir(ui.dataDir)
	ui.setStatus("正在导入 POC…")
	res := vdb.ImportPaths(srcs, out)
	ui.logf("POC 导入：nuclei 模板直通 %d 个，转换成功 %d 个", res.Nuclei, res.Converted)
	for _, f := range res.Written {
		ui.logf("  → %s", f)
	}
	for _, s := range res.Skipped {
		ui.logf("  跳过：%s", s)
	}
	ui.vdbCfg.TemplateDirs = appendUnique(ui.vdbCfg.TemplateDirs, out)
	ui.vdbSave()
	ui.refreshVDB()
	ui.setStatus(fmt.Sprintf("POC 导入完成：转换 %d 个，跳过 %d 个", res.Converted+res.Nuclei, len(res.Skipped)))
	if res.Converted+res.Nuclei == 0 {
		ui.info("没有可用的 POC 被导入，具体原因见日志。\n\n支持的格式：nuclei 模板、xray POC、afrog POC（YAML）。")
	}
}

func (ui *mainUI) onRemoveTpl() {
	i := -1
	if ui.lbTplList != nil {
		i = ui.lbTplList.CurrentIndex()
	}
	if i < 0 || i >= len(ui.vdbCfg.TemplateDirs) {
		ui.info("请先在列表里选中一项")
		return
	}
	removed := ui.vdbCfg.TemplateDirs[i]
	ui.vdbCfg.TemplateDirs = removeAt(ui.vdbCfg.TemplateDirs, i)
	ui.vdbSave()
	ui.refreshVDB()
	ui.logf("已移除模板来源：%s（文件仍在磁盘上，未删除）", removed)
}

func (ui *mainUI) onOpenTplDir() {
	ui.openPath(vdb.TemplatesDir(ui.dataDir))
}

// ---------- 自建库 ----------

func (ui *mainUI) onAddLibFile() {
	dlg := new(walk.FileDialog)
	dlg.Title = "选择漏洞库文件"
	dlg.Filter = "漏洞库 (*.json;*.jsonl;*.yaml;*.yml)|*.json;*.jsonl;*.yaml;*.yml|所有文件 (*.*)|*.*"
	ok, err := dlg.ShowOpen(ui.mw)
	if err != nil {
		ui.info("打开文件选择失败：" + err.Error())
		return
	}
	if !ok {
		return
	}
	ui.vdbCfg.LibraryDirs = appendUnique(ui.vdbCfg.LibraryDirs, dlg.FilePath)
	ui.vdbSave()
	ui.refreshVDB()
	ui.checkLibrary(dlg.FilePath)
}

func (ui *mainUI) onAddLibDir() {
	dlg := new(walk.FileDialog)
	dlg.Title = "选择漏洞库目录"
	ok, err := dlg.ShowBrowseFolder(ui.mw)
	if err != nil {
		ui.info("打开目录选择失败：" + err.Error())
		return
	}
	if !ok {
		return
	}
	ui.vdbCfg.LibraryDirs = appendUnique(ui.vdbCfg.LibraryDirs, dlg.FilePath)
	ui.vdbSave()
	ui.refreshVDB()
	ui.checkLibrary(dlg.FilePath)
}

func (ui *mainUI) checkLibrary(path string) {
	lib := vdb.LoadDirs([]string{path})
	ui.logf("库检查：%s → %d 条可用条目", path, len(lib.Entries))
	for _, w := range lib.Warnings {
		ui.logf("  ! %s", w)
	}
}

func (ui *mainUI) onRemoveLib() {
	i := -1
	if ui.lbLibList != nil {
		i = ui.lbLibList.CurrentIndex()
	}
	list := ui.vdbCfg.EffectiveLibraryDirs(ui.dataDir)
	if i < 0 || i >= len(list) {
		ui.info("请先在列表里选中一项")
		return
	}
	target := list[i]
	ui.vdbCfg.LibraryDirs = removeAt(ui.vdbCfg.LibraryDirs, idxOf(ui.vdbCfg.LibraryDirs, target))
	ui.vdbSave()
	ui.refreshVDB()
	ui.logf("已移除库来源：%s（文件仍在磁盘上，未删除）", target)
}

func idxOf(list []string, s string) int {
	for i, x := range list {
		if strings.EqualFold(x, s) {
			return i
		}
	}
	return -1
}

func (ui *mainUI) onOpenLibDir() {
	ui.openPath(vdb.LibraryDir(ui.dataDir))
}

// 生成一份示例条目，降低“自己写库”的上手成本
func (ui *mainUI) onGenSample() {
	dir := vdb.LibraryDir(ui.dataDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		ui.info("目录创建失败：" + err.Error())
		return
	}
	dst := filepath.Join(dir, "示例条目.json")
	if _, err := os.Stat(dst); err == nil {
		ui.info("示例条目已存在：\n" + dst)
		return
	}
	sample := `[
  {
    "id": "demo-admin-page",
    "name": "管理后台直接暴露（示例）",
    "severity": "中危",
    "tags": ["panel", "exposure"],
    "match": {
      "path": ["/admin"],
      "status": [200],
      "body_contains": ["后台管理"],
      "title_regex": ["(?i)admin|后台"]
    },
    "remediation": "管理后台限制来源 IP，加二次认证，改默认路径。",
    "references": ["https://example.com/notice"],
    "repro": "浏览器访问 /admin，出现后台登录页即成立。"
  }
]`
	if err := os.WriteFile(dst, []byte(sample), 0o644); err != nil {
		ui.info("写入失败：" + err.Error())
		return
	}
	ui.vdbCfg.LibraryDirs = appendUnique(ui.vdbCfg.LibraryDirs, dir)
	ui.vdbSave()
	ui.refreshVDB()
	ui.logf("已生成示例条目：%s", dst)
	ui.info("示例条目已写入：\n" + dst + "\n\n改 id / name / match 就能变成自己的条目，支持 json / yaml / jsonl。")
}

// ---------- 远程源 ----------

func (ui *mainUI) onAddRemote() {
	addr := strings.TrimSpace(ui.leRemote.Text())
	if addr == "" {
		ui.info("请先填写远程库地址（http/https）")
		return
	}
	if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
		ui.info("地址需以 http:// 或 https:// 开头")
		return
	}
	ui.vdbCfg.RemoteSources = appendUnique(ui.vdbCfg.RemoteSources, addr)
	ui.vdbSave()
	ui.refreshVDB()
	ui.leRemote.SetText("")
	ui.logf("已添加远程库源：%s", addr)
}

func (ui *mainUI) onRemoveRemote() {
	i := -1
	if ui.lbRemoteList != nil {
		i = ui.lbRemoteList.CurrentIndex()
	}
	if i < 0 || i >= len(ui.vdbCfg.RemoteSources) {
		ui.info("请先在列表里选中一项")
		return
	}
	removed := ui.vdbCfg.RemoteSources[i]
	ui.vdbCfg.RemoteSources = removeAt(ui.vdbCfg.RemoteSources, i)
	ui.vdbSave()
	ui.refreshVDB()
	ui.logf("已移除远程源：%s", removed)
}

func (ui *mainUI) onSyncRemote() {
	if ui.running {
		ui.info("任务进行中，请先停止")
		return
	}
	if len(ui.vdbCfg.RemoteSources) == 0 {
		ui.info("还没有配置远程库源")
		return
	}
	sources := append([]string{}, ui.vdbCfg.RemoteSources...)
	ui.setStatus("同步远程漏洞库…")
	go func() {
		res := vdb.SyncRemote(sources, ui.dataDir, func(s string) {
			if ui.mw != nil {
				ui.mw.Synchronize(func() { ui.logf("%s", s) })
			}
		})
		ui.mw.Synchronize(func() {
			for _, s := range res.Saved {
				ui.logf("  ✓ %s", s)
			}
			for _, f := range res.Failures {
				ui.logf("  ✗ %s", f)
			}
			ui.logf("远程同步完成：新增 %d 条，失败 %d 个源", res.Entries, len(res.Failures))
			ui.vdbCfg = vdb.LoadConfig(ui.dataDir)
			ui.refreshVDB()
			ui.setStatus(fmt.Sprintf("远程同步完成，新增 %d 条", res.Entries))
		})
	}()
}

func (ui *mainUI) openPath(p string) {
	if err := os.MkdirAll(p, 0o755); err != nil {
		ui.logf("! 目录创建失败：%v", err)
	}
	openWithShell(p)
}
