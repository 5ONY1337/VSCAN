package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/lxn/walk"
)

const appVersion = "0.8.0"

func hasArg(name string) bool {
	for _, a := range os.Args[1:] {
		if a == name {
			return true
		}
	}
	return false
}

func main() {
	// 1) 工作目录固定到 exe 所在目录。
	//    提权后 CurrentDirectory 会变成 system32，不修正会读不到同级的 data 目录。
	exePath, exeErr := os.Executable()
	exeDir := "."
	if exeErr == nil {
		exeDir = filepath.Dir(exePath)
		_ = os.Chdir(exeDir)
	}

	// 2) 默认提权：非管理员时用 ShellExecuteW("runas") 重启自身。
	//    --no-elevate 可降权运行，--elevated 防止循环提权。
	admin := IsAdmin()
	elevationDeclined := false
	if !admin && !hasArg("--elevated") && !hasArg("--no-elevate") {
		started, err := ElevateSelf()
		if err != nil {
			if err.Error() == "cancelled" {
				elevationDeclined = true
			} else {
				MsgBox("提权失败", "无法以管理员身份启动：\n"+err.Error()+
					"\n\n程序将以普通权限继续运行（SYN 扫描、53 端口回连不可用）。",
					MB_OK|MB_ICONWARNING)
			}
		}
		if started {
			return
		}
	}

	// 3) 数据目录：exe 同级优先，不可写回落 %ProgramData%\vscan\data
	dataDir, fellBack := ResolveDataDir(exeDir)

	walk.App().SetOrganizationName("vscan")
	walk.App().SetProductName("vscan")

	winMajor, winText := windowsVersion()
	ui := &mainUI{
		dataDir:      dataDir,
		dataFellBack: fellBack,
		admin:        admin,
		exeDir:       exeDir,
		osText:       winText,
		legacyOS:     winMajor < 10,
		model:        &findingModel{},
	}
	if err := ui.create(); err != nil {
		MsgBox("启动失败", fmt.Sprintf("界面初始化失败：\n%v", err), MB_OK|MB_ICONERROR)
		os.Exit(1)
	}

	ui.logf("vscan %s 启动", appVersion)
	ui.logf("工作目录：%s", exeDir)
	ui.logf("数据目录：%s%s", dataDir, map[bool]string{true: "（回落，exe 目录不可写）", false: ""}[fellBack])
	if admin {
		ui.logf("权限：管理员（SYN 半开扫描、53 端口回连可用）")
	} else if elevationDeclined {
		ui.logf("权限：普通用户（已取消提权，SYN 与 53 端口回连不可用）")
	} else {
		ui.logf("权限：普通用户（--no-elevate 模式）")
	}
	ui.logf("M2：真实端口探测 + 服务指纹 + nuclei 模板检测（引擎与模板库自动下载）")
	ui.setStatus("就绪")

	ui.mw.Run()
}

// buildStamp 由 -ldflags -X 注入
var buildStamp = "dev"
