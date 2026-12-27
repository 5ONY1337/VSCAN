package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32  = windows.NewLazySystemDLL("user32.dll")
	shell32 = windows.NewLazySystemDLL("shell32.dll")

	procMessageBoxW   = user32.NewProc("MessageBoxW")
	procPostMessageW  = user32.NewProc("PostMessageW")
	procShellExecuteW = shell32.NewProc("ShellExecuteW")
	procIsUserAnAdmin = shell32.NewProc("IsUserAnAdmin")
)

// IsAdmin 当前进程是否已提权
func IsAdmin() bool {
	r, _, _ := procIsUserAnAdmin.Call()
	return r != 0
}

// ScrollToBottom 把多行编辑框滚到底部
func ScrollToBottom(hwnd uintptr) {
	procPostMessageW.Call(hwnd, 0x0115 /* WM_VSCROLL */, 7 /* SB_BOTTOM */, 0)
}

// MsgBox 在 walk 初始化之前也能弹窗
func MsgBox(title, text string, flags uint32) int {
	t, _ := windows.UTF16PtrFromString(title)
	b, _ := windows.UTF16PtrFromString(text)
	r, _, _ := procMessageBoxW.Call(0,
		uintptr(unsafe.Pointer(b)),
		uintptr(unsafe.Pointer(t)),
		uintptr(flags))
	return int(r)
}

const (
	MB_OK              = 0x00000000
	MB_ICONERROR       = 0x00000010
	MB_ICONWARNING     = 0x00000030
	MB_ICONINFORMATION = 0x00000040
)

// ElevateSelf 以管理员身份重启自身；返回 (是否已拉起, 错误)
func ElevateSelf() (bool, error) {
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	args := append([]string{}, os.Args[1:]...)
	args = append(args, "--elevated")

	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(quoteArgs(args))
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))

	const swShowNormal = 1
	r, _, e := procShellExecuteW.Call(0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)),
		uintptr(unsafe.Pointer(dir)),
		swShowNormal)

	if r <= 32 {
		// 5 = 被拒绝(用户点了否)，ERROR_CANCELLED = 1223
		if r == 5 || (e != nil && strings.Contains(e.Error(), "1223")) {
			return false, fmt.Errorf("cancelled")
		}
		return false, fmt.Errorf("ShellExecuteW 返回 %d: %v", r, e)
	}
	return true, nil
}

func quoteArgs(args []string) string {
	parts := make([]string, 0, len(args))
	for _, a := range args {
		if a == "" || strings.ContainsAny(a, " \t") {
			parts = append(parts, `"`+strings.ReplaceAll(a, `"`, `\"`)+`"`)
			continue
		}
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
}

// openWithShell 用系统默认程序打开目录或文件
func openWithShell(target string) {
	p, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return
	}
	procShellExecuteW.Call(0, 0, uintptr(unsafe.Pointer(p)), 0, 0, 1)
}

// ResolveDataDir exe 同级 data 优先，不可写则回落 %ProgramData%\vscan\data
func ResolveDataDir(exeDir string) (string, bool) {
	primary := filepath.Join(exeDir, "data")
	if err := ensureWritable(primary); err == nil {
		return primary, false
	}
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	fallback := filepath.Join(pd, "vscan", "data")
	_ = ensureWritable(fallback)
	return fallback, true
}

func ensureWritable(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	probe := filepath.Join(dir, ".write_test")
	if err := os.WriteFile(probe, []byte("ok"), 0o644); err != nil {
		return err
	}
	_ = os.Remove(probe)
	return nil
}
