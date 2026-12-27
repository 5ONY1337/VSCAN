//go:build windows

package scan

import "syscall"

// hideWindowSysProcAttr 让子进程不弹黑色控制台窗口
func hideWindowSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true}
}
