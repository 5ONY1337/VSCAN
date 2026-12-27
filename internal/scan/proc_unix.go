//go:build !windows

package scan

import "syscall"

func hideWindowSysProcAttr() *syscall.SysProcAttr {
	return nil
}
