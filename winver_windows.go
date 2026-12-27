//go:build windows

package main

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// windowsVersion 读注册表判断系统版本，兼容 Win7（无 CurrentMajorVersionNumber）
func windowsVersion() (major int, text string) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return 10, "未知"
	}
	defer k.Close()

	if v, _, err := k.GetIntegerValue("CurrentMajorVersionNumber"); err == nil && v > 0 {
		minor, _, _ := k.GetIntegerValue("CurrentMinorVersionNumber")
		build, _, _ := k.GetStringValue("CurrentBuild")
		name, _, _ := k.GetStringValue("ProductName")
		return int(v), fmt.Sprintf("%s（%d.%d.%s）", strings.TrimSpace(name), v, minor, build)
	}

	ver, _, err := k.GetStringValue("CurrentVersion")
	if err != nil || ver == "" {
		return 6, "Windows（版本未知）"
	}
	name, _, _ := k.GetStringValue("ProductName")
	parts := strings.Split(ver, ".")
	major = 6
	if len(parts) > 0 {
		fmt.Sscanf(parts[0], "%d", &major)
	}
	return major, fmt.Sprintf("%s（%s）", strings.TrimSpace(name), ver)
}
