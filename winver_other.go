//go:build !windows

package main

func windowsVersion() (int, string) { return 10, "非 Windows 环境" }
