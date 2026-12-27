package report

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// 用系统自带 Chromium / Edge 的无头模式把报告 HTML 打成 PDF（不引入任何第三方运行时，也不外传内容）
func htmlToPDF(htmlPath, pdfPath string) error {
	bins := browserCandidates()
	if len(bins) == 0 {
		return fmt.Errorf("未找到 Edge / Chrome / Chromium，无法生成 PDF（HTML 报告可直接用浏览器打印为 PDF）")
	}

	tmpProfile, err := os.MkdirTemp("", "vscan-pdf-*")
	if err != nil {
		tmpProfile = filepath.Join(os.TempDir(), "vscan-pdf")
		_ = os.MkdirAll(tmpProfile, 0o755)
	}
	defer os.RemoveAll(tmpProfile)

	abs, err := filepath.Abs(htmlPath)
	if err != nil {
		return err
	}
	fileURL := "file:///" + filepath.ToSlash(abs)

	var lastErr error
	for _, bin := range bins {
		args := []string{
			"--headless=new",
			"--disable-gpu",
			"--no-first-run",
			"--no-default-browser-check",
			"--disable-extensions",
			"--virtual-time-budget=3000",
			"--print-to-pdf-no-header",
			"--no-pdf-header-footer",
			"--disable-features=PrintHeaderFooter",
			"--print-to-pdf=" + pdfPath,
			"--user-data-dir=" + tmpProfile,
			fileURL,
		}
		if runtime.GOOS == "linux" && os.Geteuid() == 0 {
			args = append([]string{"--no-sandbox"}, args...)
		}
		cmd := exec.Command(bin, args...)
		cmd.SysProcAttr = hiddenProcAttr()
		cmd.Stdout, cmd.Stderr = nil, nil
		done := make(chan error, 1)
		if err := cmd.Start(); err != nil {
			lastErr = err
			continue
		}
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(45 * time.Second):
			_ = cmd.Process.Kill()
			lastErr = fmt.Errorf("浏览器打印超时")
			continue
		}
		if st, err := os.Stat(pdfPath); err == nil && st.Size() > 2048 {
			return nil
		}
		lastErr = fmt.Errorf("%s 未产出有效 PDF", filepath.Base(bin))
	}
	return lastErr
}

func browserCandidates() []string {
	var out []string
	add := func(p string) {
		if p == "" {
			return
		}
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		}
	}
	if runtime.GOOS == "windows" {
		pf := os.Getenv("ProgramFiles")
		pf86 := os.Getenv("ProgramFiles(x86)")
		local := os.Getenv("LOCALAPPDATA")
		for _, base := range []string{pf86, pf} {
			if base == "" {
				continue
			}
			add(filepath.Join(base, `Microsoft\Edge\Application\msedge.exe`))
			add(filepath.Join(base, `Google\Chrome\Application\chrome.exe`))
		}
		if local != "" {
			add(filepath.Join(local, `Google\Chrome\Application\chrome.exe`))
			add(filepath.Join(local, `Microsoft\Edge\Application\msedge.exe`))
		}
	}
	if runtime.GOOS == "darwin" {
		add("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
		add("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge")
	}
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "microsoft-edge"} {
		if p, err := exec.LookPath(name); err == nil {
			out = append(out, p)
		}
	}
	// 去重
	seen := map[string]bool{}
	uniq := out[:0]
	for _, p := range out {
		if !seen[strings.ToLower(p)] {
			seen[strings.ToLower(p)] = true
			uniq = append(uniq, p)
		}
	}
	return uniq
}
