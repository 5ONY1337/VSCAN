package scan

import (
	"archive/zip"
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const nucleiVersion = "v3.11.1"

var downloadMirrors = []string{
	"", // 官方源
	"https://ghproxy.net/",
	"https://gh-proxy.com/",
	"https://ghfast.top/",
}

type Nuclei struct {
	BinPath     string
	TemplateDir string
	Version     string
	emit        func(string)
}

func NewNuclei(dataDir string, emit func(string)) *Nuclei {
	bin := "nuclei"
	if runtime.GOOS == "windows" {
		bin = "nuclei.exe"
	}
	return &Nuclei{
		BinPath:     filepath.Join(dataDir, "bin", bin),
		TemplateDir: filepath.Join(dataDir, "templates"),
		Version:     nucleiVersion,
		emit:        emit,
	}
}

func (n *Nuclei) log(format string, a ...interface{}) {
	if n.emit != nil {
		n.emit(fmt.Sprintf(format, a...))
	}
}

func (n *Nuclei) Ready() bool {
	st, err := os.Stat(n.BinPath)
	return err == nil && st.Size() > 0
}

func (n *Nuclei) TemplatesReady() bool {
	return n.CountTemplates() >= 100
}

// ---------- 安装 ----------

func (n *Nuclei) EnsureBinary() error {
	if n.Ready() {
		n.log("nuclei 引擎已就绪：%s（%s）", n.BinPath, n.Version)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(n.BinPath), 0o755); err != nil {
		return err
	}

	ver := strings.TrimPrefix(n.Version, "v")
	asset := fmt.Sprintf("nuclei_%s_%s_%s.zip", ver, runtime.GOOS, runtime.GOARCH)
	sumAsset := fmt.Sprintf("nuclei_%s_checksums.txt", ver)
	base := fmt.Sprintf("https://github.com/projectdiscovery/nuclei/releases/download/%s/", n.Version)

	n.log("开始下载 nuclei 引擎 %s（约 45MB）…", n.Version)

	sumBody, err := fetchWithMirrors(base + sumAsset)
	if err != nil {
		return fmt.Errorf("获取校验文件失败: %w", err)
	}
	wantSum := parseChecksum(string(sumBody), asset)
	if wantSum == "" {
		return fmt.Errorf("校验文件中找不到 %s 的哈希", asset)
	}

	zipBody, err := fetchWithMirrors(base + asset)
	if err != nil {
		return fmt.Errorf("下载引擎失败: %w", err)
	}
	got := sha256.Sum256(zipBody)
	if hex.EncodeToString(got[:]) != wantSum {
		return fmt.Errorf("引擎哈希校验失败（期望 %s，实际 %x）", wantSum[:12], got[:6])
	}
	n.log("哈希校验通过：%s", wantSum[:16])

	tmpZip := filepath.Join(os.TempDir(), "vscan-nuclei.zip")
	if err := os.WriteFile(tmpZip, zipBody, 0o644); err != nil {
		return err
	}
	defer os.Remove(tmpZip)

	if err := extractBinary(tmpZip, n.BinPath); err != nil {
		return fmt.Errorf("解压失败: %w", err)
	}
	n.log("nuclei 引擎安装完成：%s", n.BinPath)
	return nil
}

func fetchWithMirrors(url string) ([]byte, error) {
	var lastErr error
	for _, prefix := range downloadMirrors {
		full := prefix + url
		body, err := fetch(full)
		if err == nil && len(body) > 0 {
			return body, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func fetch(url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vscan/0.2")
	client := &http.Client{Timeout: 10 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 256<<20))
}

func parseChecksum(text, asset string) string {
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[1] == asset {
			return strings.ToLower(f[0])
		}
	}
	return ""
}

func extractBinary(zipPath, dst string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer r.Close()

	want := "nuclei"
	if runtime.GOOS == "windows" {
		want = "nuclei.exe"
	}
	for _, f := range r.File {
		if filepath.Base(f.Name) != want {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		defer rc.Close()

		tmp := dst + ".tmp"
		out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, rc); err != nil {
			out.Close()
			return err
		}
		out.Close()
		return os.Rename(tmp, dst)
	}
	return fmt.Errorf("压缩包内未找到 %s", want)
}

// ---------- 扫描 ----------

type NucleiRunOptions struct {
	TimeoutSec   int
	RateLimit    int
	Concurrency  int
	ExcludeTags  string
	IncludeInfo  bool
	Severity     string
	Tags         string
	Headers      []string
	TemplateDirs []string // 额外的模板目录（用户自定义 / 第三方转换产物）
}

type BatchProgress struct {
	Percent   int
	Matched   int
	Requests  int
	RPS       int
	Templates int
	Total     int
}

type nucleiJSON struct {
	TemplateID   string `json:"template-id"`
	MatcherName  string `json:"matcher-name"`
	Type         string `json:"type"`
	Host         string `json:"host"`
	MatchedAt    string `json:"matched-at"`
	IP           string `json:"ip"`
	CurlCommand  string `json:"curl-command"`
	TemplatePath string `json:"template-path"`
	Request      string `json:"request"`
	Response     string `json:"response"`
	Info         struct {
		Name           string   `json:"name"`
		Severity       string   `json:"severity"`
		Tags           []string `json:"tags"`
		Description    string   `json:"description"`
		Remediation    string   `json:"remediation"`
		Reference      []string `json:"reference"`
		Classification struct {
			CVEID     []string `json:"cve-id"`
			CWEID     []string `json:"cwe-id"`
			CVSSScore float64  `json:"cvss-score"`
		} `json:"classification"`
	} `json:"info"`
}

// ScanBatch 一次进程跑完所有目标：模板只加载一次，避免逐 URL 反复解析上万模板
func (n *Nuclei) ScanBatch(ctx context.Context, targets []string, listFile string,
	opt NucleiRunOptions, onFinding func(Finding),
	onProgress func(BatchProgress)) error {

	if !n.Ready() {
		return fmt.Errorf("nuclei 引擎未安装")
	}
	if len(targets) == 0 {
		return fmt.Errorf("没有可检测的目标")
	}
	if err := os.MkdirAll(filepath.Dir(listFile), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(listFile, []byte(strings.Join(targets, "\n")+"\n"), 0o644); err != nil {
		return err
	}

	args := []string{
		"-l", listFile,
		"-jsonl", "-silent", "-nc", "-no-color", "-duc",
		"-irr",
		"-timeout", fmt.Sprint(opt.TimeoutSec),
		"-retries", "1",
		"-rl", fmt.Sprint(opt.RateLimit),
		"-c", fmt.Sprint(opt.Concurrency),
		// 只跑 HTTP 协议模板：跳过 headless / code / dns / tcp，速度差十倍
		"-pt", "http",
		// 关掉 interactsh：OAST 模板在等回连，会把整轮拖到十几分钟
		"-ni",
		// 同一模板命中第一个匹配就停
		"-spm",
		"-sj", "-si", "3",
	}
	if n.TemplatesReady() {
		args = append(args, "-t", n.TemplateDir)
	}
	for _, d := range opt.TemplateDirs {
		if strings.TrimSpace(d) != "" {
			args = append(args, "-t", d)
		}
	}
	if opt.ExcludeTags != "" {
		args = append(args, "-etags", opt.ExcludeTags)
	}
	if !opt.IncludeInfo {
		args = append(args, "-es", "info")
	}
	if opt.Severity != "" {
		args = append(args, "-s", opt.Severity)
	}
	if opt.Tags != "" {
		args = append(args, "-tags", opt.Tags)
	}
	for _, h := range opt.Headers {
		args = append(args, "-H", h)
	}

	cmd := exec.CommandContext(ctx, n.BinPath, args...)
	cmd.SysProcAttr = hideWindowSysProcAttr()

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}

	// 统计流（progress）
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if !strings.HasPrefix(line, "{") {
				continue
			}
			var st struct {
				Percent   string `json:"percent"`
				Matched   string `json:"matched"`
				Requests  string `json:"requests"`
				RPS       string `json:"rps"`
				Templates int    `json:"templates"`
				Total     int    `json:"total"`
			}
			if json.Unmarshal([]byte(line), &st) != nil {
				continue
			}
			if onProgress == nil {
				continue
			}
			p, _ := strconv.Atoi(st.Percent)
			m, _ := strconv.Atoi(st.Matched)
			rq, _ := strconv.Atoi(st.Requests)
			rps, _ := strconv.Atoi(st.RPS)
			onProgress(BatchProgress{Percent: p, Matched: m, Requests: rq, RPS: rps,
				Templates: st.Templates, Total: st.Total})
		}
	}()

	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var r nucleiJSON
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			continue
		}
		if onFinding != nil {
			f := toFinding(r, "")
			f.Source = classifySource(r.TemplatePath, n.TemplateDir, opt.TemplateDirs)
			onFinding(f)
		}
	}
	wg.Wait()

	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if waitErr != nil {
		if ee, ok := waitErr.(*exec.ExitError); ok && ee.ExitCode() == 1 {
			return nil
		}
		return waitErr
	}
	return nil
}

// ScanURL 单目标封装
func (n *Nuclei) ScanURL(ctx context.Context, target string, opt NucleiRunOptions,
	onFinding func(Finding)) error {
	tmp := filepath.Join(os.TempDir(), "vscan-targets.txt")
	return n.ScanBatch(ctx, []string{target}, tmp, opt, onFinding, nil)
}

func toFinding(r nucleiJSON, fallbackURL string) Finding {
	f := Finding{
		Severity:    mapSeverity(r.Info.Severity),
		Category:    strings.Join(r.Info.Tags, ","),
		Title:       r.Info.Name,
		URL:         r.MatchedAt,
		CVE:         r.TemplateID,
		CVSS:        r.Info.Classification.CVSSScore,
		State:       "确认",
		TemplateID:  r.TemplateID,
		CurlCommand: r.CurlCommand,
		Description: r.Info.Description,
		Remediation: r.Info.Remediation,
		References:  r.Info.Reference,
		Request:     truncate(r.Request, 8192),
		Response:    truncate(r.Response, 8192),
	}
	if f.URL == "" {
		f.URL = fallbackURL
	}
	if len(r.Info.Classification.CVEID) > 0 {
		f.CVE = strings.Join(r.Info.Classification.CVEID, ",")
	}
	if f.CVSS == 0 {
		f.CVSS = cvssBySeverity(r.Info.Severity)
	}
	if f.Category == "" {
		f.Category = "通用"
	}
	return f
}

func mapSeverity(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	case "info", "unknown":
		return "信息"
	}
	return "信息"
}

func cvssBySeverity(s string) float64 {
	switch strings.ToLower(s) {
	case "critical":
		return 9.5
	case "high":
		return 8.0
	case "medium":
		return 5.5
	case "low":
		return 3.1
	}
	return 0
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n…(截断)"
}

// classifySource 根据模板落盘路径判断结果来自内置库还是用户/第三方模板
func classifySource(tplPath, builtinDir string, extraDirs []string) string {
	p := filepath.ToSlash(strings.TrimSpace(tplPath))
	if p == "" {
		return ""
	}
	for _, d := range extraDirs {
		base := filepath.ToSlash(strings.TrimSpace(d))
		if base != "" && strings.HasPrefix(p, base) {
			return "自定义模板"
		}
	}
	if builtinDir != "" && strings.HasPrefix(p, filepath.ToSlash(builtinDir)) {
		return "内置模板"
	}
	return ""
}
