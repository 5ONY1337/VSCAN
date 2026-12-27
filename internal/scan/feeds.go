package scan

import (
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 威胁情报数据源：CISA KEV（已被利用漏洞）+ EPSS（利用概率）
// 只做只读拉取与本地缓存，不往上送任何数据。

const (
	kevURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	epssURL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
)

type Feeds struct {
	KEV     map[string]bool
	EPSS    map[string]float64
	HasKEV  bool
	HasEPSS bool
	Age     time.Duration
}

func (f *Feeds) KEVOf(cve string) bool {
	if f == nil || f.KEV == nil {
		return false
	}
	return f.KEV[strings.ToUpper(cve)]
}

func (f *Feeds) EPSSOf(cve string) float64 {
	if f == nil || f.EPSS == nil {
		return 0
	}
	return f.EPSS[strings.ToUpper(cve)]
}

// EnsureFeeds 加载本地缓存，超过 24 小时则尝试刷新；失败不影响主流程
func EnsureFeeds(dataDir string, emit func(format string, a ...interface{})) *Feeds {
	dir := filepath.Join(dataDir, "feeds")
	_ = os.MkdirAll(dir, 0o755)
	f := &Feeds{KEV: map[string]bool{}, EPSS: map[string]float64{}}

	kevPath := filepath.Join(dir, "kev.json")
	epssPath := filepath.Join(dir, "epss.csv.gz")

	if fresh(kevPath) && fresh(epssPath) {
		f.loadKEV(kevPath)
		f.loadEPSS(epssPath)
		if f.HasKEV || f.HasEPSS {
			return f
		}
	}

	if emit != nil {
		emit("更新威胁情报（CISA KEV / EPSS）…")
	}
	if !fresh(kevPath) {
		if body, err := fetchSmall(kevURL, 80<<20); err == nil {
			_ = os.WriteFile(kevPath, body, 0o644)
		} else if emit != nil {
			emit("  KEV 拉取失败：%v", err)
		}
	}
	if !fresh(epssPath) {
		if body, err := fetchSmall(epssURL, 80<<20); err == nil {
			_ = os.WriteFile(epssPath, body, 0o644)
		} else if emit != nil {
			emit("  EPSS 拉取失败：%v", err)
		}
	}

	f.loadKEV(kevPath)
	f.loadEPSS(epssPath)
	if emit != nil {
		emit("情报就绪：KEV %d 条 / EPSS %d 条", len(f.KEV), len(f.EPSS))
	}
	return f
}

func fresh(path string) bool {
	st, err := os.Stat(path)
	if err != nil {
		return false
	}
	return time.Since(st.ModTime()) < 24*time.Hour
}

func fetchSmall(url string, limit int64) ([]byte, error) {
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("User-Agent", "vscan/0.3")
	client := &http.Client{Timeout: 3 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

func (f *Feeds) loadKEV(path string) {
	body, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var doc struct {
		Vulnerabilities []struct {
			CVE string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return
	}
	for _, v := range doc.Vulnerabilities {
		if v.CVE != "" {
			f.KEV[strings.ToUpper(v.CVE)] = true
		}
	}
	f.HasKEV = len(f.KEV) > 0
}

func (f *Feeds) loadEPSS(path string) {
	fh, err := os.Open(path)
	if err != nil {
		return
	}
	defer fh.Close()

	var r io.Reader = fh
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(fh)
		if err != nil {
			return
		}
		defer gz.Close()
		r = gz
	}

	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
		if len(rec) < 2 {
			continue
		}
		cve := strings.ToUpper(strings.TrimSpace(rec[0]))
		if !strings.HasPrefix(cve, "CVE-") {
			continue // 跳过 "#model_version" 之类的表头行
		}
		var v float64
		if _, err := fmt.Sscanf(strings.TrimSpace(rec[1]), "%f", &v); err != nil {
			continue
		}
		f.EPSS[cve] = v
	}
	f.HasEPSS = len(f.EPSS) > 0
}
