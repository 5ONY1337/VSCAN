package vdb

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Library 一份加载完成的漏洞库
type Library struct {
	Entries  []Entry
	Warnings []string
}

// LoadDirs 加载多个目录（递归）与单个文件
func LoadDirs(paths []string) *Library {
	lib := &Library{}
	seen := map[string]bool{}
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		st, err := os.Stat(p)
		if err != nil {
			lib.Warnings = append(lib.Warnings, fmt.Sprintf("%s 不可读：%v", p, err))
			continue
		}
		if st.IsDir() {
			_ = filepath.Walk(p, func(fp string, info os.FileInfo, err error) error {
				if err != nil || info == nil || info.IsDir() {
					return nil
				}
				if !isLibraryFile(fp) {
					return nil
				}
				lib.addFile(fp, seen)
				return nil
			})
			continue
		}
		lib.addFile(p, seen)
	}
	return lib
}

func isLibraryFile(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".json", ".jsonl", ".ndjson", ".yaml", ".yml":
		base := strings.ToLower(filepath.Base(p))
		// 模板转换产物与配置不是漏洞库条目
		if strings.HasSuffix(base, ".template.yaml") || base == "config.json" {
			return false
		}
		return true
	}
	return false
}

func (lib *Library) addFile(path string, seen map[string]bool) {
	entries, warns := LoadFile(path)
	for _, w := range warns {
		lib.Warnings = append(lib.Warnings, w)
	}
	for _, e := range entries {
		key := e.ID + "|" + e.Name
		if seen[key] {
			continue
		}
		seen[key] = true
		lib.Entries = append(lib.Entries, e)
	}
}

// LoadFile 解析单个文件，自动识别 JSON 数组 / JSON 对象 / JSONL / YAML
func LoadFile(path string) ([]Entry, []string) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, []string{fmt.Sprintf("%s 读取失败：%v", path, err)}
	}
	var out []Entry
	var warns []string

	switch strings.ToLower(filepath.Ext(path)) {
	case ".jsonl", ".ndjson":
		sc := bufio.NewScanner(bytes.NewReader(body))
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		n := 0
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			n++
			if line == "" || strings.HasPrefix(line, "//") {
				continue
			}
			var e Entry
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				warns = append(warns, fmt.Sprintf("%s 第 %d 行解析失败：%v", filepath.Base(path), n, err))
				continue
			}
			out = append(out, e)
		}
	default:
		if es, w := decodeJSON(body, path); len(es) > 0 || len(w) == 0 {
			out, warns = es, w
		} else {
			// JSON 失败就按 YAML 再试一次（很多“第三方库”直接存 yaml 后缀写错）
			es2, w2 := decodeYAML(body, path)
			if len(es2) > 0 {
				out = es2
				warns = append(warns, w...)
			} else {
				warns = append(warns, w...)
				warns = append(warns, w2...)
			}
		}
	}

	good := out[:0]
	for i := range out {
		e := out[i]
		e.Source = filepath.Base(path)
		if e.Origin == "" {
			e.Origin = "user"
		}
		if err := e.Validate(); err != nil {
			warns = append(warns, fmt.Sprintf("%s：%v", filepath.Base(path), err))
			continue
		}
		good = append(good, e)
	}
	return good, warns
}

func decodeJSON(body []byte, path string) ([]Entry, []string) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, []string{fmt.Sprintf("%s 为空", filepath.Base(path))}
	}
	if trimmed[0] == '[' {
		var arr []Entry
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil, []string{fmt.Sprintf("%s JSON 数组解析失败：%v", filepath.Base(path), err)}
		}
		return arr, nil
	}
	// 对象：可能是 {entries:[...]} 或单条
	var wrap struct {
		Entries []Entry `json:"entries"`
	}
	if err := json.Unmarshal(trimmed, &wrap); err == nil && len(wrap.Entries) > 0 {
		return wrap.Entries, nil
	}
	var one Entry
	if err := json.Unmarshal(trimmed, &one); err != nil {
		return nil, []string{fmt.Sprintf("%s JSON 解析失败：%v", filepath.Base(path), err)}
	}
	if one.ID == "" && one.Name == "" {
		return nil, []string{fmt.Sprintf("%s 不是漏洞库格式（缺 id/name）", filepath.Base(path))}
	}
	return []Entry{one}, nil
}

func decodeYAML(body []byte, path string) ([]Entry, []string) {
	var wrap struct {
		Entries []Entry `yaml:"entries"`
	}
	if err := yaml.Unmarshal(body, &wrap); err == nil && len(wrap.Entries) > 0 {
		return wrap.Entries, nil
	}
	var arr []Entry
	if err := yaml.Unmarshal(body, &arr); err == nil && len(arr) > 0 {
		return arr, nil
	}
	var one Entry
	if err := yaml.Unmarshal(body, &one); err == nil && (one.ID != "" || one.Name != "") {
		return []Entry{one}, nil
	}
	return nil, []string{fmt.Sprintf("%s 不是可识别的漏洞库 YAML（可能是 xray/afrog POC，请用“导入第三方 POC”）", filepath.Base(path))}
}

// Stats 库概览，给界面显示
type Stats struct {
	Files      int
	Entries    int
	BySeverity map[string]int
	Warnings   int
}

func StatsOf(dirs []string) Stats {
	st := Stats{BySeverity: map[string]int{}}
	for _, d := range dirs {
		_ = filepath.Walk(d, func(p string, info os.FileInfo, err error) error {
			if err != nil || info == nil || info.IsDir() || !isLibraryFile(p) {
				return nil
			}
			st.Files++
			return nil
		})
	}
	lib := LoadDirs(dirs)
	st.Entries = len(lib.Entries)
	st.Warnings = len(lib.Warnings)
	for _, e := range lib.Entries {
		st.BySeverity[e.Severity]++
	}
	return st
}
