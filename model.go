package main

import (
	"fmt"

	"vscan/internal/scan"

	"github.com/lxn/walk"
)

type findingModel struct {
	walk.TableModelBase
	items []scan.Finding
}

func (m *findingModel) RowCount() int { return len(m.items) }

func (m *findingModel) Value(row, col int) interface{} {
	if row < 0 || row >= len(m.items) {
		return ""
	}
	f := m.items[row]
	switch col {
	case 0:
		return fmt.Sprintf("%.1f", f.Score)
	case 1:
		return f.Severity
	case 2:
		return f.Category
	case 3:
		return f.Title
	case 4:
		return f.URL
	case 5:
		return f.CVE
	case 6:
		return fmt.Sprintf("%.1f", f.CVSS)
	case 7:
		return f.State
	case 8:
		if f.Source == "" {
			return "内置模板"
		}
		return f.Source
	}
	return ""
}

func (m *findingModel) Add(f scan.Finding) {
	m.items = append(m.items, f)
	m.PublishRowsReset()
}

func (m *findingModel) SetAll(items []scan.Finding) {
	m.items = items
	m.PublishRowsReset()
}

func (m *findingModel) Reset() {
	m.items = nil
	m.PublishRowsReset()
}

func (m *findingModel) Items() []scan.Finding {
	return m.items
}
