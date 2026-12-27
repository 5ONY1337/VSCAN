package oast

import "testing"

func TestDNSNameParseAndRespond(t *testing.T) {
	// 构造查询：vs1234.example.com A IN
	q := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	for _, label := range []string{"vs1234", "example", "com"} {
		q = append(q, byte(len(label)))
		q = append(q, []byte(label)...)
	}
	q = append(q, 0x00, 0x00, 0x01, 0x00, 0x01)

	name := parseQName(q)
	if name != "vs1234.example.com" {
		t.Fatalf("QNAME 解析错误: %q", name)
	}

	resp := buildDNSResponse(q)
	if resp == nil {
		t.Fatal("应答为空")
	}
	if resp[2] != 0x81 || resp[3] != 0x80 {
		t.Fatalf("标志位错误: %x %x", resp[2], resp[3])
	}
	if resp[len(resp)-4] != 127 {
		t.Fatalf("A 记录错误: %v", resp[len(resp)-4:])
	}
}
