package dnsx

import (
	"testing"
)

func TestEncodeName(t *testing.T) {
	cases := []struct {
		in   string
		want []byte
	}{
		{"example.com", []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}},
		{"a.b.c", []byte{1, 'a', 1, 'b', 1, 'c', 0}},
		{"", []byte{0}},
	}
	for _, c := range cases {
		got := encodeName(c.in)
		if len(got) != len(c.want) {
			t.Errorf("encodeName(%q) len=%d want=%d", c.in, len(got), len(c.want))
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("encodeName(%q)[%d]=%d want %d", c.in, i, got[i], c.want[i])
			}
		}
	}
}

func TestDecodeName_NoCompression(t *testing.T) {
	// "example.com" + terminator, starting at offset 0
	msg := append([]byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}, 0, 0, 0, 0)
	name, off, err := decodeName(msg, 0)
	if err != nil {
		t.Fatalf("decodeName err: %v", err)
	}
	if name != "example.com" {
		t.Errorf("got name %q want example.com", name)
	}
	if off != 13 {
		t.Errorf("got off %d want 13", off)
	}
}

func TestBuildQuery_HasLengthPrefix(t *testing.T) {
	q := buildQuery("example.com", typeA)
	if len(q) < 14 {
		t.Fatalf("query too short: %d", len(q))
	}
	// TCP length prefix is the first 2 bytes; body length must match
	bodyLen := int(q[0])<<8 | int(q[1])
	if bodyLen != len(q)-2 {
		t.Errorf("prefix=%d body=%d", bodyLen, len(q)-2)
	}
	// QDCOUNT should be 1 (bytes 6-7 of the body, so offset 8-9 of q)
	qd := int(q[8])<<8 | int(q[9])
	if qd != 1 {
		t.Errorf("qdcount=%d want 1", qd)
	}
}

func TestParseAXFROwners_EmptyMessage(t *testing.T) {
	// 12-byte header, 0 answers
	out := parseAXFROwners(make([]byte, 12), "example.com")
	if len(out) != 0 {
		t.Errorf("expected no owners, got %v", out)
	}
}
