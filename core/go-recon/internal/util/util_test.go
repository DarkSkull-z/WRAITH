package util

import "testing"

func TestApexDomain(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"example.com", "example.com"},
		{"www.example.com", "example.com"},
		{"a.b.example.com", "example.com"},
		{"sub.foo.co.uk", "foo.co.uk"},
		{"deep.path.example.co.uk", "example.co.uk"},
		{"localhost", "localhost"},
		{"EXAMPLE.COM:443", "example.com"},
		{"example.com/path", "example.com"},
	}
	for _, c := range cases {
		got := ApexDomain(c.in)
		if got != c.want {
			t.Errorf("ApexDomain(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := []struct{ in, want string }{
		{"  WwW.Example.COM  ", "www.example.com"},
		{"example.com.", "example.com"},
		{"example.com:443", "example.com"},
		{"example.com/path", "example.com"},
	}
	for _, c := range cases {
		got := NormalizeHost(c.in)
		if got != c.want {
			t.Errorf("NormalizeHost(%q)=%q want %q", c.in, got, c.want)
		}
	}
}

func TestMap_Concurrency(t *testing.T) {
	in := []int{1, 2, 3, 4, 5}
	out, errs := Map(in, 3, func(x int) (int, error) { return x * 2, nil })
	if len(errs) != 0 || len(out) != 5 {
		t.Fatalf("unexpected: %v %v", out, errs)
	}
	for i, v := range out {
		if v != in[i]*2 {
			t.Errorf("Map[%d]=%v want %v", i, v, in[i]*2)
		}
	}
}

func TestHumanDuration(t *testing.T) {
	if HumanDuration(0) == "" {
		t.Fatal("empty duration string")
	}
}
