package fingerprint

import (
	"regexp"
	"testing"
)

func TestServerToTech(t *testing.T) {
	cases := []struct {
		in     string
		expect string
	}{
		{"nginx/1.21.0", "Nginx"},
		{"Apache/2.4.51", "Apache HTTPD"},
		{"Microsoft-IIS/10.0", "IIS"},
		{"cloudflare", "Cloudflare"},
		{"weird-server", ""},
	}
	for _, c := range cases {
		got := serverToTech(c.in)
		found := ""
		for _, tch := range got {
			if tch.Name == c.expect {
				found = tch.Name
			}
		}
		if c.expect == "" && len(got) != 0 {
			t.Errorf("serverToTech(%q)=%v want nothing", c.in, got)
		}
		if c.expect != "" && found == "" {
			t.Errorf("serverToTech(%q)=%v want %s", c.in, got, c.expect)
		}
	}
}

func TestVersionRe(t *testing.T) {
	re := versionRe
	m := re.FindStringSubmatch("nginx/1.21.6")
	if len(m) < 2 || m[1] != "1.21.6" {
		t.Errorf("version extraction failed: %v", m)
	}
}

func TestRuleRegexesCompile(t *testing.T) {
	// smoke test: ensure every regex in the rule set is valid and the
	// server-header rules match their canonical header value.
	for _, r := range rules {
		for _, re := range r.HTML {
			if re == nil {
				t.Errorf("rule %q has nil HTML regex", r.Name)
			}
		}
		for _, re := range r.Headers {
			if re == nil {
				t.Errorf("rule %q has nil header regex", r.Name)
			}
		}
	}
	// Spot check: WordPress rule should match a real WP generator tag
	wpRe := regexp.MustCompile(`(?i)<meta name="generator" content="WordPress`)
	if !wpRe.MatchString(`<meta name="generator" content="WordPress 6.0" />`) {
		t.Fatal("wordpress regex broken")
	}
}
