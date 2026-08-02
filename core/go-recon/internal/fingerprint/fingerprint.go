// Package fingerprint probes an HTTP(S) endpoint, collects headers, parses the
// <title>, computes a stable favicon hash, and runs a small Wappalyzer-style
// ruleset to identify the technology stack.
package fingerprint

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/wraithsec/recon/internal/httpx"
	"github.com/wraithsec/recon/internal/types"
)

// Options for a fingerprint probe.
type Options struct {
	Host    string
	Port    int // 0 → auto (80/443 by scheme)
	HTTPS   bool
	Timeout time.Duration
	Path    string // default "/"
}

// Probe performs a single GET and returns the fingerprint + technologies.
func Probe(ctx context.Context, opts Options) (types.Fingerprint, []types.Technology, error) {
	if opts.Path == "" {
		opts.Path = "/"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = httpx.DefaultTimeout
	}
	scheme := "http"
	if opts.HTTPS {
		scheme = "https"
	}
	host := strings.TrimSpace(opts.Host)
	port := opts.Port
	u := &url.URL{Scheme: scheme, Host: host}
	if port != 0 && !((scheme == "http" && port == 80) || (scheme == "https" && port == 443)) {
		u.Host = fmt.Sprintf("%s:%d", host, port)
	}
	u.Path = opts.Path
	target := u.String()

	c := httpx.New(opts.Timeout, 0)
	status, hdr, body, finalURL, err := c.Get(ctx, target)
	if err != nil {
		return types.Fingerprint{URL: target}, nil, err
	}
	// lowercased header map for matching
	hl := map[string]string{}
	for k, v := range hdr {
		if len(v) > 0 {
			hl[strings.ToLower(k)] = v[0]
		}
	}
	fp := types.Fingerprint{
		URL:          target,
		StatusCode:   status,
		Server:       hl["server"],
		PoweredBy:    hl["x-powered-by"],
		Headers:      hl,
		Title:        extractTitle(body),
		RedirectedTo: redirectDiff(target, finalURL),
	}
	fp.FaviconHash = faviconHash(ctx, c, scheme, host, u.Port())

	tech := detect(hl, body, fp)
	sort.Slice(tech, func(i, j int) bool { return tech[i].Name < tech[j].Name })
	return fp, tech, nil
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func extractTitle(body []byte) string {
	m := titleRe.FindSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	t := strings.TrimSpace(decodeEntities(string(m[1])))
	if len(t) > 200 {
		t = t[:200]
	}
	return t
}

// decodeEntities replaces the most common HTML entities in titles.
func decodeEntities(s string) string {
	r := strings.NewReplacer(
		"&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", "\"",
		"&#39;", "'", "&nbsp;", " ",
	)
	return r.Replace(s)
}

func redirectDiff(req, final string) string {
	if req == final {
		return ""
	}
	return final
}

// faviconHash fetches /favicon.ico and returns an md5 hex digest of the bytes.
// Errors return an empty string — favicon hashing is best-effort.
func faviconHash(ctx context.Context, c *httpx.Client, scheme, host, port string) string {
	u := fmt.Sprintf("%s://%s/favicon.ico", scheme, host)
	if port != "" {
		u = fmt.Sprintf("%s://%s:%s/favicon.ico", scheme, host, port)
	}
	_, _, body, _, err := c.Get(ctx, u)
	if err != nil || len(body) == 0 {
		return ""
	}
	sum := md5.Sum(body)
	return hex.EncodeToString(sum[:])
}

// Rule is a Wappalyzer-style detection rule.
type Rule struct {
	Name    string
	Version *regexp.Regexp // optional version extractor
	Headers map[string]*regexp.Regexp
	HTML    []*regexp.Regexp
	Cookies map[string]*regexp.Regexp
}

// detect applies the rule set against the response.
func detect(headers map[string]string, body []byte, fp types.Fingerprint) []types.Technology {
	var out []types.Technology
	for _, r := range rules {
		hints := []string{}
		version := ""
		for hk, re := range r.Headers {
			if v, ok := headers[hk]; ok && re.MatchString(v) {
				hints = append(hints, "header:"+hk)
				if r.Version != nil {
					if m := r.Version.FindStringSubmatch(v); len(m) > 1 {
						version = m[1]
					}
				}
			}
		}
		for _, re := range r.HTML {
			if re.Match(body) {
				hints = append(hints, "html")
			}
		}
		for ck, re := range r.Cookies {
			if v, ok := headers["cookie"]; ok {
				if cookieHas(v, ck) && re.MatchString(v) {
					hints = append(hints, "cookie:"+ck)
				}
			}
		}
		if len(hints) > 0 {
			out = append(out, types.Technology{Name: r.Name, Version: version, Hints: hints})
		}
	}
	// Server header quick wins
	if fp.Server != "" {
		out = appendUnique(out, serverToTech(fp.Server))
	}
	if fp.PoweredBy != "" {
		out = appendUnique(out, serverToTech(fp.PoweredBy))
	}
	return out
}

func cookieHas(cookieHeader, name string) bool {
	for _, part := range strings.Split(cookieHeader, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) > 0 && kv[0] == name {
			return true
		}
	}
	return false
}

func appendUnique(out []types.Technology, add []types.Technology) []types.Technology {
	seen := map[string]bool{}
	for _, t := range out {
		seen[t.Name] = true
	}
	for _, t := range add {
		if !seen[t.Name] {
			out = append(out, t)
			seen[t.Name] = true
		}
	}
	return out
}

// serverToTech derives a coarse tech name from a Server/X-Powered-By header.
func serverToTech(s string) []types.Technology {
	s = strings.ToLower(s)
	var out []types.Technology
	push := func(name, ver string) {
		out = append(out, types.Technology{Name: name, Version: ver, Hints: []string{"server-header"}})
	}
	switch {
	case strings.Contains(s, "nginx"):
		push("Nginx", versionIn(s))
	case strings.Contains(s, "apache"):
		push("Apache HTTPD", versionIn(s))
	case strings.Contains(s, "microsoft-iis"):
		push("IIS", versionIn(s))
	case strings.Contains(s, "express"):
		push("Express", versionIn(s))
	case strings.Contains(s, "php/"):
		push("PHP", versionIn(s))
	case strings.Contains(s, "asp.net"):
		push("ASP.NET", "")
	case strings.Contains(s, "tomcat"):
		push("Tomcat", versionIn(s))
	case strings.Contains(s, "jetty"):
		push("Jetty", versionIn(s))
	case strings.Contains(s, "gunicorn"):
		push("Gunicorn", versionIn(s))
	case strings.Contains(s, "cloudflare"):
		push("Cloudflare", "")
	}
	return out
}

var versionRe = regexp.MustCompile(`(\d+(?:\.\d+){1,3})`)

func versionIn(s string) string {
	m := versionRe.FindStringSubmatch(s)
	if len(m) > 1 {
		return m[1]
	}
	return ""
}

// (helpers removed; body is a []byte everywhere it's needed)
