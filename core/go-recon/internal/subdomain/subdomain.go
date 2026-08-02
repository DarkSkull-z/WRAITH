// Package subdomain performs passive+active subdomain enumeration against an
// apex domain. Passive sources (crt.sh, HackerTarget, Wayback) are queried
// in parallel; an optional wordlist-based brute resolver supplements the set.
//
// All sources are best-effort: any provider error is recorded, not fatal.
package subdomain

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/wraithsec/recon/internal/httpx"
	"github.com/wraithsec/recon/internal/types"
	"github.com/wraithsec/recon/internal/util"
)

// Options controls enumeration behaviour.
type Options struct {
	Apex       string        // registrable apex, e.g. "example.com"
	Timeout    time.Duration // per HTTP request
	Workers    int           // concurrency for resolving brute candidates
	BruteList  string        // path to a wordlist (empty disables brute)
	Resolvers  []string      // custom DNS servers (optional; empty → system)
	Progress   func(types.Event)
}

var (
	sanRe = regexp.MustCompile(`(?i)"name"\s*:\s*"([^"]+)"`)
)

// Enumerate runs every enabled source and returns deduplicated subdomains
// tagged with their sources. Resolution to IPs is best-effort.
func Enumerate(ctx context.Context, opts Options) ([]types.Subdomain, error) {
	apex := util.NormalizeHost(opts.Apex)
	if apex == "" {
		return nil, fmt.Errorf("subdomain: empty apex")
	}
	emit := opts.Progress
	if emit == nil {
		emit = func(types.Event) {}
	}

	emit(types.Event{Type: "phase", Phase: "subdomains", Message: "starting passive sources", Time: time.Now().UTC()})

	var (
		mu   sync.Mutex
		seen = map[string]*types.Subdomain{}
		wg   sync.WaitGroup
		errs []string
	)
	add := func(host string, src types.Source) {
		host = util.NormalizeHost(host)
		if host == "" || !strings.HasSuffix(host, apex) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if e, ok := seen[host]; ok {
			for _, s := range e.Sources {
				if s == src {
					return
				}
			}
			e.Sources = append(e.Sources, src)
			return
		}
		seen[host] = &types.Subdomain{Host: host, Sources: []types.Source{src}}
	}
	fail := func(src types.Source, err error) {
		mu.Lock()
		defer mu.Unlock()
		errs = append(errs, fmt.Sprintf("%s: %v", src, err))
	}

	// --- crt.sh (Certificate Transparency) ---
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := crtsh(ctx, opts.Timeout, apex, add); err != nil {
			fail(types.SourceCRT, err)
		}
	}()

	// --- HackerTarget ---
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := hackertarget(ctx, opts.Timeout, apex, add); err != nil {
			fail(types.SourceHackerTarget, err)
		}
	}()

	// --- Wayback Machine ---
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := wayback(ctx, opts.Timeout, apex, add); err != nil {
			fail(types.SourceWayback, err)
		}
	}()

	wg.Wait()

	// --- brute force (optional) ---
	if opts.BruteList != "" {
		emit(types.Event{Type: "phase", Phase: "subdomains", Message: "brute-force resolving", Time: time.Now().UTC()})
		if err := brute(ctx, opts, apex, add); err != nil {
			errs = append(errs, fmt.Sprintf("brute: %v", err))
		}
	}

	// --- resolve A/AAAA for every host (bounded workers) ---
	hosts := make([]string, 0, len(seen))
	for h := range seen {
		hosts = append(hosts, h)
	}
	emit(types.Event{Type: "finding", Phase: "subdomains", Message: fmt.Sprintf("resolving %d hosts", len(hosts)), Time: time.Now().UTC()})
	util.Map(hosts, opts.Workers, func(h string) (struct{}, error) {
		ips := resolveAll(ctx, h)
		if len(ips) > 0 {
			mu.Lock()
			seen[h].IPs = ips
			mu.Unlock()
		}
		return struct{}{}, nil
	})

	out := make([]types.Subdomain, 0, len(seen))
	for _, v := range seen {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out, nil
}

// crtsh queries crt.sh and parses the JSON-ish payload. crt.sh sometimes
// returns HTML wrapping JSON; we tolerate both by scanning for "name" entries.
func crtsh(ctx context.Context, timeout time.Duration, apex string, add func(string, types.Source)) error {
	if timeout <= 0 {
		timeout = httpx.DefaultTimeout
	}
	c := httpx.New(timeout, 300*time.Millisecond)
	url := "https://crt.sh/?q=" + urlEscape(apex) + "&output=json"
	status, _, body, _, err := c.Get(ctx, url)
	if err != nil {
		return err
	}
	if status != 200 {
		return fmt.Errorf("crt.sh status %d", status)
	}
	// Try JSON first.
	type entry struct{ Name string `json:"name_value"` }
	var entries []entry
	if json.Unmarshal(body, &entries) == nil {
		for _, e := range entries {
			for _, h := range strings.Split(e.Name, "\n") {
				add(strings.TrimSpace(h), types.SourceCRT)
			}
		}
		return nil
	}
	// Fallback: regex scan (crt.sh occasionally returns HTML)
	for _, m := range sanRe.FindAllStringSubmatch(string(body), -1) {
		add(m[1], types.SourceCRT)
	}
	return nil
}

func hackertarget(ctx context.Context, timeout time.Duration, apex string, add func(string, types.Source)) error {
	if timeout <= 0 {
		timeout = httpx.DefaultTimeout
	}
	c := httpx.New(timeout, 400*time.Millisecond)
	url := "https://api.hackertarget.com/hostsearch/?q=" + urlEscape(apex)
	status, _, body, _, err := c.Get(ctx, url)
	if err != nil {
		return err
	}
	if status != 200 {
		return fmt.Errorf("hackertarget status %d", status)
	}
	for _, line := range strings.Split(string(body), "\n") {
		if h, _, found := strings.Cut(line, ","); found {
			add(h, types.SourceHackerTarget)
		} else if strings.Contains(line, ".") {
			add(line, types.SourceHackerTarget)
		}
	}
	return nil
}

func wayback(ctx context.Context, timeout time.Duration, apex string, add func(string, types.Source)) error {
	if timeout <= 0 {
		timeout = httpx.DefaultTimeout
	}
	c := httpx.New(timeout, 400*time.Millisecond)
	url := "https://web.archive.org/cdx/search/cdx?url=*." + urlEscape(apex) + "/*&output=json&collapse=urlkey&fl=original&limit=50000"
	status, _, body, _, err := c.Get(ctx, url)
	if err != nil {
		return err
	}
	if status != 200 {
		return fmt.Errorf("wayback status %d", status)
	}
	var rows []string
	if json.Unmarshal(body, &rows) == nil {
		for _, r := range rows {
			if u, perr := parseURLHost(r); perr == nil {
				add(u, types.SourceWayback)
			}
		}
		return nil
	}
	return nil
}

func brute(ctx context.Context, opts Options, apex string, add func(string, types.Source)) error {
	f, err := os.Open(opts.BruteList)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	var candidates []string
	for sc.Scan() {
		w := strings.TrimSpace(sc.Text())
		if w == "" || strings.HasPrefix(w, "#") {
			continue
		}
		candidates = append(candidates, w+"."+apex)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	util.Map(candidates, opts.Workers, func(host string) (struct{}, error) {
		ips := resolveAll(ctx, host)
		if len(ips) > 0 {
			add(host, types.SourceBrute)
		}
		return struct{}{}, nil
	})
	return nil
}

// resolveAll returns A + AAAA records using the system resolver.
func resolveAll(ctx context.Context, host string) []string {
	r := net.DefaultResolver
	ctx2, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	a, _ := r.LookupHost(ctx2, host)
	return a
}

func parseURLHost(raw string) (string, error) {
	raw = strings.TrimSpace(strings.Trim(raw, "\""))
	if !strings.HasPrefix(raw, "http") {
		raw = "http://" + raw
	}
	idx := strings.Index(raw, "://")
	if idx < 0 {
		return "", fmt.Errorf("bad url")
	}
	rest := raw[idx+3:]
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, ":"); i >= 0 {
		rest = rest[:i]
	}
	return rest, nil
}

func urlEscape(s string) string {
	return strings.ReplaceAll(s, " ", "%20")
}
