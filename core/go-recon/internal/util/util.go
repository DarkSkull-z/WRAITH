// Package util holds small helpers shared across the recon engine: domain
// normalization, IDNA handling, and concurrency primitives.
package util

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// ApexDomain extracts the registrable apex (eTLD+1) of a host using a small
// built-in suffix list. It is intentionally conservative — when in doubt it
// returns the input unchanged so we never under-scope the caller.
//
// For production-grade eTLD handling you'd embed the public suffix list; we
// keep a minimal set of common multi-part suffixes to avoid a heavy data dep.
func ApexDomain(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimPrefix(host, "www.")
	// strip any port / path that slipped in
	if i := strings.IndexAny(host, ":/"); i >= 0 {
		host = host[:i]
	}
	for _, suf := range multiPartSuffixes {
		if strings.HasSuffix(host, "."+suf) {
			// keep last two labels before the suffix
			parts := strings.Split(strings.TrimSuffix(host, "."+suf), ".")
			if len(parts) == 0 {
				return host
			}
			last := parts[len(parts)-1]
			return last + "." + suf
		}
	}
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

var multiPartSuffixes = []string{
	"co.uk", "ac.uk", "gov.uk", "org.uk", "me.uk",
	"com.au", "net.au", "org.au", "edu.au",
	"co.jp", "co.kr", "co.in", "co.nz",
	"com.br", "com.mx", "com.ar", "com.cn",
	"eu.org", "pp.ru",
}

// NormalizeHost lowercases and strips trailing dot / port / path.
func NormalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	if i := strings.IndexAny(h, ":/"); i >= 0 {
		h = h[:i]
	}
	return h
}

// Map runs fn over items concurrently (bounded by workers) and collects the
// non-nil results in input order. Errors are returned in the second slice.
func Map[T any, R any](items []T, workers int, fn func(T) (R, error)) ([]R, []error) {
	if workers < 1 {
		workers = 1
	}
	type indexed struct {
		i int
		v R
		e error
	}
	jobs := make(chan int, len(items))
	out := make(chan indexed, len(items))
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				v, e := fn(items[i])
				out <- indexed{i, v, e}
			}
		}()
	}
	for i := range items {
		jobs <- i
	}
	close(jobs)
	go func() { wg.Wait(); close(out) }()
	res := make([]R, len(items))
	errs := make([]error, len(items))
	for o := range out {
		res[o.i] = o.v
		errs[o.i] = o.e
	}
	return res, errs
}

// HumanDuration formats a duration like "1.23s" / "412ms" / "8.5s".
func HumanDuration(d time.Duration) string {
	if d < time.Millisecond {
		return fmt.Sprintf("%dµs", d.Microseconds())
	}
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return fmt.Sprintf("%.2fs", d.Seconds())
}

// MustGetenv returns the value of env or the fallback if unset.
func MustGetenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
