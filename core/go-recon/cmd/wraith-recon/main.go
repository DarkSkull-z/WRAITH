// Command wraith-recon performs subdomain enumeration, DNS lookups, AXFR
// probing, TCP port scanning and HTTP fingerprinting for an authorized target.
//
// Output contract (stdout): a single JSON document of type types.ReconReport.
// Progress events are streamed as newline-delimited JSON objects on stderr
// (type types.Event) so the orchestrator can show live progress.
//
// Build: cd core/go-recon && go build -o ../../bin/wraith-recon ./cmd/wraith-recon
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/wraithsec/recon/internal/dnsx"
	"github.com/wraithsec/recon/internal/fingerprint"
	"github.com/wraithsec/recon/internal/ports"
	"github.com/wraithsec/recon/internal/subdomain"
	"github.com/wraithsec/recon/internal/types"
	"github.com/wraithsec/recon/internal/util"
)

// version is bumped by the build pipeline (ldflags).
var version = "0.1.0"

func main() {
	// --- flags ---
	target := flag.String("t", "", "target apex or host (required)")
	domains := flag.Bool("subdomains", false, "run subdomain enumeration")
	dns := flag.Bool("dns", false, "run DNS record lookup")
	axfr := flag.Bool("axfr", false, "probe zone transfer against authoritative NS")
	portScan := flag.Bool("ports", false, "run TCP port scan")
	fp := flag.Bool("fingerprint", false, "HTTP fingerprinting")
	all := flag.Bool("all", true, "enable every module (default true)")
	bruteList := flag.String("brute-list", "", "wordlist for subdomain brute (optional)")
	portList := flag.String("ports-list", "", "comma-separated TCP ports (default: built-in top ports)")
	topN := flag.Int("top-ports", 0, "if >0, use the first N ports from the built-in top list")
	workers := flag.Int("workers", 32, "concurrent workers for resolution / port scan")
	timeout := flag.Duration("timeout", 12*time.Second, "per-request timeout")
	allowPrivate := flag.Bool("allow-private", false, "allow scanning RFC1918/loopback hosts")
	noProgress := flag.Bool("no-progress", false, "suppress progress events on stderr")
	verbose := flag.Bool("v", false, "verbose progress events")
	printVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *printVersion {
		fmt.Printf("wraith-recon %s\n", version)
		return
	}
	if *target == "" {
		fmt.Fprintln(os.Stderr, "usage: wraith-recon -t <host> [--subdomains|--dns|--axfr|--ports|--fingerprint|--all]")
		os.Exit(2)
	}

	// By default run everything; if the caller explicitly turned off --all or
	// picked specific modules, honour that.
	modulesOn := *all || *domains || *dns || *axfr || *portScan || *fp
	if !modulesOn {
		// nothing selected — fall back to "all"
		*all = true
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, os.Interrupt, syscall.SIGTERM)
	go func() { <-sigc; cancel() }()

	progress := func(e types.Event) {
		if *noProgress {
			return
		}
		e.Message = maybeVerbose(e.Message, *verbose)
		b, _ := json.Marshal(e)
		fmt.Fprintln(os.Stderr, string(b))
	}

	report := types.ReconReport{
		Tool:      "wraith-recon",
		Version:   version,
		StartedAt: time.Now().UTC(),
		Target:    util.NormalizeHost(*target),
	}
	apex := util.ApexDomain(*target)

	// --- subdomains ---
	if (*all || *domains) && apex != "" {
		progress(types.Event{Type: "start", Phase: "subdomains", Message: apex, Time: time.Now().UTC()})
		opts := subdomain.Options{
			Apex:      apex,
			Timeout:   *timeout,
			Workers:   *workers,
			BruteList: *bruteList,
			Progress:  progress,
		}
		if subs, err := subdomain.Enumerate(ctx, opts); err != nil {
			report.Errors = append(report.Errors, err.Error())
		} else {
			report.Subdomains = subs
		}
	}

	// --- DNS (records + AXFR) ---
	if *all || *dns || *axfr {
		host := util.NormalizeHost(*target)
		if *all || *dns {
			progress(types.Event{Type: "start", Phase: "dns", Message: host, Time: time.Now().UTC()})
			recs, err := dnsx.Lookup(ctx, host)
			if err != nil {
				report.Errors = append(report.Errors, "dns: "+err.Error())
			}
			report.DNSRecords = recs
		}
		if *all || *axfr {
			progress(types.Event{Type: "start", Phase: "axfr", Message: apex, Time: time.Now().UTC()})
			report.AXFR = dnsx.AttemptAXFR(ctx, apex, *timeout)
		}
	}

	// --- ports ---
	if *all || *portScan {
		host := util.NormalizeHost(*target)
		progress(types.Event{Type: "start", Phase: "ports", Message: host, Time: time.Now().UTC()})
		po := ports.Options{
			Host:         host,
			Workers:      *workers,
			Timeout:      *timeout,
			GrabBanner:   true,
			AllowPrivate: *allowPrivate,
			Progress:     progress,
		}
		if *portList != "" {
			po.Ports = parsePortList(*portList)
		} else if *topN > 0 && *topN <= len(ports.TopPorts) {
			po.Ports = ports.TopPorts[:*topN]
		}
		if res, err := ports.Scan(ctx, po); err != nil {
			report.Errors = append(report.Errors, "ports: "+err.Error())
		} else {
			report.OpenPorts = res
		}
	}

	// --- fingerprint ---
	if *all || *fp {
		host := util.NormalizeHost(*target)
		progress(types.Event{Type: "start", Phase: "fingerprint", Message: host, Time: time.Now().UTC()})
		// try https then http
		fp, tech, err := fingerprint.Probe(ctx, fingerprint.Options{
			Host: host, HTTPS: true, Timeout: *timeout,
		})
		if err != nil {
			progress(types.Event{Type: "phase", Phase: "fingerprint", Message: "https failed, trying http", Time: time.Now().UTC()})
			fp, tech, err = fingerprint.Probe(ctx, fingerprint.Options{
				Host: host, HTTPS: false, Timeout: *timeout,
			})
		}
		if err != nil {
			report.Errors = append(report.Errors, "fingerprint: "+err.Error())
		} else {
			report.Fingerprint = fp
			report.Tech = tech
		}
	}

	report.FinishedAt = time.Now().UTC()
	progress(types.Event{Type: "done", Message: util.HumanDuration(report.FinishedAt.Sub(report.StartedAt)), Time: time.Now().UTC()})

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(&report); err != nil {
		fmt.Fprintln(os.Stderr, "error encoding report:", err)
		os.Exit(1)
	}
}

func parsePortList(s string) []int {
	var out []int
	for _, tok := range strings.Split(s, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		var p int
		if _, err := fmt.Sscanf(tok, "%d", &p); err == nil && p > 0 && p < 65536 {
			out = append(out, p)
		}
	}
	return out
}

func maybeVerbose(msg string, verbose bool) string {
	if !verbose && len(msg) > 120 {
		return msg[:120] + "…"
	}
	return msg
}
