// Package types defines the shared data structures used across the WRAITH
// recon engine. All outputs are serialized to JSON and consumed by the
// Python orchestrator.
//
// The JSON contract is the integration boundary between Go and the rest of
// the framework — keep it stable and additive (see docs/ARCHITECTURE.md).
package types

import "time"

// ReconReport is the top-level document emitted by wraith-recon for a single
// invocation. Exactly one is printed to stdout per run (newline-delimited JSON
// objects for streaming results are emitted separately via EmitEvent).
type ReconReport struct {
	Tool        string         `json:"tool"`         // always "wraith-recon"
	Version     string         `json:"version"`
	StartedAt   time.Time      `json:"started_at"`
	FinishedAt  time.Time      `json:"finished_at"`
	Target      string         `json:"target"`       // the root target as given
	Subdomains  []Subdomain    `json:"subdomains"`
	DNSRecords  []DNSRecord    `json:"dns_records"`
	AXFR        AXFRResult     `json:"axfr"`
	OpenPorts   []PortResult   `json:"open_ports"`
	Fingerprint Fingerprint    `json:"fingerprint"`
	Tech        []Technology   `json:"technologies"`
	Errors      []string       `json:"errors,omitempty"`
}

// Source is the data origin of a finding (passive provider, brute force, etc.).
type Source string

const (
	SourceCertSpotter Source = "certspotter" // crt.sectigo.com / crt.sh style CT log
	SourceCRT         Source = "crtsh"
	SourceHackerTarget Source = "hackertarget"
	SourceWayback     Source = "wayback"
	SourceBrute       Source = "bruteforce"
	SourceDNS         Source = "dns"
	SourcePorts       Source = "portscan"
	SourceHTTP        Source = "http"
)

// Subdomain is one discovered hostname below the apex.
type Subdomain struct {
	Host    string   `json:"host"`
	Sources []Source `json:"sources"`
	IPs     []string `json:"ips,omitempty"` // resolved A/AAAA records
}

// DNSRecord is a single resolved DNS answer.
type DNSRecord struct {
	Host   string `json:"host"`
	Type   string `json:"type"`             // A, AAAA, MX, NS, TXT, CAA, CNAME, SOA
	Values []string `json:"values"`
	TTL    uint32 `json:"ttl"`
}

// AXFRResult captures the outcome of a zone-transfer attempt against every NS
// of the apex. Successful AXFR is a high-severity misconfiguration.
type AXFRResult struct {
	Attempted bool     `json:"attempted"`
	Vulnerable bool    `json:"vulnerable"`
	Nameservers []string `json:"nameservers"`
	Leaked     []string `json:"leaked_records,omitempty"` // hosts leaked via transfer
}

// PortResult is one TCP port probed.
type PortResult struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // "tcp"
	State    string `json:"state"`    // "open" | "closed" | "filtered"
	Service  string `json:"service"`  // heuristic from banner / well-known port
	Banner   string `json:"banner,omitempty"`
}

// Fingerprint aggregates tech-detection signals from HTTP.
type Fingerprint struct {
	URL            string            `json:"url"`
	StatusCode     int               `json:"status_code"`
	Server         string            `json:"server,omitempty"`
	PoweredBy      string            `json:"x_powered_by,omitempty"`
	Headers        map[string]string `json:"headers"`
	FaviconHash    string            `json:"favicon_hash,omitempty"`  // mmh3-like, hex
	Title          string            `json:"title,omitempty"`
	RedirectedTo   string            `json:"redirected_to,omitempty"`
}

// Technology is a detected framework / runtime / server (Wappalyzer-style).
type Technology struct {
	Name    string   `json:"name"`
	Version string   `json:"version,omitempty"`
	Hints   []string `json:"hints"` // what triggered the detection
}

// Event is a streaming progress record written to stderr (one JSON object per
// line) so the orchestrator can show progress without parsing the final report.
type Event struct {
	Type    string    `json:"type"`     // "start" | "phase" | "finding" | "done" | "error"
	Phase   string    `json:"phase,omitempty"`
	Message string    `json:"message,omitempty"`
	Time    time.Time `json:"time"`
}
