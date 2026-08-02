// Package dnsx resolves common DNS record types for a host and performs an
// optional AXFR (zone transfer) probe against every authoritative NS.
//
// Pure stdlib implementation: A/AAAA/CNAME/MX/NS/TXT/CAA/SOA via the standard
// net resolver; AXFR is performed by dialing TCP/53 and speaking the minimal
// DNS wire protocol required for a zone transfer attempt. We don't aim to be
// a general-purpose DNS library — only enough to detect the misconfiguration.
package dnsx

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/wraithsec/recon/internal/types"
)

// Lookup queries every supported record type for host and returns the
// non-empty answers, sorted by type.
func Lookup(ctx context.Context, host string) ([]types.DNSRecord, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return nil, errors.New("dnsx: empty host")
	}
	r := net.DefaultResolver

	// A / AAAA / CNAME
	var out []types.DNSRecord
	if ips, err := r.LookupIP(ctx, "ip4", host); err == nil {
		vals := toStrings(ips)
		if len(vals) > 0 {
			out = append(out, types.DNSRecord{Host: host, Type: "A", Values: vals})
		}
	}
	if ips, err := r.LookupIP(ctx, "ip6", host); err == nil {
		vals := toStrings(ips)
		if len(vals) > 0 {
			out = append(out, types.DNSRecord{Host: host, Type: "AAAA", Values: vals})
		}
	}
	if cname, err := r.LookupCNAME(ctx, host); err == nil && cname != "" && !strings.EqualFold(cname, host+".") {
		out = append(out, types.DNSRecord{Host: host, Type: "CNAME", Values: []string{strings.TrimSuffix(cname, ".")}})
	}
	if mxs, err := r.LookupMX(ctx, host); err == nil {
		vals := make([]string, 0, len(mxs))
		for _, mx := range mxs {
			vals = append(vals, fmt.Sprintf("%d %s", mx.Pref, strings.TrimSuffix(mx.Host, ".")))
		}
		if len(vals) > 0 {
			out = append(out, types.DNSRecord{Host: host, Type: "MX", Values: vals})
		}
	}
	if nss, err := r.LookupNS(ctx, host); err == nil {
		vals := make([]string, 0, len(nss))
		for _, ns := range nss {
			vals = append(vals, strings.TrimSuffix(ns.Host, "."))
		}
		if len(vals) > 0 {
			out = append(out, types.DNSRecord{Host: host, Type: "NS", Values: vals})
		}
	}
	if txts, err := r.LookupTXT(ctx, host); err == nil && len(txts) > 0 {
		out = append(out, types.DNSRecord{Host: host, Type: "TXT", Values: txts})
	}
	// SOA + CAA aren't in net.Resolver's public API on all Go versions; we
	// synthesize them via custom queries when possible (best effort).
	if soa, err := customLookup(ctx, host, typeSOA); err == nil && len(soa) > 0 {
		out = append(out, types.DNSRecord{Host: host, Type: "SOA", Values: soa})
	}
	if caa, err := customLookup(ctx, host, typeCAA); err == nil && len(caa) > 0 {
		out = append(out, types.DNSRecord{Host: host, Type: "CAA", Values: caa})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Type < out[j].Type })
	return out, nil
}

// AttemptAXFR tries a TCP zone transfer against every authoritative NS of the
// apex. If any server answers, the zone is considered vulnerable and the
// leaked hostnames are returned.
func AttemptAXFR(ctx context.Context, apex string, timeout time.Duration) types.AXFRResult {
	res := types.AXFRResult{Attempted: true}
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	nss, err := net.DefaultResolver.LookupNS(ctx, apex)
	if err != nil || len(nss) == 0 {
		return res
	}
	for _, ns := range nss {
		host := strings.TrimSuffix(ns.Host, ".")
		res.Nameservers = append(res.Nameservers, host)
	}
	seen := map[string]struct{}{}
	for _, ns := range res.Nameservers {
		leaked, err := axfrOnce(ctx, ns, apex, timeout)
		if err != nil || len(leaked) == 0 {
			continue
		}
		res.Vulnerable = true
		for _, h := range leaked {
			if _, ok := seen[h]; ok {
				continue
			}
			seen[h] = struct{}{}
			res.Leaked = append(res.Leaked, h)
		}
	}
	sort.Strings(res.Leaked)
	return res
}

// axfrOnce performs a single AXFR attempt and returns any leaked owner names.
func axfrOnce(ctx context.Context, server, apex string, timeout time.Duration) ([]string, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(server, "53"))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Build a minimal AXFR query: header + single QNAME question.
	q := buildQuery(apex, typeAXFR)
	if _, err := conn.Write(q); err != nil {
		return nil, err
	}

	// Read the first 2 bytes (TCP length prefix), then the message.
	hdr := make([]byte, 2)
	if _, err := readFull(conn, hdr); err != nil {
		return nil, err
	}
	msgLen := binary.BigEndian.Uint16(hdr)
	if msgLen == 0 || msgLen > 65535 {
		return nil, fmt.Errorf("axfr: implausible message length %d", msgLen)
	}
	msg := make([]byte, msgLen)
	if _, err := readFull(conn, msg); err != nil {
		return nil, err
	}
	// RCODE is the low nibble of byte 3 of the header.
	if len(msg) < 4 {
		return nil, errors.New("axfr: short response")
	}
	rcode := msg[3] & 0x0f
	if rcode != 0 {
		return nil, fmt.Errorf("axfr: rcode %d", rcode)
	}
	// Parse owner names out of the answer records (best effort).
	return parseAXFROwners(msg, apex), nil
}

func readFull(r interface{ Read([]byte) (int, error) }, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := r.Read(b[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func toStrings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	sort.Strings(out)
	return out
}
