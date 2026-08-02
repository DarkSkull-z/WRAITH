package dnsx

// DNS wire-format helpers. We implement just enough of RFC 1035 to build a
// query and parse owner names out of an AXFR response. This avoids pulling in
// an external DNS library.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	typeA    uint16 = 1
	typeNS   uint16 = 2
	typeCNAME uint16 = 5
	typeSOA  uint16 = 6
	typePTR  uint16 = 12
	typeMX   uint16 = 15
	typeTXT  uint16 = 16
	typeAAAA uint16 = 28
	typeCAA  uint16 = 257
	typeAXFR uint16 = 252
	classIN  uint16 = 1
)

// buildQuery constructs a DNS-over-TCP query message (with 2-byte length prefix).
func buildQuery(name string, qtype uint16) []byte {
	// Random-ish transaction ID (we don't validate it for AXFR — connection is
	// authoritative enough).
	var id uint16 = 0x1337
	flags := uint16(0x0100) // recursion desired; ignored by auth servers for AXFR
	qdcount := uint16(1)

	buf := make([]byte, 0, 64)
	body := make([]byte, 0, 60)
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], flags)
	binary.BigEndian.PutUint16(hdr[4:6], qdcount)
	binary.BigEndian.PutUint16(hdr[6:8], 0) // ancount
	binary.BigEndian.PutUint16(hdr[8:10], 0)
	binary.BigEndian.PutUint16(hdr[10:12], 0)
	body = append(body, hdr...)
	body = append(body, encodeName(name)...)
	tmp := make([]byte, 4)
	binary.BigEndian.PutUint16(tmp[0:2], qtype)
	binary.BigEndian.PutUint16(tmp[2:4], classIN)
	body = append(body, tmp...)

	// TCP length prefix
	prefix := make([]byte, 2)
	binary.BigEndian.PutUint16(prefix, uint16(len(body)))
	buf = append(buf, prefix...)
	buf = append(buf, body...)
	return buf
}

// encodeName turns "example.com" into the RFC 1035 label sequence.
func encodeName(name string) []byte {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return []byte{0}
	}
	out := []byte{}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 {
			continue
		}
		if len(label) > 63 {
			label = label[:63]
		}
		out = append(out, byte(len(label)))
		out = append(out, []byte(label)...)
	}
	out = append(out, 0)
	return out
}

// decodeName reads a (possibly compressed) domain name starting at offset off
// in msg, returning the decoded name and the offset just past the name field
// (uncompressed — i.e. it skips the original byte span, not the compression
// targets).
func decodeName(msg []byte, off int) (string, int, error) {
	var labels []string
	origOff := off
	jumped := false
	jumps := 0
	cur := off
	for {
		if cur >= len(msg) {
			return "", origOff, errors.New("dns: name out of range")
		}
		l := int(msg[cur])
		if l == 0 {
			cur++
			if !jumped {
				origOff = cur
			}
			break
		}
		if l&0xC0 == 0xC0 {
			// pointer
			if cur+1 >= len(msg) {
				return "", origOff, errors.New("dns: pointer truncated")
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3FFF)
			if !jumped {
				origOff = cur + 2
			}
			cur = ptr
			jumped = true
			jumps++
			if jumps > 16 {
				return "", origOff, errors.New("dns: too many compression jumps")
			}
			continue
		}
		cur++
		if cur+l > len(msg) {
			return "", origOff, errors.New("dns: label out of range")
		}
		labels = append(labels, string(msg[cur:cur+l]))
		cur += l
	}
	return strings.Join(labels, "."), origOff, nil
}

// parseAXFROwners extracts owner names of resource records from an AXFR
// response message. We deliberately only pull owner names — the rest of each
// RR is parsed just enough to advance the cursor.
func parseAXFROwners(msg []byte, apex string) []string {
	if len(msg) < 12 {
		return nil
	}
	ancount := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	// skip question section
	qname, no, err := decodeName(msg, off)
	if err != nil {
		return nil
	}
	off = no + 4 // qtype + qclass
	_ = qname
	seen := map[string]struct{}{}
	var out []string
	for i := 0; i < ancount; i++ {
		name, no, err := decodeName(msg, off)
		if err != nil {
			return out
		}
		off = no
		if off+10 > len(msg) {
			return out
		}
		// type(2) class(2) ttl(4) rdlength(2)
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		rrType := binary.BigEndian.Uint16(msg[off : off+2])
		off += 10
		if off+rdlen > len(msg) {
			return out
		}
		if name != "" {
			if _, ok := seen[name]; !ok {
				seen[name] = struct{}{}
				if strings.HasSuffix(name, apex) || strings.EqualFold(name, apex) {
					out = append(out, name)
				}
			}
		}
		// For SOA records (the AXFR envelope), parse out mname/rname to enrich
		// the leak list a bit. Skip for simplicity on the data field.
		_ = rrType
		off += rdlen
	}
	return out
}

// customLookup performs a UDP DNS query against the system resolver for types
// not exposed by net.Resolver (SOA, CAA). Best effort — returns nil on error.
func customLookup(ctx context.Context, host string, qtype uint16) ([]string, error) {
	// We need a resolver address; read /etc/resolv.conf in a best-effort way.
	servers := readResolvConf()
	if len(servers) == 0 {
		servers = []string{"8.8.8.8:53", "1.1.1.1:53"}
	}
	query := buildUDPQuery(host, qtype)
	var lastErr error
	for _, srv := range servers {
		vals, err := udpQuery(ctx, srv, query, qtype, host)
		if err == nil {
			return vals, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func buildUDPQuery(name string, qtype uint16) []byte {
	full := buildQuery(name, qtype)
	if len(full) < 2 {
		return nil
	}
	return full[2:] // strip TCP length prefix
}

func udpQuery(ctx context.Context, server string, msg []byte, qtype uint16, host string) ([]string, error) {
	if msg == nil {
		return nil, errors.New("empty query")
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(3 * time.Second)
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return parseCustomAnswers(buf[:n], qtype)
}

func parseCustomAnswers(msg []byte, qtype uint16) ([]string, error) {
	if len(msg) < 12 {
		return nil, errors.New("short dns message")
	}
	rcode := msg[3] & 0x0f
	if rcode != 0 {
		return nil, fmt.Errorf("dns rcode %d", rcode)
	}
	ancount := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	// skip question
	_, no, err := decodeName(msg, off)
	if err != nil {
		return nil, err
	}
	off = no + 4
	out := []string{}
	for i := 0; i < ancount; i++ {
		name, no, err := decodeName(msg, off)
		if err != nil {
			return out, nil
		}
		off = no
		if off+10 > len(msg) {
			return out, nil
		}
		rrType := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return out, nil
		}
		rdata := msg[off : off+rdlen]
		if rrType == qtype {
			switch qtype {
			case typeSOA:
				// mname rname serial refresh retry expire minimum
				mname, _, err := decodeName(msg, off)
				if err == nil {
					out = append(out, "mname="+mname)
				}
			case typeCAA:
				if len(rdata) >= 2 {
					// flag(1) taglength(1) tag value
					tagLen := int(rdata[1])
					if 2+tagLen <= len(rdata) {
						tag := string(rdata[2 : 2+tagLen])
						val := string(rdata[2+tagLen:])
						out = append(out, fmt.Sprintf("%s %s", tag, val))
					}
				}
			}
		}
		_ = name
		off += rdlen
	}
	return out, nil
}

func readResolvConf() []string {
	// Minimal /etc/resolv.conf parser: collect "nameserver X" entries.
	data, err := osReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			out = append(out, net.JoinHostPort(fields[1], "53"))
		}
	}
	return out
}
