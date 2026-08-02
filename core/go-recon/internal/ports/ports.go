// Package ports is a TCP-connect port scanner. It dials (host,port)/tcp with a
// short timeout and reports open/closed/filtered. When a port accepts the
// connection we attempt a banner grab on well-known service ports.
//
// Scope guard: scanning is performed only against hosts the caller has
// authorized — wraith-recon does not enforce authorization itself, the
// orchestrator does, but we refuse to scan RFC1918 / loopback ranges unless
// explicitly enabled via AllowPrivate.
package ports

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/wraithsec/recon/internal/types"
)

// TopPorts is a curated subset of nmap's top TCP ports — high-signal, low
// noise. Used when the caller asks for --top-ports without specifying a list.
var TopPorts = []int{
	21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 199, 443, 445,
	587, 993, 995, 1025, 1080, 1433, 1521, 1723, 1883, 2049, 2375, 2376,
	3000, 3306, 3389, 4000, 4369, 4848, 5000, 5432, 5601, 5672, 5900,
	5984, 5985, 5986, 6379, 6443, 7001, 7002, 8000, 8080, 8081, 8089,
	8161, 8443, 8888, 9000, 9001, 9042, 9090, 9092, 9200, 9300, 9443,
	11211, 15672, 27017, 27018, 50070,
}

// Options configures a scan.
type Options struct {
	Host        string        // single host
	Ports       []int         // explicit list (TopPorts if empty)
	Workers     int           // concurrent dials
	Timeout     time.Duration // per-dial timeout
	GrabBanner  bool
	AllowPrivate bool        // allow RFC1918/loopback/link-local
	Progress    func(types.Event)
}

// Scan dials every port and returns results for open + filtered ports.
func Scan(ctx context.Context, opts Options) ([]types.PortResult, error) {
	host := strings.TrimSpace(opts.Host)
	if host == "" {
		return nil, fmt.Errorf("ports: empty host")
	}
	if !opts.AllowPrivate && isPrivate(host) {
		return nil, fmt.Errorf("ports: refusing to scan private host %q without --allow-private", host)
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 1500 * time.Millisecond
	}
	if opts.Workers <= 0 {
		opts.Workers = 50
	}
	ports := opts.Ports
	if len(ports) == 0 {
		ports = TopPorts
	}
	emit := opts.Progress
	if emit == nil {
		emit = func(types.Event) {}
	}
	emit(types.Event{
		Type:    "phase",
		Phase:   "ports",
		Message: fmt.Sprintf("scanning %d ports on %s", len(ports), host),
		Time:    time.Now().UTC(),
	})

	jobs := make(chan int, len(ports))
	var (
		mu   sync.Mutex
		out  []types.PortResult
		wg   sync.WaitGroup
		done int
	)
	for w := 0; w < opts.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				res := dial(ctx, opts, host, p)
				if res.State == "open" || res.State == "filtered" {
					mu.Lock()
					out = append(out, res)
					mu.Unlock()
				}
				mu.Lock()
				done++
				if done%50 == 0 || done == len(ports) {
					emit(types.Event{
						Type:    "phase",
						Phase:   "ports",
						Message: fmt.Sprintf("%d/%d ports probed", done, len(ports)),
						Time:    time.Now().UTC(),
					})
				}
				mu.Unlock()
			}
		}()
	}
	for _, p := range ports {
		jobs <- p
	}
	close(jobs)
	wg.Wait()

	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out, nil
}

func dial(ctx context.Context, opts Options, host string, port int) types.PortResult {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	d := net.Dialer{Timeout: opts.Timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		ne, ok := err.(net.Error)
		if ok && ne.Timeout() {
			return types.PortResult{Host: host, Port: port, Protocol: "tcp", State: "filtered", Service: service(port, "")}
		}
		return types.PortResult{Host: host, Port: port, Protocol: "tcp", State: "closed", Service: service(port, "")}
	}
	defer conn.Close()
	banner := ""
	if opts.GrabBanner {
		banner = grabBanner(conn, port)
	}
	return types.PortResult{
		Host:     host,
		Port:     port,
		Protocol: "tcp",
		State:    "open",
		Service:  service(port, banner),
		Banner:   sanitize(banner),
	}
}

func grabBanner(conn net.Conn, port int) string {
	// For plain-text protocols (SSH, FTP, SMTP) the server speaks first.
	switch port {
	case 80, 443, 8080, 8443, 8000, 3000:
		// HTTP-ish: send a minimal request and read a chunk.
		_, _ = conn.Write([]byte("OPTIONS * HTTP/1.0\r\nHost: localhost\r\n\r\n"))
	case 25, 587, 110, 143, 21, 22, 23:
		// server speaks first
	}
	buf := make([]byte, 256)
	_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	n, _ := conn.Read(buf)
	if n > 0 {
		return strings.TrimRight(string(buf[:n]), "\r\n\x00")
	}
	return ""
}

func service(port int, banner string) string {
	if name := wellKnown[port]; name != "" {
		return name
	}
	if banner != "" {
		first := strings.TrimSpace(strings.SplitN(banner, "\n", 2)[0])
		if first != "" {
			return first
		}
	}
	return ""
}

var wellKnown = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
	80: "http", 81: "http-alt", 110: "pop3", 111: "rpcbind",
	135: "msrpc", 139: "netbios-ssn", 143: "imap", 199: "smux",
	443: "https", 445: "microsoft-ds", 587: "submission", 993: "imaps",
	995: "pop3s", 1025: "NFS-or-IIS", 1080: "socks", 1433: "mssql",
	1521: "oracle", 1723: "pptp", 1883: "mqtt", 2049: "nfs",
	2375: "docker", 2376: "docker-tls", 3000: "http-alt", 3306: "mysql",
	3389: "rdp", 4000: "http-alt", 4369: "epmd", 4848: "glassfish",
	5000: "upnp", 5432: "postgresql", 5601: "kibana", 5672: "amqp",
	5900: "vnc", 5984: "couchdb", 5985: "wsman", 5986: "wsmans",
	6379: "redis", 6443: "kubernetes", 7001: "weblogic", 7002: "weblogic-tls",
	8000: "http-alt", 8080: "http-proxy", 8081: "http-alt", 8089: "splunkd",
	8161: "activemq", 8443: "https-alt", 8888: "http-alt", 9000: "http-alt",
	9001: "tor-orport", 9042: "cassandra", 9090: "prometheus", 9092: "kafka",
	9200: "elasticsearch", 9300: "elasticsearch-tls", 9443: "https-alt",
	11211: "memcached", 15672: "rabbitmq", 27017: "mongodb", 27018: "mongodb",
	50070: "hadoop-namenode",
}

// isPrivate reports whether host resolves into a private / reserved range.
// We resolve once; on resolution failure we allow the scan (the orchestrator
// made the call) but log a warning through Progress if provided.
func isPrivate(host string) bool {
	ips, err := net.LookupIP(host)
	if err != nil {
		return false // cannot tell — don't block
	}
	for _, ip := range ips {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return true
		}
	}
	return false
}

func sanitize(s string) string {
	// keep printable ASCII only, truncate to a reasonable length
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(out) < 128; i++ {
		c := s[i]
		if c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c < 0x7f) {
			out = append(out, c)
		} else {
			out = append(out, '.')
		}
	}
	return strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(string(out), "\r", ""), "\n", " "))
}
