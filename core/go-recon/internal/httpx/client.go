// Package httpx is a thin wrapper around net/http used by the recon engine.
// It centralizes timeouts, redirect policy, a recognizable User-Agent and
// gentle rate limiting so passive providers don't block us.
package httpx

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// UA is the User-Agent sent on outbound requests. Providers can block us.
	UA = "wraith-recon/0.1 (+https://github.com/wraithsec/wraith)"
	// DefaultTimeout is used for any HTTP request unless overridden.
	DefaultTimeout = 12 * time.Second
)

// Client wraps http.Client with a global rate limiter.
type Client struct {
	HTTP      *http.Client
	rateEvery time.Duration // min interval between requests (per host)
	mu        sync.Mutex
	lastReq   time.Time
}

// New returns a configured client. rateEvery == 0 disables the limiter.
func New(timeout time.Duration, rateEvery time.Duration) *Client {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	c := &Client{
		HTTP: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return http.ErrUseLastResponse
				}
				return nil
			},
		},
		rateEvery: rateEvery,
	}
	return c
}

// Get performs a GET with WRAITH headers and optional rate limiting.
func (c *Client) Get(ctx context.Context, target string) (int, http.Header, []byte, string, error) {
	if c.rateEvery > 0 {
		c.throttle()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, nil, nil, "", err
	}
	req.Header.Set("User-Agent", UA)
	req.Header.Set("Accept", "application/json, text/plain, */*")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, nil, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20)) // 4 MiB cap
	finalURL := resp.Request.URL.String()
	return resp.StatusCode, resp.Header, body, finalURL, nil
}

func (c *Client) throttle() {
	c.mu.Lock()
	defer c.mu.Unlock()
	wait := time.Until(c.lastReq.Add(c.rateEvery))
	if wait > 0 && wait < 5*time.Second {
		time.Sleep(wait)
	}
	c.lastReq = time.Now()
}

// IsRetryable reports whether an error from net/http should be retried (transient).
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	// Common transient conditions; we keep it conservative.
	for _, marker := range []string{"EOF", "connection reset", "broken pipe",
		"timeout", "no such host", "server closed", "tls:", "i/o timeout"} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return true
	}
	return false
}
