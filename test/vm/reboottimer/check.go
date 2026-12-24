package reboottimer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"
)

// Check is a network connection that must work before and after a test.
type Check struct {
	url *url.URL
}

// ParseCheck parses a check. tcp://<host>:<port> succeeds if a TCP connection can be established, http:// and https://
// URLs succeed if the server answers, regardless of the status code.
func ParseCheck(s string) (Check, error) {
	u, err := url.Parse(s)
	if err != nil {
		return Check{}, fmt.Errorf("invalid check: %w", err)
	}
	switch u.Scheme {
	case "tcp":
		if u.Hostname() == "" || u.Port() == "" || u.Path != "" || u.RawQuery != "" || u.User != nil {
			return Check{}, fmt.Errorf("invalid check %q: want tcp://<host>:<port>", s)
		}
	case "http", "https":
		if u.Hostname() == "" {
			return Check{}, fmt.Errorf("invalid check %q: the host is missing", s)
		}
	default:
		return Check{}, fmt.Errorf("invalid check %q: want a tcp, http or https URL", s)
	}
	return Check{url: u}, nil
}

// String returns the check without a password that the URL may contain.
func (c Check) String() string { return c.url.Redacted() }

// attempt tries once to establish the connection. It never reuses an older connection, which could still work although
// new ones do not.
func (c Check) attempt(ctx context.Context) error {
	if c.url.Scheme == "tcp" {
		conn, err := new(net.Dialer).DialContext(ctx, "tcp", c.url.Host)
		if err != nil {
			return err
		}
		// A reset releases the connection even if the other end never closes it, like the beacon of the test machines.
		return errors.Join(conn.(*net.TCPConn).SetLinger(0), conn.Close())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url.String(), nil)
	if err != nil {
		return err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableKeepAlives = true
	client := http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// attemptTimeout and retryInterval control how often waitForChecks repeats a check.
const (
	attemptTimeout = 5 * time.Second
	retryInterval  = 500 * time.Millisecond
)

// waitForChecks repeats each check until it succeeds. It fails if one does not succeed within the timeout.
func waitForChecks(ctx context.Context, checks []Check, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	results := make(chan error, len(checks))
	for _, check := range checks {
		go func() { results <- waitForCheck(ctx, check) }()
	}
	var errs []error
	for range checks {
		errs = append(errs, <-results)
	}
	return errors.Join(errs...)
}

func waitForCheck(ctx context.Context, check Check) error {
	for {
		attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		err := check.attempt(attemptCtx)
		cancel()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s: %w", check, err)
		case <-time.After(retryInterval):
		}
	}
}
