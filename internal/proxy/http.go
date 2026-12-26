package proxy

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// maxHeader limits the size of an answer.
const maxHeader = 64 << 10

// connectHTTP requests a connection through an HTTP proxy.
func (s Server) connectHTTP(conn io.ReadWriter, destination netip.AddrPort) error {
	host := destination.String()
	request := "CONNECT " + host + " HTTP/1.1\r\nHost: " + host + "\r\n"
	if s.Username != "" {
		credentials := base64.StdEncoding.EncodeToString([]byte(s.Username + ":" + s.Password))
		request += "Proxy-Authorization: Basic " + credentials + "\r\n"
	}
	if _, err := io.WriteString(conn, request+"\r\n"); err != nil {
		return s.explainRequest(err)
	}
	for {
		header, err := readHeader(conn)
		if err != nil {
			return s.explainRequest(err)
		}
		status, reason, ok := parseStatus(header)
		if !ok {
			return lastingFailure(unix.ENETUNREACH, "the server at %s is not an HTTP proxy", s.Address)
		}
		if status >= 200 { // The others are only preliminary.
			return s.explainStatus(status, reason)
		}
	}
}

// readHeader reads an answer up to the empty line. The rest already belongs to the destination, so this must not read more
// than necessary. The result is empty if the line does not follow within a reasonable length.
func readHeader(conn io.Reader) ([]byte, error) {
	var header []byte
	var next [1]byte
	for len(header) < maxHeader {
		if _, err := io.ReadFull(conn, next[:]); err != nil {
			return nil, err
		}
		header = append(header, next[0])
		if next[0] == '\n' && (bytes.HasSuffix(header, []byte("\n\r\n")) || bytes.HasSuffix(header, []byte("\n\n"))) {
			return header, nil
		}
	}
	return nil, nil
}

// parseStatus returns the status from the first line of an answer, for example that of "HTTP/1.1 200 Connection
// established".
func parseStatus(header []byte) (status int, reason string, ok bool) {
	line, _, _ := strings.Cut(string(header), "\n")
	version, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
	code, reason, _ := strings.Cut(strings.TrimSpace(rest), " ")
	status, err := strconv.Atoi(code)
	ok = strings.HasPrefix(version, "HTTP/1.") && err == nil && len(code) == 3 && status >= 100
	return status, strings.TrimSpace(reason), ok
}

// explainStatus returns the error for the status of the answer, or nil if the proxy is connected with the destination.
func (s Server) explainStatus(status int, reason string) error {
	switch {
	case status < 300:
		return nil
	case status == 407 && s.Username == "":
		return lastingFailure(unix.EACCES, "the proxy %s requires a username and a password", s)
	case status == 407:
		return lastingFailure(unix.EACCES, "the proxy %s does not accept this username with this password", s)
	case status < 500:
		return failure(unix.EACCES, "the proxy %s does not permit the connection (%d %q)", s, status, reason)
	default:
		return failure(unix.EHOSTUNREACH, "the proxy %s has failed to connect to the server (%d %q)", s, status, reason)
	}
}
