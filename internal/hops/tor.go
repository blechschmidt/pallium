package hops

import (
	"errors"
	"time"

	"github.com/blechschmidt/pallium/internal/jsonconf"
)

// Tor is a hop that runs a Tor client and sends all connections through the Tor network.
type Tor struct {
	Options

	// Timeout limits the time for the connection to be established. The default is five minutes.
	Timeout time.Duration
	// CircuitBuildTimeout is the time after which Tor starts to build another circuit. The default is one minute.
	CircuitBuildTimeout time.Duration
	// DisableBuiltinDNS turns off the DNS server of Tor, which the next namespace uses by default.
	DisableBuiltinDNS bool
	// DisableOnionSupport turns off the resolution of .onion names through that DNS server.
	DisableOnionSupport bool
	// User is the name of the user who runs Tor if pallium has root privileges. The default is nobody.
	User string
	// Args are additional arguments for Tor.
	Args []string
	// Program is the path of the tor program. The default is the one that is installed.
	Program string
}

// Type implements [Hop].
func (*Tor) Type() string { return "tor" }

func (h *Tor) read(v jsonconf.Value) error {
	return h.readProperties(v, jsonconf.Properties{
		"timeout":               jsonconf.Set(&h.Timeout, jsonconf.Value.Seconds),
		"circuit_build_timeout": jsonconf.Set(&h.CircuitBuildTimeout, jsonconf.Value.Seconds),
		"builtin_dns":           jsonconf.Set(&h.DisableBuiltinDNS, jsonconf.Value.Not),
		"onion_support":         jsonconf.Set(&h.DisableOnionSupport, jsonconf.Value.Not),
		"user":                  jsonconf.Set(&h.User, jsonconf.Nullable(jsonconf.Value.NonEmptyText)),
		"tor_args":              jsonconf.Set(&h.Args, jsonconf.Nullable(jsonconf.List(jsonconf.Value.Text))),
		"tor_path":              jsonconf.Set(&h.Program, jsonconf.Value.NonEmptyText),
	})
}

func (h *Tor) complete(at jsonconf.Location) (Hop, error) {
	hop := *h
	var optionsErr, timeoutErr, circuitErr error
	hop.Options, optionsErr = h.completeOptions(at)
	hop.Timeout, timeoutErr = completeTimeout(at.Property("timeout"), h.Timeout, 5*time.Minute)
	hop.CircuitBuildTimeout, circuitErr = completeTimeout(
		at.Property("circuit_build_timeout"), h.CircuitBuildTimeout, time.Minute)
	return &hop, errors.Join(optionsErr, timeoutErr, circuitErr)
}
