package hops

import (
	"errors"
	"time"

	"github.com/blechschmidt/pallium/internal/jsonconf"
)

// SSH is a hop that sends all connections through an SSH server.
type SSH struct {
	Options

	// Destination is the server in a format that the ssh program supports, such as [user@]host. It is required.
	Destination string
	// User is the name of the local user who runs ssh if pallium has root privileges. The default is root.
	User string
	// Args are additional arguments for ssh.
	Args []string
	// Timeout limits the time for the connection to be established. The default is 30 seconds.
	Timeout time.Duration
}

// Type implements [Hop].
func (*SSH) Type() string { return "ssh" }

func (h *SSH) read(v jsonconf.Value) error {
	return h.readProperties(v, jsonconf.Properties{
		"destination": jsonconf.Set(&h.Destination, jsonconf.Value.NonEmptyText),
		"user":        jsonconf.Set(&h.User, jsonconf.Nullable(jsonconf.Value.NonEmptyText)),
		"ssh_args":    jsonconf.Set(&h.Args, jsonconf.Nullable(jsonconf.List(jsonconf.Value.Text))),
		"timeout":     jsonconf.Set(&h.Timeout, jsonconf.Value.Seconds),
	})
}

func (h *SSH) complete(at jsonconf.Location) (Hop, error) {
	hop := *h
	var optionsErr, timeoutErr error
	hop.Options, optionsErr = h.completeOptions(at)
	hop.Timeout, timeoutErr = completeTimeout(at.Property("timeout"), h.Timeout, 30*time.Second)
	return &hop, errors.Join(optionsErr, checkRequired(at, "destination", h.Destination != ""), timeoutErr)
}
