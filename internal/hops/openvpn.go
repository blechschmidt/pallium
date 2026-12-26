package hops

import (
	"errors"
	"time"

	"github.com/blechschmidt/pallium/internal/jsonconf"
)

// OpenVPN is a hop that connects to an OpenVPN server.
type OpenVPN struct {
	Options

	// Config is the path of the configuration file of the client. It is required.
	Config string
	// Username and Password are used if the server requires them. If one is nil, only the user can know it. The username is not
	// empty.
	Username *string
	Password *string
	// Timeout limits the time for the connection to be established. The default is one minute.
	Timeout time.Duration
	// Program is the path of the openvpn program. The default is the one that is installed.
	Program string
}

// Type implements [Hop].
func (*OpenVPN) Type() string { return "openvpn" }

func (h *OpenVPN) read(v jsonconf.Value) error {
	return h.readProperties(v, jsonconf.Properties{
		"config":       jsonconf.Set(&h.Config, jsonconf.Value.NonEmptyText),
		"username":     jsonconf.Set(&h.Username, jsonconf.Optional(jsonconf.Value.NonEmptyText)),
		"password":     jsonconf.Set(&h.Password, jsonconf.Optional(jsonconf.Value.Text)),
		"timeout":      jsonconf.Set(&h.Timeout, jsonconf.Value.Seconds),
		"openvpn_path": jsonconf.Set(&h.Program, jsonconf.Value.NonEmptyText),
	})
}

func (h *OpenVPN) complete(at jsonconf.Location) (Hop, error) {
	hop := *h
	var optionsErr, timeoutErr error
	hop.Options, optionsErr = h.completeOptions(at)
	hop.Timeout, timeoutErr = completeTimeout(at.Property("timeout"), h.Timeout, time.Minute)
	return &hop, errors.Join(optionsErr, checkRequired(at, "config", h.Config != ""), timeoutErr)
}
