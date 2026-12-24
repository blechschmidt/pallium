package hops

import (
	"errors"
	"strings"

	"github.com/blechschmidt/pallium/internal/jsonconf"
	"github.com/blechschmidt/pallium/internal/netaddr"
)

// defaultProvider is the provider that the program pon uses, too.
const defaultProvider = "provider"

// PPP is a hop that builds a PPPoE connection with pppd. It requires root privileges and must be the first hop.
type PPP struct {
	Options

	// Provider is the name of a file in /etc/ppp/peers. The default is "provider".
	Provider string
	// Device is the network interface through which the connection is built. By default, it is the one in the file of
	// the provider.
	Device string
}

// Type implements [Hop].
func (*PPP) Type() string { return "ppp" }

func (h *PPP) read(v jsonconf.Value) error {
	return h.readProperties(v, jsonconf.Properties{
		"provider": jsonconf.Set(&h.Provider, jsonconf.Value.NonEmptyText),
		"device":   jsonconf.Set(&h.Device, jsonconf.Nullable(jsonconf.Value.NonEmptyText)),
	})
}

func (h *PPP) complete(at jsonconf.Location) (Hop, error) {
	hop := *h
	if hop.Provider == "" {
		hop.Provider = defaultProvider
	}
	var optionsErr, providerErr, deviceErr error
	hop.Options, optionsErr = h.completeOptions(at)
	if strings.Contains(hop.Provider, "/") {
		providerErr = at.Property("provider").Errorf("must be the name of a file in /etc/ppp/peers, not a path")
	}
	if hop.Device != "" {
		if err := netaddr.CheckInterfaceName(hop.Device); err != nil {
			deviceErr = at.Property("device").Errorf("%w", err)
		}
	}
	return &hop, errors.Join(optionsErr, providerErr, deviceErr)
}
