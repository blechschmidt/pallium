package hops

import (
	"errors"

	"github.com/blechschmidt/pallium/internal/jsonconf"
)

// WireGuard is a hop that connects to a WireGuard peer.
type WireGuard struct {
	Options

	// Config is the path of a configuration file in the format of wg-quick. It is required.
	Config string
}

// Type implements [Hop].
func (*WireGuard) Type() string { return "wireguard" }

func (h *WireGuard) read(v jsonconf.Value) error {
	return h.readProperties(v, jsonconf.Properties{
		"config": jsonconf.Set(&h.Config, jsonconf.Value.NonEmptyText),
	})
}

func (h *WireGuard) complete(at jsonconf.Location) (Hop, error) {
	hop := *h
	var optionsErr error
	hop.Options, optionsErr = h.completeOptions(at)
	return &hop, errors.Join(optionsErr, checkRequired(at, "config", h.Config != ""))
}
