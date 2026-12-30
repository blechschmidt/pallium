package hops

import "github.com/blechschmidt/pallium/internal/jsonconf"

// Dummy is a hop that only forwards traffic. Every chain ends with one, in whose namespace the applications run.
type Dummy struct {
	Options
}

// Type implements [Hop].
func (*Dummy) Type() string { return "dummy" }

func (h *Dummy) read(v jsonconf.Value) error {
	return h.readProperties(v, jsonconf.Properties{})
}

func (h *Dummy) complete(at jsonconf.Location) (Hop, error) {
	options, err := h.completeOptions(at)
	return &Dummy{Options: options}, err
}
