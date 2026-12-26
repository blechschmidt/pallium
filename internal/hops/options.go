package hops

import (
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/blechschmidt/pallium/internal/jsonconf"
)

// Options contains the options that all hops have in common.
type Options struct {
	// DNS contains the servers that the next namespace uses instead of those that the hop provides. If it is nil, the
	// servers of the hop are used. An empty list that is not nil means that there are no servers.
	DNS []DNSServer
	// Quiet hides the output of the programs that the hop runs. If it is nil, the setting of the profile applies.
	Quiet *bool
}

// CommonOptions implements [Hop].
func (o *Options) CommonOptions() *Options { return o }

// Servers implements [Hop] for hops whose servers are unknown.
func (o *Options) Servers() []netip.Addr { return nil }

// readProperties reads the properties of a hop: the given ones and those that all hops have in common.
func (o *Options) readProperties(v jsonconf.Value, properties jsonconf.Properties) error {
	properties["type"] = func(jsonconf.Value) error { return nil } // It has been used to create the hop.
	properties["dns"] = jsonconf.Set(&o.DNS, jsonconf.List(readDNSServer))
	properties["quiet"] = jsonconf.Set(&o.Quiet, jsonconf.Nullable(func(v jsonconf.Value) (*bool, error) {
		quiet, err := v.Bool()
		return &quiet, err
	}))
	return v.Object(properties)
}

// completeOptions returns a copy in which optional fields have their defaults, or an error if a field is invalid.
func (o Options) completeOptions(at jsonconf.Location) (Options, error) {
	o.DNS = slices.Clone(o.DNS)
	errs := make([]error, len(o.DNS))
	for i, server := range o.DNS {
		o.DNS[i], errs[i] = server.complete(at.Property("dns").Element(i))
	}
	return o, errors.Join(errs...)
}

// checkRequired returns an error if a property that has no default is missing.
func checkRequired(at jsonconf.Location, name string, present bool) error {
	if !present {
		return at.Errorf("the property %q is required", name)
	}
	return nil
}

// completeTimeout returns a timeout, or the default if it is 0.
func completeTimeout(at jsonconf.Location, timeout, defaultTimeout time.Duration) (time.Duration, error) {
	switch {
	case timeout < 0:
		return 0, at.Errorf("must be greater than 0")
	case timeout == 0:
		return defaultTimeout, nil
	}
	return timeout, nil
}
