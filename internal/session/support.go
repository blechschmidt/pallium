package session

import (
	"errors"
	"runtime"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/jsonconf"
	"github.com/blechschmidt/pallium/internal/netns"
)

// checkSupport returns an error for every setting that a session cannot fulfill. If pallium ignored one, the session
// would be less protected than the user expects.
func checkSupport(c config.Config, root bool) error {
	var at jsonconf.Location
	var errs []error
	missing := func(at jsonconf.Location, unsupported bool) {
		if unsupported {
			errs = append(errs, at.Errorf("is not supported yet"))
		}
	}

	network := at.Property("network")
	for i, hop := range c.Network.Chain {
		if _, ok := hop.(*hops.PPP); !ok {
			continue
		}
		at := network.Property("chain").Element(i)
		if !root {
			errs = append(errs, at.Errorf("a PPP hop requires root privileges"))
		}
		if i > 0 {
			errs = append(errs, at.Errorf("a PPP hop must be the first hop of a chain"))
		}
	}
	if c.Network.Bridge != nil && !root {
		errs = append(errs, network.Property("bridge").Errorf("requires root privileges"))
	}
	if usesSlirp(c, root) && c.Network.SlirpBackend != config.SlirpEmbedded {
		for _, setting := range []struct {
			name string
			used bool
		}{{"outbound_interface", c.Network.OutboundInterface != ""}, {"bridge", c.Network.Bridge != nil}} {
			if setting.used {
				errs = append(errs, network.Property(setting.name).Errorf("requires the embedded network stack, not %q",
					c.Network.SlirpBackend))
			}
		}
	}

	sandbox := at.Property("sandbox")
	if c.Sandbox.User != "" && !root {
		errs = append(errs, sandbox.Property("user").Errorf("requires root privileges"))
	}
	if c.Sandbox.DisableUserNamespaces && !netns.CanDisableUserNamespaces() {
		errs = append(errs, sandbox.Property("unpriv_user_ns").Errorf("cannot be false on the architecture %s", runtime.GOARCH))
	}
	missing(sandbox.Property("gui"), c.Sandbox.GUI != config.GUIUnchanged)
	missing(sandbox.Property("audio"), c.Sandbox.Audio)
	missing(sandbox.Property("gvisor"), c.Sandbox.GVisor)
	return errors.Join(errs...)
}
