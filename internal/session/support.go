package session

import (
	"errors"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/jsonconf"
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
		at := network.Property("chain").Element(i)
		if _, ok := hop.(*hops.Dummy); !ok {
			errs = append(errs, at.Errorf("the hop type %q is not supported yet", hop.Type()))
		}
		for i, server := range hop.CommonOptions().DNS {
			missing(at.Property("dns").Element(i), server.TCP)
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
	missing(network.Property("port_forwarding"), len(c.Network.PortForwarding.Local) > 0)

	sandbox := at.Property("sandbox")
	missing(sandbox.Property("virtuser"), c.Sandbox.VirtualUser != nil)
	missing(sandbox.Property("paths"), c.Sandbox.Paths != nil)
	missing(sandbox.Property("gui"), c.Sandbox.GUI != config.GUIUnchanged)
	missing(sandbox.Property("audio"), c.Sandbox.Audio)
	missing(sandbox.Property("gvisor"), c.Sandbox.GVisor)
	missing(sandbox.Property("unpriv_user_ns"), c.Sandbox.DisableUserNamespaces)
	return errors.Join(errs...)
}
