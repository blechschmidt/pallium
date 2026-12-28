package session

import (
	"errors"
	"runtime"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/jsonconf"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
)

// checkSupport returns an error for every setting that a session cannot fulfill. If pallium ignored one, the session
// would be less protected than the user expects.
func checkSupport(c config.Config, root bool) error {
	var at jsonconf.Location
	var errs []error
	inNetwork := at.Property("network")
	for i, hop := range c.Network.Chain {
		if _, ok := hop.(*hops.PPP); !ok {
			continue
		}
		at := inNetwork.Property("chain").Element(i)
		if !root {
			errs = append(errs, at.Errorf("a PPP hop requires root privileges"))
		}
		if i > 0 {
			errs = append(errs, at.Errorf("a PPP hop must be the first hop of a chain"))
		}
	}
	if bridge := c.Network.Bridge; bridge != nil {
		at := inNetwork.Property("bridge")
		if !root {
			errs = append(errs, at.Errorf("requires root privileges"))
		}
		for i, route := range bridge.Routes {
			if !bridge.DisableReservedBypass && network.IsReserved(route) {
				errs = append(errs, at.Property("routes").Element(i).Errorf("%s is private or reserved, so it does not use the bridge "+
					"unless \"reserved_bypass\" is false", route))
			}
		}
	}
	if usesSlirp(c, root) && c.Network.SlirpBackend != config.SlirpEmbedded {
		for _, setting := range []struct {
			name string
			used bool
		}{{"outbound_interface", c.Network.OutboundInterface != ""}, {"bridge", c.Network.Bridge != nil}} {
			if setting.used {
				errs = append(errs, inNetwork.Property(setting.name).Errorf("requires the embedded network stack, not %q",
					c.Network.SlirpBackend))
			}
		}
	}

	inSandbox := at.Property("sandbox")
	if c.Sandbox.User != "" && !root {
		errs = append(errs, inSandbox.Property("user").Errorf("requires root privileges"))
	}
	if c.Sandbox.DisableUserNamespaces && !netns.CanDisableUserNamespaces() {
		errs = append(errs, inSandbox.Property("unpriv_user_ns").Errorf("cannot be false on the architecture %s", runtime.GOARCH))
	}
	return errors.Join(errs...)
}
