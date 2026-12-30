package dns

import "net/netip"

// IsLocal says whether a name server can only be used in its own network namespace. This is the case for the address of
// systemd-resolved, for example.
func IsLocal(server netip.Addr) bool {
	return server.IsLoopback() || server.IsUnspecified() || server.IsLinkLocalUnicast()
}
