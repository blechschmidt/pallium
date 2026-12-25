// Package slirp connects the first set of a session with the network of the host through a network stack in user space.
// This requires no root privileges, and nothing on the host changes. The name is that of the first program of this kind.
//
// By default, this is the stack in the package netstack. Alternatively, the external programs slirpnetstack and
// slirp4netns can do the same. They run in the network of the host and process the packets of a TAP device in a network
// namespace.
//
// Programs of a session can have all privileges in its namespaces, so they can send any packet. The TAP device is
// therefore in a separate network namespace, which only passes packets on whose destination is available for the
// session, whatever the external program itself permits.
package slirp
