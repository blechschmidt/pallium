// Package network connects the network namespaces of a session with each other and with the host: virtual interfaces,
// addresses, routes, forwarding, address translation and the bridge.
//
// A [Link] consists of two interfaces and leads from an inner namespace to an outer one, which forwards the traffic. The
// set of the first hop is an inner namespace of the host, the set of the second hop one of the first set, and so on. The
// bridge closes the circle: there, the host is the inner namespace, and the last set the outer one.
//
// Everything in the sets disappears together with them. What a session changes on the host goes through a [Host], which
// restores the original state. See the section about the network of the host in doc/architecture.md.
package network
