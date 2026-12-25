// Package forward makes ports of a session available on the host.
//
// It is a proxy in the current process: It accepts connections in the network of the host, and opens another connection
// for each of them in the network of the session. Programs in the session therefore see a connection from their own
// address, which is the loopback address if the configuration contains such a destination.
//
// This works in the same way for all sessions, with and without root privileges, and it changes neither routes nor rules
// for packets. In particular, the session cannot use it to open connections to the host.
package forward
