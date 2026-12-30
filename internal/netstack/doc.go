// Package netstack connects a network namespace with the network of the host, without any privileges on the host.
//
// The programs in the namespace send their packets to a TUN device. A user-mode network stack, that of gVisor, reads them
// from there. It accepts the connections of the programs in place of the real servers, and carries out the same
// communication with ordinary sockets of the host:
//
//   - TCP: The stack connects to the server first, and answers the program with the result. If the server refuses the
//     connection or cannot be reached, the program gets the same error as without the stack.
//   - UDP: Each socket of a program gets one of the host, so that it has the same external address for all destinations.
//     The program also gets errors, such as that nobody listens at a port.
//   - Echo requests (ping): These work if the host permits its users to send them. See the kernel parameter
//     net.ipv4.ping_group_range.
//
// The stack runs in a process of its own, see [Start]. This package is the only one that uses gVisor.
//
// Programs in the namespace can have all privileges there and send any packet. Nothing that only the host itself may
// use must therefore depend on settings in the namespace. The stack decides which destinations exist, see [Config].
package netstack
