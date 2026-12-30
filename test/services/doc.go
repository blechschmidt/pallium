// Package services is a small internet for the integration tests. It replaces all external servers, so that the tests
// need neither an account at a hosting provider nor a connection to the internet.
//
// A [Lab] consists of machines, which are network and mount namespaces. Four networks connect them:
//
//	client ------- home -------+                +------- servers ------- socks, http-proxy, ssh, openvpn,
//	client2 ------ home -------+                |                        wireguard, openconnect, tor
//	                           +--- internet ---+
//	client ------- dsl --------+                |
//	                                            +------- targets ------- target
//
// pallium runs on the client, a computer at home. The machine internet is the router between the networks. It also
// belongs to the provider of the client, and contains its DNS server and its PPPoE server. The machine target has the
// web server, which tells clients their address, and a DNS server with a well-known address. Every other server has a
// machine of its own. The web server therefore sees through which servers a connection has come.
//
// The client, the internet and the target always exist. A test requests the other servers that it needs:
//
//	lab := services.Start(t, services.SOCKS)
//	capture := lab.Capture(t)
//	cmd := lab.Client.CommandAs(t.Context(), tester, "pallium", "exec", profile, "curl", "https://web.test")
//	... // the output must be lab.SOCKS.IPv4 or lab.SOCKS.IPv6
//	capture.CheckLeaks(t, lab.SOCKS.IPv4)
//
// The lab requires root privileges, but pallium can run on the client as any user. Nothing in the lab changes the
// network of the system. All keys and passwords are new in every lab.
package services
