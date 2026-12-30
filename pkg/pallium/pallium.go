// Package pallium is the public Go API of pallium. It is meant for programs that start sessions and run commands
// inside them.
//
// A [Profile] describes a session. It comes from a file, from a document in JSON or YAML format, or from a [Config].
// [Profile.Start] starts a [Session], in which [Session.Command] runs programs. The main function has to call [Init] first.
//
// The types that describe a session are other names for those of internal packages, whose documentation contains the fields:
//
//	go doc github.com/blechschmidt/pallium/internal/config.Network
//	go doc github.com/blechschmidt/pallium/internal/hops.Tor
package pallium

import (
	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/hops"
)

// The following types describe a session. The zero value of an optional field stands for its default.
type (
	// Config describes the network, the sandbox and the command of a session.
	Config = config.Config

	// Network describes how a session is connected to the network.
	Network = config.Network
	// Bridge describes a network interface of the host that leads into the chain.
	Bridge = config.Bridge
	// EthernetBridge describes an Ethernet bridge between network interfaces of the host and a [Bridge].
	EthernetBridge = config.EthernetBridge
	// SlirpBackend is a user-mode network stack.
	SlirpBackend = config.SlirpBackend
	// PortForwarding contains the port forwardings of a session.
	PortForwarding = config.PortForwarding
	// LocalForward makes a port of the session available on the host.
	LocalForward = config.LocalForward

	// Sandbox describes how a session is isolated from the rest of the system.
	Sandbox = config.Sandbox
	// VirtualUser describes a user that exists only inside sandboxes.
	VirtualUser = config.VirtualUser
	// GUI is a way in which the applications in a sandbox can show windows.
	GUI = config.GUI
	// Paths contains the rules that determine the file system of the sandbox.
	Paths = config.Paths
	// PathMode selects the file system to which the rules in [Paths] are applied.
	PathMode = config.PathMode
	// BindMount makes a file or directory of the host accessible at a different place in the sandbox.
	BindMount = config.BindMount
	// FSMount mounts a file system.
	FSMount = config.FSMount

	// Run describes the command of a session.
	Run = config.Run

	// InvalidError says why a profile is invalid.
	InvalidError = config.InvalidError
)

// The following types describe the elements of a chain.
type (
	// Hop is an element of a chain. It is a pointer to one of the types below, such as [*SOCKS].
	Hop = hops.Hop
	// HopOptions contains the options that all hops have in common. They are fields of every hop, as in
	// &Tor{Quiet: new(true)}.
	HopOptions = hops.Options
	// DNSServer is a DNS server for the next namespace.
	DNSServer = hops.DNSServer
	// Proxy contains the options that [SOCKS] and [HTTP] have in common. They are fields of both, as in
	// &SOCKS{Address: address}.
	Proxy = hops.Proxy

	// Dummy is a hop that only forwards traffic.
	Dummy = hops.Dummy
	// HTTP is a hop that connects to an HTTP proxy with the CONNECT method.
	HTTP = hops.HTTP
	// OpenVPN is a hop that connects to an OpenVPN server.
	OpenVPN = hops.OpenVPN
	// PPP is a hop that builds a PPPoE connection with pppd.
	PPP = hops.PPP
	// Script is a hop that runs a program, which sets up a network interface for the connection.
	Script = hops.Script
	// SOCKS is a hop that connects to a SOCKS proxy.
	SOCKS = hops.SOCKS
	// SSH is a hop that sends all connections through an SSH server.
	SSH = hops.SSH
	// Tor is a hop that runs a Tor client and sends all connections through the Tor network.
	Tor = hops.Tor
	// WireGuard is a hop that connects to a WireGuard peer.
	WireGuard = hops.WireGuard
)

const (
	// SlirpEmbedded is the network stack that is part of pallium. This is the default.
	SlirpEmbedded = config.SlirpEmbedded
	// SlirpExternal is an external program: slirpnetstack if it is installed, and slirp4netns otherwise.
	SlirpExternal = config.SlirpExternal
	// SlirpNetstack is the external program slirpnetstack.
	SlirpNetstack = config.SlirpNetstack
	// Slirp4netns is the external program slirp4netns.
	Slirp4netns = config.Slirp4netns

	// GUIUnchanged leaves the variable DISPLAY as it is.
	GUIUnchanged = config.GUIUnchanged
	// GUIXpra starts a separate X server for the session with Xpra.
	GUIXpra = config.GUIXpra
	// GUIExpose gives the applications access to the X server of the user.
	GUIExpose = config.GUIExpose

	// PathModeAppend starts with a selection of system directories that most applications need.
	PathModeAppend = config.PathModeAppend
	// PathModeBase starts with an empty file system.
	PathModeBase = config.PathModeBase

	// TemporaryUser is the name of the virtual user whose files are deleted at the end of the session.
	TemporaryUser = config.TemporaryUser
)

// ShellCommand returns a command that runs a command line in the shell of the system.
func ShellCommand(line string) []string {
	return config.ShellCommand(line)
}

// Profile describes sessions. It is always valid.
type Profile struct {
	profile *config.Profile
}

// LoadProfile reads a profile from a file. The extensions .yml and .yaml stand for YAML and .json for JSON. The format of any other
// file is that of its content, see [ParseProfile]. An invalid profile causes an [*InvalidError].
func LoadProfile(path string) (*Profile, error) {
	return wrap(config.Load(path))
}

// ParseProfile reads a profile from a document. If it starts with a brace, it is in JSON format, and otherwise in YAML format. An
// invalid profile causes an [*InvalidError].
func ParseProfile(document []byte) (*Profile, error) {
	return wrap(config.Parse(document))
}

// NewProfile creates a profile from a configuration. The profile refers to the configuration, so it must not be modified
// afterwards. An invalid configuration causes an [*InvalidError].
func NewProfile(c Config) (*Profile, error) {
	return wrap(config.New(c))
}

func wrap(profile *config.Profile, err error) (*Profile, error) {
	if err != nil {
		return nil, err
	}
	return &Profile{profile}, nil
}

// Path returns the absolute path of the file, or an empty string if the profile is not from a file.
func (p *Profile) Path() string { return p.profile.Path() }

// Config returns the configuration, in which all optional fields have their defaults. It must not be modified.
func (p *Profile) Config() Config { return p.profile.Config }
