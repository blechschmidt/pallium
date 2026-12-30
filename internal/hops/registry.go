package hops

import (
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"github.com/blechschmidt/pallium/internal/jsonconf"
)

// Hop is an element of a chain. It is a pointer to one of the types in this package, such as [*SOCKS].
//
// The zero value of an optional field stands for its default.
type Hop interface {
	// Type returns the name of the hop type in profiles, such as "socks".
	Type() string
	// CommonOptions returns the options that all hops have in common.
	CommonOptions() *Options
	// Servers returns the addresses of the servers to which the hop itself connects. The result is nil if they are unknown.
	Servers() []netip.Addr

	// read reads the properties of the hop from a profile.
	read(v jsonconf.Value) error
	// complete returns a copy in which optional fields have their defaults, or an error if the hop is invalid.
	complete(at jsonconf.Location) (Hop, error)
}

// types contains a function for every hop type that a profile can select. The function returns an empty hop.
var types = map[string]func() Hop{
	"dummy":     func() Hop { return new(Dummy) },
	"http":      func() Hop { return new(HTTP) },
	"openvpn":   func() Hop { return new(OpenVPN) },
	"ppp":       func() Hop { return new(PPP) },
	"script":    func() Hop { return new(Script) },
	"socks":     func() Hop { return new(SOCKS) },
	"ssh":       func() Hop { return new(SSH) },
	"tor":       func() Hop { return new(Tor) },
	"wireguard": func() Hop { return new(WireGuard) },
}

// Types returns the sorted names of all hop types.
func Types() []string {
	return slices.Sorted(maps.Keys(types))
}

// Read reads a hop from a profile. The property "type" selects the type of the hop, regardless of case.
func Read(v jsonconf.Value) (Hop, error) {
	if _, err := v.Members(); err != nil {
		return nil, err
	}
	typeValue, ok := v.Get("type")
	if !ok {
		return nil, v.At.Errorf("the property %q is required (supported: %s)", "type", strings.Join(Types(), ", "))
	}
	name, err := typeValue.Text()
	if err != nil {
		return nil, err
	}
	newHop, ok := types[strings.ToLower(name)]
	if !ok {
		if strings.EqualFold(name, "openconnect") {
			return nil, typeValue.At.Errorf(
				"%q is not a hop type; use the type %q with extra/scripts/openconnect from the source code of pallium",
				name, "script")
		}
		return nil, typeValue.At.Errorf("unknown hop type %q (supported: %s)", name, strings.Join(Types(), ", "))
	}
	hop := newHop()
	if err := hop.read(v); err != nil {
		return nil, err
	}
	return hop.complete(v.At)
}

// Complete returns a copy of a hop in which optional fields have their defaults. It returns an error if the hop is
// invalid. The location says where the hop is in the profile.
func Complete(hop Hop, at jsonconf.Location) (Hop, error) {
	if hop == nil || reflect.ValueOf(hop).IsNil() { // All hops are pointers.
		return nil, at.Errorf("must not be empty")
	}
	return hop.complete(at)
}
