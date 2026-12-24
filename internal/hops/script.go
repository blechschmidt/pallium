package hops

import (
	"encoding/json/jsontext"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/blechschmidt/pallium/internal/jsonconf"
	"github.com/blechschmidt/pallium/internal/netaddr"
)

// defaultTunnel is the name that most VPN clients give to their first network interface.
const defaultTunnel = "tun0"

// Script is a hop that runs a program, which sets up a network interface for the connection.
type Script struct {
	Options

	// Command is the program with its arguments. It is required.
	Command []string
	// Interface is the network interface that the program creates. All traffic has to use it. The default is tun0.
	Interface string
	// Variables contains additional properties for the program. It finds the value of the property "name" in the
	// environment variable PALLIUM_SCRIPT_NAME.
	Variables map[string]string
}

// Type implements [Hop].
func (*Script) Type() string { return "script" }

func (h *Script) read(v jsonconf.Value) error {
	properties := jsonconf.Properties{
		"path":      jsonconf.Set(&h.Command, readScriptCommand),
		"interface": jsonconf.Set(&h.Interface, jsonconf.Value.NonEmptyText),
	}
	members, err := v.Members()
	if err != nil {
		return err
	}
	h.Variables = make(map[string]string)
	for _, member := range members {
		if _, known := properties[member.Name]; !known {
			properties[member.Name] = func(v jsonconf.Value) error {
				value, err := v.Literal()
				h.Variables[member.Name] = value
				return err
			}
		}
	}
	return h.readProperties(v, properties) // The common properties replace the variables of the same name.
}

// readScriptCommand reads the path of a program, or an array with a path and arguments.
func readScriptCommand(v jsonconf.Value) ([]string, error) {
	switch v.Kind() {
	case jsontext.KindString:
		path, err := v.Text()
		return []string{path}, err
	case jsontext.KindBeginArray:
		return jsonconf.List(jsonconf.Value.Text)(v)
	default:
		return nil, v.TypeError("a string or an array of strings")
	}
}

func (h *Script) complete(at jsonconf.Location) (Hop, error) {
	hop := *h
	if hop.Interface == "" {
		hop.Interface = defaultTunnel
	}
	var optionsErr error
	hop.Options, optionsErr = h.completeOptions(at)
	errs := []error{optionsErr, checkRequired(at, "path", h.Command != nil)}
	if h.Command != nil && (len(h.Command) == 0 || h.Command[0] == "") {
		errs = append(errs, at.Property("path").Errorf("must contain a program"))
	}
	if err := netaddr.CheckInterfaceName(hop.Interface); err != nil {
		errs = append(errs, at.Property("interface").Errorf("%w", err))
	}
	return &hop, errors.Join(append(errs, h.checkVariables(at)...)...)
}

// checkVariables returns an error for every property that cannot become an environment variable.
func (h *Script) checkVariables(at jsonconf.Location) []error {
	var errs []error
	properties := map[string]string{"INTERFACE": "interface"}
	for _, name := range slices.Sorted(maps.Keys(h.Variables)) {
		variable := strings.ToUpper(name)
		if other, ok := properties[variable]; ok {
			errs = append(errs, at.Property(name).Errorf("differs from the property %q only in case", other))
		}
		if strings.ContainsAny(name, "=\x00") || strings.ContainsRune(h.Variables[name], 0) {
			errs = append(errs, at.Property(name).Errorf("cannot be passed to the program in an environment variable"))
		}
		properties[variable] = name
	}
	return errs
}
