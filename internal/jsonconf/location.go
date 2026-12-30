package jsonconf

import (
	"fmt"
	"regexp"
)

// Location says where a value is, as in network.chain[0].address. It is empty for the document itself.
type Location string

// plainName matches the property names that do not need quotes in a location.
var plainName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Property returns the location of a property of the object at l.
func (l Location) Property(name string) Location {
	switch {
	case !plainName.MatchString(name):
		return Location(fmt.Sprintf("%s[%q]", l, name))
	case l == "":
		return Location(name)
	default:
		return l + "." + Location(name)
	}
}

// Element returns the location of an element of the array at l.
func (l Location) Element(index int) Location {
	return Location(fmt.Sprintf("%s[%d]", l, index))
}

// Errorf returns an error that starts with the location.
func (l Location) Errorf(format string, args ...any) error {
	err := fmt.Errorf(format, args...)
	if l == "" {
		return err
	}
	return fmt.Errorf("%s: %w", l, err)
}
