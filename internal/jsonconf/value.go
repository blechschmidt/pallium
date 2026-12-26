package jsonconf

import (
	"encoding/json/jsontext"
	"errors"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Value is a value in a JSON document. Its methods return an error if it does not have the requested type.
type Value struct {
	// At is the location of the value in the document.
	At Location

	node     node
	warnings *[]string
}

// Kind returns the type of the value.
func (v Value) Kind() jsontext.Kind { return v.node.kind }

// TypeError returns an error for a value of the wrong type. It describes the expected type, such as "a string".
//
// The error does not contain the value itself, because that could be a password.
func (v Value) TypeError(expected string) error {
	actual := v.node.text // null, true or false
	switch v.Kind() {
	case jsontext.KindString:
		actual = "a string"
	case jsontext.KindNumber:
		actual = "a number"
	case jsontext.KindBeginArray:
		actual = "an array"
	case jsontext.KindBeginObject:
		actual = "an object"
	}
	return v.At.Errorf("must be %s, not %s", expected, actual)
}

// Bool returns the value of a boolean.
func (v Value) Bool() (bool, error) {
	if v.Kind() != jsontext.KindTrue && v.Kind() != jsontext.KindFalse {
		return false, v.TypeError("true or false")
	}
	return v.Kind() == jsontext.KindTrue, nil
}

// Not returns the opposite of a boolean. It reads properties with the default value true into Go fields with the
// opposite meaning, whose zero value is then the default.
func (v Value) Not() (bool, error) {
	value, err := v.Bool()
	return !value, err
}

// Text returns the content of a string.
func (v Value) Text() (string, error) {
	if v.Kind() != jsontext.KindString {
		return "", v.TypeError("a string")
	}
	if strings.ContainsRune(v.node.text, 0) {
		// The kernel cannot handle them in paths, arguments and names.
		return "", v.At.Errorf("must not contain null characters")
	}
	return v.node.text, nil
}

// NonEmptyText returns the content of a string that must not be empty. It is meant for optional properties whose Go
// fields are empty if the default applies.
func (v Value) NonEmptyText() (string, error) {
	text, err := v.Text()
	if err == nil && text == "" {
		err = v.At.Errorf("must not be empty")
	}
	return text, err
}

// Literal returns a string, a number or a boolean as text. Numbers have the same format as in the document.
func (v Value) Literal() (string, error) {
	switch v.Kind() {
	case jsontext.KindNumber, jsontext.KindTrue, jsontext.KindFalse:
		return v.node.text, nil
	case jsontext.KindString:
		return v.Text()
	default:
		return "", v.TypeError("a string, a number or a boolean")
	}
}

// Int returns the value of an integer.
func (v Value) Int() (int, error) {
	if v.Kind() != jsontext.KindNumber {
		return 0, v.TypeError("an integer")
	}
	value, err := strconv.Atoi(v.node.text)
	if err != nil {
		return 0, v.At.Errorf("must be an integer")
	}
	return value, nil
}

// Seconds returns a positive number, which can have decimal places, as a duration in seconds.
func (v Value) Seconds() (time.Duration, error) {
	if v.Kind() != jsontext.KindNumber {
		return 0, v.TypeError("a number of seconds")
	}
	nanoseconds, err := strconv.ParseFloat(v.node.text, 64)
	nanoseconds *= float64(time.Second)
	switch {
	case nanoseconds < 1:
		return 0, v.At.Errorf("must be greater than 0")
	case err != nil || nanoseconds >= math.MaxInt64:
		return 0, v.At.Errorf("is too large")
	}
	return time.Duration(nanoseconds), nil
}

// Elements returns the elements of an array.
func (v Value) Elements() ([]Value, error) {
	if v.Kind() != jsontext.KindBeginArray {
		return nil, v.TypeError("an array")
	}
	elements := make([]Value, len(v.node.children))
	for i, child := range v.node.children {
		elements[i] = Value{At: v.At.Element(i), node: child, warnings: v.warnings}
	}
	return elements, nil
}

// Member is a property of an object.
type Member struct {
	Name  string
	Value Value
}

// Members returns the properties of an object in the order of the document.
func (v Value) Members() ([]Member, error) {
	if v.Kind() != jsontext.KindBeginObject {
		return nil, v.TypeError("an object")
	}
	members := make([]Member, len(v.node.children))
	for i, child := range v.node.children {
		name := v.node.names[i]
		members[i] = Member{Name: name, Value: Value{At: v.At.Property(name), node: child, warnings: v.warnings}}
	}
	return members, nil
}

// Get returns a property of an object. The result is false if the property is missing or the value is not an object.
func (v Value) Get(name string) (Value, bool) {
	i := slices.Index(v.node.names, name)
	if i < 0 {
		return Value{}, false
	}
	return Value{At: v.At.Property(name), node: v.node.children[i], warnings: v.warnings}, true
}

// Properties contains the names of the properties that an object can have. The functions read their values.
type Properties map[string]func(Value) error

// Object reads the properties of an object. Unknown properties cause a warning.
func (v Value) Object(properties Properties) error {
	return v.object(properties, func(err error) error {
		*v.warnings = append(*v.warnings, err.Error())
		return nil
	})
}

// StrictObject reads the properties of an object. Unknown properties are errors. It is meant for objects in which
// ignoring a property would weaken the isolation.
func (v Value) StrictObject(properties Properties) error {
	return v.object(properties, func(err error) error { return err })
}

func (v Value) object(properties Properties, handleUnknown func(error) error) error {
	members, err := v.Members()
	if err != nil {
		return err
	}
	errs := make([]error, len(members))
	for i, member := range members {
		if read, ok := properties[member.Name]; ok {
			errs[i] = read(member.Value)
			continue
		}
		supported := strings.Join(slices.Sorted(maps.Keys(properties)), ", ")
		errs[i] = handleUnknown(member.Value.At.Errorf("unknown property (supported: %s)", supported))
	}
	return errors.Join(errs...)
}

// Set returns a function for [Properties] that stores the value of a property in target. If the value is invalid, target
// does not change.
func Set[T any](target *T, read func(Value) (T, error)) func(Value) error {
	return func(v Value) error {
		value, err := read(v)
		if err == nil {
			*target = value
		}
		return err
	}
}

// List extends a function that reads a value to one that reads an array of such values. The result is never nil if the
// array is valid.
func List[T any](read func(Value) (T, error)) func(Value) ([]T, error) {
	return func(v Value) ([]T, error) {
		elements, err := v.Elements()
		if err != nil {
			return nil, err
		}
		list := make([]T, len(elements))
		errs := make([]error, len(elements))
		for i, element := range elements {
			list[i], errs[i] = read(element)
		}
		return list, errors.Join(errs...)
	}
}

// Optional returns a function whose result is nil for null. In contrast to [Nullable], callers can distinguish this from an
// empty value.
func Optional[T any](read func(Value) (T, error)) func(Value) (*T, error) {
	return Nullable(func(v Value) (*T, error) {
		value, err := read(v)
		return &value, err
	})
}

// Nullable extends a function so that it accepts null, which means the same as a missing property.
func Nullable[T any](read func(Value) (T, error)) func(Value) (T, error) {
	return func(v Value) (T, error) {
		if v.Kind() == jsontext.KindNull {
			var none T
			return none, nil
		}
		return read(v)
	}
}
