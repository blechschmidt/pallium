// Package jsonconf reads configuration files in JSON format, and those in YAML format with a content that JSON can express.
//
// Unlike encoding/json, it is made for files that people write by hand: it reports all mistakes at once, together with
// their location. It never ignores or converts anything silently. If a property is unknown, or if a value does not have
// the expected type, the file is rejected.
package jsonconf

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"unicode/utf8"
)

// Decode reads a JSON document with the given function.
func Decode[T any](document []byte, read func(Value) (T, error)) (T, error) {
	var root node
	if err := json.Unmarshal(document, &root); err != nil {
		var none T
		return none, syntaxError(document, err)
	}
	return read(Value{node: root})
}

// syntaxError adds the line and the column to an error of the JSON parser.
func syntaxError(document []byte, err error) error {
	var syntactic *jsontext.SyntacticError
	if !errors.As(err, &syntactic) {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	line, column := position(document, int(syntactic.ByteOffset))
	cause := syntactic.Err
	if errors.Is(cause, jsontext.ErrDuplicateName) {
		cause = fmt.Errorf("the property %q appears more than once", syntactic.JSONPointer.LastToken())
	}
	return fmt.Errorf("invalid JSON in line %d, column %d: %w", line, column, cause)
}

// position returns the line and the column of a byte, both starting at 1.
func position(document []byte, offset int) (line, column int) {
	before := document[:min(offset, len(document))]
	return bytes.Count(before, []byte("\n")) + 1, utf8.RuneCount(before[bytes.LastIndexByte(before, '\n')+1:]) + 1
}

// node is a JSON value with all values that it contains. In contrast to a map, it keeps the order of the properties.
type node struct {
	kind jsontext.Kind
	// text is the content of a string or the literal of a number, true, false or null.
	text string
	// names are the names of the properties of an object.
	names []string
	// children are the elements of an array or the values of the properties of an object.
	children []node
}

// UnmarshalJSONFrom implements [json.UnmarshalerFrom].
func (n *node) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	token, err := decoder.ReadToken()
	if err != nil {
		return err
	}
	*n = node{kind: token.Kind()}
	var end jsontext.Kind
	switch n.kind {
	case jsontext.KindBeginArray:
		end = jsontext.KindEndArray
	case jsontext.KindBeginObject:
		end = jsontext.KindEndObject
	default:
		n.text = token.String()
		return nil
	}
	for decoder.PeekKind() != end {
		if n.kind == jsontext.KindBeginObject {
			name, err := decoder.ReadToken()
			if err != nil {
				return err
			}
			n.names = append(n.names, name.String())
		}
		var child node
		if err := child.UnmarshalJSONFrom(decoder); err != nil {
			return err
		}
		n.children = append(n.children, child)
	}
	_, err = decoder.ReadToken()
	return err
}
