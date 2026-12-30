package jsonconf

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"
)

// DecodeYAML reads a YAML document with the given function, which gets the same values as for a JSON document with this content.
// Therefore, YAML has some restrictions here:
//
//   - The names of properties are strings, and an object cannot have two properties with the same name.
//   - Every property and every element has a value. Nothing at all is not null, but an error, because it is easy to write by mistake.
//   - Numbers have the format of JSON. The meaning of others, such as 017 and 1_000, depends on the version of YAML.
//   - There are no other types than in JSON. A date is a string.
//
// An alias stands for a copy of the value with the anchor. The key << adds the properties of one or several other objects, as far as
// the object does not have them itself.
func DecodeYAML[T any](document []byte, read func(Value) (T, error)) (T, error) {
	root, err := parseYAML(document)
	if err != nil {
		var none T
		return none, err
	}
	return read(Value{node: root})
}

// currentVersion matches everything up to the directive for version 1.2 of YAML. The group is the last digit.
var currentVersion = regexp.MustCompile(`^\x{FEFF}?(?:[ \t]*(?:#.*)?\r?\n|%TAG.*\n)*%YAML[ \t]+1\.(2)\s`)

func parseYAML(document []byte) (node, error) {
	if match := currentVersion.FindSubmatchIndex(document); match != nil {
		// The parser refuses every number other than 1.1, although it mostly follows version 1.2.
		document = slices.Clone(document)
		document[match[2]] = '1'
	}
	loader, err := yaml.NewLoader(bytes.NewReader(document))
	if err != nil {
		return node{}, err
	}
	var root, second yaml.Node
	if err := loader.Load(&root); err == io.EOF || err == nil && isMissing(root.Content[0]) {
		return node{}, errors.New("the document is empty")
	} else if err != nil {
		return node{}, yamlSyntaxError(document, err)
	}
	if err := loader.Load(&second); err == nil {
		return node{}, errorAt(&second, "there must be only one document")
	} else if err != io.EOF {
		return node{}, yamlSyntaxError(document, err)
	}
	return yamlConverter{}.convert(root.Content[0])
}

const (
	invalidTag    = `the value cannot have this tag; a string that starts with "!" needs quotes`
	bracketHint   = "a string that contains one of ,[]{} may need quotes"
	backslashHint = "in double quotes, a backslash has to be doubled"
)

// yamlHints helps with mistakes that are easy to make, such as a password with special characters and without quotes. The keys are
// messages of the parser.
var yamlHints = map[string]string{
	"did not find expected ',' or ']'":                      bracketHint,
	"did not find expected ',' or '}'":                      bracketHint,
	"did not find expected alphabetic or numeric character": `a string that starts with "*" or "&" needs quotes`,
	"did not find expected comment or line break":           `a string that starts with "|" or ">" needs quotes`,
	"did not find expected hexadecimal number":              backslashHint,
	"did not find expected key": `a string that starts with "[", "{" or a quote needs quotes around it, and all properties of an object ` +
		"need the same indentation",
	"did not find expected node content":             `a string that starts with ",", "]" or "}" needs quotes`,
	"found character that cannot start any token":    "a string that starts with it needs quotes, and tabs cannot indent a line",
	"found unknown escape character":                 backslashHint,
	"mapping values are not allowed in this context": `a string that contains ": " needs quotes`,
}

// yamlSyntaxError adds the line and the column to an error of the YAML parser.
func yamlSyntaxError(document []byte, err error) error {
	failure, ok := errors.AsType[*yaml.LoadError](err)
	if !ok {
		return fmt.Errorf("invalid YAML: %w", err)
	}
	message, at, start := failure.Message, failure.Mark, failure.ContextMark
	switch hint, ok := yamlHints[message]; {
	case ok:
		message += "; " + hint
	// The following messages can contain a part of the document, which could be a password.
	case strings.HasPrefix(message, "unknown anchor"):
		message = `there is no anchor with this name; a string that starts with "*" needs quotes`
	case strings.HasSuffix(failure.ContextMsg, " a tag"), message == "found undefined tag handle":
		return yamlError(start.Line, start.Column, invalidTag)
	}
	if at.Line == 0 { // The parser has not got any text from these bytes.
		at.Line, at.Column = position(document, at.Index)
	}
	if start.Line != 0 && start != at {
		message += fmt.Sprintf(" (%s that starts in line %d, column %d)", failure.ContextMsg, start.Line, start.Column)
	}
	return yamlError(at.Line, at.Column, message)
}

func yamlError(line, column int, message string) error {
	return fmt.Errorf("invalid YAML in line %d, column %d: %s", line, column, message)
}

func errorAt(n *yaml.Node, message string) error { return yamlError(n.Line, n.Column, message) }

// yamlConverter turns the values of the YAML parser into those of this package. It contains all complete values with an anchor.
type yamlConverter map[*yaml.Node]node

func (c yamlConverter) convert(n *yaml.Node) (value node, err error) {
	switch n.Kind {
	case yaml.AliasNode:
		value, ok := c[n.Alias]
		if !ok { // The parser makes sure that the anchor is in front of the alias.
			err = errorAt(n, "a value cannot contain itself")
		}
		return value, err
	case yaml.SequenceNode:
		value, err = c.array(n)
	case yaml.MappingNode:
		value, err = c.object(n)
	default:
		value, err = scalar(n)
	}
	if n.Anchor != "" && err == nil {
		c[n] = value
	}
	return value, err
}

// isMissing reports whether there is nothing in the place of a value, not even quotes or null. This includes a block scalar without
// any text, because a string such as >1 is the beginning of one if it does not have quotes.
func isMissing(n *yaml.Node) bool {
	const explicit = yaml.SingleQuotedStyle | yaml.DoubleQuotedStyle | yaml.TaggedStyle
	return n.Kind == yaml.ScalarNode && n.Value == "" && n.Style&explicit == 0
}

// child converts a value in an array or an object.
func (c yamlConverter) child(n *yaml.Node) (node, error) {
	if isMissing(n) {
		return node{}, errorAt(n, "the value is missing; a string that starts with one of #&!|> needs quotes, and an object without properties is {}")
	}
	return c.convert(n)
}

// tagError is the error for a value whose explicit type does not exist in JSON or does not fit the value.
func tagError(n *yaml.Node) error { return errorAt(n, invalidTag) }

func (c yamlConverter) array(n *yaml.Node) (node, error) {
	if n.ShortTag() != "!!seq" {
		return node{}, tagError(n)
	}
	array := node{kind: jsontext.KindBeginArray}
	for _, element := range n.Content {
		child, err := c.child(element)
		if err != nil {
			return node{}, err
		}
		array.children = append(array.children, child)
	}
	return array, nil
}

func (c yamlConverter) object(n *yaml.Node) (node, error) {
	if n.ShortTag() != "!!map" {
		return node{}, tagError(n)
	}
	object := node{kind: jsontext.KindBeginObject}
	present := make(map[string]bool)
	add := func(name string, value node) {
		present[name] = true
		object.names, object.children = append(object.names, name), append(object.children, value)
	}
	var merge *yaml.Node // the value of the key <<
	var others []node    // the objects in it
	for pair := range slices.Chunk(n.Content, 2) {
		name, err := c.convert(pair[0])
		if err != nil {
			return node{}, err
		}
		value, err := c.child(pair[1])
		if err != nil {
			return node{}, err
		}
		isMerge := pair[0].ShortTag() == "!!merge" // Quotes make it an ordinary name.
		switch {
		case name.kind != jsontext.KindString:
			return node{}, errorAt(pair[0], "the name of a property must be a string; a number, true, false or null needs quotes")
		case isMerge && merge != nil, !isMerge && present[name.text]:
			return node{}, errorAt(pair[0], fmt.Sprintf("the property %q appears more than once", name.text))
		case !isMerge:
			add(name.text, value)
		case value.kind == jsontext.KindBeginArray:
			merge, others = pair[1], value.children
		default:
			merge, others = pair[1], []node{value}
		}
	}
	for _, other := range others {
		if other.kind != jsontext.KindBeginObject {
			return node{}, errorAt(merge, `the key "<<" needs an object or an array of objects`)
		}
		for i, name := range other.names {
			if !present[name] {
				add(name, other.children[i])
			}
		}
	}
	return object, nil
}

var jsonNumber = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$`)

// yamlLiterals contains all spellings of the values that are neither strings nor numbers.
var yamlLiterals = map[string]node{
	"": yamlNull, "~": yamlNull, "null": yamlNull, "Null": yamlNull, "NULL": yamlNull,
	"true": yamlTrue, "True": yamlTrue, "TRUE": yamlTrue, "false": yamlFalse, "False": yamlFalse, "FALSE": yamlFalse,
}

var (
	yamlNull  = node{kind: jsontext.KindNull, text: "null"}
	yamlTrue  = node{kind: jsontext.KindTrue, text: "true"}
	yamlFalse = node{kind: jsontext.KindFalse, text: "false"}
)

// scalar converts a value that does not contain others.
func scalar(n *yaml.Node) (node, error) {
	tag, isNumber := n.ShortTag(), jsonNumber.MatchString(n.Value)
	if isNumber && n.Style == 0 && n.Tag != "!" { // It has neither quotes nor a tag.
		tag = "!!float" // For the parser, a number that is too large is a string.
	}
	switch tag {
	case "!!str", "!!timestamp", "!!merge": // The last one has a meaning only for the name of a property.
		return node{kind: jsontext.KindString, text: n.Value}, nil
	case "!!int", "!!float":
		if !isNumber {
			return node{}, errorAt(n, "only numbers like 10, -0.5 and 1e3 are supported; a string that looks like a number needs quotes")
		}
		return node{kind: jsontext.KindNumber, text: n.Value}, nil
	case "!!null", "!!bool":
		if literal, ok := yamlLiterals[n.Value]; ok && (literal.kind == jsontext.KindNull) == (tag == "!!null") {
			return literal, nil
		}
	}
	return node{}, tagError(n)
}
