package jsonconf

import (
	"bytes"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// keep is a reader that returns the whole value.
func keep(v Value) (Value, error) { return v, nil }

// TestDecodeYAML checks that a YAML document has the same content as a JSON document.
func TestDecodeYAML(t *testing.T) {
	for name, test := range map[string]struct{ yaml, json string }{
		"JSON":       {"{\n\t\"a\": [1, true, null, \"x\\n\\u00e4\\/\"],\n\t\"b\": {}, \"c\": []\n}", `{"a": [1, true, null, "x\nä/"], "b": {}, "c": []}`},
		"blocks":     {"# comment\na:\n  b: 1 # comment\n  c:\n  - x\n  - d: y\n    e: z\n", `{"a": {"b": 1, "c": ["x", {"d": "y", "e": "z"}]}}`},
		"flow":       {"{a: [b, c,], d: {e: 1},}", `{"a": ["b", "c"], "d": {"e": 1}}`},
		"start, end": {"---\na: 1\n...\n", `{"a": 1}`},
		"BOM":        {"\ufeffa: 1\n", `{"a": 1}`},
		"scalar":     {"text", `"text"`},
		"null":       {"[~, null, Null, NULL, !!null '']", `[null, null, null, null, null]`},
		"no text":    {"a: ''\nb: \"\"\nc: !!str\nd: !!null\n", `{"a": "", "b": "", "c": "", "d": null}`},
		"booleans":   {"[true, True, TRUE, false, False, FALSE, !!bool 'true']", `[true, true, true, false, false, false, true]`},
		"numbers": {
			"[0, -5, 0.50, 1e3, 1.5E-3, 12345678901234567890123, 1e999, !!int '5', !!float 5, -0]",
			`[0, -5, 0.50, 1e3, 1.5E-3, 12345678901234567890123, 1e999, 5, 5, -0]`,
		},
		"strings without quotes": {
			"[yes, no, on, off, a b, 1.2.3.4, 10.0.0.0/8, 1:30, ::1, tcp://127.0.0.1:80:10.0.0.1:80, 2001-12-14, /a#b, <<, a:b]",
			`["yes", "no", "on", "off", "a b", "1.2.3.4", "10.0.0.0/8", "1:30", "::1", "tcp://127.0.0.1:80:10.0.0.1:80", "2001-12-14",
				"/a#b", "<<", "a:b"]`,
		},
		"strings with quotes": {
			`['5', "true", 'null', '~', "", 'it''s', "a\tb\x41\u00e4\U0001F600", ' # ', !!str 5, ! 5, !!str true, !!str]`,
			`["5", "true", "null", "~", "", "it's", "a\tbAä😀", " # ", "5", "5", "true", ""]`,
		},
		"lines": {
			"a: |\n  one\n    two\n\nb: >-\n  one\n  two\nc: one\n  two\n",
			`{"a": "one\n  two\n", "b": "one two", "c": "one two"}`,
		},
		"CRLF":       {"a: b # c\r\nd: |\r\n  e\r\n\r\n  f\r\n", `{"a": "b", "d": "e\n\nf\n"}`},
		"names":      {"'1': a\n\"a b\": b\n? c\n: d\n!!str 2: e\n'<<': f\n", `{"1": "a", "a b": "b", "c": "d", "2": "e", "<<": "f"}`},
		"aliases":    {"a: &x {b: [1, &y c]}\nd: *x\n*y : *y\n", `{"a": {"b": [1, "c"]}, "d": {"b": [1, "c"]}, "c": "c"}`},
		"new anchor": {"[&x 1, *x, &x 2, *x]", `[1, 1, 2, 2]`},
		"merge": {
			"- &x {a: 1, b: 2}\n- {b: 3, <<: *x, c: 4}\n- {<<: {a: 5}}\n",
			`[{"a": 1, "b": 2}, {"b": 3, "c": 4, "a": 1}, {"a": 5}]`,
		},
		"merge several": {
			"- &x {a: 1, b: 2}\n- &y {<<: *x, b: 3, c: 4}\n- {<<: [*y, *x, {d: 5}], a: 6}\n- {<<: []}\n",
			`[{"a": 1, "b": 2}, {"b": 3, "c": 4, "a": 1}, {"a": 6, "b": 3, "c": 4, "d": 5}, {}]`,
		},
		"version 1.1": {"%YAML 1.1\n---\na: 1\n", `{"a": 1}`},
		"version 1.2": {"\ufeff\n # comment\n#\r\n%TAG !x! tag:example.com,2000:\n%YAML 1.2 # comment\n---\na: '%YAML 1.2'\n", `{"a": "%YAML 1.2"}`},
		"no version":  {"a: 'b\n%YAML 1.2\nc'\n", `{"a": "b %YAML 1.2 c"}`},
		"own tags":    {"%TAG !y! tag:yaml.org,2002:\n---\n[!y!str 5, !<tag:yaml.org,2002:str> 6]\n", `["5", "6"]`},
	} {
		t.Run(name, func(t *testing.T) {
			want, err := Decode([]byte(test.json), keep)
			if err != nil {
				t.Fatal(err)
			}
			document := []byte(test.yaml)
			got, err := DecodeYAML(document, keep)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("got (%+v, %v), want %+v", got, err, want)
			}
			if string(document) != test.yaml {
				t.Errorf("the document has changed to %q", document)
			}
		})
	}
}

func TestDecodeEmptyYAML(t *testing.T) {
	for _, document := range []string{"", "\n", "# comment\n\n", "---\n", "%YAML 1.2\n--- # comment\n...\n"} {
		if _, err := DecodeYAML([]byte(document), keep); err == nil || err.Error() != "the document is empty" {
			t.Errorf("%q: got the error %v", document, err)
		}
	}
}

func TestDecodeYAMLErrors(t *testing.T) {
	const (
		numbers = "only numbers like 10, -0.5 and 1e3 are supported; a string that looks like a number needs quotes"
		tag     = `the value cannot have this tag; a string that starts with "!" needs quotes`
		name    = "the name of a property must be a string; a number, true, false or null needs quotes"
		merge   = `the key "<<" needs an object or an array of objects`
		key     = `did not find expected key; a string that starts with "[", "{" or a quote needs quotes around it, and all properties of ` +
			"an object need the same indentation (while parsing a block mapping that starts in line 1, column 1)"
		content = `did not find expected node content; a string that starts with ",", "]" or "}" needs quotes`
		missing = "the value is missing; a string that starts with one of #&!|> needs quotes, and an object without properties is {}"
	)
	for name, test := range map[string]struct{ document, want string }{
		"second document":    {"a: 1\n---\nb: 2\n", " in line 2, column 1: there must be only one document"},
		"empty document":     {"a: 1\n---\n", " in line 2, column 1: there must be only one document"},
		"invalid second one": {"a: 1\n...\n]\n", " in line 3, column 1: " + content},
		"closing bracket":    {"a: ]secret\n", " in line 1, column 4: " + content},
		"no end": {
			"ää: [1\nb: 2\n", " in line 2, column 2: did not find expected ',' or ']'; a string that contains one of ,[]{} may need quotes " +
				"(while parsing a flow sequence that starts in line 1, column 5)",
		},
		"bracket in braces": {
			"{a: b[c}", " in line 1, column 6: did not find expected ',' or '}'; a string that contains one of ,[]{} may need quotes " +
				"(while parsing a flow mapping that starts in line 1, column 1)",
		},
		"indentation": {
			"a: 1\n  b: 2\n", " in line 2, column 4: mapping values are not allowed in this context; a string that contains \": \" needs quotes",
		},
		"less indentation": {"a:\n    b: 1\n  c: 2\n", " in line 3, column 3: " + key},
		"IPv6 address":     {"a: [2001:db8::1]:1080\n", " in line 1, column 17: " + key},
		"quote in quotes":  {"a: 'it's'\n", " in line 1, column 8: " + key},
		"tab": {
			"a:\n\tb: 1\n", " in line 2, column 1: found character that cannot start any token; a string that starts with it needs quotes, " +
				"and tabs cannot indent a line",
		},
		"escape sequence": {
			`a: "\s"`, " in line 1, column 5: found unknown escape character; in double quotes, a backslash has to be doubled (while scanning a " +
				"quoted scalar that starts in line 1, column 4)",
		},
		"hexadecimal escape sequence": {
			`a: "b\user"`, " in line 1, column 8: did not find expected hexadecimal number; in double quotes, a backslash has to be doubled " +
				"(while scanning a quoted scalar that starts in line 1, column 4)",
		},
		"block scalar": {
			"a: >secret\n", ` in line 1, column 5: did not find expected comment or line break; a string that starts with "|" or ">" needs ` +
				"quotes (while scanning a block scalar that starts in line 1, column 4)",
		},
		"control character": {"ä: b\nc: \x01", " in line 2, column 4: control characters are not allowed (value: 1)"},
		"invalid UTF-8":     {"ä: b\nc: ä\xff", " in line 2, column 5: invalid leading UTF-8 octet (value: 255)"},
		"unknown anchor":    {"a: *secret\n", ` in line 1, column 4: there is no anchor with this name; a string that starts with "*" needs quotes`},
		"later anchor":      {"[*a, &a 1]", ` in line 1, column 2: there is no anchor with this name; a string that starts with "*" needs quotes`},
		"no anchor": {
			"a: * secret\n", ` in line 1, column 5: did not find expected alphabetic or numeric character; a string that starts with "*" or "&" ` +
				"needs quotes (while scanning an alias that starts in line 1, column 4)",
		},
		"no value":           {"a:\n  b:\n  # c: 1\nd: 2\n", " in line 2, column 5: " + missing},
		"comment":            {"a: #secret\n", " in line 1, column 3: " + missing},
		"only anchor":        {"a: &secret\n", " in line 1, column 4: " + missing},
		"only tag":           {"a: !\n", " in line 1, column 4: " + missing},
		"only block scalar":  {"a: >1\nb: |-\n\n", " in line 1, column 4: " + missing},
		"no element":         {"- a\n-\n", " in line 2, column 2: " + missing},
		"no value in braces": {"{a: b,secret}", " in line 1, column 13: " + missing},
		"merge with nothing": {"<<:\n", " in line 1, column 4: " + missing},
		"value in itself":    {"a: &x\n  b: [*x]\n", " in line 2, column 7: a value cannot contain itself"},
		"merge with itself":  {"&x\n<<: *x\n", " in line 2, column 5: a value cannot contain itself"},
		"duplicate":          {"a: 1\nb: {c: 1, d: 2, 'c': 3}\n", ` in line 2, column 17: the property "c" appears more than once`},
		"duplicate alias":    {"&x a: 1\n*x : 2\n", ` in line 2, column 1: the property "a" appears more than once`},
		"duplicate merge":    {"<<: {a: 1}\n<<: {b: 2}\n", ` in line 2, column 1: the property "<<" appears more than once`},
		"merge with a text":  {"<<: a\n", " in line 1, column 5: " + merge},
		"merge with a list":  {"a: &x [{}, 1]\n<<: *x\n", " in line 2, column 5: " + merge},
		"octal number":       {"a: 0o17\n", " in line 1, column 4: " + numbers},
		"leading zero":       {"a: 017\n", " in line 1, column 4: " + numbers},
		"hexadecimal number": {"a: 0x1F\n", " in line 1, column 4: " + numbers},
		"underscore":         {"a: 1_000\n", " in line 1, column 4: " + numbers},
		"plus sign":          {"a: +5\n", " in line 1, column 4: " + numbers},
		"no integer part":    {"a: .5\n", " in line 1, column 4: " + numbers},
		"infinity":           {"a: -.inf\n", " in line 1, column 4: " + numbers},
		"number with tag":    {"a: !!int secret\n", " in line 1, column 4: " + numbers},
		"boolean with tag":   {"a: !!bool yes\n", " in line 1, column 4: " + tag},
		"null with tag":      {"a: !!null false\n", " in line 1, column 4: " + tag},
		"unknown tag":        {"a: !secret\n", " in line 1, column 4: " + tag},
		"unknown handle":     {"a: !sec!ret\n", " in line 1, column 4: " + tag},
		"character in tag":   {"a: !sec^ret\n", " in line 1, column 4: " + tag},
		"tag in brackets":    {"[!s[ecret]", " in line 1, column 2: " + tag},
		"set":                {"a: !!set {b}\n", " in line 1, column 4: " + tag},
		"binary data":        {"a: !!binary aGk=\n", " in line 1, column 4: " + tag},
		"object with tag":    {"a: !!seq {b: 1}\n", " in line 1, column 4: " + tag},
		"array with tag":     {"a: !!str [b]\n", " in line 1, column 4: " + tag},
		"number as name":     {"a: {1: b}\n", " in line 1, column 5: " + name},
		"no name":            {": b\n", " in line 1, column 1: " + name},
		"array as name":      {"? [a]\n: b\n", " in line 1, column 3: " + name},
		"unknown version":    {"%YAML 2.0\n---\na: 1\n", " in line 1, column 1: found incompatible YAML document"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := DecodeYAML([]byte(test.document), func(Value) (int, error) {
				t.Error("the reader was called")
				return 0, nil
			})
			if want := "invalid YAML" + test.want; err == nil || err.Error() != want {
				t.Errorf("got the error\n%v, want\n%s", err, want)
			}
		})
	}
}

// TestYAMLSize makes sure that documents that are small, but have a deep structure or refer to themselves often, do no harm.
func TestYAMLSize(t *testing.T) {
	if _, err := DecodeYAML([]byte(strings.Repeat("[", 1_000_000)), keep); err == nil {
		t.Error("no error for a deeply nested document")
	}
	document := "- &a0 [x]\n"
	for i := range 100 {
		document += strings.NewReplacer("OLD", string(rune('a'+i%2)), "NEW", string(rune('a'+(i+1)%2))).Replace("- &NEW0 [*OLD0, *OLD0, *OLD0]\n")
	}
	elements, err := DecodeYAML([]byte(document), Value.Elements)
	if err != nil || len(elements) != 101 {
		t.Errorf("got %d elements and the error %v", len(elements), err)
	}
}

// onlyJSON matches what the YAML parser rejects or reads in another way than JSON: characters beyond U+FFFF that consist of two escape
// sequences, and some characters that no profile needs.
var onlyJSON = regexp.MustCompile(`\\u[dD][89a-fA-F]|[\x{85}\x{FFFE}\x{FFFF}]`)

// FuzzYAML makes sure that no document causes a panic, and that a JSON document has the same content as a YAML document.
func FuzzYAML(f *testing.F) {
	for _, document := range []string{
		`{"a": [1, -0.5e3, true, false, null, "b\n\u00e4"], "c": {}, "d": []}`, "a: &x\n  - b\nc: *x\n<<: {d: 'e'}\n", "%YAML 1.2\n---\n|\n a\n  b\n",
	} {
		f.Add([]byte(document))
	}
	f.Fuzz(func(t *testing.T, document []byte) {
		document = bytes.TrimSpace(document) // YAML does not permit a tab at the beginning.
		got, yamlErr := DecodeYAML(document, keep)
		if yamlErr != nil && yamlErr.Error() == "" {
			t.Error("the error has no message")
		}
		want, jsonErr := Decode(document, keep)
		if jsonErr == nil && !onlyJSON.Match(document) && (yamlErr != nil || !reflect.DeepEqual(got, want)) {
			t.Errorf("got (%+v, %v), want %+v", got, yamlErr, want)
		}
	})
}
