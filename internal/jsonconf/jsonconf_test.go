package jsonconf

import (
	"encoding/json/jsontext"
	"errors"
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDecodeSyntaxErrors(t *testing.T) {
	for name, test := range map[string]struct {
		document string
		want     string
	}{
		"empty":           {"", "invalid JSON in line 1, column 1: unexpected EOF"},
		"incomplete":      {"{\n  \"run\": {\n", "invalid JSON in line 3, column 1: unexpected EOF"},
		"trailing comma":  {"{\n  \"a\": [1,\n  2,\n  ]\n}", "invalid JSON in line 3, column 4: invalid character ',' at start of value"},
		"missing comma":   {`{"a": 1 "b": 2}`, "invalid JSON in line 1, column 9: invalid character '\"' after object value (expecting ',' or '}')"},
		"multibyte":       {`{"ä": "ü", 1: 2}`, "invalid JSON in line 1, column 12: object member name must be a string"},
		"comment":         {"{} // comment", "invalid JSON in line 1, column 4: invalid character '/' after top-level value"},
		"second document": {"{}\n{}", "invalid JSON in line 2, column 1: invalid character '{' after top-level value"},
		"duplicate name":  {"{\"a\": 1,\n\"a\": 2}", "invalid JSON in line 2, column 1: the property \"a\" appears more than once"},
		"nested duplicate": {
			`{"a": {"b": 1, "c": 2, "b": 3}}`,
			`invalid JSON in line 1, column 24: the property "b" appears more than once`,
		},
		"invalid UTF-8": {"{\"a\": \"\xff\"}", "invalid JSON in line 1, column 8: invalid UTF-8"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := Decode([]byte(test.document), func(Value) (int, error) {
				t.Error("the reader was called")
				return 0, nil
			})
			if err == nil || err.Error() != test.want {
				t.Errorf("got the error %q, want %q", err, test.want)
			}
		})
	}
}

func TestLocation(t *testing.T) {
	root := Location("")
	for _, test := range []struct {
		location Location
		want     string
	}{
		{root, "wrong"},
		{root.Property("network"), "network: wrong"},
		{root.Property("network").Property("chain").Element(2).Property("dns").Element(0), "network.chain[2].dns[0]: wrong"},
		{root.Property("a.b").Property(""), `["a.b"][""]: wrong`},
		{root.Property("a").Property("\x1b[31m"), `a["\x1b[31m"]: wrong`},
	} {
		if got := test.location.Errorf("%s", "wrong").Error(); got != test.want {
			t.Errorf("got %q, want %q", got, test.want)
		}
	}
	if cause := errors.New("cause"); !errors.Is(root.Errorf("%w", cause), cause) ||
		!errors.Is(root.Property("a").Errorf("%w", cause), cause) {
		t.Error("the error does not wrap its cause")
	}
}

// readAny adapts a function that reads a value to the type any.
func readAny[T any](read func(Value) (T, error)) func(Value) (any, error) {
	return func(v Value) (any, error) { return read(v) }
}

func TestValue(t *testing.T) {
	readers := map[string]func(Value) (any, error){
		"Bool":           readAny(Value.Bool),
		"Not":            readAny(Value.Not),
		"Text":           readAny(Value.Text),
		"NonEmptyText":   readAny(Value.NonEmptyText),
		"Literal":        readAny(Value.Literal),
		"Int":            readAny(Value.Int),
		"Seconds":        readAny(Value.Seconds),
		"List":           readAny(List(Value.Int)),
		"Nullable(Text)": readAny(Nullable(Value.Text)),
		"Nullable(List)": readAny(Nullable(List(Value.Int))),
	}
	for _, test := range []struct {
		reader   string
		document string
		want     any
		wantErr  string
	}{
		{"Bool", `true`, true, ""},
		{"Bool", `false`, false, ""},
		{"Bool", `null`, nil, "must be true or false, not null"},
		{"Bool", `"true"`, nil, "must be true or false, not a string"},
		{"Bool", `1`, nil, "must be true or false, not a number"},
		{"Bool", `{}`, nil, "must be true or false, not an object"},
		{"Bool", `[]`, nil, "must be true or false, not an array"},
		{"Not", `true`, false, ""},
		{"Not", `false`, true, ""},
		{"Not", `0`, nil, "must be true or false, not a number"},

		{"Text", `"a\"b\u00e4\n"`, "a\"bä\n", ""},
		{"Text", `""`, "", ""},
		{"Text", `"a\u0000b"`, nil, "must not contain null characters"},
		{"Text", `true`, nil, "must be a string, not true"},
		{"Text", `null`, nil, "must be a string, not null"},

		{"NonEmptyText", `" "`, " ", ""},
		{"NonEmptyText", `""`, nil, "must not be empty"},
		{"NonEmptyText", `null`, nil, "must be a string, not null"},

		{"Literal", `"text"`, "text", ""},
		{"Literal", `1.50`, "1.50", ""},
		{"Literal", `-12345678901234567890`, "-12345678901234567890", ""},
		{"Literal", `true`, "true", ""},
		{"Literal", `false`, "false", ""},
		{"Literal", `null`, nil, "must be a string, a number or a boolean, not null"},
		{"Literal", `[]`, nil, "must be a string, a number or a boolean, not an array"},

		{"Int", `0`, 0, ""},
		{"Int", `-5`, -5, ""},
		{"Int", `5.0`, nil, "must be an integer"},
		{"Int", `99999999999999999999`, nil, "must be an integer"},
		{"Int", `"5"`, nil, "must be an integer, not a string"},

		{"Seconds", `30`, 30 * time.Second, ""},
		{"Seconds", `0.25`, 250 * time.Millisecond, ""},
		{"Seconds", `1e2`, 100 * time.Second, ""},
		{"Seconds", `9223372036`, 9223372036 * time.Second, ""},
		{"Seconds", `9223372037`, nil, "is too large"},
		{"Seconds", `1e999`, nil, "is too large"},
		{"Seconds", `0`, nil, "must be greater than 0"},
		{"Seconds", `-1`, nil, "must be greater than 0"},
		{"Seconds", `-1e999`, nil, "must be greater than 0"},
		{"Seconds", `"30"`, nil, "must be a number of seconds, not a string"},
		{"Seconds", `null`, nil, "must be a number of seconds, not null"},

		{"List", `[1, 2]`, []int{1, 2}, ""},
		{"List", `[]`, []int{}, ""},
		{"List", `null`, nil, "must be an array, not null"},
		{"List", `["a", 1, true]`, nil, "[0]: must be an integer, not a string\n[2]: must be an integer, not true"},

		{"Nullable(Text)", `null`, "", ""},
		{"Nullable(Text)", `"a"`, "a", ""},
		{"Nullable(Text)", `1`, nil, "must be a string, not a number"},
		{"Nullable(List)", `null`, []int(nil), ""},
		{"Nullable(List)", `[]`, []int{}, ""},
	} {
		t.Run(test.reader+" "+test.document, func(t *testing.T) {
			got, warnings, err := Decode([]byte(test.document), readers[test.reader])
			if len(warnings) > 0 {
				t.Errorf("unexpected warnings: %q", warnings)
			}
			switch {
			case test.wantErr != "":
				if err == nil || err.Error() != test.wantErr {
					t.Errorf("got the error %q, want %q", err, test.wantErr)
				}
			case err != nil:
				t.Errorf("unexpected error: %v", err)
			case !reflect.DeepEqual(got, test.want):
				t.Errorf("got %#v, want %#v", got, test.want)
			}
		})
	}
}

// TestSecondsLimit makes sure that no accepted number leads to an overflow.
func TestSecondsLimit(t *testing.T) {
	limit := float64(math.MaxInt64) / float64(time.Second)
	for _, seconds := range []float64{limit, math.Nextafter(limit, 0), math.Nextafter(limit, math.Inf(1))} {
		document := strconv.FormatFloat(seconds, 'g', -1, 64)
		duration, _, err := Decode([]byte(document), Value.Seconds)
		if err == nil && duration <= 0 {
			t.Errorf("%s seconds became %d ns", document, duration)
		}
	}
}

func TestObject(t *testing.T) {
	type result struct {
		Name  string
		Count int
		Inner []string
	}
	read := func(object func(Value, Properties) error) func(Value) (result, error) {
		return func(v Value) (result, error) {
			var r result
			err := object(v, Properties{
				"name":  Set(&r.Name, Value.Text),
				"count": Set(&r.Count, Value.Int),
				"inner": func(v Value) error {
					return object(v, Properties{"list": Set(&r.Inner, List(Value.Text))})
				},
			})
			return r, err
		}
	}
	for name, test := range map[string]struct {
		object   func(Value, Properties) error
		document string
		want     result
		warnings []string
		err      string
	}{
		"all": {
			Value.Object, `{"inner": {"list": ["a", "b"]}, "count": 3, "name": "x"}`,
			result{"x", 3, []string{"a", "b"}}, nil, "",
		},
		"empty": {Value.Object, `{}`, result{}, nil, ""},
		"unknown": {
			Value.Object, `{"nmae": 1, "count": 3, "inner": {"lisst": null}}`, result{Count: 3},
			[]string{"nmae: unknown property (supported: count, inner, name)", "inner.lisst: unknown property (supported: list)"}, "",
		},
		"unknown in strict object": {
			Value.StrictObject, `{"nmae": 1, "count": 3}`, result{Count: 3}, nil,
			"nmae: unknown property (supported: count, inner, name)",
		},
		"all errors in the order of the document": {
			Value.Object, `{"name": 1, "inner": {"list": ["a", {}, 1]}, "count": "3"}`, result{}, nil,
			"name: must be a string, not a number\ninner.list[1]: must be a string, not an object\n" +
				"inner.list[2]: must be a string, not a number\ncount: must be an integer, not a string",
		},
		"no object": {Value.Object, `[]`, result{}, nil, "must be an object, not an array"},
	} {
		t.Run(name, func(t *testing.T) {
			got, warnings, err := Decode([]byte(test.document), read(test.object))
			message := ""
			if err != nil {
				message = err.Error()
			}
			if !reflect.DeepEqual(got, test.want) || !reflect.DeepEqual(warnings, test.warnings) || message != test.err {
				t.Errorf("got (%+v, %q, %q), want (%+v, %q, %q)",
					got, warnings, message, test.want, test.warnings, test.err)
			}
		})
	}
}

func TestGet(t *testing.T) {
	_, _, err := Decode([]byte(`{"a": {"b": "c"}, "d": null, "e": [1]}`), func(v Value) (int, error) {
		a, ok := v.Get("a")
		if !ok || a.At != "a" {
			t.Errorf("a: got %q, %v", a.At, ok)
		}
		b, ok := a.Get("b")
		if text, err := b.Text(); !ok || b.At != "a.b" || text != "c" || err != nil {
			t.Errorf("a.b: got %q, %v, %q, %v", b.At, ok, text, err)
		}
		if d, ok := v.Get("d"); !ok || d.Kind() != jsontext.KindNull {
			t.Errorf("d: got %v, %v", d.Kind(), ok)
		}
		if _, ok := v.Get("missing"); ok {
			t.Error("found a property that does not exist")
		}
		e, _ := v.Get("e")
		if _, ok := e.Get("a"); ok {
			t.Error("found a property in an array")
		}
		return 0, nil
	})
	if err != nil {
		t.Error(err)
	}
}

// TestDepth makes sure that a malicious document cannot exhaust the stack.
func TestDepth(t *testing.T) {
	document := strings.Repeat("[", 1_000_000)
	if _, _, err := Decode([]byte(document), Value.Elements); err == nil {
		t.Error("no error for a deeply nested document")
	}
}
