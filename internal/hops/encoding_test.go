package hops

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

// fill gives every field a value that differs from the zero value, so that the tests notice when one gets lost.
func fill(t *testing.T, path string, v reflect.Value) {
	t.Helper()
	switch v.Interface().(type) {
	case netip.AddrPort:
		v.Set(reflect.ValueOf(netip.MustParseAddrPort("[2001:db8::1]:1234")))
		return
	case time.Duration:
		v.SetInt(int64(90 * time.Second))
		return
	}
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			fill(t, path+"."+v.Type().Field(i).Name, v.Field(i))
		}
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(t, path, v.Elem())
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		for i := range v.Len() {
			fill(t, path, v.Index(i))
		}
	case reflect.Map:
		key, value := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(t, path, key)
		fill(t, path, value)
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(key, value)
	case reflect.String:
		v.SetString("text of " + path + " with \" and <ü>")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int:
		v.SetInt(7)
	default:
		t.Fatalf("the test does not support the type %s of %s", v.Type(), path)
	}
}

func TestMarshal(t *testing.T) {
	var chain []Hop
	for _, name := range Types() {
		chain = append(chain, types[name]())
		filled := types[name]()
		fill(t, name, reflect.ValueOf(filled).Elem())
		chain = append(chain, filled)
	}
	// An empty list and false differ from missing values.
	chain = append(chain, &Dummy{Options{DNS: []DNSServer{}, Quiet: new(false)}}, &Script{Command: []string{}, Variables: map[string]string{}})
	for _, want := range [][]Hop{chain, {}} {
		data, err := Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Unmarshal(data)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%d hops differ after the conversion to %s", len(want), data)
		}
	}
	if _, err := Marshal(nil); err != nil {
		t.Errorf("got the error %v for a missing chain", err)
	}

	if _, err := Marshal([]Hop{&Dummy{}, &SSH{Destination: "\xff"}}); err == nil || !strings.Contains(err.Error(), "hop 1") {
		t.Errorf("got the error %v for a text that gets lost", err)
	}
	for _, data := range []string{"", "{}", `[{"Type": "unknown", "Options": {}}]`, `[{"Type": "socks", "Options": {"Version": "5"}}]`} {
		if hops, err := Unmarshal([]byte(data)); err == nil {
			t.Errorf("%s: got %v without an error", data, hops)
		}
	}
}
