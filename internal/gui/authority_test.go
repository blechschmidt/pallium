package gui

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestParseAuthority(t *testing.T) {
	first := authorization{familyLocal, "computer", "0", cookieMethod, []byte("0123456789abcdef")}
	second := authorization{familyIPv4, "\xc0\x00\x02\x01", "10", "XDM-AUTHORIZATION-1", []byte{0}}
	content := slices.Concat(first.encode(), second.encode())
	// This is what the program xauth writes.
	want := "\x01\x00\x00\x08computer\x00\x010\x00\x12MIT-MAGIC-COOKIE-1\x00\x100123456789abcdef"
	if got := string(first.encode()); got != want {
		t.Errorf("got the entry %q, want %q", got, want)
	}
	if got := parseAuthority(content); !reflect.DeepEqual(got, []authorization{first, second}) {
		t.Errorf("got %+v", got)
	}
	for length := range content { // Whatever is missing, the entries before it remain, and nothing else appears.
		count := 0
		if length >= len(want) {
			count = 1
		}
		if got := parseAuthority(content[:length]); len(got) != count {
			t.Errorf("got %d entries from %d bytes, want %d", len(got), length, count)
		}
	}
	got := parseAuthority(universalAuthority([]byte("secret")))
	if len(got) != 1 || got[0].number != "" || got[0].family != familyAny || string(got[0].data) != "secret" {
		t.Errorf("got the universal entry %+v", got)
	}
}

func TestFindCookie(t *testing.T) {
	const hostname = "computer"
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	local := func(address, number, cookie string) authorization {
		return authorization{familyLocal, address, number, cookieMethod, []byte(cookie)}
	}
	remote := func(address netip.Addr, number, cookie string) authorization {
		family := uint16(familyIPv4)
		if address.Is6() {
			family = familyIPv6
		}
		return authorization{family, string(address.AsSlice()), number, cookieMethod, []byte(cookie)}
	}
	entries := []authorization{
		local("other", "0", "other computer"), {familyLocal, hostname, "0", "OTHER-METHOD", []byte("other method")}, local(hostname, "0", ""),
		local(hostname, "0", "first"), local(hostname, "0", "second"), local(hostname, "1", "number 1"),
		remote(v4, "0", "IPv4"), remote(v6, "0", "IPv6"), local(hostname, "", "all numbers"),
	}
	for name, test := range map[string]struct {
		entries []authorization
		where   place
		want    string // empty if there is no cookie
	}{
		"local":                {entries, place{hostname: hostname}, "first"},
		"another number":       {entries, place{hostname: hostname, number: 1}, "number 1"},
		"unknown number":       {entries, place{hostname: hostname, number: 2}, "all numbers"},
		"another name":         {entries, place{hostname: "renamed"}, ""},
		"IPv4":                 {entries, place{hostname, []netip.Addr{v4}, 0}, "IPv4"},
		"IPv6":                 {entries, place{hostname, []netip.Addr{v6}, 0}, "IPv6"},
		"IPv4 in IPv6":         {entries, place{hostname, []netip.Addr{netip.AddrFrom16(v4.As16())}, 0}, "IPv4"},
		"unknown address":      {entries, place{hostname, []netip.Addr{v4.Next()}, 0}, ""},
		"forwarding by ssh":    {entries, place{hostname, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 1}, "number 1"},
		"universal, local":     {[]authorization{{family: familyAny, method: cookieMethod, data: []byte("any")}}, place{hostname: "x"}, "any"},
		"universal, remote":    {[]authorization{{family: familyAny, method: cookieMethod, data: []byte("any")}}, place{"x", []netip.Addr{v6}, 7}, "any"},
		"universal for number": {[]authorization{{familyAny, "", "3", cookieMethod, []byte("any")}}, place{hostname: "x", number: 4}, ""},
		"none":                 {nil, place{hostname: hostname}, ""},
	} {
		if got := findCookie(test.entries, test.where); string(got) != test.want {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}

func TestReadAuthority(t *testing.T) {
	directory := t.TempDir()
	path := func(name string) string { return filepath.Join(directory, name) }
	if err := os.WriteFile(path("valid"), universalAuthority([]byte("secret")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("large"), bytes.Repeat(universalAuthority(make([]byte, 65535)), 17), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(path("pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, count := range map[string]int{path("valid"): 1, path("missing"): 0, path("valid/file"): 0, path("pipe"): 0, os.DevNull: 0, directory: 0} {
		if got, err := readAuthority(name); err != nil || len(got) != count {
			t.Errorf("%s: got %d entries (%v), want %d", name, len(got), err, count)
		}
	}
	if _, err := readAuthority(path("large")); err == nil {
		t.Error("a file without an end is no error")
	}
	if os.Getuid() != 0 {
		if err := os.Chmod(path("valid"), 0); err != nil {
			t.Fatal(err)
		}
		if _, err := readAuthority(path("valid")); !os.IsPermission(err) {
			t.Errorf("got the error %v for a file without permissions", err)
		}
	}
}
