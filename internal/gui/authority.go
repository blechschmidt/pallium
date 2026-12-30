package gui

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strconv"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// The families of addresses in an authority file, see Xauth.h. Those for the internet are the same as in the protocol.
const (
	familyIPv4  = 0
	familyIPv6  = 6
	familyLocal = 256   // The address is the name of the computer.
	familyAny   = 65535 // The entry applies to all addresses.
)

const (
	// cookieMethod is the method by which programs prove that they may use an X server: they know a secret.
	cookieMethod = "MIT-MAGIC-COOKIE-1"
	// maxFile limits the size of a file of the user. Even an authority file with thousands of entries is smaller.
	maxFile = 1 << 20
)

// authorization is an entry of an authority file, in which programs find what they need to connect to an X server.
type authorization struct {
	family  uint16
	address string
	// number is that of the server. If it is empty, the entry applies to all of them.
	number string
	method string
	data   []byte
}

// parseAuthority parses the content of an authority file. Like the library of X11, it ignores an incomplete entry at the end.
func parseAuthority(content []byte) []authorization {
	number := func() (uint16, bool) {
		if len(content) < 2 {
			return 0, false
		}
		value := binary.BigEndian.Uint16(content)
		content = content[2:]
		return value, true
	}
	var result []authorization
	for {
		family, ok := number()
		if !ok {
			return result
		}
		var fields [4][]byte
		for i := range fields {
			length, ok := number()
			if !ok || len(content) < int(length) {
				return result
			}
			fields[i], content = content[:length], content[length:]
		}
		result = append(result, authorization{family, string(fields[0]), string(fields[1]), string(fields[2]), fields[3]})
	}
}

// encode returns the entry in the format of an authority file.
func (a authorization) encode() []byte {
	content := binary.BigEndian.AppendUint16(nil, a.family)
	for _, field := range []string{a.address, a.number, a.method, string(a.data)} {
		content = binary.BigEndian.AppendUint16(content, uint16(len(field)))
		content = append(content, field...)
	}
	return content
}

// universalAuthority returns the content of an authority file with which programs use the given cookie for every X server. In contrast
// to the usual entries, this does not depend on the name of the computer, which is another one in a session.
func universalAuthority(cookie []byte) []byte {
	return authorization{family: familyAny, method: cookieMethod, data: cookie}.encode()
}

// renameComputer returns the entries for this computer with another name of it.
func renameComputer(entries []authorization, from, to string) []authorization {
	var result []authorization
	for _, entry := range entries {
		if entry.family == familyLocal && entry.address == from {
			entry.address = to
			result = append(result, entry)
		}
	}
	return result
}

// place describes where an X server is, in the terms of an authority file.
type place struct {
	hostname  string       // of this computer
	addresses []netip.Addr // of the server, if programs connect to it through TCP
	number    int
}

// findCookie returns the cookie that the programs of the host use for an X server, or nil if there is none.
func findCookie(entries []authorization, where place) []byte {
	isLocal := len(where.addresses) == 0 || slices.ContainsFunc(where.addresses, netip.Addr.IsLoopback)
	for _, entry := range entries {
		matches := entry.family == familyAny || isLocal && entry.family == familyLocal && entry.address == where.hostname
		for _, address := range where.addresses {
			family := uint16(familyIPv6)
			if address.Unmap().Is4() {
				family = familyIPv4
			}
			matches = matches || entry.family == family && entry.address == string(address.Unmap().AsSlice())
		}
		if matches && (entry.number == "" || entry.number == strconv.Itoa(where.number)) && entry.method == cookieMethod && len(entry.data) > 0 {
			return entry.data
		}
	}
	return nil
}

// readAuthority reads an authority file. It is no error if there is none, because servers can also accept a user without a cookie.
func readAuthority(path string) ([]authorization, error) {
	content, err := sysutil.ReadRegularFile(path, maxFile)
	return parseAuthority(content), err
}
