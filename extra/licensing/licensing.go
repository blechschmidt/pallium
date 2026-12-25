// Package licensing contains the licenses of the software that pallium consists of or is distributed with.
package licensing

import (
	"embed"
	"io/fs"
)

// The license of the modules golang.org/x/... is that of Go. The licenses of Python and pyroute2 are missing, because
// only the Python version of pallium contains them.
//
//go:embed go.txt google-btree.txt google-nftables.txt gvisor.txt mdlayher-netlink.txt mdlayher-socket.txt openssl.txt
//go:embed slirpnetstack.txt tor.txt tun2socks.txt vishvananda-netlink.txt vishvananda-netns.txt
var files embed.FS

// License is the license of a program or a library.
type License struct {
	// Name is the name of a text file.
	Name string
	Text string
}

// All returns all licenses, sorted by name.
func All() []License {
	entries, err := files.ReadDir(".")
	if err != nil {
		panic(err) // The files are part of the program.
	}
	licenses := make([]License, len(entries))
	for i, entry := range entries {
		text, err := fs.ReadFile(files, entry.Name())
		if err != nil {
			panic(err)
		}
		licenses[i] = License{Name: entry.Name(), Text: string(text)}
	}
	return licenses
}
