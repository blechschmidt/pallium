// Package licensing contains the licenses of the software that pallium consists of or is distributed with.
package licensing

import (
	"embed"
	"io/fs"
)

// Every copy of pallium contains the licenses of the programs in a bundle as well, see the package dist. The license of the modules
// golang.org/x/... is that of Go.
//
//go:embed *.txt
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
