//go:build !linux

// Command pallium only works on Linux, whose namespaces have no equivalent on other systems.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "Incompatible operating system. Only Linux is supported.")
	os.Exit(1)
}
