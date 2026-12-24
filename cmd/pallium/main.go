// Command pallium is a Linux network and security sandbox.
package main

import (
	"os"

	"github.com/blechschmidt/pallium/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stderr))
}
