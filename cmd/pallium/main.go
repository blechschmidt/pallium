// Command pallium is a Linux network and security sandbox.
package main

import (
	"os"

	"github.com/blechschmidt/pallium/internal/cli"
	_ "github.com/blechschmidt/pallium/internal/netns" // provides the hidden command for the init process
	"github.com/blechschmidt/pallium/internal/reexec"
)

func main() {
	reexec.Init()
	os.Exit(cli.Main(os.Args[1:], os.Stderr))
}
