//go:build linux

// Command pallium runs programs in namespaces whose traffic is routed through a chain of proxies and VPNs.
package main

import (
	"os"

	"github.com/blechschmidt/pallium/internal/cli"
	"github.com/blechschmidt/pallium/internal/reexec"
)

func main() {
	reexec.Init()
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr))
}
