// Command tor shows how a program can use pallium. It starts a session with a Tor hop and visits two websites in it:
//
//	go run ./examples/tor
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/blechschmidt/pallium/pkg/pallium"
)

func main() {
	pallium.Init() // This has to be the first call, because the package starts the program again to create namespaces.
	log.SetFlags(0)
	onionSite := flag.String("onion", "http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/",
		"address of an onion site, by default that of the Tor Project")
	flag.Parse()

	var err error
	switch flag.Arg(0) {
	case "":
		err = run(*onionSite)
	case "check":
		err = checkTor()
	case "visit":
		err = visitOnionSite(flag.Arg(1))
	default:
		err = fmt.Errorf("unknown argument %q", flag.Arg(0))
	}
	if err != nil {
		log.Fatal("Error: ", err)
	}
}

// run starts a session and calls the other functions in it. A process cannot enter the namespaces of a session and leave
// them again. Therefore, the program starts itself in the session, and its argument says which function it has to call. The
// output of such a process can contain a result.
func run(onionSite string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	profile, err := pallium.NewProfile(pallium.Config{
		Network: pallium.Network{Chain: []pallium.Hop{&pallium.Tor{}}},
	})
	if err != nil {
		return err
	}
	fmt.Println("A Tor session is started. This may take a while ...")
	session, err := profile.Start(ctx, pallium.SessionOptions{}) // The field Quiet would hide the messages of Tor.
	if err != nil {
		return err
	}
	defer session.Stop()
	for _, args := range [][]string{{"check"}, {"visit", onionSite}} {
		cmd := session.Command(ctx, "/proc/self/exe", args...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("the function %s in the session has failed: %w", args[0], err)
		}
	}
	fmt.Println("Without Tor:")
	return checkTor()
}

// checkTor asks the Tor Project whether the current process uses Tor.
func checkTor() error {
	response, err := http.Get("https://check.torproject.org/api/ip")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}
	fmt.Println(strings.TrimSpace(string(answer)))
	return nil
}

// visitOnionSite uses a DNS server that Tor provides in the session. The resolver of Go refuses to look up the names of onion
// sites, so another program has to do this.
func visitOnionSite(address string) error {
	connect := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		answer, err := exec.CommandContext(ctx, "getent", "ahosts", host).Output()
		if err != nil {
			return nil, fmt.Errorf("cannot look up %s: %w", host, err)
		}
		host, _, _ = strings.Cut(string(answer), " ")
		return new(net.Dialer).DialContext(ctx, network, net.JoinHostPort(host, port))
	}
	client := http.Client{Transport: &http.Transport{DialContext: connect}}
	response, err := client.Get(address)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	fmt.Println("Tor Project onion site status:", response.StatusCode)
	return nil
}
