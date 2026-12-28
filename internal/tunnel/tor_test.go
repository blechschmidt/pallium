package tunnel

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/blechschmidt/pallium/internal/hops"
)

func TestTorCommand(t *testing.T) {
	networks := []netip.Prefix{netip.MustParsePrefix("10.123.0.0/16"), netip.MustParsePrefix("fd00:1::/64")}
	general := []string{
		"/usr/bin/tor", "--ignore-missing-torrc", "-f", "/proc/self/doesnotexist",
		"--DataDirectory", "/data", "--SocksPort", "127.0.0.1:9050", "--__OwningControllerFD", "3",
	}
	dns := []string{"--DNSPort", "127.0.0.1:9053"}
	onion := []string{
		"--AutomapHostsOnResolve", "1", "--VirtualAddrNetworkIPv4", "10.123.0.0/16", "--VirtualAddrNetworkIPv6", "[fd00:1::]/64",
	}
	log := []string{"--Log", "notice stderr"}
	for name, test := range map[string]struct {
		hop      hops.Tor
		networks []netip.Prefix
		want     []string
	}{
		"default":       {hops.Tor{}, networks, slices.Concat(general, dns, onion, log)},
		"without IPv6":  {hops.Tor{}, networks[:1], slices.Concat(general, dns, onion[:4], log)},
		"builtin_dns":   {hops.Tor{DisableBuiltinDNS: true}, networks, slices.Concat(general, onion, log)},
		"onion_support": {hops.Tor{DisableOnionSupport: true}, nil, slices.Concat(general, dns, log)},
		// The arguments of the user take precedence, because the last value of an option counts.
		"args": {
			hops.Tor{Args: []string{"--DataDirectory", "/own", "--ExitNodes", "{de}"}}, networks,
			slices.Concat(general, dns, onion, []string{"--DataDirectory", "/own", "--ExitNodes", "{de}"}, log),
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got := torCommand("/usr/bin/tor", "/data", &test.hop, test.networks); !slices.Equal(got, test.want) {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

func TestUseBundledTor(t *testing.T) {
	const directory = "/cache/tor"
	defaults := "/dev/null"
	if _, err := os.Stat("/etc/tor/torrc-defaults"); err == nil {
		defaults = "/etc/tor/torrc-defaults"
	}
	wantArgs := []string{
		directory + "/tor", "--defaults-torrc", defaults, "--GeoIPFile", directory + "/geoip", "--GeoIPv6File", directory + "/geoip6",
		"--ignore-missing-torrc", "--GeoIPFile", "/own",
	}
	openSSL := []string{"OPENSSL_CONF=/dev/null", "OPENSSL_ENGINES=" + directory + "/lib", "OPENSSL_MODULES=" + directory + "/lib"}
	for name, test := range map[string]struct{ env, want []string }{
		"unset":   {[]string{"A=1"}, []string{"A=1", "LD_LIBRARY_PATH=/cache/tor/lib"}},
		"empty":   {[]string{"LD_LIBRARY_PATH=", "A=1"}, []string{"A=1", "LD_LIBRARY_PATH=/cache/tor/lib"}},
		"set":     {[]string{"LD_LIBRARY_PATH=/a:/b", "A=1"}, []string{"A=1", "LD_LIBRARY_PATH=/cache/tor/lib:/a:/b"}},
		"OpenSSL": {[]string{"OPENSSL_CONF=/etc/own.cnf"}, []string{"LD_LIBRARY_PATH=/cache/tor/lib"}},
	} {
		t.Run(name, func(t *testing.T) {
			args, env := useBundledTor(directory, []string{directory + "/tor", "--ignore-missing-torrc", "--GeoIPFile", "/own"}, test.env)
			if want := slices.Concat(test.want, openSSL); !slices.Equal(args, wantArgs) || !slices.Equal(env, want) {
				t.Errorf("got the arguments %q and the environment %q, want %q and %q", args, env, wantArgs, want)
			}
		})
	}
}

// testLimit is the time after which a test gives up.
const testLimit = 10 * time.Second

// fakeTor is the other end of a control connection.
type fakeTor struct {
	mu       sync.Mutex
	commands []string
}

// startFakeTor returns a control connection. The function gets all commands that have arrived at the other end so far, and
// returns the answer to the last one. If it is empty, the connection ends.
func startFakeTor(t *testing.T, answer func(commands []string) string) (*torControl, *fakeTor) {
	t.Helper()
	control, file, err := newTorControl()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { control.close() })
	defer file.Close()
	conn, err := net.FileConn(file)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeTor{}
	limit := time.AfterFunc(testLimit, func() { conn.Close() }) // Otherwise, a fault could make the test wait forever.
	t.Cleanup(func() { limit.Stop() })
	go func() {
		defer conn.Close()
		for lines := bufio.NewScanner(conn); lines.Scan(); {
			text := answer(fake.add(lines.Text()))
			if text == "" {
				return
			}
			io.WriteString(conn, text)
		}
	}()
	return control, fake
}

func (f *fakeTor) add(command string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commands = append(f.commands, command)
	return slices.Clone(f.commands)
}

// received returns all commands.
func (f *fakeTor) received() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.commands)
}

const (
	torReady    = "250-status/circuit-established=1\r\n250 OK\r\n"
	torNotReady = "250-status/circuit-established=0\r\n250 OK\r\n"
)

func TestTorControl(t *testing.T) {
	const command = "GETINFO status/circuit-established"
	for name, test := range map[string]struct {
		answer  string
		want    bool
		wantErr string
	}{
		"ready":         {answer: torReady, want: true},
		"not ready":     {answer: torNotReady},
		"several lines": {answer: "250-version=1\r\n250-status/circuit-established=1\r\n250 OK\r\n", want: true},
		"another value": {answer: "250-status/circuit-established=10\r\n250 OK\r\n"},
		"failure": {
			answer:  "552 Unrecognized key\r\n",
			wantErr: "the command \"" + command + "\" has not been accepted by Tor: 552 Unrecognized key",
		},
		"short line": {answer: "250\r\n", wantErr: "the command \"" + command + "\" has not been accepted by Tor: 250"},
		"no answer":  {wantErr: errControlEnded.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			control, fake := startFakeTor(t, func([]string) string { return test.answer })
			got, err := control.hasCircuit()
			gotErr := ""
			if err != nil {
				gotErr = err.Error()
			}
			if got != test.want || gotErr != test.wantErr {
				t.Errorf("got %v and the error %q, want %v and the error %q", got, gotErr, test.want, test.wantErr)
			}
			if got := fake.received(); !slices.Equal(got, []string{command}) {
				t.Errorf("Tor has got the commands %q", got)
			}
		})
	}
	t.Run("after the end", func(t *testing.T) {
		control, _ := startFakeTor(t, func([]string) string { return "" })
		for range 3 {
			if err := control.reset(); !errors.Is(err, errControlEnded) {
				t.Errorf("got the error %v", err)
			}
		}
	})
}

// fakeProgram is a program that ends when the channel is closed.
type fakeProgram struct {
	done chan struct{}
	err  error
}

func (p *fakeProgram) Done() <-chan struct{} { return p.done }

func (p *fakeProgram) Wait() error {
	<-p.done
	return p.err
}

func TestTorReadiness(t *testing.T) {
	const short, long = 250 * time.Millisecond, time.Minute
	errEnded, errCancelled := errors.New("tor has ended"), errors.New("the user has cancelled the start")
	resets := func(commands []string) int {
		return len(slices.DeleteFunc(slices.Clone(commands), func(c string) bool { return c != "SIGNAL HUP" }))
	}
	for name, test := range map[string]struct {
		answer     func(commands []string) string // By default, Tor is never ready.
		hop        hops.Tor
		cancel     bool // whether the user cancels the start
		end        bool // whether Tor ends
		want       error
		wantResets int
		atLeast    time.Duration
	}{
		"ready": {
			answer: func(commands []string) string {
				if len(commands) < 3 {
					return torNotReady
				}
				return torReady
			},
			hop: hops.Tor{Timeout: long, CircuitBuildTimeout: long}, atLeast: torInterval,
		},
		"timeout": {hop: hops.Tor{Timeout: short, CircuitBuildTimeout: long}, want: errTorTimeout, atLeast: short},
		"timeout without an answer": {
			answer: func([]string) string { select {} },
			hop:    hops.Tor{Timeout: short, CircuitBuildTimeout: long}, want: errTorTimeout, atLeast: short,
		},
		"circuit_build_timeout": {
			answer: func(commands []string) string {
				switch {
				case commands[len(commands)-1] == "SIGNAL HUP":
					return "250 OK\r\n"
				case resets(commands) < 2:
					return torNotReady
				}
				return torReady
			},
			hop: hops.Tor{Timeout: long, CircuitBuildTimeout: 5 * torInterval}, wantResets: 2, atLeast: 10 * torInterval,
		},
		"cancelled": {hop: hops.Tor{Timeout: long, CircuitBuildTimeout: long}, cancel: true, want: errCancelled, atLeast: short},
		"end": { // The connection ends before the program.
			answer: func([]string) string { return "" },
			hop:    hops.Tor{Timeout: long, CircuitBuildTimeout: long}, end: true, want: errEnded, atLeast: short,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if test.answer == nil {
				test.answer = func([]string) string { return torNotReady }
			}
			control, fake := startFakeTor(t, test.answer)
			program := &fakeProgram{make(chan struct{}), errEnded}
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			limit := time.AfterFunc(testLimit, func() { cancel(errors.New("this takes too long")) })
			defer limit.Stop()
			begin := time.Now()
			if test.cancel {
				time.AfterFunc(short, func() { cancel(errCancelled) })
			}
			if test.end {
				time.AfterFunc(short, func() { close(program.done) })
			}
			err := Config{}.awaitCircuit(ctx, program, control, &test.hop)
			if waited := time.Since(begin); err != test.want || waited < test.atLeast || waited > testLimit/2 {
				t.Errorf("got the error %v after %v, want %v after %v", err, waited, test.want, test.atLeast)
			}
			if commands := fake.received(); resets(commands) != test.wantResets {
				t.Errorf("Tor has got the commands %q, want %d resets", commands, test.wantResets)
			}
		})
	}
	t.Run("failed command", func(t *testing.T) {
		control, _ := startFakeTor(t, func([]string) string { return "551 Internal error\r\n" })
		err := Config{}.awaitCircuit(t.Context(), &fakeProgram{}, control, &hops.Tor{Timeout: long, CircuitBuildTimeout: long})
		const want = `the command "GETINFO status/circuit-established" has not been accepted by Tor: 551 Internal error`
		if err == nil || err.Error() != want {
			t.Errorf("got the error %v, want %q", err, want)
		}
	})
}
