package tunnel

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/network"
)

func TestScriptEnvironment(t *testing.T) {
	env := []string{"HOME=/root", "PALLIUM_SCRIPT_USERNAME=other", "PALLIUM_SCRIPT_PASSWORD=from outside"}
	hop := &hops.Script{Interface: "vpn0", Variables: map[string]string{"username": "john", "Flag": "true", "group-name": "a=b c", "empty": ""}}
	want := []string{
		"HOME=/root", "PALLIUM_SCRIPT_PASSWORD=from outside", "PALLIUM_SCRIPT_INTERFACE=vpn0", "PALLIUM_SCRIPT_FLAG=true",
		"PALLIUM_SCRIPT_EMPTY=", "PALLIUM_SCRIPT_GROUP-NAME=a=b c", "PALLIUM_SCRIPT_USERNAME=john",
	}
	if got := scriptEnvironment(env, hop); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestAwaitInterface(t *testing.T) {
	ip4, both := network.Reach{Versions: []network.Version{network.IPv4}}, network.Reach{Versions: []network.Version{network.IPv4, network.IPv6}}
	complete := network.Reach{Versions: both.Versions, Internet: both.Versions}
	running, broken := []int{7}, errors.New("broken")
	for name, test := range map[string]struct {
		// looks and programs contain what the functions return one after another. The last item repeats.
		looks    []network.Reach
		programs [][]int
		lookErr  error
		listErr  error
		timeout  time.Duration // for the context
		want     network.Reach
		wantErr  error
		wantTime time.Duration
	}{
		"complete":                       {looks: []network.Reach{ip4}, programs: [][]int{nil}, want: ip4},
		"complete, with a program":       {looks: []network.Reach{ip4}, programs: [][]int{running}, want: ip4, wantTime: settlingInterval},
		"incomplete, with a program":     {looks: []network.Reach{ip4, both, complete}, programs: [][]int{running}, want: complete, wantTime: 3 * settlingInterval},
		"no interface":                   {looks: []network.Reach{{}}, programs: [][]int{nil}, wantErr: errNotSetUp},
		"in the background":              {looks: []network.Reach{{}, {}, ip4, both, complete}, programs: [][]int{running}, want: complete, wantTime: 5 * settlingInterval},
		"end of the last program":        {looks: []network.Reach{{}, {}, both}, programs: [][]int{running, running, nil}, want: both, wantTime: 2 * settlingInterval},
		"end without an interface":       {looks: []network.Reach{{}}, programs: [][]int{running, running, nil}, wantErr: errNotSetUp, wantTime: 2 * settlingInterval},
		"interface disappears":           {looks: []network.Reach{{}, both, {}, both}, programs: [][]int{running}, want: both, wantTime: 4 * settlingInterval},
		"program without an interface":   {looks: []network.Reach{{}}, programs: [][]int{running}, wantErr: errNotSetUp, wantTime: interfaceTimeout + settlingInterval},
		"interruption":                   {looks: []network.Reach{{}}, programs: [][]int{running}, timeout: time.Second + 1, wantErr: context.DeadlineExceeded, wantTime: time.Second + 1},
		"error while looking":            {looks: []network.Reach{{}}, programs: [][]int{running}, lookErr: broken, wantErr: broken},
		"error while listing programs":   {looks: []network.Reach{ip4}, programs: [][]int{running}, listErr: broken, wantErr: broken},
		"interface at the last possible": {looks: append(make([]network.Reach, 240), ip4), programs: [][]int{running}, want: ip4, wantTime: interfaceTimeout + settlingInterval},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				if test.timeout > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, test.timeout)
					defer cancel()
				}
				start := time.Now()
				got, err := awaitInterface(ctx, func() (network.Reach, error) { return next(&test.looks), test.lookErr },
					func() ([]int, error) { return next(&test.programs), test.listErr })
				if !reflect.DeepEqual(got, test.want) || !errors.Is(err, test.wantErr) {
					t.Errorf("got %+v and %v, want %+v and %v", got, err, test.want, test.wantErr)
				}
				if waited := time.Since(start); waited != test.wantTime {
					t.Errorf("it has taken %v, want %v", waited, test.wantTime)
				}
			})
		})
	}
}

// next removes the first item of a list and returns it, unless it is the last one.
func next[T any](list *[]T) T {
	first := (*list)[0]
	if len(*list) > 1 {
		*list = (*list)[1:]
	}
	return first
}

func TestIsSuspended(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip(err)
	}
	path := filepath.Join(t.TempDir(), "a) T") // The name is a part of the file with the state.
	if err := os.Symlink(sleep, path); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "100")
	cmd.Args[0] = "sleep" // Some versions of the program end at once if somebody calls them by another name.
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	defer func() {
		cmd.Process.Kill()
		if err := cmd.Wait(); err == nil || err.Error() != "signal: killed" {
			t.Errorf("The program has not waited for the signals (%v).", err)
		}
	}()
	for _, test := range []struct {
		signal syscall.Signal
		want   bool
	}{{0, false}, {syscall.SIGSTOP, true}, {syscall.SIGCONT, false}} {
		if err := syscall.Kill(pid, test.signal); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for isSuspended(pid) != test.want {
			if time.Now().After(deadline) {
				t.Fatalf("got %t after the signal %v", !test.want, test.signal)
			}
			time.Sleep(time.Millisecond)
		}
	}
	if isSuspended(1 << 30) {
		t.Error("a process that does not exist is suspended")
	}
}
