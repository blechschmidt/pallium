package sysutil

import (
	"runtime"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUmask(t *testing.T) {
	defer unix.Umask(unix.Umask(0))
	for _, want := range []int{0, 0o22, 0o777} {
		unix.Umask(want)
		if got, err := Umask(); err != nil || got != want {
			t.Errorf("got %#o (%v), want %#o", got, err, want)
		}
	}
}

// TestUmaskOfEndingThreads checks that other threads can end at any time.
func TestUmaskOfEndingThreads(t *testing.T) {
	var group sync.WaitGroup
	for range 32 {
		group.Go(func() {
			for range 200 {
				go runtime.LockOSThread() // The thread ends together with the goroutine.
				if _, err := Umask(); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	group.Wait()
}
