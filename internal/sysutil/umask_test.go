package sysutil

import (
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
