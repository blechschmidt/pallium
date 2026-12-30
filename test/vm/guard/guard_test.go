package guard

import (
	"errors"
	"testing"

	"github.com/blechschmidt/pallium/test/vm/reboottimer"
)

func TestEnvironmentCheck(t *testing.T) {
	armed := func() error { return nil }
	notArmed := func() error { return reboottimer.ErrNotArmed }
	tests := []struct {
		name string
		env  environment
		want error
	}{
		{"virtual machine", environment{inVM: true, timer: notArmed}, nil},
		{"host", environment{timer: notArmed}, errWrongSystem},
		{"host with a timer, but without the override", environment{timer: armed}, errWrongSystem},
		{"host with the override, but without a timer", environment{allowHost: true, timer: notArmed}, reboottimer.ErrNotArmed},
		{"host with the override and a timer", environment{allowHost: true, timer: armed}, nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.env.check(); !errors.Is(err, test.want) {
				t.Errorf("check() = %v, want %v", err, test.want)
			}
		})
	}
}
