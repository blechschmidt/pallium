package sysutil

import (
	"slices"
	"testing"
)

func TestSetVariables(t *testing.T) {
	env := []string{"A=1", "AB=2", "A=3", "B=4"}
	got := SetVariables(env, "A=new", "C=x=y")
	if want := []string{"AB=2", "B=4", "A=new", "C=x=y"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if want := []string{"A=1", "AB=2", "A=3", "B=4"}; !slices.Equal(env, want) {
		t.Errorf("the original environment has changed: %q", env)
	}
}

func TestVariable(t *testing.T) {
	env := []string{"A=1", "AB=2", "A=3=4", "C="}
	for name, want := range map[string]string{"A": "3=4", "AB": "2", "B": "", "C": ""} {
		if got := Variable(env, name); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}
