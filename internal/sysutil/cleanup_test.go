package sysutil

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestCleanup(t *testing.T) {
	var cleanup Cleanup
	var order []string
	add := func(name string, err error) {
		cleanup.Add(func() error {
			order = append(order, name)
			return err
		})
	}
	errFirst, errThird := errors.New("first"), errors.New("third")
	add("first", errFirst)
	cleanup.Add(func() error {
		order = append(order, "second")
		panic("broken")
	})
	add("third", errThird)
	cleanup.Add(func() error {
		add("added by fourth", nil)
		order = append(order, "fourth")
		return nil
	})

	err := cleanup.Run()
	if want := []string{"fourth", "added by fourth", "third", "second", "first"}; !slices.Equal(order, want) {
		t.Errorf("got the order %q, want %q", order, want)
	}
	if !errors.Is(err, errFirst) || !errors.Is(err, errThird) {
		t.Errorf("the error %q does not contain those of the functions", err)
	}
	if !strings.Contains(err.Error(), "panic during the cleanup: broken\n") {
		t.Errorf("the error %q does not mention the panic", err)
	}

	order = nil
	if err := cleanup.Run(); err != nil || order != nil {
		t.Errorf("the second call returned %v and ran %q", err, order)
	}

	errLate := errors.New("late")
	add("late", errLate)
	if want := []string{"late"}; !slices.Equal(order, want) {
		t.Errorf("a function that was added after the cleanup did not run immediately: got %q", order)
	}
	if err := cleanup.Run(); !errors.Is(err, errLate) {
		t.Errorf("got the error %v, want that of the late function", err)
	}
	if err := cleanup.Run(); err != nil {
		t.Errorf("the error of the late function was reported twice: %v", err)
	}
}

// TestCleanupConcurrently makes sure that no function is lost, called twice or still running when Run returns.
func TestCleanupConcurrently(t *testing.T) {
	for range 200 {
		var cleanup Cleanup
		var workers sync.WaitGroup
		var mu sync.Mutex
		calls := make(map[int]int)
		for i := range 8 {
			workers.Go(func() {
				cleanup.Add(func() error {
					mu.Lock()
					defer mu.Unlock()
					calls[i]++
					return nil
				})
				if i%4 == 0 {
					if err := cleanup.Run(); err != nil {
						t.Error(err)
					}
				}
			})
		}
		workers.Wait()
		if len(calls) != 8 {
			t.Fatalf("only %d of 8 functions were called", len(calls))
		}
		for i, count := range calls {
			if count != 1 {
				t.Fatalf("function %d was called %d times", i, count)
			}
		}
	}
}
