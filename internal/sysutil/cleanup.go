package sysutil

import (
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
)

// Cleanup collects functions that undo the steps of a setup. The zero value is ready to use.
//
// Signals must not end the program without the cleanup. Use signal.NotifyContext or something similar, so that the
// program returns through its normal path.
type Cleanup struct {
	running sync.Mutex // held while the functions are called

	mu    sync.Mutex // protects the following fields
	undo  []func() error
	ended bool
	late  []error // from functions that were added after the cleanup
}

// Add registers a function that undoes a step of the setup. Call it immediately after the step.
//
// If the cleanup has already ended, the function is called immediately. Otherwise, a goroutine that completes its step
// too late would leave something behind.
func (c *Cleanup) Add(undo func() error) {
	c.mu.Lock()
	ended := c.ended
	if !ended {
		c.undo = append(c.undo, undo)
	}
	c.mu.Unlock()
	if ended {
		err := callUndo(undo)
		c.mu.Lock()
		c.late = append(c.late, err)
		c.mu.Unlock()
	}
}

// Run calls the functions in reverse order, because each step can depend on those before it. It calls every function
// only once, even if Run itself is called several times. An error or a panic in one function does not keep the others
// from running.
func (c *Cleanup) Run() error {
	c.running.Lock()
	defer c.running.Unlock()
	var errs []error
	for {
		undo := c.next()
		if undo == nil {
			break
		}
		errs = append(errs, callUndo(undo))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	errs = append(errs, c.late...)
	c.late = nil
	return errors.Join(errs...)
}

// next removes the last function from the list. If there is none, it returns nil and marks the cleanup as ended.
func (c *Cleanup) next() func() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.undo) == 0 {
		c.ended = true
		return nil
	}
	last := len(c.undo) - 1
	undo := c.undo[last]
	c.undo = c.undo[:last]
	return undo
}

func callUndo(undo func() error) (err error) {
	defer func() {
		if reason := recover(); reason != nil {
			err = fmt.Errorf("panic during the cleanup: %v\n%s", reason, debug.Stack())
		}
	}()
	return undo()
}
