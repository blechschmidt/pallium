package sysutil

import (
	"runtime"

	"golang.org/x/sys/unix"
)

// OnNewThread calls a function on a thread that ends afterwards, and returns its result. The function can change the thread
// in ways that cannot be undone, for example its network namespace. It must not start goroutines that rely on this.
func OnNewThread(f func() error) error {
	result := make(chan error, 1)
	goOnNewThread(func() { result <- f() })
	return <-result
}

// goOnNewThread is like the go statement, but the goroutine has a thread of its own that ends together with it.
func goOnNewThread(f func()) {
	go func() {
		// Without a call of UnlockOSThread, the thread ends together with the goroutine.
		runtime.LockOSThread()
		if unix.Gettid() != unix.Getpid() {
			f()
			return
		}
		// This is the main thread, which would remain, because Go cannot end it. While it is locked, another goroutine gets
		// another thread.
		defer runtime.UnlockOSThread()
		occupied := make(chan struct{})
		go func() {
			runtime.LockOSThread()
			close(occupied)
			f()
		}()
		<-occupied
	}()
}
