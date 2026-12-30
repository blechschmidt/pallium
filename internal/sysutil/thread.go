package sysutil

import (
	"errors"
	"os"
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

// WithAccessOf calls a function on a new thread that has access to the same files as another user. The files that it creates belong
// to this user. This requires root privileges. The same restrictions as for [OnNewThread] apply.
func WithAccessOf(uid, gid int, groups []int, f func() error) error {
	return OnNewThread(func() error {
		// In contrast to those of the package syscall, these functions change only the current thread.
		if err := unix.Setgroups(groups); err != nil {
			return os.NewSyscallError("setgroups", err)
		}
		if err := errors.Join(unix.Setfsgid(gid), unix.Setfsuid(uid)); err != nil {
			return err
		}
		// The kernel does not report a failure. An invalid ID changes nothing, but its result is the current one.
		newGID, err1 := unix.SetfsgidRetGid(-1)
		newUID, err2 := unix.SetfsuidRetUid(-1)
		if err := errors.Join(err1, err2); err != nil || newGID != gid || newUID != uid {
			return errors.Join(err, os.NewSyscallError("setfsuid", unix.EPERM))
		}
		return f()
	})
}

// AsUser calls a function on a new thread that runs as another user. In contrast to [WithAccessOf], the thread has no privileges, and
// a server at the other end of a Unix socket sees this user, too. This requires root privileges. The same restrictions as for
// [OnNewThread] apply.
func AsUser(uid, gid int, groups []int, f func() error) error {
	if uid < 0 || gid < 0 { // The kernel would not change the user.
		return os.NewSyscallError("setresuid", unix.EINVAL)
	}
	return OnNewThread(func() error {
		if err := unix.Setgroups(groups); err != nil {
			return os.NewSyscallError("setgroups", err)
		}
		// The functions of the packages syscall and unix would change all threads.
		if _, _, err := unix.RawSyscall(setresgid, uintptr(gid), uintptr(gid), uintptr(gid)); err != 0 {
			return os.NewSyscallError("setresgid", err)
		}
		if _, _, err := unix.RawSyscall(setresuid, uintptr(uid), uintptr(uid), uintptr(uid)); err != 0 {
			return os.NewSyscallError("setresuid", err)
		}
		return f()
	})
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
