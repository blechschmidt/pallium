// Package terminal creates pseudoterminals and connects them with the terminal of the user.
package terminal

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// Size is the size of a terminal in characters and, if the terminal knows it, in pixels.
type Size struct {
	Rows, Columns uint16
	Width, Height uint16
}

// IsTerminal says whether a file is a terminal.
func IsTerminal(file *os.File) bool {
	_, err := unix.IoctlGetTermios(int(file.Fd()), unix.TCGETS)
	return err == nil
}

// InForeground says whether the current process may read from a terminal and change its mode. Shells keep background jobs
// from doing this. If it is not the controlling terminal of the process, there are no such restrictions.
func InForeground(file *os.File) bool {
	group, err := unix.IoctlGetInt(int(file.Fd()), unix.TIOCGPGRP)
	return err != nil || group == unix.Getpgrp()
}

// GetSize returns the size of a terminal.
func GetSize(file *os.File) (Size, error) {
	size, err := unix.IoctlGetWinsize(int(file.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return Size{}, fmt.Errorf("cannot determine the size of the terminal: %w", err)
	}
	return Size{Rows: size.Row, Columns: size.Col, Width: size.Xpixel, Height: size.Ypixel}, nil
}

// SetSize changes the size of a terminal. The kernel informs the programs in the foreground with SIGWINCH.
func SetSize(file *os.File, size Size) error {
	err := unix.IoctlSetWinsize(int(file.Fd()), unix.TIOCSWINSZ,
		&unix.Winsize{Row: size.Rows, Col: size.Columns, Xpixel: size.Width, Ypixel: size.Height})
	if err != nil {
		return fmt.Errorf("cannot set the size of the terminal: %w", err)
	}
	return nil
}

// Open creates a pseudoterminal. Programs use the terminal, and what they write can be read from the controller, and
// vice versa. Neither becomes the controlling terminal of the current process.
//
// The terminal belongs to the /dev/pts of the current mount namespace, so that it has a name there.
func Open(size Size) (controller, terminal *os.File, err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("cannot create a terminal: %w", err)
			if controller != nil {
				controller.Close()
				controller = nil
			}
		}
	}()
	const flags = unix.O_RDWR | unix.O_NOCTTY
	// O_NONBLOCK lets the Go runtime wait for the controller, so that deadlines work.
	controller, err = os.OpenFile("/dev/ptmx", flags|unix.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		controller, err = os.OpenFile("/dev/pts/ptmx", flags|unix.O_NONBLOCK, 0)
	}
	if err != nil {
		return nil, nil, err
	}
	fd := int(controller.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		return controller, nil, fmt.Errorf("cannot unlock it: %w", err)
	}
	// Opening the terminal by its name could open one with the same name in another file system. If O_CLOEXEC were one of the
	// flags, it would remain a flag of the terminal itself, in contrast to all other ways to open a file. gVisor does not expect
	// this and would crash.
	syscall.ForkLock.RLock()
	peer, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TIOCGPTPEER, flags)
	if errno == 0 {
		unix.CloseOnExec(int(peer))
	}
	syscall.ForkLock.RUnlock()
	if errno != 0 {
		return controller, nil, fmt.Errorf("cannot open its other end: %w", errno)
	}
	if err := SetSize(controller, size); err != nil {
		unix.Close(int(peer))
		return controller, nil, err
	}
	return controller, os.NewFile(peer, "terminal"), nil
}

// MakeRaw makes a terminal pass on all input and output unchanged. For example, Ctrl+C does not cause a signal any more.
// The returned function restores the previous mode.
func MakeRaw(file *os.File) (restore func() error, err error) {
	return changeMode(file, unix.TCSETS, func(mode *unix.Termios) { // This is the same as cfmakeraw in the C library.
		mode.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
		mode.Oflag &^= unix.OPOST
		mode.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
		mode.Cflag = mode.Cflag&^(unix.CSIZE|unix.PARENB) | unix.CS8
		mode.Cc[unix.VMIN], mode.Cc[unix.VTIME] = 1, 0
	})
}

// KeepMode remembers the mode of a terminal. The returned function restores it if another program has changed it, for example
// because the program has been interrupted while the user was entering a password. It does nothing if the file is not a
// terminal, and in the background, where the terminal has the mode of the shell.
func KeepMode(file *os.File) (restore func() error) {
	fd := int(file.Fd())
	original, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	return func() error {
		if err != nil || !InForeground(file) {
			return nil
		}
		if mode, err := unix.IoctlGetTermios(fd, unix.TCGETS); err != nil || *mode == *original {
			return nil // The user can have closed the terminal.
		}
		// What the user has already entered was for the program. The shell would show it.
		if err := unix.IoctlSetTermios(fd, unix.TCSETSF, original); err != nil {
			return fmt.Errorf("cannot restore the mode of the terminal: %w", err)
		}
		return nil
	}
}

// changeMode changes the mode of a terminal with one of the requests unix.TCSETS, unix.TCSETSW and unix.TCSETSF, see
// ioctl_tty(2). The returned function restores the previous mode.
func changeMode(file *os.File, request uint, change func(*unix.Termios)) (restore func() error, err error) {
	fd := int(file.Fd())
	original, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, fmt.Errorf("cannot determine the mode of the terminal: %w", err)
	}
	mode := *original
	change(&mode)
	if err := unix.IoctlSetTermios(fd, request, &mode); err != nil {
		return nil, fmt.Errorf("cannot change the mode of the terminal: %w", err)
	}
	return func() error {
		if err := unix.IoctlSetTermios(fd, unix.TCSETS, original); err != nil {
			return fmt.Errorf("cannot restore the mode of the terminal: %w", err)
		}
		return nil
	}, nil
}
