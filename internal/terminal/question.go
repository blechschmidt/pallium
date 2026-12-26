package terminal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/sys/unix"
)

// ownTerminal is the controlling terminal of the current process, whatever its standard files are.
const ownTerminal = "/dev/tty"

const (
	// maxLine is the length of the longest line that the kernel lets the user enter.
	maxLine = 4096
	// backgroundPatience is how long a background job continues, although it has a question.
	backgroundPatience = 2 * time.Second
)

func openOwn() (*os.File, error) {
	// O_NONBLOCK lets the Go runtime wait for the terminal, so that deadlines work.
	return os.OpenFile(ownTerminal, os.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
}

// CanAsk says whether [Ask] can reach the user.
func CanAsk() bool {
	file, err := openOwn()
	if err != nil {
		return false
	}
	file.Close()
	return true
}

// Ask asks the user a question in the terminal in which they have started the current process, and returns the line that
// they enter. Unless the answer may be visible, the terminal does not show it.
//
// If the process is a background job, it stops after a while, until the user continues it in the foreground.
func Ask(ctx context.Context, question string, visible bool) (string, error) {
	file, err := openOwn()
	if err != nil {
		return "", err
	}
	defer file.Close()
	return ask(ctx, file, question, visible)
}

func ask(ctx context.Context, file *os.File, question string, visible bool) (_ string, err error) {
	question = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return unicode.ReplacementChar // A server could try to control the terminal.
		}
		return r
	}, question)
	interrupt := func() { file.SetReadDeadline(time.Now()) }
	defer context.AfterFunc(ctx, interrupt)()

	// When the user stops the process and continues it, the shell has changed the mode, and other text follows the question.
	signals, continued := make(chan os.Signal, 1), make(chan struct{}, 1)
	signal.Notify(signals, syscall.SIGCONT)
	defer func() {
		signal.Stop(signals)
		close(signals)
	}()
	go func() {
		for range signals {
			interrupt()
			select {
			case continued <- struct{}{}:
			default:
			}
		}
	}()

	var restore func() error
	defer func() {
		if restore == nil || !InForeground(file) { // In the background, the terminal has the mode of the shell.
			return
		}
		if err != nil {
			// The user has possibly typed a part of a password. The shell would show it.
			unix.IoctlSetInt(int(file.Fd()), unix.TCFLSH, unix.TCIFLUSH)
		}
		err = errors.Join(err, restore())
	}()
	for {
		awaitForeground(ctx, file, continued)
		file.SetReadDeadline(time.Time{})
		if ctx.Err() != nil {
			return "", context.Cause(ctx)
		}
		restoreMode, err := prepareQuestion(file, visible)
		if err != nil {
			return "", err
		}
		if restore == nil {
			restore = restoreMode
		}
		if _, err := io.WriteString(file, question); err != nil {
			return "", err
		}
		line := make([]byte, maxLine)
		n, err := file.Read(line)
		if n > 0 {
			return strings.TrimRight(string(line[:n]), "\r\n"), nil
		}
		if errors.Is(err, os.ErrDeadlineExceeded) && ctx.Err() == nil {
			continue
		}
		if InForeground(file) {
			io.WriteString(file, "\n") // The user has not finished the line.
		}
		if ctx.Err() != nil {
			return "", context.Cause(ctx)
		}
		return "", fmt.Errorf("the user has not answered: %w", err)
	}
}

// awaitForeground returns when the current process can use the terminal, or at the end of the context. The channel gets an
// item whenever a shell has continued the process.
//
// The kernel stops a background job that uses the terminal, so the shell tells the user about it. This function does the
// same, but not at once: with "kill %1", for example, a shell also continues the job, but only to end it. If the kernel
// stopped it again, it could not react to the other signal.
func awaitForeground(ctx context.Context, file *os.File, continued <-chan struct{}) {
	for stopped := false; ; stopped = true {
		isContinued := false
		// If this had a deadline, it would have passed when the user continues the process.
		for range int(backgroundPatience / foregroundInterval) {
			// The channel gets its item after the interruption of the last call, which must not affect the next one.
			if InForeground(file) && (isContinued || !stopped) {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-continued:
				isContinued = true
			case <-time.After(foregroundInterval):
			}
		}
		if stopped && !isContinued {
			return // The signal has no effect, for example because no shell could continue the process.
		}
		unix.Kill(0, unix.SIGTTOU) // like the kernel, to all processes of the job
	}
}

// prepareQuestion makes the terminal deliver whole lines and, if necessary, not show what the user types. It discards
// everything that the user has already typed, because that was not meant as an answer.
func prepareQuestion(file *os.File, visible bool) (restore func() error, err error) {
	return changeMode(file, unix.TCSETSF, func(mode *unix.Termios) {
		mode.Iflag |= unix.ICRNL
		mode.Lflag |= unix.ICANON | unix.ISIG | unix.ECHO
		if !visible {
			mode.Lflag = mode.Lflag&^unix.ECHO | unix.ECHONL // The cursor still moves to the next line.
		}
	})
}
