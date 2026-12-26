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

// maxLine is the length of the longest line that the kernel lets the user enter.
const maxLine = 4096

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
// If the process is a background job, the kernel stops it until the user continues it in the foreground.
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
	continued := make(chan os.Signal, 1)
	signal.Notify(continued, syscall.SIGCONT)
	defer func() {
		signal.Stop(continued)
		close(continued)
	}()
	go func() {
		for range continued {
			interrupt()
		}
	}()

	var restore func() error
	defer func() {
		if restore != nil {
			err = errors.Join(err, restore())
		}
	}()
	for {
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
		io.WriteString(file, "\n") // The user has not finished the line.
		if ctx.Err() != nil {
			return "", context.Cause(ctx)
		}
		return "", fmt.Errorf("the user has not answered: %w", err)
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
