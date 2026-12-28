package sysutil

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/sys/unix"
)

const (
	// outputLimit is the number of bytes that an [Output] keeps if the user sees everything anyway.
	outputLimit = 4 << 10
	// hiddenLimit is the same if the user does not see the output.
	hiddenLimit = 64 << 10
	// partSize is the number of bytes that are read at once.
	partSize = 4 << 10
)

// Output is what a program writes. It keeps the end, so that an error message can explain why the program has failed.
type Output struct {
	file    *os.File // from which the output is read
	secrets []string
	done    chan struct{} // closed when nobody can write any more

	mu      sync.Mutex // protects the following fields, and is held from reading a part until it is a part of the data
	forward io.Writer
	line    []byte // the beginning of a line if there are secrets, because one of them could be incomplete
	data    []byte
	limit   int
}

// NewOutput returns an Output and the file to which the program has to write. The caller closes the file after it has
// started the program. Everything also goes to the given writer, unless it is nil. In both cases, the secrets are removed
// from the lines that contain them. This does not work for lines that are longer than partSize.
func NewOutput(forward io.Writer, secrets ...string) (*Output, *os.File, error) {
	read, write, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	o := &Output{file: read, forward: forward, secrets: secrets, done: make(chan struct{}), limit: outputLimit}
	if forward == nil {
		o.limit = hiddenLimit
	}
	go o.collect()
	return o, write, nil
}

func (o *Output) collect() {
	defer close(o.done)
	defer o.file.Close()
	conn, err := o.file.SyscallConn()
	if err != nil {
		return
	}
	conn.Read(func(fd uintptr) bool {
		for {
			if ended, err := o.read(int(fd)); ended || err != nil {
				return err != unix.EAGAIN
			}
		}
	})
}

// read reads the next part of the output. The error is EAGAIN if the program has not written anything more so far.
func (o *Output) read(fd int) (ended bool, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	buffer := make([]byte, partSize)
	n, err := unix.Read(fd, buffer)
	if err == unix.EINTR {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	part := o.removeSecrets(buffer[:n])
	if o.forward != nil && len(part) > 0 {
		o.forward.Write(part) // If the user has closed the terminal, the program continues.
	}
	o.data = append(o.data, part...)
	o.data = o.data[max(0, len(o.data)-o.limit):]
	return n == 0, nil
}

// removeSecrets returns the next part of the output without the secrets, if there are any. An empty part means that the
// program does not write anything more.
func (o *Output) removeSecrets(part []byte) []byte {
	if len(o.secrets) == 0 {
		return part
	}
	o.line = append(o.line, part...)
	end := bytes.LastIndexByte(o.line, '\n') + 1
	if len(part) == 0 || end == 0 && len(o.line) >= partSize {
		end = len(o.line)
	}
	lines := o.line[:end]
	o.line = bytes.Clone(o.line[end:])
	for _, secret := range o.secrets {
		lines = bytes.ReplaceAll(lines, []byte(secret), nil)
	}
	return lines
}

// Flush waits until what the program has written so far has been forwarded, for example because the user has to see it before
// something else.
func (o *Output) Flush() {
	conn, err := o.file.SyscallConn()
	if err != nil {
		return
	}
	conn.Control(func(fd uintptr) { // It fails if the other goroutine has read everything and has closed the file.
		for ended := false; !ended && err == nil; {
			ended, err = o.read(int(fd))
		}
	})
}

// Release returns what the program has written so far. What follows is not forwarded any more, but only for error
// messages. This is useful for a program that only has something to say to the user while it starts.
func (o *Output) Release() []byte {
	o.Flush()
	o.mu.Lock()
	defer o.mu.Unlock()
	data := o.data
	o.data, o.forward = nil, nil
	return data
}

// Limit changes the number of bytes that the output keeps for error messages.
func (o *Output) Limit(size int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.limit = size
}

// AfterEnd returns the output of a program that has ended, without spaces at both ends. It is empty if the program has
// not written anything.
func (o *Output) AfterEnd() string {
	select {
	case <-o.done:
	case <-time.After(outputDelay): // Another process keeps the file open.
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return clean(o.data)
}

// Explain returns an error that says why a program has ended: the result, which can be nil, and what the program has
// written. The advice is a sentence for users whose program has ended without an error, or empty.
func (o *Output) Explain(name string, result error, advice string) error {
	problem := name + " has ended without an error"
	if result != nil {
		problem = fmt.Sprintf("%s has ended: %v", name, result)
	} else if advice != "" {
		problem += ". " + advice
	}
	return describe(problem, o.AfterEnd())
}

// Describe returns an error with a problem of a program that is still running, and with what the program has written.
func (o *Output) Describe(problem string) error { return describe(problem, clean(o.Release())) }

func describe(problem, output string) error {
	if output != "" {
		problem += "\n" + output
	}
	return errors.New(problem)
}

// clean makes a part of the output suitable for an error message. It can contain text from a server, for example, which must
// not control the terminal of the user.
func clean(output []byte) string {
	return strings.TrimSpace(replaceControls(strings.ToValidUTF8(string(output), string(unicode.ReplacementChar)), -1))
}

// Printable makes a text from elsewhere suitable for the terminal, for example the name of a file in a sandbox or a question of a
// server. Control characters could change what the terminal shows, or even make it write something as if it was input.
func Printable(text string) string { return replaceControls(text, unicode.ReplacementChar) }

// replaceControls replaces all control characters except for those that only move the text. A negative number removes them.
func replaceControls(text string, replacement rune) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return replacement
		}
		return r
	}, text)
}

// Program is a program in the background that only ends if something is wrong or because it has to.
type Program struct {
	*Process
	name   string
	output *Output
}

// StartProgram starts a program with the given function, for example [Start]. The name is for error messages. The other
// arguments are those of [NewOutput].
func StartProgram(
	cmd *exec.Cmd, name string, start func(*exec.Cmd) (*Process, error), forward io.Writer, secrets ...string,
) (*Program, error) {
	output, file, err := NewOutput(forward, secrets...)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	cmd.Stdout, cmd.Stderr = file, file
	process, err := start(cmd)
	if err != nil {
		return nil, err
	}
	return &Program{process, name, output}, nil
}

// Name returns the name of the program for error messages.
func (p *Program) Name() string { return p.name }

// Limit is [Output.Limit] for the output of the program.
func (p *Program) Limit(size int) { p.output.Limit(size) }

// Wait waits until the program has ended, and returns the reason. It never returns nil.
func (p *Program) Wait() error { return p.output.Explain(p.name, p.Process.Wait(), "") }
