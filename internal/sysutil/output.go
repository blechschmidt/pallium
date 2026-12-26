package sysutil

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// outputLimit is the number of bytes that an [Output] keeps.
const outputLimit = 4096

// Output is what a program writes. It keeps the end, so that an error message can explain why the program has failed.
type Output struct {
	forward io.Writer
	secrets []string

	mu   sync.Mutex // protects data
	data []byte
	done chan struct{} // closed when nobody can write any more
}

// NewOutput returns an Output and the file to which the program has to write. The caller closes the file after it has
// started the program. Everything also goes to the given writer, unless it is nil. In both cases, the secrets are removed
// from the lines that contain them. This does not work for lines that are longer than outputLimit.
func NewOutput(forward io.Writer, secrets ...string) (*Output, *os.File, error) {
	read, write, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	o := &Output{forward: forward, secrets: secrets, done: make(chan struct{})}
	go o.collect(read)
	return o, write, nil
}

func (o *Output) collect(file *os.File) {
	defer close(o.done)
	defer file.Close()
	reader := bufio.NewReaderSize(file, outputLimit)
	for {
		part, err := o.next(reader)
		o.mu.Lock()
		o.data = append(o.data, part...)
		o.data = o.data[max(0, len(o.data)-outputLimit):]
		o.mu.Unlock()
		if o.forward != nil && len(part) > 0 {
			o.forward.Write(part) // If the user has closed the terminal, the program continues.
		}
		if err != nil && err != bufio.ErrBufferFull {
			return
		}
	}
}

// next returns the next part of the output. If there are secrets, this is a line, because one of them could be incomplete
// otherwise. The part is only valid until the next call.
func (o *Output) next(reader *bufio.Reader) ([]byte, error) {
	if len(o.secrets) == 0 {
		if _, err := reader.Peek(1); err != nil {
			return nil, err
		}
		part, _ := reader.Peek(reader.Buffered())
		reader.Discard(len(part))
		return part, nil
	}
	line, err := reader.ReadSlice('\n')
	for _, secret := range o.secrets {
		line = bytes.ReplaceAll(line, []byte(secret), nil)
	}
	return line, err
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
	return strings.TrimSpace(strings.ToValidUTF8(string(o.data), "\uFFFD"))
}

// Explain returns an error that says why a program has ended: the result, which can be nil, and what the program has
// written.
func (o *Output) Explain(name string, result error) error {
	text := name + " has ended without an error"
	if result != nil {
		text = fmt.Sprintf("%s has ended: %v", name, result)
	}
	if output := o.AfterEnd(); output != "" {
		text += "\n" + output
	}
	return errors.New(text)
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

// Wait waits until the program has ended, and returns the reason. It never returns nil.
func (p *Program) Wait() error { return p.output.Explain(p.name, p.Process.Wait()) }
