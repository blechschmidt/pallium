package sysutil

import (
	"os"
	"strings"
	"sync"
	"time"
)

// outputLimit is the number of bytes that an [Output] keeps.
const outputLimit = 4096

// Output keeps the end of what a program writes, so that an error message can explain why the program has failed.
type Output struct {
	mu   sync.Mutex // protects data
	data []byte
	done chan struct{} // closed when nobody can write any more
}

// NewOutput returns an Output and the file to which the program has to write. The caller closes the file after it has
// started the program.
func NewOutput() (*Output, *os.File, error) {
	read, write, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	o := &Output{done: make(chan struct{})}
	go o.collect(read)
	return o, write, nil
}

func (o *Output) collect(file *os.File) {
	defer close(o.done)
	defer file.Close()
	buffer := make([]byte, outputLimit)
	for {
		n, err := file.Read(buffer)
		o.mu.Lock()
		o.data = append(o.data, buffer[:n]...)
		o.data = o.data[max(0, len(o.data)-outputLimit):]
		o.mu.Unlock()
		if err != nil {
			return
		}
	}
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
