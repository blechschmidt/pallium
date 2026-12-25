package session

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// onHost stands for the host in place of the index of a hop.
const onHost = -1

// captureGrace is the time that tcpdump has to write the last packets.
const captureGrace = 2 * time.Second

// captureLink records the packets at both ends of a link. The hops are those at its outer and its inner end. If the outer
// end is a network stack in user space, there is nothing to record.
func (c *chain) captureLink(ctx context.Context, link network.Link, outerHop, innerHop int) error {
	if c.CaptureDir == "" {
		return nil
	}
	var outerErr error
	if link.Outer.Space != nil {
		outerErr = c.capture(ctx, outerHop, link.Outer.Name)
	}
	return errors.Join(outerErr, c.capture(ctx, innerHop, link.Inner.Name))
}

// capture records the packets of a network interface in a file with a name such as 0-next.pcap or host-pallium0.pcap.
func (c *chain) capture(ctx context.Context, hop int, name string) error {
	place := "host"
	if hop != onHost {
		place = strconv.Itoa(hop)
	}
	program, err := sysutil.LookupTool("tcpdump", c.Programs)
	if err != nil {
		return err
	}
	path := filepath.Join(string(c.CaptureDir), place+"-"+name+".pcap")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	messages, stderr, err := os.Pipe()
	if err != nil {
		return err
	}
	// The option -Z keeps tcpdump from changing to another user, who may not exist in the namespace.
	args := []string{program, "-i", name, "-U", "--immediate-mode", "-Z", "root", "-w", "-"}
	if hop == onHost {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Stdout, cmd.Stderr = file, stderr
		var process *sysutil.Process
		if process, err = sysutil.Start(cmd); err == nil {
			c.cleanup.Add(func() error { return process.Stop(captureGrace) })
		}
	} else {
		var process *netns.Process
		process, err = c.sets[hop].Start(ctx, netns.Program{Args: args, Env: os.Environ(), Stdout: file, Stderr: stderr})
		if err == nil {
			c.cleanup.Add(process.Close)
		}
	}
	stderr.Close()
	if err != nil {
		messages.Close()
		return err
	}
	if err := waitForCapture(ctx, messages); err != nil {
		return fmt.Errorf("cannot record the packets of the interface %s: %w", name, err)
	}
	slog.Debug("the packets are recorded", "file", path)
	return nil
}

// waitForCapture waits until tcpdump records packets. It closes the pipe with the messages of tcpdump when that ends.
func waitForCapture(ctx context.Context, messages *os.File) error {
	result := make(chan error, 1)
	go func() {
		defer messages.Close()
		var output []string
		lines := bufio.NewScanner(messages)
		for lines.Scan() {
			if strings.Contains(lines.Text(), "listening on ") {
				result <- nil
				io.Copy(io.Discard, messages)
				return
			}
			output = append(output, lines.Text())
		}
		result <- fmt.Errorf("tcpdump has ended:\n%s", strings.Join(output, "\n"))
	}()
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}
