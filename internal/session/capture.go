package session

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"

	"github.com/blechschmidt/pallium/internal/capture"
	"github.com/blechschmidt/pallium/internal/network"
)

// onHost stands for the host in place of the index of a hop.
const onHost = -1

// captureLink records the packets at both ends of a link. The hops are those at its outer and its inner end. If the outer
// end is a network stack in user space, there is nothing to record.
func (c *chain) captureLink(link network.Link, outerHop, innerHop int) error {
	if c.CaptureDir == "" {
		return nil
	}
	var outerErr error
	if link.Outer.Space != nil {
		outerErr = c.capture(outerHop, link.Outer)
	}
	return errors.Join(outerErr, c.capture(innerHop, link.Inner))
}

// capture records the packets of a network interface in a file with a name such as 0-next.pcap or host-pallium0.pcap.
func (c *chain) capture(hop int, end network.End) error {
	place := "host"
	if hop != onHost {
		place = strconv.Itoa(hop)
	}
	path := filepath.Join(string(c.CaptureDir), place+"-"+end.Name+".pcap")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	c.cleanup.Add(file.Close)
	recording, err := capture.Start(end.Space, end.Name, file)
	if err != nil {
		return err
	}
	c.cleanup.Add(recording.Stop)
	slog.Debug("the packets are recorded", "file", path)
	return nil
}
