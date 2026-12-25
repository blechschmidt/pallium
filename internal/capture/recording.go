package capture

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/network"
)

// endTimeout limits how long the last packets are awaited. Usually, that takes at most twice as long as blockTimeout.
const endTimeout = 10 * time.Second

// Recording is a running recording of the packets of a network interface.
type Recording struct {
	// Stop ends the recording. All packets that the interface has transmitted until then are in the output.
	Stop func() error

	name    string
	socket  *os.File
	ring    *ring
	output  writer
	count   uint32 // of the packets, like that of the kernel
	ending  atomic.Bool
	reading sync.WaitGroup
	err     error // valid after reading
}

// Start records all packets that a network interface sends and receives from now on, in the format of tcpdump. The
// recording continues if the interface is deactivated in the meantime.
//
// The recording keeps the network namespace alive, so it has to be stopped before the namespace can disappear.
func Start(space network.Space, name string, output io.Writer) (*Recording, error) {
	r, err := start(space, name, output)
	if err != nil {
		return nil, fmt.Errorf("cannot record the packets of the network interface %s: %w", name, err)
	}
	return r, nil
}

func start(space network.Space, name string, output io.Writer) (*Recording, error) {
	r := &Recording{name: name}
	r.Stop = sync.OnceValue(r.end)
	var hardware uint16
	err := space.Do(func() (err error) {
		r.socket, r.ring, hardware, err = openRing(name)
		return err
	})
	if err != nil {
		return nil, err
	}
	linkType, err := linkType(hardware)
	if err != nil {
		return nil, errors.Join(err, r.close())
	}
	r.output = newWriter(output, linkType)
	if err := r.output.flush(); err != nil {
		return nil, errors.Join(err, r.close())
	}
	r.reading.Go(func() { r.err = r.read() })
	return r, nil
}

// read writes packets until the recording ends, for which the deadline of the socket expires as well.
func (r *Recording) read() error {
	conn, err := r.socket.SyscallConn()
	if err != nil {
		return err
	}
	var writeErr error
	err = conn.Read(func(uintptr) bool {
		// If there are more packets than the program can write, it would never have to wait for the next one.
		writeErr = r.write(func() bool { return !r.ending.Load() })
		return writeErr != nil
	})
	if errors.Is(err, os.ErrDeadlineExceeded) {
		err = nil
	}
	return errors.Join(err, writeErr)
}

// write writes the packets that are available, as long as the function returns true. They are in the file even if the
// program is killed.
func (r *Recording) write(more func() bool) error {
	for more() && r.ring.read(func(f frame) {
		r.output.write(f)
		r.count++
	}) {
	}
	return r.output.flush()
}

// end implements Stop.
func (r *Recording) end() error {
	r.ending.Store(true)
	r.socket.SetReadDeadline(time.Now())
	r.reading.Wait()
	err := r.err
	if err == nil {
		err = r.writeRest()
	}
	if err = errors.Join(err, r.close()); err != nil {
		return fmt.Errorf("the recording of the packets of the network interface %s is not complete: %w", r.name, err)
	}
	return nil
}

// writeRest waits for the packets that the kernel has already stored in a block that is not full.
func (r *Recording) writeRest() error {
	statistics, err := r.statistics()
	if err != nil {
		return err
	}
	if statistics.Drops > 0 {
		slog.Warn("a recording is not complete, because there were too many packets at once", "interface", r.name,
			"missing", statistics.Drops, "recorded", statistics.Packets-statistics.Drops)
	}
	// More packets can arrive in the meantime, and the last block may contain some of them.
	missing := func() int32 { return int32(statistics.Packets - statistics.Drops - r.count) }
	more := func() bool { return missing() > 0 }
	err = r.write(more) // This can take a while if there are many of them.
	for deadline := time.Now().Add(endTimeout); err == nil && more(); err = r.write(more) {
		if time.Now().After(deadline) {
			return fmt.Errorf("the kernel has not provided the last %d packets", missing())
		}
		time.Sleep(blockTimeout / 20)
	}
	return err
}

// statistics returns the numbers of packets since the beginning, and resets them. The first one includes the second one.
func (r *Recording) statistics() (*unix.TpacketStatsV3, error) {
	conn, err := r.socket.SyscallConn()
	if err != nil {
		return nil, err
	}
	var statistics *unix.TpacketStatsV3
	var optionErr error
	err = conn.Control(func(fd uintptr) {
		statistics, optionErr = unix.GetsockoptTpacketStatsV3(int(fd), unix.SOL_PACKET, unix.PACKET_STATISTICS)
	})
	return statistics, errors.Join(err, os.NewSyscallError("getsockopt", optionErr))
}

func (r *Recording) close() error { return errors.Join(r.ring.close(), r.socket.Close()) }
