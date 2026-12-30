package nft

import (
	"errors"
	"fmt"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	// timeout limits the time of an operation. The library waits for as many answers as it has sent messages, but the
	// kernel answers only once in some cases, for example if it does not support nftables.
	timeout = 30 * time.Second

	// bufferSize is the size of the buffers of the socket. A transaction is a single message to the kernel, and the
	// answers to all its parts have to fit in the buffer until the library reads them. The size is only a limit. Without
	// root privileges on the system, the kernel uses a lower one, which is enough for several hundred rules.
	bufferSize = 16 << 20
)

// open connects to nftables. A connection must not be used any more after an error, because answers can be left in it.
// Every operation therefore uses its own one.
func open() (*nftables.Conn, error) {
	conn, err := nftables.New(nftables.AsLasting(), nftables.WithSockOptions(func(c *netlink.Conn) error {
		return errors.Join(c.SetReadBuffer(bufferSize), c.SetWriteBuffer(bufferSize), c.SetDeadline(time.Now().Add(timeout)))
	}))
	if err != nil {
		return nil, fmt.Errorf("cannot connect to nftables: %w", err)
	}
	return conn, nil
}

// transaction calls a function that adds messages to a connection, and sends them together. The kernel carries out all
// of them or none.
func transaction(prepare func(*nftables.Conn) error) error {
	conn, err := open()
	if err != nil {
		return err
	}
	defer conn.CloseLasting()
	if err := prepare(conn); err != nil {
		return err
	}
	return explain(conn.Flush())
}

// explain returns the first reason why the kernel has rejected a transaction. The library joins the answers to all
// messages without saying to which one they belong.
func explain(err error) error {
	var errno unix.Errno
	if !errors.As(err, &errno) {
		return err
	}
	switch errno {
	case unix.ENOENT, unix.EOPNOTSUPP, unix.EAFNOSUPPORT:
		return fmt.Errorf("%w (the kernel may lack support for nftables)", errno)
	default:
		return errno
	}
}
