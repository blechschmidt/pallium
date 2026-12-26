package capture

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"slices"

	"golang.org/x/sys/unix"
)

// The types of packets in a file, see https://www.tcpdump.org/linktypes.html.
const (
	linkTypeEthernet = 1
	linkTypeIP       = 101 // without a header in front of the IP packet
)

const (
	// maxLength is the maximum length of a packet in a file. The kernel can combine many packets of a connection, but
	// programs refuse files with longer ones.
	maxLength = 1 << 18
	// addressLength is the length of the two addresses at the beginning of an Ethernet header.
	addressLength = 12
	tagLength     = 4
)

// linkType returns the type of the packets of a network interface.
func linkType(hardware uint16) (uint32, error) {
	switch hardware {
	case unix.ARPHRD_ETHER, unix.ARPHRD_LOOPBACK:
		return linkTypeEthernet, nil
	case unix.ARPHRD_NONE, unix.ARPHRD_PPP: // such as a TUN device
		return linkTypeIP, nil
	default:
		return 0, fmt.Errorf("interfaces of the type %d are not supported", hardware)
	}
}

// withTag inserts the tag of a virtual LAN into an Ethernet header. The kernel removes it and stores it separately.
func (f frame) withTag(protocol, tag uint16) frame {
	if len(f.data) < addressLength {
		return f
	}
	var inserted [tagLength]byte
	binary.BigEndian.PutUint16(inserted[:], protocol)
	binary.BigEndian.PutUint16(inserted[2:], tag)
	f.data = slices.Concat(f.data[:addressLength], inserted[:], f.data[addressLength:])
	f.length += tagLength
	return f
}

// writer writes packets in the format of tcpdump, which is described in
// https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/. Errors remain until flush returns them.
type writer struct{ output *bufio.Writer }

func newWriter(output io.Writer, linkType uint32) writer {
	w := writer{bufio.NewWriterSize(output, blockSize)}
	w.numbers(
		0xa1b23c4d, // The times have nanoseconds.
		2|4<<16,    // version 2.4
		0, 0,       // reserved
		maxLength, linkType)
	return w
}

func (w writer) numbers(values ...uint32) {
	for _, value := range values {
		w.output.Write(binary.LittleEndian.AppendUint32(w.output.AvailableBuffer(), value))
	}
}

func (w writer) write(f frame) {
	data := f.data[:min(len(f.data), maxLength)]
	w.numbers(f.seconds, f.nanoseconds, uint32(len(data)), f.length)
	w.output.Write(data)
}

func (w writer) flush() error { return w.output.Flush() }
