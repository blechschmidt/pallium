package capture

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// store writes packets into a block of a ring, as the kernel does.
func (r *ring) store(block int, packets ...unix.Tpacket3Hdr) {
	content := r.memory[block*blockSize:][:blockSize]
	const start, headerLength = 48, uint32(unsafe.Sizeof(unix.Tpacket3Hdr{}))
	offset := uint32(start)
	for _, packet := range packets {
		packet.Mac = uint16(headerLength) + 34 // The kernel aligns the IP header.
		data := content[offset+uint32(packet.Mac):][:packet.Snaplen]
		for i := range data {
			data[i] = byte(i)
		}
		packet.Next_offset = (uint32(packet.Mac) + packet.Snaplen + 7) &^ 7
		*(*unix.Tpacket3Hdr)(unsafe.Pointer(&content[offset])) = packet
		offset += packet.Next_offset
	}
	*(*unix.TpacketHdrV1)(unsafe.Pointer(&content[8])) = unix.TpacketHdrV1{
		Block_status: unix.TP_STATUS_USER | unix.TP_STATUS_BLK_TMO, Num_pkts: uint32(len(packets)), Offset_to_first_pkt: start,
	}
}

// numbered returns the content of a packet that comes from store.
func numbered(length int) []byte {
	data := make([]byte, length)
	for i := range data {
		data[i] = byte(i)
	}
	return data
}

func TestRing(t *testing.T) {
	r := &ring{memory: make([]byte, blockSize*blockCount)}
	var got []frame
	receive := func(f frame) {
		f.data = bytes.Clone(f.data)
		got = append(got, f)
	}
	if r.read(receive) || len(got) != 0 {
		t.Fatal("There are packets in an empty ring.")
	}
	r.store(0, unix.Tpacket3Hdr{Sec: 1, Nsec: 2, Snaplen: 60, Len: 60}, unix.Tpacket3Hdr{Sec: 3, Nsec: 4, Snaplen: 61, Len: 1500})
	r.store(1, unix.Tpacket3Hdr{Sec: 5, Nsec: 6, Snaplen: 20, Len: 20, Status: unix.TP_STATUS_VLAN_VALID, Hv1: unix.TpacketHdrVariant1{Vlan_tci: 5}})
	for range 2 {
		if !r.read(receive) {
			t.Fatal("A complete block has been ignored.")
		}
	}
	if r.read(receive) {
		t.Error("A block has been read before its completion.")
	}
	tagged := slices.Concat(numbered(12), []byte{0x81, 0, 0, 5}, numbered(20)[12:])
	want := []frame{{1, 2, 60, numbered(60)}, {3, 4, 1500, numbered(61)}, {5, 6, 24, tagged}}
	if !slices.EqualFunc(got, want, frame.equal) {
		t.Errorf("got the packets\n%v\nwant\n%v", got, want)
	}

	// The kernel uses each block again as soon as the program has read it.
	for i := range 2 * blockCount {
		got = nil
		r.store((i+2)%blockCount, unix.Tpacket3Hdr{Sec: uint32(i), Snaplen: 14, Len: 14})
		if !r.read(receive) || len(got) != 1 || got[0].seconds != uint32(i) {
			t.Fatalf("got the packets %v in block %d", got, i)
		}
	}
}

// TestEndlessPackets checks that a recording ends even if there are more packets than the program can write.
func TestEndlessPackets(t *testing.T) {
	socket, other, err := os.Pipe() // It never becomes readable, but the program does not have to wait for packets anyway.
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	memory, disk := make([]byte, blockSize*blockCount), make(slowWriter, 1)
	r := &Recording{socket: socket, ring: &ring{memory: memory}, output: newWriter(disk, linkTypeEthernet)}
	for i := range blockCount {
		r.ring.store(i, unix.Tpacket3Hdr{Snaplen: blockSize / 2, Len: blockSize / 2})
	}
	ctx, stop := context.WithCancel(t.Context())
	var kernel sync.WaitGroup
	kernel.Go(func() { // It fills each block again long before the program needs it.
		for ctx.Err() == nil {
			for i := range blockCount {
				header := (*unix.TpacketHdrV1)(unsafe.Pointer(&memory[i*blockSize+8]))
				atomic.StoreUint32(&header.Block_status, unix.TP_STATUS_USER)
			}
		}
	})
	defer kernel.Wait()
	defer stop()
	r.reading.Go(func() { r.err = r.read() })
	<-disk
	end := make(chan error)
	go func() { end <- r.end() }()
	select {
	case <-end: // A pipe has no statistics, so there is an error.
	case <-time.After(10 * time.Second):
		t.Error("The recording does not end.")
	}
}

// slowWriter stands for a busy disk. The channel gets a value when it is in use.
type slowWriter chan struct{}

func (w slowWriter) Write(data []byte) (int, error) {
	select {
	case w <- struct{}{}:
	default:
	}
	time.Sleep(time.Millisecond)
	return len(data), nil
}

func (f frame) equal(other frame) bool {
	return f.seconds == other.seconds && f.nanoseconds == other.nanoseconds && f.length == other.length && bytes.Equal(f.data, other.data)
}

func TestWithTag(t *testing.T) {
	f := frame{length: 100, data: numbered(16)}
	want := frame{length: 104, data: slices.Concat(numbered(12), []byte{0x88, 0xa8, 0x2f, 0xff}, []byte{12, 13, 14, 15})}
	if got := f.withTag(0x88a8, 0x2fff); !got.equal(want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if !f.equal(frame{length: 100, data: numbered(16)}) {
		t.Error("The original packet has changed.")
	}
	short := frame{length: 100, data: numbered(11)}
	if got := short.withTag(0x8100, 1); !got.equal(short) {
		t.Errorf("got %v for a packet without a complete header", got)
	}
}

func TestLinkType(t *testing.T) {
	for hardware, want := range map[uint16]uint32{
		unix.ARPHRD_ETHER: 1, unix.ARPHRD_LOOPBACK: 1, unix.ARPHRD_NONE: 101, unix.ARPHRD_PPP: 101,
	} {
		if got, err := linkType(hardware); err != nil || got != want {
			t.Errorf("got %d for the type %d (%v), want %d", got, hardware, err, want)
		}
	}
	if _, err := linkType(unix.ARPHRD_SIT); err == nil || !strings.Contains(err.Error(), "the type 776 ") {
		t.Errorf("got the error %v for an interface whose packets have another format", err)
	}
}

func TestWriter(t *testing.T) {
	var output bytes.Buffer
	w := newWriter(&output, linkTypeEthernet)
	long := numbered(maxLength + 1)
	w.write(frame{seconds: 0x01020304, nanoseconds: 999999999, length: 70000, data: []byte("content")})
	w.write(frame{length: maxLength + 1, data: long})
	if err := w.flush(); err != nil {
		t.Fatal(err)
	}
	header := []byte{
		0x4d, 0x3c, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 1, 0, 0, 0,
		4, 3, 2, 1, 0xff, 0xc9, 0x9a, 0x3b, 7, 0, 0, 0, 0x70, 0x11, 1, 0, 'c', 'o', 'n', 't', 'e', 'n', 't',
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 1, 0, 4, 0,
	}
	if want := append(header, long[:maxLength]...); !bytes.Equal(output.Bytes(), want) {
		t.Errorf("got %x…", output.Bytes()[:min(output.Len(), 100)])
	}

	failure := errors.New("no space")
	w = newWriter(failingWriter{failure}, linkTypeEthernet)
	w.write(frame{data: numbered(1)})
	if err := w.flush(); err != failure {
		t.Errorf("got the error %v", err)
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }
