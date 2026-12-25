package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// blockSize and blockCount determine how much the kernel stores until the program reads it. The kernel does not limit
	// this memory, in contrast to that of ordinary sockets of users without root privileges.
	blockSize  = 512 << 10
	blockCount = 32
	// blockTimeout is the time after which the program gets a block that is not full. If it was much shorter, packets
	// would soon occupy all blocks while the program cannot write to a busy disk.
	blockTimeout = 100 * time.Millisecond
	// frameSize has no effect in this version of the interface, but it has to be valid.
	frameSize = 2048
)

// ring is a buffer that the kernel fills with packets, see packet(7) and packet_mmap in the documentation of the kernel.
// It consists of blocks, each of which belongs either to the kernel or to the program.
type ring struct {
	memory []byte
	// next is the index of the block that the kernel completes next.
	next int
}

// frame is a packet in a ring. It is only valid until the end of the function that has got it.
type frame struct {
	seconds, nanoseconds uint32
	// length is the original length. The data can be shorter.
	length uint32
	data   []byte
}

// openRing opens a socket that receives all packets of an interface in the network namespace of the calling thread. It
// also returns the type of the interface, which determines the format of the packets.
func openRing(name string) (_ *os.File, _ *ring, hardware uint16, err error) {
	// With the protocol 0, the socket receives nothing until it is bound to the interface.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, nil, 0, os.NewSyscallError("socket", err)
	}
	r := &ring{}
	defer func() {
		if err != nil {
			err = errors.Join(err, r.close(), unix.Close(fd))
		}
	}()
	request, err := unix.NewIfreq(name)
	if err == nil {
		err = unix.IoctlIfreq(fd, unix.SIOCGIFINDEX, request)
	}
	if err != nil {
		return nil, nil, 0, err
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_VERSION, unix.TPACKET_V3); err != nil {
		return nil, nil, 0, os.NewSyscallError("setsockopt", err)
	}
	if err := unix.SetsockoptTpacketReq3(fd, unix.SOL_PACKET, unix.PACKET_RX_RING, &unix.TpacketReq3{
		Block_size: blockSize, Block_nr: blockCount, Frame_size: frameSize, Frame_nr: blockSize / frameSize * blockCount,
		Retire_blk_tov: uint32(blockTimeout.Milliseconds()),
	}); err != nil {
		return nil, nil, 0, os.NewSyscallError("setsockopt", err)
	}
	r.memory, err = unix.Mmap(fd, 0, blockSize*blockCount, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, nil, 0, os.NewSyscallError("mmap", err)
	}
	everything := binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, unix.ETH_P_ALL))
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: everything, Ifindex: int(request.Uint32())}); err != nil {
		return nil, nil, 0, os.NewSyscallError("bind", err)
	}
	address, err := unix.Getsockname(fd)
	if err != nil {
		return nil, nil, 0, os.NewSyscallError("getsockname", err)
	}
	link, ok := address.(*unix.SockaddrLinklayer)
	if !ok {
		return nil, nil, 0, fmt.Errorf("the socket has an address of the type %T", address)
	}
	return os.NewFile(uintptr(fd), "packets of "+name), r, link.Hatype, nil
}

func (r *ring) close() error {
	if r.memory == nil {
		return nil
	}
	err := unix.Munmap(r.memory)
	r.memory = nil
	return os.NewSyscallError("munmap", err)
}

// read calls a function for all packets of the next block, and returns the block to the kernel. The result is false if
// the kernel has not completed the block yet.
func (r *ring) read(receive func(frame)) bool {
	block := r.memory[r.next*blockSize:][:blockSize]
	header := (*unix.TpacketHdrV1)(unsafe.Pointer(&block[unsafe.Offsetof(unix.TpacketBlockDesc{}.Hdr)]))
	if atomic.LoadUint32(&header.Block_status)&unix.TP_STATUS_USER == 0 {
		return false
	}
	offset := header.Offset_to_first_pkt
	for range header.Num_pkts {
		packet := (*unix.Tpacket3Hdr)(unsafe.Pointer(&block[offset]))
		f := frame{packet.Sec, packet.Nsec, packet.Len, block[offset+uint32(packet.Mac):][:packet.Snaplen]}
		if packet.Status&unix.TP_STATUS_VLAN_VALID != 0 {
			protocol := uint16(unix.ETH_P_8021Q)
			if packet.Status&unix.TP_STATUS_VLAN_TPID_VALID != 0 {
				protocol = packet.Hv1.Vlan_tpid
			}
			f = f.withTag(protocol, uint16(packet.Hv1.Vlan_tci))
		}
		receive(f)
		offset += packet.Next_offset
	}
	atomic.StoreUint32(&header.Block_status, unix.TP_STATUS_KERNEL)
	r.next = (r.next + 1) % blockCount
	return true
}
