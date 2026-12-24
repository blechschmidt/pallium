package network

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// flagLRO stands for large receive offload: the network interface merges packets of the same connection. Such packets
// cannot be forwarded.
const flagLRO = 1 << 15

// ethtool sends a command for a network interface to the kernel. It replaces the value with the answer.
func ethtool(name string, command uint32, value *uint32) error {
	socket, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(socket)
	// The structures ethtool_value and ifreq from the headers of the kernel
	data := struct{ command, value uint32 }{command, *value}
	request := struct {
		name [unix.IFNAMSIZ]byte
		data unsafe.Pointer
		_    [16]byte // The kernel copies the whole union, whose longest member has 24 bytes.
	}{data: unsafe.Pointer(&data)}
	copy(request.name[:unix.IFNAMSIZ-1], name)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(socket), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&request))); errno != 0 {
		return errno
	}
	*value = data.value
	return nil
}

// disableChecksumOffload makes the kernel calculate the checksums of all packets that leave through a virtual interface.
// By default, it omits them, because the packets do not leave the computer. DHCP clients and virtual machines read the
// packets directly from the interface and discard those with a wrong checksum.
func disableChecksumOffload(name string) error {
	var off uint32
	if err := ethtool(name, unix.ETHTOOL_STXCSUM, &off); err != nil {
		return fmt.Errorf("cannot disable checksum offloading for the interface %s: %w", name, err)
	}
	return nil
}

// hasLRO says whether large receive offload is active for a network interface.
func hasLRO(name string) bool {
	var flags uint32
	return ethtool(name, unix.ETHTOOL_GFLAGS, &flags) == nil && flags&flagLRO != 0
}

// enableLRO activates large receive offload for a network interface.
func enableLRO(name string) error {
	var flags uint32
	err := ethtool(name, unix.ETHTOOL_GFLAGS, &flags)
	if err == nil {
		flags |= flagLRO
		err = ethtool(name, unix.ETHTOOL_SFLAGS, &flags)
	}
	if err != nil {
		return fmt.Errorf("cannot activate large receive offload for the interface %s: %w", name, err)
	}
	return nil
}
