package dhcp

import (
	"bytes"
	"encoding/binary"
	"hash/fnv"
	"net"
	"net/netip"
	"time"
)

const (
	// leaseTime is the time after which a machine has to renew its address.
	leaseTime = 12 * time.Hour
	// offerTime is the time for which an address is reserved after an offer.
	offerTime = time.Minute
	// blockTime is the time for which nobody gets an address that a machine uses without a lease.
	blockTime = 10 * time.Minute
)

// leases says which client may use which address. If possible, a client gets the address again that it has had before.
type leases struct {
	first, last netip.Addr
	// used contains the addresses that are or were in use.
	used map[netip.Addr]lease
}

type lease struct {
	// client is empty if a machine uses the address without a lease.
	client string
	// user is the hardware address of this machine, if it is known.
	user net.HardwareAddr
	// former is the client that has declined the address.
	former string
	end    time.Time
}

func newLeases(first, last netip.Addr) *leases {
	return &leases{first, last, make(map[netip.Addr]lease)}
}

// has says whether an address is that of a client, even if its lease has ended.
func (l *leases) has(client string, address netip.Addr) bool {
	existing, used := l.used[address]
	return used && existing.client == client
}

// find returns the address of a client.
func (l *leases) find(client string) (netip.Addr, bool) {
	for address, existing := range l.used {
		if existing.client == client {
			return address, true
		}
	}
	return netip.Addr{}, false
}

// isAvailable says whether a client can get an address.
func (l *leases) isAvailable(client string, hardware net.HardwareAddr, address netip.Addr, now time.Time) bool {
	if !address.Is4() || address.Less(l.first) || l.last.Less(address) {
		return false
	}
	existing, used := l.used[address]
	return !used || existing.client == client || !existing.end.After(now) ||
		existing.user != nil && bytes.Equal(existing.user, hardware)
}

// choose returns an address for a client: its own, or else the wanted one, or else any other one. The result is false if
// there is none.
func (l *leases) choose(client string, hardware net.HardwareAddr, wanted netip.Addr, now time.Time) (netip.Addr, bool) {
	if address, ok := l.find(client); ok {
		return address, true
	}
	if l.isAvailable(client, hardware, wanted, now) {
		return wanted, true
	}
	// The place where the search begins depends on the client. Therefore, it usually gets the same address in every session.
	hash := fnv.New32a()
	hash.Write([]byte(client))
	first := binary.BigEndian.Uint32(l.first.AsSlice())
	count := binary.BigEndian.Uint32(l.last.AsSlice()) - first + 1
	start := hash.Sum32() % count
	var oldest netip.Addr
	for i := range count {
		address := netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, first+(start+i)%count)))
		existing, used := l.used[address]
		if !used {
			return address, true
		}
		if !existing.end.After(now) && (!oldest.IsValid() || existing.end.Before(l.used[oldest].end)) {
			oldest = address
		}
	}
	return oldest, oldest.IsValid()
}

// assign gives an available address to a client, which loses the one that it has had before.
func (l *leases) assign(client string, address netip.Addr, end time.Time) {
	if former, ok := l.find(client); ok {
		delete(l.used, former)
	}
	l.used[address] = lease{client: client, end: end}
}

// offer reserves an available address for a client that has not decided yet whether it wants it.
func (l *leases) offer(client string, address netip.Addr, now time.Time) {
	end := now.Add(offerTime)
	if existing := l.used[address]; existing.client == client && existing.end.After(end) {
		return // The client continues to use the address if it does not get an answer.
	}
	l.assign(client, address, end)
}

// release ends the lease of a client. Others get the address only if there is no unused one.
func (l *leases) release(client string, now time.Time) {
	if address, ok := l.find(client); ok {
		l.used[address] = lease{client: client, end: now}
	}
}

// block makes sure that nobody gets an address, because a machine uses it without a lease. Only this machine can still
// get one.
func (l *leases) block(address netip.Addr, user net.HardwareAddr, now time.Time) {
	l.used[address] = lease{user: user, end: now.Add(blockTime)}
}

// decline does the same if a client has noticed that another machine uses its address.
func (l *leases) decline(client string, address netip.Addr, now time.Time) {
	if l.has(client, address) {
		l.used[address] = lease{former: client, end: now.Add(blockTime)}
	}
}

// keep undoes decline for a client that uses its address nevertheless. Another machine has declined it on its behalf.
func (l *leases) keep(client string, address netip.Addr) {
	if existing := l.used[address]; existing.former == client {
		l.assign(client, address, existing.end)
	}
}
