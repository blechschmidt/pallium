package relay

import (
	"context"
	"sync"
	"time"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// completionInterval is the time between two checks whether all transfers are complete.
	completionInterval = 5 * time.Millisecond
	// attemptPatience is more than the current process needs to notice that a connection exists. If there is still none
	// after this time, nobody can have sent anything over it.
	attemptPatience = 200 * time.Millisecond
)

// completionPatience is the time after which it is futile to wait for receivers that do not confirm anything. Tests use a
// shorter time.
var completionPatience = 2 * time.Second

// Transfers keeps track of streams, so that no data gets lost at the end of a session. If a program ends its stream and
// then itself, it relies on the system to deliver everything. The zero value is ready to use.
type Transfers struct {
	mu     sync.Mutex
	active map[*Transfer]struct{}
}

// Transfer is a stream on its way from one connection to another one.
type Transfer struct {
	transfers *Transfers
	// from is nil as long as one of the connections is still being established.
	from Stream
	to   *TCP
}

// Begin has to be called before the sender can send anything. After that, call either Run or End.
func (t *Transfers) Begin() *Transfer {
	transfer := &Transfer{transfers: t}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.active == nil {
		t.active = make(map[*Transfer]struct{})
	}
	t.active[transfer] = struct{}{}
	return transfer
}

// End says that there is nothing to pass on any more.
func (t *Transfer) End() {
	t.transfers.mu.Lock()
	defer t.transfers.mu.Unlock()
	delete(t.transfers.active, t)
}

// Run is like the function [Run]. The transfer is the direction to the second connection.
func (t *Transfer) Run(from Stream, to *TCP) {
	t.transfers.mu.Lock()
	t.from, t.to = from, to
	t.transfers.mu.Unlock()
	run(from, to, t.End)
}

// progress changes whenever a receiver confirms something.
type progress struct {
	unfinished int
	confirmed  uint64
}

// Complete waits until all streams that have ended are on their way to their receivers, so that they do not depend on the
// current process any more. Neither streams that can still continue count, nor connections that nobody accepts. If the
// receivers do not confirm anything any more, or if the context ends, the result is false.
func (t *Transfers) Complete(ctx context.Context) bool {
	start := time.Now()
	return sysutil.WaitWithProgress(ctx, completionInterval, completionPatience, func() (progress, bool) {
		p, attempts := t.progress()
		return p, p.unfinished == 0 && (attempts == 0 || time.Since(start) >= attemptPatience)
	})
}

// progress returns the progress of the streams that have ended, and the number of connections that are still being
// established.
func (t *Transfers) progress() (p progress, attempts int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for transfer := range t.active {
		if transfer.from == nil {
			attempts++
			continue
		}
		if !transfer.from.Ended() {
			continue
		}
		p.unfinished++
		if info, err := transfer.to.info(); err == nil {
			p.confirmed += info.Bytes_acked
		}
	}
	return p, attempts
}
