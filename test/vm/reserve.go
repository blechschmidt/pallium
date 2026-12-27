package vm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// A slot is the permission to run one virtual machine, together with a directory for its files. The directory also
// contains the reservation, so that all processes with the same cache directory know about each other.
type slot struct {
	dir         string
	reservation reservation
	lock        *os.File // held as long as the machine may exist
}

// noMemoryTimeout is how long acquireSlot waits for memory if no virtual machine is running that could release some. Other
// programs may need the memory only for a while.
const noMemoryTimeout = 10 * time.Minute

// idleTime measures for how long no virtual machine has been running.
type idleTime struct {
	mu    sync.Mutex
	since time.Time // zero if a machine is running, or if nobody has looked since then
}

// update returns the duration up to now. isRunning says whether a machine is running at the moment.
func (t *idleTime) update(isRunning bool, now time.Time) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	if isRunning {
		t.since = time.Time{}
		return 0
	}
	if t.since.IsZero() {
		t.since = now
	}
	return now.Sub(t.since)
}

// acquireSlot waits until the system has enough free resources for a virtual machine.
func (h *Harness) acquireSlot(ctx context.Context, name string, r reservation) (*slot, error) {
	for waiting := false; ; waiting = true {
		s, refusal, running, err := h.tryAcquireSlot(ctx, name, r)
		if err != nil {
			return nil, err
		}
		idle := h.idle.update(s != nil || running > 0, time.Now())
		switch {
		case s != nil:
			return s, nil
		case idle > noMemoryTimeout:
			return nil, fmt.Errorf("the system has too little free memory for a virtual machine: %s", refusal)
		case !waiting:
			h.logf("[%s] Waiting for free resources before starting another virtual machine: %s", name, refusal)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// tryAcquireSlot returns a slot, or the reason why there is none at the moment. running is the number of virtual
// machines that run already.
func (h *Harness) tryAcquireSlot(ctx context.Context, name string, r reservation) (s *slot, refusal string, running int, err error) {
	machines := h.path("machines")
	// Only one process at a time may decide, because each decision depends on the previous ones.
	lock, err := h.lock(ctx, machines+".lock", "starting a virtual machine")
	if err != nil {
		return nil, "", 0, err
	}
	defer lock.Close()

	reservations, err := runningMachines(machines)
	if err != nil {
		return nil, "", 0, err
	}
	resident := make([]int64, len(reservations))
	for i, other := range reservations {
		resident[i] = residentMemory(other.PID)
	}
	c, err := measureCapacity()
	if err != nil {
		return nil, "", 0, err
	}
	if refusal := c.refuse(r, reservations, resident); refusal != "" {
		return nil, refusal, len(reservations), nil
	}

	dir, err := os.MkdirTemp(machines, name+"-")
	if err != nil {
		return nil, "", 0, err
	}
	s = &slot{dir: dir}
	if s.lock, err = tryLock(filepath.Join(dir, "lock")); err == nil {
		err = s.update(r)
	}
	if err != nil {
		s.release()
		return nil, "", 0, err
	}
	return s, "", len(reservations), nil
}

// update replaces the reservation of the slot.
func (s *slot) update(r reservation) error {
	s.reservation = r
	return writeFileAtomically(filepath.Join(s.dir, "reservation.json"), marshalIndent(r), 0o600)
}

// release deletes the files of the machine and makes its resources available again. The machine must have ended.
func (s *slot) release() error {
	err := os.RemoveAll(s.dir)
	if s.lock != nil {
		err = errors.Join(err, s.lock.Close())
	}
	return err
}

// runningMachines returns the reservations of the virtual machines that are running. It deletes the files of those whose
// process was killed.
func runningMachines(machines string) ([]reservation, error) {
	if err := os.MkdirAll(machines, 0o700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(machines)
	if err != nil {
		return nil, err
	}
	var reservations []reservation
	for _, entry := range entries {
		dir := filepath.Join(machines, entry.Name())
		lock, err := tryLock(filepath.Join(dir, "lock"))
		if err != nil {
			return nil, err
		}
		if lock != nil {
			// Nobody uses the directory any more.
			if err := errors.Join(os.RemoveAll(dir), lock.Close()); err != nil {
				return nil, err
			}
			continue
		}
		var r reservation
		data, err := os.ReadFile(filepath.Join(dir, "reservation.json"))
		if err == nil {
			err = json.Unmarshal(data, &r)
		}
		if errors.Is(err, os.ErrNotExist) {
			continue // the machine is being deleted
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", dir, err)
		}
		reservations = append(reservations, r)
	}
	return reservations, nil
}
