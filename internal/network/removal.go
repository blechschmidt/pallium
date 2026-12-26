package network

import (
	"fmt"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// removalGrace is the time in which a program can create its network interface anew, for example after an interruption.
const removalGrace = 5 * time.Second

// Removal is the end of a network interface that belongs to another program.
type Removal struct {
	end           End
	updates       chan netlink.LinkUpdate
	closing, done chan struct{}
}

// WatchRemoval starts to observe whether the interface disappears. Close the result.
func (e End) WatchRemoval() (*Removal, error) {
	r := &Removal{end: e, updates: make(chan netlink.LinkUpdate), closing: make(chan struct{}), done: make(chan struct{})}
	if err := e.Space.Do(func() error { return netlink.LinkSubscribe(r.updates, r.closing) }); err != nil {
		return nil, fmt.Errorf("cannot observe the network interface %s: %w", e.Name, err)
	}
	go r.watch()
	return r, nil
}

func (r *Removal) watch() {
	for {
		// The updates have started before, so none is missed.
		exists, err := r.end.exists()
		if err == nil && !exists {
			time.Sleep(removalGrace)
			if exists, err = r.end.exists(); err == nil && !exists {
				close(r.done)
				break
			}
		}
		if err != nil || !r.awaitUpdate() {
			break // Nobody can know it any more, for example because the namespace does not exist.
		}
	}
	for range r.updates { // Otherwise, the sender would wait forever.
	}
}

// awaitUpdate waits until an interface with this name disappears. The result is false if there are no updates any more.
func (r *Removal) awaitUpdate() bool {
	for update := range r.updates {
		if update.Header.Type == unix.RTM_DELLINK && update.Attrs().Name == r.end.Name {
			return true
		}
	}
	return false
}

// exists says whether there is an interface with this name.
func (e End) exists() (found bool, err error) {
	err = e.Space.Do(func() error {
		return withNetlink(func(handle *netlink.Handle) error {
			_, found, err = findLink(handle, e.Name)
			return err
		})
	})
	return found, err
}

// Done returns a channel that is closed when the interface has disappeared and there is no new one with its name.
func (r *Removal) Done() <-chan struct{} { return r.done }

// Wait waits for this, and returns it as an error.
func (r *Removal) Wait() error {
	<-r.done
	return fmt.Errorf("the network interface %s does not exist any more", r.end.Name)
}

// Close ends the observation.
func (r *Removal) Close() error {
	close(r.closing)
	return nil
}
