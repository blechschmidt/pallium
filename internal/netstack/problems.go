package netstack

import (
	"errors"
	"log/slog"
	"sync"

	"github.com/blechschmidt/pallium/internal/proxy"
)

// problems tells the user about problems with the proxy that concern all servers. A program only gets to know that it
// cannot reach a certain one. The zero value is ready to use.
type problems struct {
	mu sync.Mutex
	// reported contains the messages since the last successful connection.
	reported map[string]bool
}

// note processes the result of an attempt to use the proxy. Each problem leads to a single message until the proxy works
// again.
func (p *problems) note(err error) {
	details, ok := errors.AsType[*proxy.Error](err)
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case err == nil:
		clear(p.reported)
	case !ok || !details.Lasting || p.reported[err.Error()]:
	default:
		if p.reported == nil {
			p.reported = make(map[string]bool)
		}
		p.reported[err.Error()] = true
		if details.NoUDP {
			slog.Warn("A program has failed to look up a name over UDP. Use a DNS server with the prefix tcp://.", "reason", err)
			return
		}
		slog.Warn("Programs cannot connect to servers.", "reason", err)
	}
}
