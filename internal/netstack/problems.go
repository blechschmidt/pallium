package netstack

import (
	"errors"
	"log/slog"
	"maps"
	"sync"

	"github.com/blechschmidt/pallium/internal/proxy"
)

// problems tells the user about problems with the proxy that concern all servers. A program only gets to know that it
// cannot reach a certain one. The zero value is ready to use.
type problems struct {
	mu sync.Mutex
	// reported contains the messages since the proxy has worked. The value says whether the problem only concerns datagrams.
	reported map[string]bool
}

// note processes the reason for a failed attempt to use the proxy. Each problem leads to a single message until the proxy
// works again.
func (p *problems) note(err error) {
	details, ok := errors.AsType[*proxy.Error](err)
	if !ok || !details.Lasting {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.reported[err.Error()]; ok {
		return
	}
	if p.reported == nil {
		p.reported = make(map[string]bool)
	}
	p.reported[err.Error()] = details.NoUDP
	if details.NoUDP {
		slog.Warn("A program has failed to look up a name over UDP. Use a DNS server with the prefix tcp://.", "reason", err)
		return
	}
	slog.Warn("Programs cannot connect to servers.", "reason", err)
}

// solve notes that the proxy works. If it has only connected a program with a server, this does not mean that it passes on
// datagrams as well.
func (p *problems) solve(datagrams bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	maps.DeleteFunc(p.reported, func(_ string, onlyDatagrams bool) bool { return datagrams || !onlyDatagrams })
}
