package main

import (
	"sync"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

// outputCredit limits the output in flight under --flow-control. Waiting here, rather than inside a
// transport write, leaves the transport free for stdin acknowledgements and the exit frame.
type outputCredit struct {
	enabled bool

	mu       sync.Mutex
	cond     *sync.Cond
	inFlight int
	waiters  int
	closed   bool
}

func newOutputCredit(enabled bool) *outputCredit {
	c := &outputCredit{enabled: enabled}
	c.cond = sync.NewCond(&c.mu)
	return c
}

// acquire blocks until n more bytes fit in the window, or the broker is gone.
func (c *outputCredit) acquire(n int) {
	if !c.enabled {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.waiters++
	for !c.closed && c.inFlight > 0 && c.inFlight+n > containerbridge.ExecOutputWindowBytes {
		c.cond.Wait()
	}
	c.waiters--
	c.inFlight += n
}

func (c *outputCredit) release(n int) {
	c.mu.Lock()
	c.inFlight = max(0, c.inFlight-n)
	c.cond.Broadcast()
	c.mu.Unlock()
}

func (c *outputCredit) waiting() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.waiters > 0
}

func (c *outputCredit) close() {
	c.mu.Lock()
	c.closed = true
	c.cond.Broadcast()
	c.mu.Unlock()
}
