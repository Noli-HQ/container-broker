package containerbroker

import (
	"sync"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

// execOutputLimit holds a flow-controlled exec's whole output window plus bridge diagnostics, so
// push never blocks for one. Without flow control, a full queue is what holds the command back.
const execOutputLimit = 2 * containerbridge.ExecOutputWindowBytes

type execOutputFrame struct {
	kind    byte
	payload []byte
	credit  bool // counts against the bridge's output window and must be acknowledged
}

// execOutputQueue separates reading an exec from writing to its client, so a client that stops
// reading cannot stop the broker from seeing stdin acknowledgements.
type execOutputQueue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	frames []execOutputFrame
	bytes  int
	closed bool // no more frames will be pushed
	failed bool // the client is gone; discard everything
}

func newExecOutputQueue() *execOutputQueue {
	q := &execOutputQueue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (q *execOutputQueue) push(f execOutputFrame) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for !q.failed && q.bytes > 0 && q.bytes+len(f.payload) > execOutputLimit {
		q.cond.Wait()
	}
	if q.failed {
		return false
	}
	q.frames = append(q.frames, f)
	q.bytes += len(f.payload)
	q.cond.Broadcast()
	return true
}

// pop returns the next frame, and whether the queue is empty after it.
func (q *execOutputQueue) pop() (f execOutputFrame, drained, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.frames) == 0 && !q.closed && !q.failed {
		q.cond.Wait()
	}
	if len(q.frames) == 0 || q.failed {
		return execOutputFrame{}, true, false
	}
	f = q.frames[0]
	q.frames[0] = execOutputFrame{}
	q.frames = q.frames[1:]
	q.bytes -= len(f.payload)
	q.cond.Broadcast()
	return f, len(q.frames) == 0, true
}

func (q *execOutputQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
}

func (q *execOutputQueue) fail() {
	q.mu.Lock()
	q.failed = true
	q.frames = nil
	q.bytes = 0
	q.cond.Broadcast()
	q.mu.Unlock()
}
