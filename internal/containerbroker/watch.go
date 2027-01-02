package containerbroker

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// changeNotifier wakes watchers after a change. A burst leaves one pending wake-up per watcher.
type changeNotifier struct {
	mu       sync.Mutex
	watchers map[chan struct{}]struct{}
}

func (n *changeNotifier) subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	n.mu.Lock()
	if n.watchers == nil {
		n.watchers = make(map[chan struct{}]struct{})
	}
	n.watchers[ch] = struct{}{}
	n.mu.Unlock()
	return ch, func() {
		n.mu.Lock()
		delete(n.watchers, ch)
		n.mu.Unlock()
	}
}

func (n *changeNotifier) notify() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for ch := range n.watchers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// followAttachment writes frame("snapshot"), then a coalesced frame("update") after each change,
// until the client disconnects, done closes, or ac is detached. Subscribe to dirty before calling
// it, so a change during the snapshot is never missed.
func (b *Broker) followAttachment(ctx context.Context, conn net.Conn, ac *attachedContainer, dirty, done <-chan struct{}, frame func(kind string) any) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(ac.context(), cancel)()

	// Any end interrupts a write blocked on a stalled client.
	var canceled atomic.Bool
	interrupted := make(chan struct{})
	stopInterrupt := context.AfterFunc(ctx, func() {
		defer close(interrupted)
		canceled.Store(true)
		_ = conn.SetWriteDeadline(time.Now())
	})
	defer func() {
		if !stopInterrupt() {
			<-interrupted
		}
	}()

	var watching sync.WaitGroup
	watching.Go(func() {
		var one [1]byte
		_, _ = conn.Read(one[:])
		cancel()
	})
	defer watching.Wait()
	defer func() { _ = conn.SetReadDeadline(time.Now()) }()
	if done != nil {
		watching.Go(func() {
			select {
			case <-done:
				cancel()
			case <-ctx.Done():
			}
		})
	}
	defer cancel()

	if writeControlJSONBounded(ctx, &canceled, conn, frame("snapshot")) != nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-dirty:
		}
		timer := time.NewTimer(blockedCoalesceWindow)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		select {
		case <-dirty:
		default:
		}
		b.mu.RLock()
		current := b.containers[ac.threadID] == ac
		b.mu.RUnlock()
		if !current || writeControlJSONBounded(ctx, &canceled, conn, frame("update")) != nil {
			return
		}
	}
}
