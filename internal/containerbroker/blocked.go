package containerbroker

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

const (
	maxBlockedHostEntries     = 50
	maxBlockedHostnameBytes   = 255
	maxBlockedReasonBytes     = 128
	blockedCoalesceWindow     = 25 * time.Millisecond
	controlStreamWriteTimeout = 10 * time.Second
)

type BlockedHostEntry struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Reason string `json:"reason"`
	Count  int    `json:"count"`
	LastAt string `json:"last_at"`
}

type BlockedWatchFrame struct {
	OK         bool               `json:"ok,omitempty"`
	Type       string             `json:"type"` // "snapshot" | "update"
	Generation int64              `json:"generation"`
	Entries    []BlockedHostEntry `json:"entries"`
	Overflow   int                `json:"overflow"`
}

type blockedKey struct {
	host   string
	port   int
	reason string
}

type blockedRecord struct {
	entry   BlockedHostEntry
	lastAt  time.Time
	lastSeq uint64
}

// blockedHostTracker stores up to 50 coalesced blocked egress attempts scoped to one
// (thread_id, generation) attachment and notifies active blocked_watch subscribers without blocking.
type blockedHostTracker struct {
	generation int64

	mu       sync.Mutex
	entries  map[blockedKey]*blockedRecord
	overflow int
	seq      uint64
	watchers map[chan struct{}]struct{}
	closed   bool
	closedCh chan struct{}
}

func newBlockedHostTracker(generation int64) *blockedHostTracker {
	return &blockedHostTracker{
		generation: generation,
		entries:    make(map[blockedKey]*blockedRecord),
		watchers:   make(map[chan struct{}]struct{}),
		closedCh:   make(chan struct{}),
	}
}

// validateBlockedHostname enforces <= 255 bytes and safe printable hostname/IP characters only.
func validateBlockedHostname(raw string) (string, bool) {
	h := normalizeHost(raw)
	if len(h) == 0 || len(h) > maxBlockedHostnameBytes {
		return "", false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == '_' || c == ':' || c == '[' || c == ']'
		if !ok {
			return "", false
		}
	}
	return h, true
}

func sanitizeBlockedReason(raw string) string {
	var b strings.Builder
	b.Grow(min(len(raw), maxBlockedReasonBytes))
	for i := 0; i < len(raw) && b.Len() < maxBlockedReasonBytes; i++ {
		c := raw[i]
		if c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "blocked"
	}
	return b.String()
}

// Record stores or coalesces a blocked host attempt without blocking egress handling.
func (t *blockedHostTracker) Record(host string, port int, reason string) {
	if t == nil {
		return
	}
	cleanHost, ok := validateBlockedHostname(host)
	if !ok {
		return
	}
	if port < 0 || port > 65535 {
		port = 0
	}
	cleanReason := sanitizeBlockedReason(reason)
	key := blockedKey{host: cleanHost, port: port, reason: cleanReason}
	now := time.Now().UTC()

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.seq++
	if rec, exists := t.entries[key]; exists {
		rec.entry.Count++
		rec.entry.LastAt = now.Format(time.RFC3339Nano)
		rec.lastAt = now
		rec.lastSeq = t.seq
	} else {
		if len(t.entries) >= maxBlockedHostEntries {
			var oldestKey blockedKey
			var oldestRec *blockedRecord
			for k, r := range t.entries {
				if oldestRec == nil ||
					r.lastAt.Before(oldestRec.lastAt) ||
					(r.lastAt.Equal(oldestRec.lastAt) && r.lastSeq < oldestRec.lastSeq) {
					oldestKey = k
					oldestRec = r
				}
			}
			if oldestRec != nil {
				delete(t.entries, oldestKey)
				t.overflow++
			}
		}
		t.entries[key] = &blockedRecord{
			entry: BlockedHostEntry{
				Host:   cleanHost,
				Port:   port,
				Reason: cleanReason,
				Count:  1,
				LastAt: now.Format(time.RFC3339Nano),
			},
			lastAt:  now,
			lastSeq: t.seq,
		}
	}
	// Non-blocking dirty-flag notification to all watchers.
	for ch := range t.watchers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	t.mu.Unlock()
}

func (t *blockedHostTracker) Snapshot() ([]BlockedHostEntry, int) {
	if t == nil {
		return []BlockedHostEntry{}, 0
	}
	t.mu.Lock()
	// Copy blockedRecord by value under lock so concurrent Record() mutations never race sorting/projection.
	recs := make([]blockedRecord, 0, len(t.entries))
	for _, r := range t.entries {
		recs = append(recs, *r)
	}
	overflow := t.overflow
	t.mu.Unlock()

	sort.Slice(recs, func(i, j int) bool {
		if !recs[i].lastAt.Equal(recs[j].lastAt) {
			return recs[i].lastAt.After(recs[j].lastAt)
		}
		return recs[i].lastSeq > recs[j].lastSeq
	})
	out := make([]BlockedHostEntry, len(recs))
	for i, r := range recs {
		out[i] = r.entry
	}
	return out, overflow
}

func (t *blockedHostTracker) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	t.mu.Lock()
	if !t.closed {
		t.watchers[ch] = struct{}{}
	}
	t.mu.Unlock()
	return ch, func() {
		t.mu.Lock()
		delete(t.watchers, ch)
		t.mu.Unlock()
	}
}

func (t *blockedHostTracker) Done() <-chan struct{} {
	return t.closedCh
}

func (t *blockedHostTracker) Close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	if !t.closed {
		t.closed = true
		close(t.closedCh)
		t.watchers = make(map[chan struct{}]struct{})
	}
	t.mu.Unlock()
}

func writeControlJSONBounded(ctx context.Context, canceled *atomic.Bool, conn net.Conn, v any) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if canceled != nil && canceled.Load() {
		return context.Canceled
	}
	_ = conn.SetWriteDeadline(time.Now().Add(controlStreamWriteTimeout))
	// Re-check after setting the deadline so a concurrent cancel that already ran
	// SetWriteDeadline(time.Now()) cannot have its immediate deadline overwritten.
	if (ctx != nil && ctx.Err() != nil) || (canceled != nil && canceled.Load()) {
		_ = conn.SetWriteDeadline(time.Now())
		return context.Canceled
	}
	err := containerbridge.WriteJSONLine(conn, v)
	if (ctx == nil || ctx.Err() == nil) && (canceled == nil || !canceled.Load()) {
		_ = conn.SetWriteDeadline(time.Time{})
	}
	return err
}

func (b *Broker) handleBlockedWatch(ctx context.Context, conn net.Conn, req ControlRequest) {
	b.mu.RLock()
	ac := b.containers[req.ThreadID]
	b.mu.RUnlock()
	if ac == nil {
		_ = writeControlJSONBounded(ctx, nil, conn, ControlResponse{
			OK:        false,
			ErrorCode: "not_attached",
			Error:     "container not attached",
		})
		return
	}
	if req.Generation != ac.generation {
		_ = writeControlJSONBounded(ctx, nil, conn, ControlResponse{
			OK:        false,
			ErrorCode: "generation_mismatch",
			Error:     fmt.Sprintf("generation mismatch: requested %d, active %d", req.Generation, ac.generation),
		})
		return
	}

	tracker := ac.blocked
	if tracker == nil {
		_ = writeControlJSONBounded(ctx, nil, conn, BlockedWatchFrame{
			OK:         true,
			Type:       "snapshot",
			Generation: ac.generation,
			Entries:    []BlockedHostEntry{},
			Overflow:   0,
		})
		return
	}

	if !req.Follow {
		entries, overflow := tracker.Snapshot()
		_ = writeControlJSONBounded(ctx, nil, conn, BlockedWatchFrame{
			OK:         true,
			Type:       "snapshot",
			Generation: ac.generation,
			Entries:    entries,
			Overflow:   overflow,
		})
		return
	}

	// Subscribe BEFORE taking the initial snapshot so updates during snapshot are never missed.
	dirtyCh, unsub := tracker.Subscribe()
	defer unsub()

	var canceled atomic.Bool
	interruptWrite := func() {
		canceled.Store(true)
		_ = conn.SetWriteDeadline(time.Now())
	}

	clientClosed := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		var one [1]byte
		_, _ = conn.Read(one[:])
		canceled.Store(true)
		close(clientClosed)
	}()
	defer func() {
		_ = conn.SetReadDeadline(time.Now())
		<-watchDone
	}()

	var acDone <-chan struct{}
	if ac.ctx != nil {
		acDone = ac.ctx.Done()
	}

	// Interrupt any blocked write to a stalled client immediately upon ctx cancel, detach, or disconnect.
	loopDone := make(chan struct{})
	cancelWatchDone := make(chan struct{})
	go func() {
		defer close(cancelWatchDone)
		select {
		case <-ctx.Done():
			interruptWrite()
		case <-acDone:
			interruptWrite()
		case <-tracker.Done():
			interruptWrite()
		case <-clientClosed:
			interruptWrite()
		case <-loopDone:
		}
	}()
	defer func() {
		close(loopDone)
		<-cancelWatchDone
	}()

	entries, overflow := tracker.Snapshot()
	if err := writeControlJSONBounded(ctx, &canceled, conn, BlockedWatchFrame{
		OK:         true,
		Type:       "snapshot",
		Generation: ac.generation,
		Entries:    entries,
		Overflow:   overflow,
	}); err != nil {
		return
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-acDone:
			return
		case <-tracker.Done():
			return
		case <-clientClosed:
			return
		case <-dirtyCh:
			// Coalesce rapid bursts over a short window before emitting an update frame.
			timer := time.NewTimer(blockedCoalesceWindow)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-acDone:
				timer.Stop()
				return
			case <-tracker.Done():
				timer.Stop()
				return
			case <-clientClosed:
				timer.Stop()
				return
			case <-timer.C:
			}
			// Drain any redundant dirty signal fired during the coalesce window.
			select {
			case <-dirtyCh:
			default:
			}
			// Verify attachment is still active with the same generation.
			b.mu.RLock()
			cur := b.containers[req.ThreadID]
			b.mu.RUnlock()
			if cur != ac || cur.generation != req.Generation {
				return
			}
			updEntries, updOverflow := tracker.Snapshot()
			if err := writeControlJSONBounded(ctx, &canceled, conn, BlockedWatchFrame{
				Type:       "update",
				Generation: ac.generation,
				Entries:    updEntries,
				Overflow:   updOverflow,
			}); err != nil {
				return
			}
		}
	}
}
