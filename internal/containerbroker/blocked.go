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
	if req.generation() != ac.generation {
		_ = writeControlJSONBounded(ctx, nil, conn, ControlResponse{
			OK:        false,
			ErrorCode: "generation_mismatch",
			Error:     fmt.Sprintf("generation mismatch: requested %d, active %d", req.generation(), ac.generation),
		})
		return
	}

	tracker := ac.blocked
	frame := func(kind string) any {
		entries, overflow := tracker.Snapshot()
		return BlockedWatchFrame{
			OK:         kind == "snapshot",
			Type:       kind,
			Generation: ac.generation,
			Entries:    entries,
			Overflow:   overflow,
		}
	}
	if tracker == nil || !req.Follow {
		_ = writeControlJSONBounded(ctx, nil, conn, frame("snapshot"))
		return
	}
	dirty, unsubscribe := tracker.Subscribe()
	defer unsubscribe()
	b.followAttachment(ctx, conn, ac, dirty, tracker.Done(), frame)
}
