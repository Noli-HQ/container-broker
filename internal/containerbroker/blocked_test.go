package containerbroker

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

func TestBlockedHostTrackerCoalescingValidationAnd50EntryEviction(t *testing.T) {
	tr := newBlockedHostTracker(7)
	defer tr.Close()

	// 1. Invalid / oversized hostnames are rejected cleanly without storing.
	badHosts := []string{
		"",
		strings.Repeat("a", maxBlockedHostnameBytes+1),
		"evil.com\r\nX-Inject: 1",
		"evil.com\x00null",
		"bad host with spaces",
		"<script>alert(1)</script>",
	}
	for _, h := range badHosts {
		tr.Record(h, 443, "egress_not_allowed")
	}
	entries, overflow := tr.Snapshot()
	if len(entries) != 0 || overflow != 0 {
		t.Fatalf("expected invalid hostnames dropped, got entries=%d overflow=%d", len(entries), overflow)
	}

	// 2. Duplicate coalescing increments count and refreshes last_at.
	tr.Record("Blocked.Example.COM.", 443, "egress_not_allowed")
	tr.Record("blocked.example.com", 443, "egress_not_allowed")
	tr.Record("blocked.example.com", 443, "egress_not_allowed")
	entries, overflow = tr.Snapshot()
	if len(entries) != 1 || entries[0].Host != "blocked.example.com" || entries[0].Count != 3 || overflow != 0 {
		t.Fatalf("coalescing failed: entries=%+v overflow=%d", entries, overflow)
	}
	if _, err := time.Parse(time.RFC3339Nano, entries[0].LastAt); err != nil {
		t.Fatalf("expected RFC3339Nano last_at, got %q: %v", entries[0].LastAt, err)
	}

	// 3. 50-entry cap + oldest eviction + overflow counter.
	tr50 := newBlockedHostTracker(1)
	defer tr50.Close()
	for i := 0; i < 55; i++ {
		tr50.Record(fmt.Sprintf("host-%02d.example.com", i), 443, "egress_not_allowed")
	}
	e50, ov := tr50.Snapshot()
	if len(e50) != 50 || ov != 5 {
		t.Fatalf("expected 50 entries and overflow=5, got len=%d overflow=%d", len(e50), ov)
	}
	// Oldest 5 entries (host-00 .. host-04) must have been evicted; host-05 .. host-54 remain.
	seen := make(map[string]bool, len(e50))
	for _, e := range e50 {
		seen[e.Host] = true
	}
	for i := 0; i < 5; i++ {
		if seen[fmt.Sprintf("host-%02d.example.com", i)] {
			t.Fatalf("oldest entry host-%02d should have been evicted", i)
		}
	}
	for i := 5; i < 55; i++ {
		if !seen[fmt.Sprintf("host-%02d.example.com", i)] {
			t.Fatalf("newer entry host-%02d unexpectedly missing", i)
		}
	}
}

func TestBlockedWatchControlOpSnapshotFollowDisconnectAndGenerationMismatch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tracker := newBlockedHostTracker(3)
	pol := NewEgressPolicy(nil, nil, nil)
	proxy := &EgressProxy{
		ThreadID:      "t-bw",
		Generation:    3,
		Policy:        pol,
		OnBlockedHost: tracker.Record,
	}
	ac := &attachedContainer{
		threadID:    "t-bw",
		containerID: "cid-bw",
		generation:  3,
		policy:      pol,
		proxy:       proxy,
		blocked:     tracker,
		ctx:         ctx,
		cancel:      cancel,
	}
	broker := &Broker{
		Version:     "test",
		preparedCAs: make(map[string]preparedCAEntry),
		containers:  map[string]*attachedContainer{"t-bw": ac},
	}

	// Trigger a real blocked CONNECT through EgressProxy to verify OnBlockedHost wiring.
	p1, p2 := net.Pipe()
	go proxy.HandleConn(ctx, p2)
	_, _ = io.WriteString(p1, "CONNECT blocked.test:443 HTTP/1.1\r\nHost: blocked.test:443\r\n\r\n")
	_, _ = io.ReadAll(p1)
	_ = p1.Close()

	// 1. Generation mismatch rejected.
	g1, g2 := net.Pipe()
	go broker.handleControlConn(ctx, g2)
	_ = containerbridge.WriteJSONLine(g1, ControlRequest{Op: "blocked_watch", ThreadID: "t-bw", Generation: new(int64(99)), Follow: false})
	var genErr ControlResponse
	if err := containerbridge.ReadJSONLine(bufio.NewReader(g1), 16*1024, &genErr); err != nil {
		t.Fatal(err)
	}
	_ = g1.Close()
	if genErr.OK || genErr.ErrorCode != "generation_mismatch" {
		t.Fatalf("expected generation_mismatch, got %+v", genErr)
	}

	// 2. follow: false returns initial snapshot and closes cleanly.
	s1, s2 := net.Pipe()
	snapDone := make(chan struct{})
	go func() {
		defer close(snapDone)
		broker.handleControlConn(ctx, s2)
	}()
	_ = containerbridge.WriteJSONLine(s1, ControlRequest{Op: "blocked_watch", ThreadID: "t-bw", Generation: new(int64(3)), Follow: false})
	s1BR := bufio.NewReader(s1)
	var snap BlockedWatchFrame
	if err := containerbridge.ReadJSONLine(s1BR, 64*1024, &snap); err != nil {
		t.Fatal(err)
	}
	if !snap.OK || snap.Type != "snapshot" || snap.Generation != 3 || len(snap.Entries) != 1 || snap.Entries[0].Host != "blocked.test" {
		t.Fatalf("unexpected follow:false snapshot: %+v", snap)
	}
	_ = s1.Close()
	select {
	case <-snapDone:
	case <-time.After(2 * time.Second):
		t.Fatal("follow:false blocked_watch did not exit cleanly")
	}

	// 3. follow: true streams coalesced update frames and exits cleanly on client disconnect.
	f1, f2 := net.Pipe()
	followDone := make(chan struct{})
	go func() {
		defer close(followDone)
		broker.handleControlConn(ctx, f2)
	}()
	_ = containerbridge.WriteJSONLine(f1, ControlRequest{Op: "blocked_watch", ThreadID: "t-bw", Generation: new(int64(3)), Follow: true})
	f1BR := bufio.NewReader(f1)
	var initSnap BlockedWatchFrame
	if err := containerbridge.ReadJSONLine(f1BR, 64*1024, &initSnap); err != nil || !initSnap.OK || initSnap.Type != "snapshot" {
		t.Fatalf("unexpected follow:true initial snapshot: %+v err=%v", initSnap, err)
	}

	// Burst 10 blocked events -> coalesced into update containing all entries without blocking!
	for i := 0; i < 10; i++ {
		tracker.Record("burst.example.com", 443, "egress_not_allowed")
	}
	_ = f1.SetReadDeadline(time.Now().Add(2 * time.Second))
	var upd BlockedWatchFrame
	if err := containerbridge.ReadJSONLine(f1BR, 64*1024, &upd); err != nil {
		t.Fatalf("expected coalesced update frame, got err=%v", err)
	}
	if upd.Type != "update" || upd.Generation != 3 || len(upd.Entries) != 2 {
		t.Fatalf("unexpected update frame: %+v", upd)
	}
	if upd.Entries[0].Host != "burst.example.com" || upd.Entries[0].Count != 10 {
		t.Fatalf("expected coalesced burst count=10, got %+v", upd.Entries)
	}

	// Client disconnect cleanly tears down watcher goroutine.
	_ = f1.Close()
	select {
	case <-followDone:
	case <-time.After(2 * time.Second):
		t.Fatal("follow:true blocked_watch did not exit on client disconnect")
	}

	// 4. Reconnect receives current snapshot, and attachment close/detach terminates follow:true!
	r1, r2 := net.Pipe()
	defer r1.Close()
	reconnDone := make(chan struct{})
	go func() {
		defer close(reconnDone)
		broker.handleControlConn(ctx, r2)
	}()
	_ = containerbridge.WriteJSONLine(r1, ControlRequest{Op: "blocked_watch", ThreadID: "t-bw", Generation: new(int64(3)), Follow: true})
	var reconnSnap BlockedWatchFrame
	if err := containerbridge.ReadJSONLine(bufio.NewReader(r1), 64*1024, &reconnSnap); err != nil {
		t.Fatal(err)
	}
	if !reconnSnap.OK || reconnSnap.Type != "snapshot" || len(reconnSnap.Entries) != 2 {
		t.Fatalf("reconnect snapshot missing prior entries: %+v", reconnSnap)
	}
	broker.detach("t-bw")
	select {
	case <-reconnDone:
	case <-time.After(2 * time.Second):
		t.Fatal("follow:true blocked_watch did not exit on attachment detach")
	}
}

func TestBlockedHostTrackerConcurrentRecordSnapshotRaceStress(t *testing.T) {
	tr := newBlockedHostTracker(1)
	defer tr.Close()

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				tr.Record(fmt.Sprintf("h-%d-%d.example.com", id, i%70), 443, "egress_not_allowed")
			}
		}(g)
	}
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				entries, _ := tr.Snapshot()
				if len(entries) > maxBlockedHostEntries {
					t.Errorf("snapshot exceeded max entries: %d", len(entries))
				}
				for _, e := range entries {
					_ = len(e.LastAt)
				}
			}
		}()
	}

	time.Sleep(150 * time.Millisecond)
	close(stop)
	wg.Wait()
}

func TestBlockedWatchSlowClientTerminatesOnCancelAndDetach(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	tracker := newBlockedHostTracker(1)
	acCtx, acCancel := context.WithCancel(context.Background())
	defer acCancel()

	ac := &attachedContainer{
		threadID:    "t-bw-slow",
		containerID: "cid-slow",
		generation:  1,
		blocked:     tracker,
		ctx:         acCtx,
		cancel:      acCancel,
	}
	broker := &Broker{
		Version:     "test",
		preparedCAs: make(map[string]preparedCAEntry),
		containers:  map[string]*attachedContainer{"t-bw-slow": ac},
	}

	// net.Pipe() is completely unbuffered, so when the client stops reading, broker's Write blocks
	// unless cancel-driven SetWriteDeadline(time.Now()) interrupts it!
	c1, c2 := net.Pipe()
	defer c1.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		broker.handleControlConn(ctx, c2)
	}()
	_ = containerbridge.WriteJSONLine(c1, ControlRequest{Op: "blocked_watch", ThreadID: "t-bw-slow", Generation: new(int64(1)), Follow: true})
	// Intentionally DO NOT read the snapshot from c1 (stalled client!), then cancel ctx.
	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked_watch stayed pinned on stalled/non-reading control client after cancel")
	}
}
