package main

import (
	"context"
	"net"
	"sync"
	"sync/atomic"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

const (
	maxC2CListeners          = 32
	maxC2CStreamsPerListener = 32
	maxListenerIDBytes       = 128
)

// c2cListeners owns this container's ephemeral C2C listeners. The broker decides what each one
// reaches: the bridge only knows an opaque listener ID, so a stale listener can never be mistaken
// for a newer grant.
type c2cListeners struct {
	openStream func() (net.Conn, error)
	active     atomic.Int64

	mu     sync.Mutex
	closed bool
	byID   map[string]*c2cListener
}

type c2cListener struct {
	ln     net.Listener
	ctx    context.Context
	cancel context.CancelFunc
}

func newC2CListeners(openStream func() (net.Conn, error)) *c2cListeners {
	return &c2cListeners{openStream: openStream, byID: make(map[string]*c2cListener)}
}

// listen binds 127.0.0.1:0 for listenerID and starts accepting.
func (l *c2cListeners) listen(listenerID string) containerbridge.C2CListenResult {
	if listenerID == "" || len(listenerID) > maxListenerIDBytes {
		return containerbridge.C2CListenResult{Error: "invalid listener id", ErrorCode: "invalid_request"}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return containerbridge.C2CListenResult{Error: "bridge is closing", ErrorCode: "bulk_lane_unavailable"}
	}
	if _, exists := l.byID[listenerID]; exists {
		return containerbridge.C2CListenResult{Error: "listener already exists", ErrorCode: "listener_exists"}
	}
	if len(l.byID) >= maxC2CListeners {
		return containerbridge.C2CListenResult{Error: "too many C2C listeners", ErrorCode: "c2c_limit_exceeded"}
	}
	ln, err := listenLoopbackNoReusePort("127.0.0.1:0")
	if err != nil {
		return containerbridge.C2CListenResult{Error: "bind C2C listener failed", ErrorCode: "bind_failed"}
	}
	ctx, cancel := context.WithCancel(context.Background())
	entry := &c2cListener{ln: ln, ctx: ctx, cancel: cancel}
	l.byID[listenerID] = entry
	go l.accept(listenerID, entry)
	return containerbridge.C2CListenResult{OK: true, ListenPort: ln.Addr().(*net.TCPAddr).Port}
}

// close stops listenerID and resets every connection it accepted. Closing an unknown ID succeeds,
// so a retried revocation is harmless.
func (l *c2cListeners) close(listenerID string) containerbridge.C2CListenResult {
	l.mu.Lock()
	entry := l.byID[listenerID]
	delete(l.byID, listenerID)
	l.mu.Unlock()
	if entry != nil {
		_ = entry.ln.Close()
		entry.cancel()
	}
	return containerbridge.C2CListenResult{OK: true}
}

func (l *c2cListeners) closeAll() {
	l.mu.Lock()
	l.closed = true
	entries := l.byID
	l.byID = nil
	l.mu.Unlock()
	for _, entry := range entries {
		_ = entry.ln.Close()
		entry.cancel()
	}
}

func (l *c2cListeners) accept(listenerID string, entry *c2cListener) {
	var perListener atomic.Int64
	for {
		conn, err := entry.ln.Accept()
		if err != nil {
			return
		}
		if perListener.Add(1) > maxC2CStreamsPerListener {
			perListener.Add(-1)
			containerbridge.AbortConn(conn)
			continue
		}
		if l.active.Add(1) > containerbridge.MaxC2CStreams {
			l.active.Add(-1)
			perListener.Add(-1)
			containerbridge.AbortConn(conn)
			continue
		}
		go func() {
			defer perListener.Add(-1)
			defer l.active.Add(-1)
			l.serveConn(entry.ctx, listenerID, conn)
		}()
	}
}

func (l *c2cListeners) serveConn(ctx context.Context, listenerID string, conn net.Conn) {
	stream, err := l.openStream()
	if err != nil {
		containerbridge.AbortConn(conn)
		return
	}
	if err := containerbridge.WriteStreamHeader(stream, containerbridge.StreamHeader{
		Kind:       containerbridge.StreamKindC2C,
		ListenerID: listenerID,
	}); err != nil {
		containerbridge.AbortConn(conn)
		containerbridge.AbortConn(stream)
		return
	}
	containerbridge.BridgeFramed(ctx, stream, conn)
}
