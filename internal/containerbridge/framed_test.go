package containerbridge

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func relayPair(t *testing.T, ctx context.Context, halfClose time.Duration) (left, right net.Conn, done chan struct{}) {
	t.Helper()
	left, a := net.Pipe()
	right, b := net.Pipe()
	done = make(chan struct{})
	go func() {
		RelayFramed(ctx, a, b, halfClose)
		close(done)
	}()
	for _, c := range []net.Conn{left, right} {
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		t.Cleanup(func() { _ = c.Close() })
	}
	return left, right, done
}

func expectRelayEnd(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not end")
	}
}

func TestRelayFramedEndsAfterBothDirections(t *testing.T) {
	left, right, done := relayPair(t, context.Background(), 0)
	go func() {
		_ = WriteExecFrame(left, FrameData, []byte("up"))
		_ = WriteExecFrame(left, FrameEOF, nil)
	}()
	for _, want := range []string{"up", ""} {
		if _, payload, err := ReadExecFrame(right); err != nil || string(payload) != want {
			t.Fatalf("got %q %v, want %q", payload, err, want)
		}
	}
	go func() {
		_ = WriteExecFrame(right, FrameData, []byte("down"))
		_ = WriteExecFrame(right, FrameEOF, nil)
	}()
	for _, want := range []string{"down", ""} {
		if _, payload, err := ReadExecFrame(left); err != nil || string(payload) != want {
			t.Fatalf("got %q %v, want %q", payload, err, want)
		}
	}
	expectRelayEnd(t, done)
}

func TestRelayFramedAborts(t *testing.T) {
	t.Run("transport closed without an EOF record", func(t *testing.T) {
		left, right, done := relayPair(t, context.Background(), 0)
		_ = left.Close()
		if _, err := right.Read(make([]byte, 1)); err == nil {
			t.Fatal("peer saw data")
		}
		expectRelayEnd(t, done)
	})
	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		_, _, done := relayPair(t, ctx, 0)
		cancel()
		expectRelayEnd(t, done)
	})
	t.Run("peer vanishes after its EOF record", func(t *testing.T) {
		left, right, done := relayPair(t, context.Background(), 0)
		go func() { _ = WriteExecFrame(left, FrameEOF, nil); _ = left.Close() }()
		_, _, _ = ReadExecFrame(right)
		expectRelayEnd(t, done)
	})
	t.Run("half-closed and silent", func(t *testing.T) {
		left, right, done := relayPair(t, context.Background(), 200*time.Millisecond)
		go func() { _ = WriteExecFrame(left, FrameEOF, nil) }()
		_, _, _ = ReadExecFrame(right)
		// Progress extends the limit well past its length.
		go func() { _, _ = io.Copy(io.Discard, left) }()
		for range 8 {
			time.Sleep(50 * time.Millisecond)
			if err := WriteExecFrame(right, FrameData, []byte("x")); err != nil {
				t.Fatalf("active half-closed stream ended: %v", err)
			}
		}
		expectRelayEnd(t, done)
	})
}

// stalledConn stands for a yamux stream whose lane is stuck: Close waits for the peer.
type stalledConn struct {
	net.Conn
	release chan struct{}
}

func (c *stalledConn) Close() error {
	<-c.release
	return c.Conn.Close()
}

func TestRelayFramedAbortIsNotDelayedByAStalledPeer(t *testing.T) {
	for _, stalledFirst := range []bool{true, false} {
		near, a := net.Pipe()
		far, b := net.Pipe()
		defer near.Close()
		release := make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			if stalledFirst {
				RelayFramed(ctx, &stalledConn{Conn: a, release: release}, b, 0)
			} else {
				RelayFramed(ctx, b, &stalledConn{Conn: a, release: release}, 0)
			}
		}()
		cancel()
		_ = far.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := far.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("healthy end still open behind a stalled one: %v", err)
		}
		close(release)
		expectRelayEnd(t, done)
	}
}
