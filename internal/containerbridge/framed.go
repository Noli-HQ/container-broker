package containerbridge

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Framed byte streams carry Data(1) and EOF(6) records with the same 5-byte header as exec frames.
// They exist because neither yamux nor a Windows named pipe has a durable half-close: yamux
// force-closes a half-closed stream after StreamCloseTimeout, and a bare transport EOF cannot tell
// a finished stream from an aborted one.
const (
	FrameData byte = 1
	FrameEOF  byte = 6

	// MaxFramedPayload matches the limit Mesh enforces on every Data record.
	MaxFramedPayload = 32 << 10
	frameHeaderBytes = 5

	// DefaultHalfCloseTimeout bounds a stream that finished in one direction and went silent in the
	// other. Fully open streams have no idle limit.
	DefaultHalfCloseTimeout = 5 * time.Minute
)

var errFramedProtocol = errors.New("invalid framed stream record")

// AbortConn force-closes c so both ends observe a failure rather than a clean end. The past deadline
// interrupts reads and writes blocked inside yamux, whose Close alone does not.
func AbortConn(c net.Conn) {
	if c == nil {
		return
	}
	_ = c.SetDeadline(time.Unix(1, 0))
	if tc, ok := c.(interface{ SetLinger(int) error }); ok {
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}

// framedPair tracks the two directions of one relayed stream.
type framedPair struct {
	a, b net.Conn

	abortOnce sync.Once

	mu       sync.Mutex
	ended    int
	aborted  bool
	halfOpen time.Duration
	timer    *time.Timer
}

// abort force-closes both ends. Concurrent callers return only once that has happened, so a clean
// Close can never slip in first and turn a revoked TCP connection into an apparent end of stream.
func (p *framedPair) abort() {
	p.abortOnce.Do(func() {
		p.mu.Lock()
		p.aborted = true
		if p.timer != nil {
			p.timer.Stop()
		}
		p.mu.Unlock()
		// Interrupt both ends first and close them in parallel: a yamux Close can wait ten seconds on
		// a stalled lane, and must not keep the other end open meanwhile.
		_ = p.a.SetDeadline(time.Unix(1, 0))
		_ = p.b.SetDeadline(time.Unix(1, 0))
		var wg sync.WaitGroup
		wg.Go(func() { AbortConn(p.a) })
		wg.Go(func() { AbortConn(p.b) })
		wg.Wait()
	})
}

// endDirection records a clean end BEFORE it is forwarded, so a peer that closes as soon as it has
// seen both ends is never mistaken for an abort.
func (p *framedPair) endDirection() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ended++
	if p.ended == 1 && !p.aborted && p.halfOpen > 0 {
		p.timer = time.AfterFunc(p.halfOpen, p.abort)
	}
	if p.ended == 2 && p.timer != nil {
		p.timer.Stop()
	}
}

func (p *framedPair) progress() {
	p.mu.Lock()
	if p.ended == 1 && !p.aborted && p.timer != nil {
		p.timer.Reset(p.halfOpen)
	}
	p.mu.Unlock()
}

func (p *framedPair) complete() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ended == 2
}

// run executes both directions and closes both ends: cleanly if each direction ended with EOF(6),
// forcibly otherwise or when ctx ends.
func (p *framedPair) run(ctx context.Context, directions ...func() error) {
	stop := context.AfterFunc(ctx, p.abort)
	var wg sync.WaitGroup
	for _, direction := range directions {
		wg.Go(func() {
			if direction() != nil {
				p.abort()
			}
		})
	}
	wg.Wait()
	if !stop() || !p.complete() {
		p.abort()
		return
	}
	_ = p.a.Close()
	_ = p.b.Close()
}

// awaitPeerClose blocks after src sent EOF(6). Any further byte, or the transport closing while the
// other direction is still running, means the peer is gone or misbehaving.
func (p *framedPair) awaitPeerClose(src net.Conn) error {
	var extra [1]byte
	n, err := src.Read(extra[:])
	if n > 0 {
		return errFramedProtocol
	}
	if p.complete() {
		return nil
	}
	return err
}

// readFrame reads one record into buf and returns its kind and the whole record, header included.
func readFrame(src io.Reader, buf []byte) (byte, []byte, error) {
	if _, err := io.ReadFull(src, buf[:frameHeaderBytes]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(buf[1:frameHeaderBytes])
	switch buf[0] {
	case FrameData:
		if n == 0 || n > MaxFramedPayload {
			return 0, nil, errFramedProtocol
		}
		record := buf[:frameHeaderBytes+int(n)]
		_, err := io.ReadFull(src, record[frameHeaderBytes:])
		return FrameData, record, err
	case FrameEOF:
		if n != 0 {
			return 0, nil, errFramedProtocol
		}
		return FrameEOF, buf[:frameHeaderBytes], nil
	default:
		return 0, nil, errFramedProtocol
	}
}

// RelayFramed validates and forwards framed records both ways between two framed endpoints until
// both directions end, either side fails, or ctx is cancelled. It closes both endpoints.
func RelayFramed(ctx context.Context, a, b net.Conn, halfCloseTimeout time.Duration) {
	p := &framedPair{a: a, b: b, halfOpen: halfCloseTimeout}
	relay := func(dst, src net.Conn) error {
		buf := make([]byte, frameHeaderBytes+MaxFramedPayload)
		for {
			kind, record, err := readFrame(src, buf)
			if err != nil {
				return err
			}
			if kind == FrameEOF {
				p.endDirection()
				if _, err := dst.Write(record); err != nil {
					return err
				}
				if p.complete() {
					// Wakes the other direction's awaitPeerClose without discarding sent data.
					_ = dst.SetReadDeadline(time.Unix(1, 0))
					return nil
				}
				return p.awaitPeerClose(src)
			}
			if _, err := dst.Write(record); err != nil {
				return err
			}
			p.progress()
		}
	}
	p.run(ctx,
		func() error { return relay(b, a) },
		func() error { return relay(a, b) },
	)
}

// BridgeFramed joins a raw TCP connection to a framed stream, translating TCP half-close to EOF(6)
// and back. An aborted framed stream resets the TCP connection, so an application never mistakes a
// revoked or broken connection for a complete response.
func BridgeFramed(ctx context.Context, framed, tcp net.Conn) {
	p := &framedPair{a: framed, b: tcp}
	p.run(ctx,
		func() error {
			buf := make([]byte, frameHeaderBytes+MaxFramedPayload)
			for {
				n, err := tcp.Read(buf[frameHeaderBytes:])
				if n > 0 {
					buf[0] = FrameData
					binary.BigEndian.PutUint32(buf[1:frameHeaderBytes], uint32(n))
					if _, werr := framed.Write(buf[:frameHeaderBytes+n]); werr != nil {
						return werr
					}
				}
				if errors.Is(err, io.EOF) {
					p.endDirection()
					if _, werr := framed.Write([]byte{FrameEOF, 0, 0, 0, 0}); werr != nil {
						return werr
					}
					if p.complete() {
						_ = framed.SetReadDeadline(time.Unix(1, 0))
					}
					return nil
				}
				if err != nil {
					return err
				}
			}
		},
		func() error {
			buf := make([]byte, frameHeaderBytes+MaxFramedPayload)
			for {
				kind, record, err := readFrame(framed, buf)
				if err != nil {
					return err
				}
				if kind == FrameData {
					if _, err := tcp.Write(record[frameHeaderBytes:]); err != nil {
						return err
					}
					continue
				}
				p.endDirection()
				if cw, ok := tcp.(interface{ CloseWrite() error }); ok {
					if err := cw.CloseWrite(); err != nil {
						return err
					}
				}
				if p.complete() {
					return nil
				}
				return p.awaitPeerClose(framed)
			}
		},
	)
}
