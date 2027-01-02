package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
	"github.com/hashicorp/yamux"
)

const (
	dialLocalTotalTimeout = 4 * time.Second
	dialLocalIPv4Timeout  = 1500 * time.Millisecond
)

func handleDialLocalStream(
	sess *yamux.Session,
	st *yamux.Stream,
	targetPort int,
	framed bool,
	reservedPorts map[int]struct{},
) {
	if targetPort < 1 || targetPort > 65535 {
		_ = containerbridge.WriteJSONLine(st, containerbridge.DialLocalResult{
			OK:        false,
			Error:     fmt.Sprintf("invalid target port %d", targetPort),
			ErrorCode: "invalid_port",
		})
		return
	}
	if _, reserved := reservedPorts[targetPort]; reserved {
		_ = containerbridge.WriteJSONLine(st, containerbridge.DialLocalResult{
			OK:        false,
			Error:     fmt.Sprintf("port %d is reserved for noli-bridge", targetPort),
			ErrorCode: "reserved_port",
		})
		return
	}

	localConn, errCode, err := dialContainerLoopback(targetPort, dialLocalTotalTimeout, dialLocalIPv4Timeout)
	if err != nil {
		_ = containerbridge.WriteJSONLine(st, containerbridge.DialLocalResult{
			OK:        false,
			Error:     err.Error(),
			ErrorCode: errCode,
		})
		return
	}
	defer localConn.Close()

	if err := containerbridge.WriteJSONLine(st, containerbridge.DialLocalResult{
		OK:           true,
		ResolvedAddr: localConn.RemoteAddr().String(),
	}); err != nil {
		return
	}

	done := make(chan struct{})
	defer close(done)
	if sess != nil {
		go func() {
			select {
			case <-sess.CloseChan():
				_ = localConn.Close()
			case <-done:
			}
		}()
	}

	if framed {
		containerbridge.BridgeFramed(context.Background(), st, localConn)
		return
	}
	spliceBidirectional(localConn, st)
}

// dialContainerLoopback structurally dials ONLY literal loopback ("127.0.0.1", then "[::1]")
// within totalBudget (strictly under the broker's 6s DialLocalResult timeout).
func dialContainerLoopback(port int, totalBudget, v4Budget time.Duration) (net.Conn, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), totalBudget)
	defer cancel()

	v4Ctx, v4Cancel := context.WithTimeout(ctx, v4Budget)
	var d net.Dialer
	conn, err4 := d.DialContext(v4Ctx, "tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	v4Cancel()
	if err4 == nil {
		return conn, "", nil
	}

	if ctx.Err() == nil {
		conn6, err6 := d.DialContext(ctx, "tcp6", fmt.Sprintf("[::1]:%d", port))
		if err6 == nil {
			return conn6, "", nil
		}
		return nil, classifyDialError(ctx, err4, err6), fmt.Errorf("dial loopback :%d failed (ipv4=%v, ipv6=%v)", port, err4, err6)
	}
	return nil, classifyDialError(ctx, err4, nil), fmt.Errorf("dial loopback :%d timed out: %w", port, err4)
}

func classifyDialError(ctx context.Context, err4, err6 error) string {
	if isConnRefused(err4) || isConnRefused(err6) {
		return "connection_refused"
	}
	if ctx.Err() != nil {
		return "dial_timeout"
	}
	var ne net.Error
	if (err4 != nil && errors.As(err4, &ne) && ne.Timeout()) ||
		(err6 != nil && errors.As(err6, &ne) && ne.Timeout()) {
		return "dial_timeout"
	}
	return "dial_failed"
}

func spliceBidirectional(localConn net.Conn, stream *yamux.Stream) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(localConn, stream)
		if cw, ok := localConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = localConn.Close()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stream, localConn)
		_ = stream.Close()
	}()
	wg.Wait()
}
