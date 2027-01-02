package containerbroker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
	"github.com/hashicorp/yamux"
)

const (
	maxPreviewBindingsPerContainer = 16
	maxPendingPreviewHeadReaders   = 64
	dialLocalBrokerTimeout         = 6 * time.Second
	previewFirstHeadTimeout        = 10 * time.Second
	previewMaxFirstHeadBytes       = 64 * 1024
)

type previewBinding struct {
	threadID      string
	containerPort int
	slug          string
	hostPort      int
	ln4           net.Listener
	ln6           net.Listener
	closed        bool
	conns         map[net.Conn]struct{}
}

func (pb *previewBinding) info() PreviewBindingInfo {
	host := pb.slug + ".localhost"
	return PreviewBindingInfo{
		ThreadID:      pb.threadID,
		ContainerPort: pb.containerPort,
		Host:          host,
		HostPort:      pb.hostPort,
		URL:           fmt.Sprintf("http://%s:%d", host, pb.hostPort),
	}
}

func isReservedContainerPort(port int) bool {
	return port == containerbridge.DefaultEgressPort ||
		port == containerbridge.DefaultMcpPort ||
		port == containerbridge.DefaultGatewayPort
}

// isRestrictedReservedPort reports ports a Mesh peer or another container may never reach. It adds
// the harness API, which only Node's own control socket may dial.
func isRestrictedReservedPort(port int) bool {
	return port == 0 || port == containerbridge.OpenCodeLocalPort || isReservedContainerPort(port)
}

func previewSlug(threadID string) string {
	sum := sha256.Sum256([]byte(threadID))
	return hex.EncodeToString(sum[:])[:24]
}

func (ac *attachedContainer) closePreviewBindings() {
	ac.previewMu.Lock()
	bindings := make([]*previewBinding, 0, len(ac.previews))
	var conns []net.Conn
	for _, b := range ac.previews {
		b.closed = true
		bindings = append(bindings, b)
		for c := range b.conns {
			conns = append(conns, c)
		}
		b.conns = nil
	}
	ac.previews = make(map[int]*previewBinding)
	ac.previewMu.Unlock()

	for _, b := range bindings {
		if b.ln4 != nil {
			_ = b.ln4.Close()
		}
		if b.ln6 != nil {
			_ = b.ln6.Close()
		}
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func (b *Broker) openDialLocalStream(
	ctx context.Context,
	ac *attachedContainer,
	containerPort int,
	framed bool,
) (*yamux.Stream, *bufio.Reader, containerbridge.DialLocalResult, func(), string, error) {
	if containerPort < 1 || containerPort > 65535 {
		return nil, nil, containerbridge.DialLocalResult{}, nil, "invalid_port", fmt.Errorf("invalid port %d", containerPort)
	}
	if isReservedContainerPort(containerPort) {
		return nil, nil, containerbridge.DialLocalResult{}, nil, "reserved_port", fmt.Errorf("port %d is reserved for noli-bridge", containerPort)
	}

	bulkSess := ac.getBulkSession()
	if bulkSess == nil || bulkSess.IsClosed() {
		return nil, nil, containerbridge.DialLocalResult{}, nil, "bulk_lane_unavailable", errors.New("bulk lane is unavailable")
	}

	n := ac.dialLocalActive.Add(1)
	if n > containerbridge.MaxDialLocalStreams {
		ac.dialLocalActive.Add(-1)
		return nil, nil, containerbridge.DialLocalResult{}, nil, "stream_limit_exceeded", errors.New("too many concurrent dial_local streams")
	}
	if n == 1 {
		ac.notifyActive()
	}
	released := false
	release := func() {
		if !released {
			released = true
			ac.dialLocalActive.Add(-1)
		}
	}

	openCtx, cancelOpen := context.WithTimeout(ctx, dialLocalBrokerTimeout)
	st, err := openStreamContext(openCtx, bulkSess)
	cancelOpen()
	if err != nil {
		release()
		return nil, nil, containerbridge.DialLocalResult{}, nil, "bulk_lane_unavailable", fmt.Errorf("open dial_local stream: %w", err)
	}

	deadline := time.Now().Add(dialLocalBrokerTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = st.SetDeadline(deadline)
	// A revoked caller must not hold the dial open for its full timeout.
	interrupted := make(chan struct{})
	stopInterrupt := context.AfterFunc(ctx, func() {
		defer close(interrupted)
		_ = st.SetDeadline(time.Unix(1, 0))
	})

	if err := containerbridge.WriteStreamHeader(st, containerbridge.StreamHeader{
		Kind:       containerbridge.StreamKindDialLocal,
		TargetPort: containerPort,
		Framed:     framed,
	}); err != nil {
		stopInterrupt()
		_ = st.Close()
		release()
		return nil, nil, containerbridge.DialLocalResult{}, nil, "dial_failed", err
	}

	stBR := bufio.NewReaderSize(st, 32*1024)
	var res containerbridge.DialLocalResult
	err = containerbridge.ReadJSONLine(stBR, 16*1024, &res)
	if !stopInterrupt() {
		<-interrupted
		if err == nil {
			err = context.Cause(ctx)
		}
	}
	if err != nil {
		_ = st.SetReadDeadline(time.Now())
		_ = st.Close()
		release()
		errCode := "dial_failed"
		if isTimeoutErr(err) {
			errCode = "dial_timeout"
		}
		return nil, nil, containerbridge.DialLocalResult{}, nil, errCode, fmt.Errorf("read dial_local result: %w", err)
	}
	_ = st.SetDeadline(time.Time{})

	if !res.OK {
		_ = st.Close()
		release()
		code := res.ErrorCode
		if code == "" {
			code = "dial_failed"
		}
		return nil, nil, res, nil, code, errors.New(res.Error)
	}
	return st, stBR, res, release, "", nil
}

// handleDialLocal implements raw TCP tunneling (op: "dial_local") with fail-before-upgrade semantics.
func (b *Broker) handleDialLocal(ctx context.Context, conn net.Conn, br *bufio.Reader, req ControlRequest) {
	b.mu.RLock()
	ac := b.containers[req.ThreadID]
	b.mu.RUnlock()
	if ac == nil {
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: false, ErrorCode: "not_attached", Error: "container not attached"})
		return
	}

	if req.Generation != nil && (!validGeneration(req.Generation) || *req.Generation != ac.generation) {
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: false, ErrorCode: "generation_mismatch", Error: "container generation changed"})
		return
	}

	dialCtx := ctx
	if ac.ctx != nil {
		dialCtx = ac.ctx
	}
	st, stBR, _, release, code, err := b.openDialLocalStream(dialCtx, ac, req.Port, false)
	if err != nil {
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: false, ErrorCode: code, Error: err.Error()})
		return
	}
	defer release()
	defer st.Close()

	if err := containerbridge.WriteJSONLine(conn, ControlResponse{OK: true}); err != nil {
		return
	}

	spliceConns(&bufferedConn{Conn: st, r: stBR}, &bufferedConn{Conn: conn, r: br})
}

// handlePreviewBind creates (or idempotently returns) a cookie-safe host preview listener
// bound to 127.0.0.1:0 (+ best-effort [::1]:<hostPort>) serving http://<slug>.localhost:<hostPort>.
func (b *Broker) handlePreviewBind(_ context.Context, req ControlRequest) ControlResponse {
	b.mu.RLock()
	ac := b.containers[req.ThreadID]
	b.mu.RUnlock()
	if ac == nil {
		return ControlResponse{OK: false, ErrorCode: "not_attached", Error: "container not attached"}
	}
	if req.Port < 1 || req.Port > 65535 {
		return ControlResponse{OK: false, ErrorCode: "invalid_port", Error: fmt.Sprintf("invalid port %d", req.Port)}
	}
	if isReservedContainerPort(req.Port) {
		return ControlResponse{OK: false, ErrorCode: "reserved_port", Error: fmt.Sprintf("port %d is reserved for noli-bridge", req.Port)}
	}

	ac.previewMu.Lock()
	if ac.previews == nil {
		ac.previews = make(map[int]*previewBinding)
	}
	if existing, ok := ac.previews[req.Port]; ok && !existing.closed {
		info := existing.info()
		ac.previewMu.Unlock()
		return ControlResponse{OK: true, Preview: &info}
	}
	if len(ac.previews) >= maxPreviewBindingsPerContainer {
		ac.previewMu.Unlock()
		return ControlResponse{OK: false, ErrorCode: "preview_limit_exceeded", Error: "maximum preview bindings reached"}
	}
	ac.previewMu.Unlock()

	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return ControlResponse{OK: false, ErrorCode: "bind_failed", Error: err.Error()}
	}
	hostPort := ln4.Addr().(*net.TCPAddr).Port
	// Best-effort IPv6 loopback listener on the same ephemeral port for Happy Eyeballs.
	ln6, _ := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", hostPort))

	binding := &previewBinding{
		threadID:      ac.threadID,
		containerPort: req.Port,
		slug:          previewSlug(ac.threadID),
		hostPort:      hostPort,
		ln4:           ln4,
		ln6:           ln6,
		conns:         make(map[net.Conn]struct{}),
	}

	ac.previewMu.Lock()
	if ac.ctx != nil && ac.ctx.Err() != nil {
		ac.previewMu.Unlock()
		_ = ln4.Close()
		if ln6 != nil {
			_ = ln6.Close()
		}
		return ControlResponse{OK: false, ErrorCode: "not_attached", Error: "container detached"}
	}
	if existing, ok := ac.previews[req.Port]; ok && !existing.closed {
		info := existing.info()
		ac.previewMu.Unlock()
		_ = ln4.Close()
		if ln6 != nil {
			_ = ln6.Close()
		}
		return ControlResponse{OK: true, Preview: &info}
	}
	if len(ac.previews) >= maxPreviewBindingsPerContainer {
		ac.previewMu.Unlock()
		_ = ln4.Close()
		if ln6 != nil {
			_ = ln6.Close()
		}
		return ControlResponse{OK: false, ErrorCode: "preview_limit_exceeded", Error: "maximum preview bindings reached"}
	}
	ac.previews[req.Port] = binding
	info := binding.info()
	ac.previewMu.Unlock()

	go b.acceptPreviewLoop(ac, binding, ln4)
	if ln6 != nil {
		go b.acceptPreviewLoop(ac, binding, ln6)
	}
	return ControlResponse{OK: true, Preview: &info}
}

func (b *Broker) handlePreviewUnbind(req ControlRequest) ControlResponse {
	b.mu.RLock()
	ac := b.containers[req.ThreadID]
	b.mu.RUnlock()
	if ac == nil {
		return ControlResponse{OK: false, ErrorCode: "not_attached", Error: "container not attached"}
	}

	ac.previewMu.Lock()
	binding, ok := ac.previews[req.Port]
	if !ok {
		ac.previewMu.Unlock()
		return ControlResponse{OK: true}
	}
	binding.closed = true
	delete(ac.previews, req.Port)
	conns := make([]net.Conn, 0, len(binding.conns))
	for c := range binding.conns {
		conns = append(conns, c)
	}
	binding.conns = nil
	ac.previewMu.Unlock()

	if binding.ln4 != nil {
		_ = binding.ln4.Close()
	}
	if binding.ln6 != nil {
		_ = binding.ln6.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	return ControlResponse{OK: true}
}

func (b *Broker) handlePreviewList(req ControlRequest) ControlResponse {
	b.mu.RLock()
	ac := b.containers[req.ThreadID]
	b.mu.RUnlock()
	if ac == nil {
		return ControlResponse{OK: false, ErrorCode: "not_attached", Error: "container not attached"}
	}
	ac.previewMu.Lock()
	out := make([]PreviewBindingInfo, 0, len(ac.previews))
	for _, pb := range ac.previews {
		if !pb.closed {
			out = append(out, pb.info())
		}
	}
	ac.previewMu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].ContainerPort < out[j].ContainerPort
	})
	return ControlResponse{OK: true, Previews: out}
}

func (b *Broker) acceptPreviewLoop(ac *attachedContainer, binding *previewBinding, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		// Spawn immediately so a slow dial on conn #1 never blocks Accept() for conn #2.
		go b.handlePreviewConn(ac, binding, c)
	}
}

func (b *Broker) handlePreviewConn(ac *attachedContainer, binding *previewBinding, clientConn net.Conn) {
	defer clientConn.Close()

	// Register active conn BEFORE reading/dialing so preview_unbind/detach closes it immediately.
	ac.previewMu.Lock()
	if binding.closed {
		ac.previewMu.Unlock()
		return
	}
	binding.conns[clientConn] = struct{}{}
	ac.previewMu.Unlock()

	defer func() {
		ac.previewMu.Lock()
		if binding.conns != nil {
			delete(binding.conns, clientConn)
		}
		ac.previewMu.Unlock()
	}()

	// Bound pending preview HTTP-head readers so slowloris connections cannot pile up unbounded goroutines.
	if ac.previewHeadPending.Add(1) > maxPendingPreviewHeadReaders {
		ac.previewHeadPending.Add(-1)
		_ = writePlainHTTPResponse(clientConn, 503, "Service Unavailable", "too many pending preview connections")
		return
	}
	headPendingReleased := false
	releaseHeadPending := func() {
		if !headPendingReleased {
			headPendingReleased = true
			ac.previewHeadPending.Add(-1)
		}
	}
	defer releaseHeadPending()

	// Read raw first HTTP/1.1 request head (<= 64 KiB, 10s deadline) preserving exact bytes for WS/HMR/SSE.
	_ = clientConn.SetReadDeadline(time.Now().Add(previewFirstHeadTimeout))
	clientBR := bufio.NewReaderSize(clientConn, 32*1024)
	headBuf, hostVal, err := readFirstHTTPHeadAndHost(clientBR, previewMaxFirstHeadBytes)
	_ = clientConn.SetReadDeadline(time.Time{})
	releaseHeadPending()
	if err != nil {
		_ = writePlainHTTPResponse(clientConn, 400, "Bad Request", err.Error())
		return
	}

	// Mandatory cookie-safe exact Host header gate: refuse mismatched origins with 421 and 0 container dials.
	expectedHost := fmt.Sprintf("%s.localhost:%d", binding.slug, binding.hostPort)
	if !strings.EqualFold(hostVal, expectedHost) {
		_ = writePlainHTTPResponse(clientConn, 421, "Misdirected Request", "preview origin host mismatch")
		return
	}

	dialCtx := context.Background()
	if ac.ctx != nil {
		dialCtx = ac.ctx
	}
	st, stBR, _, release, _, err := b.openDialLocalStream(dialCtx, ac, binding.containerPort, false)
	if err != nil {
		_ = writePlainHTTPResponse(clientConn, 502, "Bad Gateway", "container preview server unreachable")
		return
	}
	defer release()
	defer st.Close()

	if _, err := st.Write(headBuf); err != nil {
		return
	}

	spliceConns(&bufferedConn{Conn: st, r: stBR}, &bufferedConn{Conn: clientConn, r: clientBR})
}

func readFirstHTTPHeadAndHost(br *bufio.Reader, maxBytes int) ([]byte, string, error) {
	var head bytes.Buffer
	lineIdx := 0
	hostFound := false
	hostVal := ""

	for {
		line, err := br.ReadSlice('\n')
		if err != nil {
			return nil, "", errors.New("malformed or oversized HTTP request head")
		}
		if head.Len()+len(line) > maxBytes {
			return nil, "", errors.New("HTTP request head exceeds 64 KiB limit")
		}
		head.Write(line)
		trimmed := bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		if lineIdx == 0 {
			if len(trimmed) == 0 {
				return nil, "", errors.New("empty HTTP request line")
			}
			lineIdx++
			continue
		}
		if len(trimmed) == 0 {
			break
		}
		// Reject obs-fold (leading SP/HTAB) and whitespace before ':' (RFC 7230 §3.2.4).
		if trimmed[0] == ' ' || trimmed[0] == '\t' {
			return nil, "", errors.New("obsolete header folding rejected")
		}
		colon := bytes.IndexByte(trimmed, ':')
		if colon <= 0 {
			return nil, "", errors.New("malformed HTTP header")
		}
		rawName := trimmed[:colon]
		if bytes.ContainsAny(rawName, " \t") {
			return nil, "", errors.New("whitespace before header colon rejected")
		}
		name := strings.ToLower(string(rawName))
		if name == "host" {
			if hostFound {
				return nil, "", errors.New("duplicate Host header")
			}
			hostFound = true
			hostVal = strings.TrimSpace(string(trimmed[colon+1:]))
		}
		lineIdx++
	}
	if !hostFound || hostVal == "" {
		return nil, "", errors.New("missing Host header")
	}
	return head.Bytes(), hostVal, nil
}

func writePlainHTTPResponse(w io.Writer, status int, statusText, body string) error {
	resp := fmt.Sprintf(
		"HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, statusText, len(body), body,
	)
	_, err := io.WriteString(w, resp)
	return err
}
