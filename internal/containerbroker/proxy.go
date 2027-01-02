package containerbroker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

const (
	// Cap untrusted container HTTP request headers so one container cannot OOM the shared broker.
	maxProxyHeaderBytes       = 64 * 1024
	maxKeepAliveDrainBytes    = 64 * 1024
	maxIngressAuthReqBytes    = 64 * 1024
	proxyHeaderTimeout        = 15 * time.Second
	clientBodyIdleReadTimeout = 60 * time.Second
	tlsHandshakeTimeout       = 10 * time.Second
	wsHandshakeTimeout        = 15 * time.Second
	wsGUID                    = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

var (
	errHeaderLimitExceeded = errors.New("HTTP request headers exceed limit")
	ErrAuthBodyTooLarge    = errors.New("ingress auth request exceeds 64 KiB limit")
)

// ProviderAuthRequest is sent by the broker to Node's ContainerIngress Unix socket to authorize
// a scoped-TLS provider request (HTTP or RFC 6455 WebSocket upgrade) and obtain short-lived
// upstream auth headers strictly per request.
type ProviderAuthRequest struct {
	Version     int    `json:"version"`
	ThreadID    string `json:"thread_id"`
	Generation  int64  `json:"generation"`
	Confinement string `json:"confinement"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Upgrade     string `json:"upgrade,omitempty"`
}

// ProviderAuthResponse is returned by Node's ContainerIngress `/authorize-provider` endpoint.
type ProviderAuthResponse struct {
	Allowed         bool              `json:"allowed"`
	DenyStatus      int               `json:"deny_status,omitempty"`
	DenyReason      string            `json:"deny_reason,omitempty"`
	InjectHeaders   map[string]string `json:"inject_headers,omitempty"`
	StripHeaders    []string          `json:"strip_headers,omitempty"`
	UpstreamBaseURL string            `json:"upstream_base_url,omitempty"`
}

type policyCategory string

const (
	policyCategoryConnect         policyCategory = "connect"
	policyCategoryProviderGateway policyCategory = "provider_gateway"
	policyCategoryGitGateway      policyCategory = "git_gateway"
)

type trackedItem struct {
	category policyCategory
	host     string
	conn     net.Conn
	cancel   context.CancelFunc
}

// EgressPolicy holds a thread container's live allowlist, provider gateway hosts, and Git gateway hosts.
type EgressPolicy struct {
	mu           sync.RWMutex
	allowedHosts map[string]struct{}
	gatewayHosts map[string]struct{}
	gitHosts     map[string]struct{}
	active       map[*trackedItem]struct{}
}

func NewEgressPolicy(allowed, gateway, gitHosts []string) *EgressPolicy {
	p := &EgressPolicy{
		allowedHosts: make(map[string]struct{}),
		gatewayHosts: make(map[string]struct{}),
		gitHosts:     make(map[string]struct{}),
		active:       make(map[*trackedItem]struct{}),
	}
	p.Update(allowed, gateway, gitHosts)
	return p
}

func (p *EgressPolicy) Update(allowed, gateway, gitHosts []string) {
	nextAllowed := make(map[string]struct{}, len(allowed))
	for _, h := range allowed {
		h = normalizeHost(h)
		if h != "" {
			nextAllowed[h] = struct{}{}
		}
	}
	nextGateway := make(map[string]struct{}, len(gateway))
	for _, h := range gateway {
		h = normalizeHost(h)
		if h != "" {
			nextGateway[h] = struct{}{}
		}
	}
	nextGit := make(map[string]struct{}, len(gitHosts))
	for _, h := range gitHosts {
		h = normalizeHost(h)
		if h != "" {
			nextGit[h] = struct{}{}
		}
	}

	var toClose []*trackedItem
	p.mu.Lock()
	p.allowedHosts = nextAllowed
	p.gatewayHosts = nextGateway
	p.gitHosts = nextGit
	for item := range p.active {
		keep := false
		switch item.category {
		case policyCategoryConnect:
			keep = !hostMatchesSet(item.host, nextGateway) &&
				!hostMatchesSet(item.host, nextGit) &&
				hostMatchesSet(item.host, nextAllowed)
		case policyCategoryProviderGateway:
			keep = hostMatchesSet(item.host, nextGateway)
		case policyCategoryGitGateway:
			keep = hostMatchesSet(item.host, nextGit)
		}
		if !keep {
			toClose = append(toClose, item)
			delete(p.active, item)
		}
	}
	p.mu.Unlock()

	for _, item := range toClose {
		if item.cancel != nil {
			item.cancel()
		}
		if item.conn != nil {
			_ = item.conn.Close()
		}
	}
}

func (p *EgressPolicy) IsGatewayHost(host string) bool {
	host = normalizeHost(host)
	p.mu.RLock()
	defer p.mu.RUnlock()
	return hostMatchesSet(host, p.gatewayHosts)
}

func (p *EgressPolicy) IsGitHost(host string) bool {
	host = normalizeHost(host)
	p.mu.RLock()
	defer p.mu.RUnlock()
	return hostMatchesSet(host, p.gitHosts)
}

func (p *EgressPolicy) IsAllowedConnectHost(host string) bool {
	host = normalizeHost(host)
	p.mu.RLock()
	defer p.mu.RUnlock()
	// Hard invariant: provider gateway hosts AND Git gateway hosts are NEVER reachable via generic CONNECT.
	if hostMatchesSet(host, p.gatewayHosts) || hostMatchesSet(host, p.gitHosts) {
		return false
	}
	return hostMatchesSet(host, p.allowedHosts)
}

func categoryAndHostFromKey(host string) (policyCategory, string) {
	if strings.HasPrefix(host, "git:") {
		return policyCategoryGitGateway, normalizeHost(strings.TrimPrefix(host, "git:"))
	}
	return policyCategoryConnect, normalizeHost(host)
}

func (p *EgressPolicy) Track(host string, c net.Conn) func() {
	cat, h := categoryAndHostFromKey(host)
	return p.TrackCategory(cat, h, c)
}

func (p *EgressPolicy) TrackCancel(host string, cancel context.CancelFunc) func() {
	cat, h := categoryAndHostFromKey(host)
	return p.TrackCancelCategory(cat, h, cancel)
}

func (p *EgressPolicy) TrackCategory(cat policyCategory, host string, c net.Conn) func() {
	return p.trackItem(&trackedItem{category: cat, host: normalizeHost(host), conn: c})
}

func (p *EgressPolicy) TrackCancelCategory(cat policyCategory, host string, cancel context.CancelFunc) func() {
	return p.trackItem(&trackedItem{category: cat, host: normalizeHost(host), cancel: cancel})
}

func (p *EgressPolicy) trackItem(item *trackedItem) func() {
	p.mu.Lock()
	p.active[item] = struct{}{}
	p.mu.Unlock()
	return func() {
		p.mu.Lock()
		delete(p.active, item)
		p.mu.Unlock()
	}
}

func (p *EgressPolicy) CloseAll() {
	p.mu.Lock()
	items := make([]*trackedItem, 0, len(p.active))
	for item := range p.active {
		items = append(items, item)
	}
	p.active = make(map[*trackedItem]struct{})
	p.mu.Unlock()
	for _, item := range items {
		if item.cancel != nil {
			item.cancel()
		}
		if item.conn != nil {
			_ = item.conn.Close()
		}
	}
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	return h
}

func hostMatchesSet(host string, set map[string]struct{}) bool {
	if _, ok := set[host]; ok {
		return true
	}
	for pattern := range set {
		if strings.HasPrefix(pattern, "*.") {
			suffix := pattern[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		}
	}
	return false
}

// EgressProxy handles container HTTP proxy / CONNECT / scoped-TLS gateway streams completely off Node's event loop.
type EgressProxy struct {
	ThreadID        string
	Generation      int64
	CA              *containerbridge.EphemeralCA
	Policy          *EgressPolicy
	Dialer          *net.Dialer
	Authorize       func(ctx context.Context, req ProviderAuthRequest) (ProviderAuthResponse, error)
	OnBlockedHost   func(host string, port int, reason string)
	UpstreamClient  *http.Client
	UpstreamDialTLS func(ctx context.Context, network, addr, serverName string) (net.Conn, error)

	clientOnce    sync.Once
	defaultClient *http.Client
}

// closeNotifyConn wraps an upstream net.Conn so that when Go's net/http readLoop closes the
// upstream connection on TCP RST/EOF without a response (before persistConn.mapRoundTripError
// blocks waiting on <-pc.writeLoopDone), we immediately invoke onClose (interrupting db.Read).
type closeNotifyConn struct {
	net.Conn
	mu      sync.Mutex
	closed  bool
	onClose func()
}

func (c *closeNotifyConn) SetOnClose(fn func()) (alreadyClosed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return true
	}
	c.onClose = fn
	return false
}

func (c *closeNotifyConn) ClearOnClose() {
	c.mu.Lock()
	c.onClose = nil
	c.mu.Unlock()
}

func (c *closeNotifyConn) Close() error {
	c.mu.Lock()
	wasClosed := c.closed
	c.closed = true
	fn := c.onClose
	c.onClose = nil
	c.mu.Unlock()
	err := c.Conn.Close()
	if !wasClosed && fn != nil {
		fn()
	}
	return err
}

func wrapTransportWithCloseNotify(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	tr, ok := base.(*http.Transport)
	if !ok || tr == nil {
		return base
	}
	cloned := tr.Clone()
	origDial := cloned.DialContext
	if origDial == nil {
		d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		origDial = d.DialContext
	}
	cloned.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := origDial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if _, already := c.(*closeNotifyConn); already {
			return c, nil
		}
		return &closeNotifyConn{Conn: c}, nil
	}
	if origDialTLS := cloned.DialTLSContext; origDialTLS != nil {
		cloned.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := origDialTLS(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if _, already := c.(*closeNotifyConn); already {
				return c, nil
			}
			return &closeNotifyConn{Conn: c}, nil
		}
	}
	return cloned
}

// attachCloseNotifyTrace links the active upstream connection's Close() to db.Close() during
// upClient.Do so an upstream TCP RST without a response immediately unblocks Go's HTTP/1 writeLoop.
// Caller MUST invoke the returned cleanup func right after upClient.Do returns.
func attachCloseNotifyTrace(req *http.Request, db *detachableBody) (*http.Request, func()) {
	if db == nil {
		return req, func() {}
	}
	var (
		mu       sync.Mutex
		tracked  *closeNotifyConn
		detached bool
	)
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			var cnc *closeNotifyConn
			switch c := info.Conn.(type) {
			case *closeNotifyConn:
				cnc = c
			case interface{ NetConn() net.Conn }:
				cnc, _ = c.NetConn().(*closeNotifyConn)
			}
			if cnc == nil {
				return
			}
			mu.Lock()
			if detached {
				mu.Unlock()
				return
			}
			tracked = cnc
			mu.Unlock()
			if cnc.SetOnClose(func() {
				_ = db.Close()
			}) {
				_ = db.Close()
			}
		},
	}
	cleanup := func() {
		mu.Lock()
		detached = true
		cnc := tracked
		tracked = nil
		mu.Unlock()
		if cnc != nil {
			cnc.ClearOnClose()
		}
	}
	return req.WithContext(httptrace.WithClientTrace(req.Context(), trace)), cleanup
}

func (ep *EgressProxy) upstreamClient() *http.Client {
	ep.clientOnce.Do(func() {
		if ep.UpstreamClient != nil {
			cloned := *ep.UpstreamClient
			cloned.Transport = wrapTransportWithCloseNotify(cloned.Transport)
			ep.defaultClient = &cloned
			return
		}
		dialer := ep.Dialer
		if dialer == nil {
			dialer = containerbridge.NewPinnedDialer(15*time.Second, nil)
		}
		tr := wrapTransportWithCloseNotify(&http.Transport{
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     false,
			MaxIdleConns:          32,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 0, // streaming SSE responses may wait on long prompts
		})
		ep.defaultClient = &http.Client{
			Transport: tr,
			// Never follow redirects automatically: prevents redirect-based auth leakage or SSRF.
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	})
	return ep.defaultClient
}

// resettableLimitReader wraps an io.Reader with a dynamically toggleable byte cap so ONE persistent
// bufio.Reader can cap HTTP request headers while keeping Go's native req.Body and keep-alive framing intact.
type resettableLimitReader struct {
	r         io.Reader
	remaining int64 // < 0 means unlimited
}

func newResettableLimitReader(r io.Reader) *resettableLimitReader {
	return &resettableLimitReader{r: r, remaining: -1}
}

func (l *resettableLimitReader) SetLimit(n int64) {
	if n < 0 {
		n = 0
	}
	l.remaining = n
}

func (l *resettableLimitReader) SetUnlimited() {
	l.remaining = -1
}

func (l *resettableLimitReader) Read(p []byte) (int, error) {
	if l.remaining < 0 {
		return l.r.Read(p)
	}
	if l.remaining == 0 {
		return 0, errHeaderLimitExceeded
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}

func findHeaderEnd(buf []byte) int {
	pos := 0
	for pos < len(buf) {
		nl := bytes.IndexByte(buf[pos:], '\n')
		if nl < 0 {
			return -1
		}
		line := buf[pos : pos+nl+1]
		pos += nl + 1
		if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
			return pos
		}
	}
	return -1
}

// checkRawHeaderSmuggling inspects the raw HTTP/1.1 header block BEFORE http.ReadRequest runs
// (because Go's http.ReadRequest silently strips Content-Length when Transfer-Encoding: chunked is present).
func checkRawHeaderSmuggling(head []byte) error {
	lines := bytes.Split(head, []byte("\n"))
	if len(lines) < 2 {
		return errors.New("malformed HTTP request")
	}
	hasCL := false
	hasTE := false
	clCount := 0
	for i := 1; i < len(lines); i++ {
		line := bytes.TrimSuffix(lines[i], []byte("\r"))
		if len(line) == 0 {
			break
		}
		// Reject obs-fold (obsolete line folding starting with SP/HTAB).
		if line[0] == ' ' || line[0] == '\t' {
			return errors.New("obsolete header folding rejected")
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			return errors.New("malformed HTTP header line")
		}
		rawName := line[:colon]
		if bytes.ContainsAny(rawName, " \t") {
			return errors.New("whitespace before header colon rejected")
		}
		name := strings.ToLower(string(rawName))
		switch name {
		case "content-length":
			hasCL = true
			clCount++
		case "transfer-encoding":
			hasTE = true
		}
	}
	if hasCL && hasTE {
		return errors.New("smuggled request: simultaneous Content-Length and Transfer-Encoding")
	}
	if clCount > 1 {
		return errors.New("smuggled request: duplicate Content-Length headers")
	}
	return nil
}

// readBoundedRequest reads an HTTP/1.1 request head from a single persistent bufio.Reader over a
// resettableLimitReader: caps header bytes at maxProxyHeaderBytes, checks raw headers for CL+TE
// smuggling BEFORE http.ReadRequest, lifts the cap for the body, and keeps native req.Body intact.
func readBoundedRequest(conn net.Conn, tbr *bufio.Reader, lr *resettableLimitReader) (*http.Request, error) {
	if conn != nil {
		_ = conn.SetReadDeadline(time.Now().Add(proxyHeaderTimeout))
		defer conn.SetReadDeadline(time.Time{})
	}
	defer lr.SetUnlimited()

	for {
		avail := tbr.Buffered()
		if avail > 0 {
			peekN := avail
			if peekN > maxProxyHeaderBytes {
				peekN = maxProxyHeaderBytes
			}
			buf, err := tbr.Peek(peekN)
			if idx := findHeaderEnd(buf); idx >= 0 {
				if smuggleErr := checkRawHeaderSmuggling(buf[:idx]); smuggleErr != nil {
					return nil, smuggleErr
				}
				lr.SetUnlimited()
				return http.ReadRequest(tbr)
			}
			if avail >= maxProxyHeaderBytes {
				return nil, errHeaderLimitExceeded
			}
			if err != nil {
				return nil, err
			}
		}
		if avail+1 > maxProxyHeaderBytes {
			return nil, errHeaderLimitExceeded
		}
		lr.SetLimit(int64(maxProxyHeaderBytes - avail))
		if _, err := tbr.Peek(avail + 1); err != nil {
			return nil, err
		}
	}
}

// drainAndCloseBody drains at most maxDrain unread body bytes so keep-alive framing stays synced.
// CRITICAL: It ONLY calls body.Close() when EOF is reached within maxDrain; if the client stalls
// or exceeds maxDrain, it returns false WITHOUT calling body.Close() (because (*http.body).Close()
// would unboundedly drain the rest of the body before closing the connection).
func drainAndCloseBody(conn net.Conn, body io.ReadCloser, maxDrain int64) bool {
	if body == nil || body == http.NoBody {
		return true
	}
	if conn != nil {
		_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		defer conn.SetReadDeadline(time.Time{})
	}
	n, err := io.Copy(io.Discard, io.LimitReader(body, maxDrain+1))
	if err != nil || n > maxDrain {
		return false
	}
	return body.Close() == nil
}

// HandleConn serves one proxied connection coming from container 127.0.0.1:18080 over the bulk yamux lane.
func (ep *EgressProxy) HandleConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	lr := newResettableLimitReader(client)
	br := bufio.NewReaderSize(lr, maxProxyHeaderBytes+4096)
	req, err := readBoundedRequest(client, br, lr)
	if err != nil {
		return
	}
	if req.Method == http.MethodConnect {
		ep.handleConnect(ctx, client, br, req)
		return
	}
	ep.handlePlainHTTP(ctx, client, req)
}

func (ep *EgressProxy) handleConnect(ctx context.Context, client net.Conn, br *bufio.Reader, req *http.Request) {
	host, portStr, err := net.SplitHostPort(req.Host)
	if err != nil {
		host = req.Host
		portStr = "443"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		writeProxyError(client, http.StatusBadRequest, "invalid CONNECT target")
		return
	}
	host = normalizeHost(host)
	if host == "" {
		writeProxyError(client, http.StatusBadRequest, "missing host")
		return
	}

	// 1. Provider gateway-only hosts: terminate scoped TLS inside broker, authorize per request with Node,
	// strip container auth, inject host auth, stream SSE/WebSocket bytes directly upstream.
	if ep.Policy.IsGatewayHost(host) {
		if port != 443 {
			ep.notifyBlocked(host, port, "gateway_non_443")
			writeProxyError(client, http.StatusForbidden, "provider host allowed only on port 443")
			return
		}
		ep.handleScopedTLSGateway(ctx, client, br, host)
		return
	}

	// 2. General allowlisted HTTPS egress: check allowlist (explicitly excluding gitHosts too),
	// enforce SNI == CONNECT host, pin IP via SafeDialer.
	if !ep.Policy.IsAllowedConnectHost(host) {
		ep.notifyBlocked(host, port, "egress_not_allowed")
		writeProxyError(client, http.StatusForbidden, "host blocked by container egress policy")
		return
	}
	if port != 443 {
		ep.notifyBlocked(host, port, "non_443_connect")
		writeProxyError(client, http.StatusForbidden, "CONNECT allowed only on port 443")
		return
	}

	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// Enforce SNI-to-CONNECT host pinning (A6): defeats shared-CDN smuggling to provider hosts.
	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
	helloBytes, sni, err := containerbridge.ReadClientHelloRecord(br)
	_ = client.SetReadDeadline(time.Time{})
	if err != nil {
		ep.notifyBlocked(host, port, "sni_invalid_or_missing")
		return
	}
	if normalizeHost(sni) != host {
		ep.notifyBlocked(host, port, "sni_mismatch:"+sni)
		return
	}

	dialer := ep.Dialer
	if dialer == nil {
		dialer = containerbridge.NewPinnedDialer(15*time.Second, nil)
	}
	// Track client + dial context BEFORE dialing so revoking a host mid-dial aborts immediately.
	dialCtx, cancelDial := context.WithCancel(ctx)
	defer cancelDial()
	untrackDial := ep.Policy.TrackCancel(host, cancelDial)
	untrackClient := ep.Policy.Track(host, client)
	defer untrackDial()
	defer untrackClient()

	// Re-check allowlist after registration so a concurrent revocation cannot race between check and track.
	if !ep.Policy.IsAllowedConnectHost(host) {
		ep.notifyBlocked(host, port, "egress_revoked")
		return
	}

	upstream, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(host, portStr))
	if err != nil {
		ep.notifyBlocked(host, port, "dial_blocked_or_failed")
		return
	}
	defer upstream.Close()
	untrackUpstream := ep.Policy.Track(host, upstream)
	defer untrackUpstream()

	if _, err := upstream.Write(helloBytes); err != nil {
		return
	}
	spliceConns(upstream, &bufferedConn{Conn: client, r: br})
}

func (ep *EgressProxy) handleScopedTLSGateway(ctx context.Context, client net.Conn, br *bufio.Reader, host string) {
	if ep.CA == nil {
		writeProxyError(client, http.StatusBadGateway, "ephemeral CA unavailable")
		return
	}
	leaf, err := ep.CA.LeafFor(host)
	if err != nil {
		writeProxyError(client, http.StatusBadGateway, "failed to mint leaf cert")
		return
	}
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	tlsConn := tls.Server(&bufferedConn{Conn: client, r: br}, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	})
	hsCtx, cancelHS := context.WithTimeout(ctx, tlsHandshakeTimeout)
	err = tlsConn.HandshakeContext(hsCtx)
	cancelHS()
	if err != nil {
		return
	}
	defer tlsConn.Close()
	// Require non-empty matching SNI on scoped-TLS gateway too (prevents SNI-less / mismatched probes).
	sni := normalizeHost(tlsConn.ConnectionState().ServerName)
	if sni == "" || sni != host {
		ep.notifyBlocked(host, 443, "gateway_sni_mismatch:"+sni)
		return
	}
	untrack := ep.Policy.TrackCategory(policyCategoryProviderGateway, host, tlsConn)
	defer untrack()
	// Re-check gateway allowlist immediately after Track to close the handshake-vs-revocation race.
	if !ep.Policy.IsGatewayHost(host) {
		ep.notifyBlocked(host, 443, "gateway_revoked")
		return
	}

	lr := newResettableLimitReader(tlsConn)
	tbr := bufio.NewReaderSize(lr, maxProxyHeaderBytes+4096)
	upClient := ep.upstreamClient()

	for {
		req, err := readBoundedRequest(tlsConn, tbr, lr)
		if err != nil {
			return
		}
		if isWebSocketUpgradeAttempt(req) {
			ep.handleGatewayWebSocket(ctx, host, req, tlsConn, tbr)
			return
		}
		closed, err := ep.forwardGatewayRequest(ctx, host, req, tlsConn, upClient)
		if err != nil || closed || req.Close {
			return
		}
	}
}

func headerContainsToken(h http.Header, key, token string) bool {
	for _, val := range h.Values(key) {
		for _, part := range strings.Split(val, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func isWebSocketUpgradeAttempt(req *http.Request) bool {
	return headerContainsToken(req.Header, "Connection", "upgrade") || req.Header.Get("Upgrade") != ""
}

func computeWebSocketAccept(clientKey string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, clientKey)
	_, _ = io.WriteString(h, wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func validateWebSocketKey(key string) bool {
	if len(key) != 24 {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(key)
	return err == nil && len(decoded) == 16
}

func hostHeaderMatchesGateway(reqHost, gatewayHost string) bool {
	h := normalizeHost(reqHost)
	if h == gatewayHost {
		return true
	}
	hostPart, portPart, err := net.SplitHostPort(reqHost)
	if err != nil {
		return false
	}
	return normalizeHost(hostPart) == gatewayHost && portPart == "443"
}

func (ep *EgressProxy) handleGatewayWebSocket(
	ctx context.Context,
	host string,
	inReq *http.Request,
	tlsConn net.Conn,
	tbr *bufio.Reader,
) {
	// Strict RFC 6455 upgrade validation.
	if inReq.Method != http.MethodGet {
		_ = writeHTTPResponse(tlsConn, http.StatusForbidden, "websocket upgrade requires GET")
		return
	}
	upgrades := inReq.Header.Values("Upgrade")
	if len(upgrades) != 1 || !strings.EqualFold(strings.TrimSpace(upgrades[0]), "websocket") {
		_ = writeHTTPResponse(tlsConn, http.StatusForbidden, "only single Upgrade: websocket is allowed")
		return
	}
	if !headerContainsToken(inReq.Header, "Connection", "upgrade") {
		_ = writeHTTPResponse(tlsConn, http.StatusBadRequest, "missing Connection: Upgrade header")
		return
	}
	versions := inReq.Header.Values("Sec-WebSocket-Version")
	if len(versions) != 1 || strings.TrimSpace(versions[0]) != "13" {
		_ = writeHTTPResponse(tlsConn, http.StatusBadRequest, "Sec-WebSocket-Version must be 13")
		return
	}
	keys := inReq.Header.Values("Sec-WebSocket-Key")
	if len(keys) != 1 || !validateWebSocketKey(strings.TrimSpace(keys[0])) {
		_ = writeHTTPResponse(tlsConn, http.StatusBadRequest, "invalid Sec-WebSocket-Key")
		return
	}
	clientKey := strings.TrimSpace(keys[0])
	if !hostHeaderMatchesGateway(inReq.Host, host) {
		_ = writeHTTPResponse(tlsConn, http.StatusForbidden, "Host header mismatch")
		return
	}
	if inReq.ContentLength > 0 || len(inReq.TransferEncoding) > 0 {
		_ = writeHTTPResponse(tlsConn, http.StatusBadRequest, "websocket upgrade must not carry a request body")
		return
	}

	if ep.Authorize == nil {
		_ = writeHTTPResponse(tlsConn, http.StatusForbidden, "provider authorization unavailable")
		return
	}
	_, authPath, pathErr := buildGatewayTargetURL(host, "", inReq.URL)
	if pathErr != nil {
		_ = writeHTTPResponse(tlsConn, http.StatusBadRequest, pathErr.Error())
		return
	}

	authResp, err := ep.Authorize(ctx, ProviderAuthRequest{
		Version:     containerbridge.IngressProtocolVersion,
		ThreadID:    ep.ThreadID,
		Generation:  ep.Generation,
		Confinement: "container",
		Host:        host,
		Method:      inReq.Method,
		Path:        authPath,
		Upgrade:     "websocket",
	})
	if err != nil {
		_ = writeHTTPResponse(tlsConn, http.StatusBadGateway, "provider authorization failed")
		return
	}
	if !authResp.Allowed {
		status := authResp.DenyStatus
		if status == 0 {
			status = http.StatusForbidden
		}
		reason := authResp.DenyReason
		if reason == "" {
			reason = "websocket upgrade denied by policy"
		}
		_ = writeHTTPResponse(tlsConn, status, reason)
		return
	}

	targetURLStr, _, urlErr := buildGatewayTargetURL(host, authResp.UpstreamBaseURL, inReq.URL)
	if urlErr != nil {
		_ = writeHTTPResponse(tlsConn, http.StatusBadRequest, urlErr.Error())
		return
	}
	targetURL, err := url.Parse(targetURLStr)
	if err != nil {
		_ = writeHTTPResponse(tlsConn, http.StatusBadRequest, "invalid upstream target URL")
		return
	}
	if targetURL.Scheme != "https" && ep.UpstreamDialTLS == nil {
		_ = writeHTTPResponse(tlsConn, http.StatusBadGateway, "websocket upstream requires https")
		return
	}
	targetHost := targetURL.Hostname()
	targetPort := targetURL.Port()
	if targetPort == "" {
		targetPort = "443"
	}

	dialCtx, cancelDial := context.WithTimeout(ctx, wsHandshakeTimeout)
	defer cancelDial()
	untrackDial := ep.Policy.TrackCancelCategory(policyCategoryProviderGateway, host, cancelDial)
	defer untrackDial()
	if !ep.Policy.IsGatewayHost(host) {
		_ = writeHTTPResponse(tlsConn, http.StatusForbidden, "gateway host revoked")
		return
	}

	var upConn net.Conn
	if ep.UpstreamDialTLS != nil {
		upConn, err = ep.UpstreamDialTLS(dialCtx, "tcp", net.JoinHostPort(targetHost, targetPort), targetHost)
	} else {
		dialer := ep.Dialer
		if dialer == nil {
			dialer = containerbridge.NewPinnedDialer(15*time.Second, nil)
		}
		rawUp, derr := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(targetHost, targetPort))
		if derr != nil {
			err = derr
		} else {
			tlsUp := tls.Client(rawUp, &tls.Config{
				ServerName: targetHost,
				NextProtos: []string{"http/1.1"},
				MinVersion: tls.VersionTLS12,
			})
			if herr := tlsUp.HandshakeContext(dialCtx); herr != nil {
				_ = rawUp.Close()
				err = herr
			} else {
				upConn = tlsUp
			}
		}
	}
	if err != nil {
		_ = writeHTTPResponse(tlsConn, http.StatusBadGateway, "upstream websocket dial failed")
		return
	}
	defer upConn.Close()

	untrackUp := ep.Policy.TrackCategory(policyCategoryProviderGateway, host, upConn)
	defer untrackUp()
	if !ep.Policy.IsGatewayHost(host) {
		_ = writeHTTPResponse(tlsConn, http.StatusForbidden, "gateway host revoked")
		return
	}

	upReq, err := http.NewRequestWithContext(dialCtx, http.MethodGet, targetURLStr, nil)
	if err != nil {
		_ = writeHTTPResponse(tlsConn, http.StatusBadRequest, "invalid upstream websocket request")
		return
	}
	copyHeaders(upReq.Header, inReq.Header)
	upReq.Header.Del("Authorization")
	upReq.Header.Del("Cookie")
	upReq.Header.Del("X-Api-Key")
	upReq.Header.Del("Proxy-Authorization")
	upReq.Header.Del("Proxy-Connection")
	for _, h := range authResp.StripHeaders {
		upReq.Header.Del(h)
	}
	upReq.Header.Set("Upgrade", "websocket")
	upReq.Header.Set("Connection", "Upgrade")
	upReq.Header.Set("Sec-WebSocket-Key", clientKey)
	upReq.Header.Set("Sec-WebSocket-Version", "13")
	if v := inReq.Header.Values("Sec-WebSocket-Protocol"); len(v) > 0 {
		upReq.Header["Sec-WebSocket-Protocol"] = append([]string(nil), v...)
	}
	if v := inReq.Header.Values("Sec-WebSocket-Extensions"); len(v) > 0 {
		upReq.Header["Sec-WebSocket-Extensions"] = append([]string(nil), v...)
	}
	for k, v := range authResp.InjectHeaders {
		upReq.Header.Set(k, v)
	}

	_ = upConn.SetDeadline(time.Now().Add(wsHandshakeTimeout))
	if err := upReq.Write(upConn); err != nil {
		_ = writeHTTPResponse(tlsConn, http.StatusBadGateway, "failed to write upstream websocket upgrade")
		return
	}
	// Cap upstream WebSocket response header bytes at maxProxyHeaderBytes before http.ReadResponse.
	upLR := newResettableLimitReader(upConn)
	upBR := bufio.NewReaderSize(upLR, maxProxyHeaderBytes+4096)
	resp, err := readBoundedResponse(upConn, upBR, upLR, upReq)
	if err != nil {
		_ = writeHTTPResponse(tlsConn, http.StatusBadGateway, "failed to read upstream websocket response")
		return
	}
	_ = upConn.SetDeadline(time.Time{})

	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer resp.Body.Close()
		_ = writeStreamedResponse(tlsConn, http.MethodGet, resp, true)
		return
	}

	// Reject duplicate or mismatched Upgrade / Sec-WebSocket-Accept handshake headers.
	upUpgrades := resp.Header.Values("Upgrade")
	upAccepts := resp.Header.Values("Sec-WebSocket-Accept")
	if len(upUpgrades) != 1 || !strings.EqualFold(strings.TrimSpace(upUpgrades[0]), "websocket") ||
		!headerContainsToken(resp.Header, "Connection", "upgrade") ||
		len(upAccepts) != 1 || strings.TrimSpace(upAccepts[0]) != computeWebSocketAccept(clientKey) {
		_ = resp.Body.Close()
		_ = writeHTTPResponse(tlsConn, http.StatusBadGateway, "invalid upstream websocket handshake")
		return
	}

	var respHead bytes.Buffer
	respHead.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	if err := resp.Header.Write(&respHead); err != nil {
		return
	}
	respHead.WriteString("\r\n")
	if _, err := tlsConn.Write(respHead.Bytes()); err != nil {
		return
	}

	_ = tlsConn.SetDeadline(time.Time{})
	spliceConns(&bufferedConn{Conn: upConn, r: upBR}, &bufferedConn{Conn: tlsConn, r: tbr})
}

// buildGatewayTargetURL rebuilds the upstream URL strictly from parsed path and query components,
// rejecting opaque URLs, missing leading slashes, path traversal, or encoded `?`/`#` differentials
// so what Node authorizes matches the upstream request path byte-for-byte.
func buildGatewayTargetURL(host, upstreamBaseURL string, inURL *url.URL) (string, string, error) {
	if inURL == nil || inURL.Opaque != "" {
		return "", "", errors.New("opaque request URL rejected")
	}
	reqPath := inURL.Path
	escapedPath := inURL.EscapedPath()
	if reqPath == "" || !strings.HasPrefix(reqPath, "/") ||
		strings.ContainsAny(reqPath, "?#\r\n\x00") ||
		strings.ContainsAny(escapedPath, "?#\r\n\x00") {
		return "", "", errors.New("invalid request path")
	}
	if strings.Contains(reqPath, "..") || strings.Contains(strings.ToLower(escapedPath), "%2e%2e") {
		return "", "", errors.New("path traversal rejected")
	}
	base := &url.URL{Scheme: "https", Host: host}
	if upstreamBaseURL != "" {
		parsed, err := url.Parse(upstreamBaseURL)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
			return "", "", errors.New("invalid upstream base URL")
		}
		base = parsed
	}
	basePath := strings.TrimRight(base.Path, "/")
	out := &url.URL{
		Scheme:   base.Scheme,
		Host:     base.Host,
		Path:     basePath + reqPath,
		RawPath:  basePath + escapedPath,
		RawQuery: inURL.RawQuery,
	}
	authPath := escapedPath
	if inURL.RawQuery != "" {
		authPath = escapedPath + "?" + inURL.RawQuery
	}
	return out.String(), authPath, nil
}

// readBoundedResponse bounds upstream HTTP/1.1 response header bytes before http.ReadResponse
// so a hostile/misbehaving upstream cannot OOM the broker during a WebSocket handshake.
func readBoundedResponse(_ net.Conn, br *bufio.Reader, lr *resettableLimitReader, req *http.Request) (*http.Response, error) {
	defer lr.SetUnlimited()
	for {
		avail := br.Buffered()
		if avail > 0 {
			peekN := avail
			if peekN > maxProxyHeaderBytes {
				peekN = maxProxyHeaderBytes
			}
			buf, err := br.Peek(peekN)
			if idx := findHeaderEnd(buf); idx >= 0 {
				lr.SetUnlimited()
				return http.ReadResponse(br, req)
			}
			if avail >= maxProxyHeaderBytes {
				return nil, errHeaderLimitExceeded
			}
			if err != nil {
				return nil, err
			}
		}
		if avail+1 > maxProxyHeaderBytes {
			return nil, errHeaderLimitExceeded
		}
		lr.SetLimit(int64(maxProxyHeaderBytes - avail))
		if _, err := br.Peek(avail + 1); err != nil {
			return nil, err
		}
	}
}

// detachableBody lets http.Transport read from inReq.Body without calling inReq.Body.Close()
// directly and WITHOUT holding any mutex across blocking Read() calls.
//   - Applies a rolling idle read deadline on every client body Read so stalled uploads cannot
//     pin goroutines indefinitely across plain HTTP, provider gateway, and Git gateway.
//   - Close() (invoked by http.Transport on dial failure or upstream TCP reset without response)
//     immediately interrupts any active client Read via conn.SetReadDeadline(time.Now()) so
//     Go's HTTP/1 writeLoop unblocks right away.
//   - WaitQuick() lets forwardGatewayRequest check whether the body already finished without
//     prematurely interrupting writeLoop (which would cause Transport to pc.close() and truncate
//     a large early 401/413 response body); Detach() runs AFTER resp.Body is fully streamed.
type detachableBody struct {
	r               io.Reader
	conn            net.Conn
	idleReadTimeout time.Duration

	mu          sync.Mutex
	detached    bool
	interrupted bool
	inRead      bool
	readDone    chan struct{}
	sawEOF      bool
	eofCh       chan struct{}
	eofClosed   bool
}

func newDetachableBody(r io.Reader, conn net.Conn, idleReadTimeout time.Duration) *detachableBody {
	if idleReadTimeout <= 0 {
		idleReadTimeout = clientBodyIdleReadTimeout
	}
	return &detachableBody{
		r:               r,
		conn:            conn,
		idleReadTimeout: idleReadTimeout,
		eofCh:           make(chan struct{}),
	}
}

func (d *detachableBody) markEOFLocked() {
	if !d.eofClosed {
		d.eofClosed = true
		close(d.eofCh)
	}
}

func (d *detachableBody) Read(p []byte) (int, error) {
	d.mu.Lock()
	if d.detached {
		sawEOF := d.sawEOF
		d.mu.Unlock()
		if sawEOF {
			return 0, io.EOF
		}
		return 0, io.ErrUnexpectedEOF
	}
	d.inRead = true
	doneCh := make(chan struct{})
	d.readDone = doneCh
	if d.conn != nil && d.idleReadTimeout > 0 {
		_ = d.conn.SetReadDeadline(time.Now().Add(d.idleReadTimeout))
	}
	d.mu.Unlock()

	n, err := d.r.Read(p)

	d.mu.Lock()
	if errors.Is(err, io.EOF) {
		d.sawEOF = true
		d.markEOFLocked()
		if d.conn != nil && !d.interrupted {
			_ = d.conn.SetReadDeadline(time.Time{})
		}
	}
	d.inRead = false
	d.readDone = nil
	close(doneCh)
	detached := d.detached
	interrupted := d.interrupted
	sawEOF := d.sawEOF
	d.mu.Unlock()

	// Never turn an aborted/interrupted partial read into io.EOF: Go's transferWriter would emit
	// a synthetic `0\r\n\r\n` terminator for an aborted chunked upload.
	if (detached || interrupted) && !sawEOF {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

func (d *detachableBody) Close() error {
	d.mu.Lock()
	d.detached = true
	d.markEOFLocked()
	if d.inRead && !d.sawEOF {
		d.interrupted = true
		if d.conn != nil {
			_ = d.conn.SetReadDeadline(time.Now())
		}
	}
	d.mu.Unlock()
	return nil
}

// WaitQuick checks whether the body reaches EOF/detached within grace WITHOUT interrupting writeLoop
// (preserving the upstream connection while streaming a large early 401/413 response body).
// Only detaches and returns stillReading=false when (d.sawEOF || d.detached) && !d.inRead; if the
// client is still uploading or paused, it returns (true, d.interrupted) without setting d.detached.
func (d *detachableBody) WaitQuick(grace time.Duration) (stillReading bool, interrupted bool) {
	d.mu.Lock()
	if (d.sawEOF || d.detached) && !d.inRead {
		d.detached = true
		d.markEOFLocked()
		interrupted = d.interrupted
		if d.conn != nil && !interrupted {
			_ = d.conn.SetReadDeadline(time.Time{})
		}
		d.mu.Unlock()
		return false, interrupted
	}
	eofCh := d.eofCh
	d.mu.Unlock()

	if grace > 0 {
		timer := time.NewTimer(grace)
		select {
		case <-eofCh:
			timer.Stop()
		case <-timer.C:
			d.mu.Lock()
			interrupted = d.interrupted
			done := (d.sawEOF || d.detached) && !d.inRead
			if done {
				d.detached = true
				d.markEOFLocked()
				if d.conn != nil && !interrupted {
					_ = d.conn.SetReadDeadline(time.Time{})
				}
			}
			d.mu.Unlock()
			return !done, interrupted
		}
	}

	d.mu.Lock()
	if (d.sawEOF || d.detached) && !d.inRead {
		d.detached = true
		d.markEOFLocked()
		interrupted = d.interrupted
		if d.conn != nil && !interrupted {
			_ = d.conn.SetReadDeadline(time.Time{})
		}
		d.mu.Unlock()
		return false, interrupted
	}
	doneCh := d.readDone
	interrupted = d.interrupted
	d.mu.Unlock()

	if doneCh != nil && grace > 0 {
		timer := time.NewTimer(grace)
		select {
		case <-doneCh:
			timer.Stop()
		case <-timer.C:
		}
		d.mu.Lock()
		interrupted = d.interrupted
		if (d.sawEOF || d.detached) && !d.inRead {
			d.detached = true
			d.markEOFLocked()
			if d.conn != nil && !interrupted {
				_ = d.conn.SetReadDeadline(time.Time{})
			}
			d.mu.Unlock()
			return false, interrupted
		}
		d.mu.Unlock()
	}
	return true, interrupted
}

// Detach stops future Transport reads, interrupts any blocked in-flight Read immediately via
// conn.SetReadDeadline(time.Now()), and waits for the Read goroutine to exit.
func (d *detachableBody) Detach() {
	d.mu.Lock()
	d.detached = true
	d.markEOFLocked()
	doneCh := d.readDone
	if d.inRead && !d.sawEOF {
		d.interrupted = true
		if d.conn != nil {
			_ = d.conn.SetReadDeadline(time.Now())
		}
	}
	d.mu.Unlock()

	if doneCh != nil {
		<-doneCh
	}
}

type closeBodyWrapper struct {
	io.Reader
	io.Closer
}

func (ep *EgressProxy) forwardGatewayRequest(
	ctx context.Context,
	host string,
	inReq *http.Request,
	out net.Conn,
	upClient *http.Client,
) (bool, error) {
	// NOTE: Do NOT defer inReq.Body.Close(): when closed == true, handleScopedTLSGateway closes
	// tlsConn immediately without unboundedly draining any unconsumed client body.
	finishBody := func() bool {
		return drainAndCloseBody(out, inReq.Body, maxKeepAliveDrainBytes)
	}

	if ep.Authorize == nil {
		return true, writeHTTPResponse(out, http.StatusForbidden, "provider authorization unavailable")
	}
	_, authPath, pathErr := buildGatewayTargetURL(host, "", inReq.URL)
	if pathErr != nil {
		return true, writeHTTPResponse(out, http.StatusBadRequest, pathErr.Error())
	}
	authResp, err := ep.Authorize(ctx, ProviderAuthRequest{
		Version:     containerbridge.IngressProtocolVersion,
		ThreadID:    ep.ThreadID,
		Generation:  ep.Generation,
		Confinement: "container",
		Host:        host,
		Method:      inReq.Method,
		Path:        authPath,
	})
	if err != nil {
		return true, writeHTTPResponse(out, http.StatusBadGateway, "provider authorization failed")
	}
	if !authResp.Allowed {
		status := authResp.DenyStatus
		if status == 0 {
			status = http.StatusForbidden
		}
		reason := authResp.DenyReason
		if reason == "" {
			reason = "provider request denied by policy"
		}
		// Drain small unread request body so keep-alive connections remain cleanly framed on early 401/403.
		if !inReq.Close && finishBody() {
			return false, writeHTTPResponseKeepAlive(out, status, reason)
		}
		return true, writeHTTPResponse(out, status, reason)
	}

	targetURL, _, urlErr := buildGatewayTargetURL(host, authResp.UpstreamBaseURL, inReq.URL)
	if urlErr != nil {
		return true, writeHTTPResponse(out, http.StatusBadRequest, urlErr.Error())
	}

	var upBody io.Reader = http.NoBody
	var db *detachableBody
	if inReq.Body != nil && inReq.Body != http.NoBody {
		db = newDetachableBody(inReq.Body, out, clientBodyIdleReadTimeout)
		defer db.Detach()
		upBody = db
	}

	// Forward request body byte-for-byte (never re-serialize JSON: preserves prompt cache).
	upReq, err := http.NewRequestWithContext(ctx, inReq.Method, targetURL, upBody)
	if err != nil {
		return true, writeHTTPResponse(out, http.StatusBadRequest, "invalid upstream request")
	}
	upReq.ContentLength = inReq.ContentLength
	copyHeaders(upReq.Header, inReq.Header)

	// Always strip all container-supplied auth, Cookie, and proxy headers before injecting host credentials.
	upReq.Header.Del("Authorization")
	upReq.Header.Del("Cookie")
	upReq.Header.Del("X-Api-Key")
	upReq.Header.Del("Proxy-Authorization")
	upReq.Header.Del("Proxy-Connection")
	for _, h := range authResp.StripHeaders {
		upReq.Header.Del(h)
	}
	for k, v := range authResp.InjectHeaders {
		upReq.Header.Set(k, v)
	}

	upReq, clearTrace := attachCloseNotifyTrace(upReq, db)
	resp, err := upClient.Do(upReq)
	clearTrace()
	if err != nil {
		return true, writeHTTPResponse(out, http.StatusBadGateway, "upstream request failed")
	}
	defer resp.Body.Close()

	// Check non-destructively whether the client request body already finished (or finishes briefly).
	// If the client paused mid-body while upstream returned an early 401/413, do NOT interrupt
	// writeLoop yet (which would cause Transport to close the upstream socket and truncate large
	// error bodies): stream the full response with Connection: close first, then defer db.Detach()
	// unblocks writeLoop after resp.Body.Close().
	canReuse := !inReq.Close
	if db != nil {
		stillReading, interrupted := db.WaitQuick(50 * time.Millisecond)
		if stillReading || interrupted {
			canReuse = false
		} else if canReuse {
			canReuse = finishBody()
		}
	} else if canReuse {
		canReuse = finishBody()
	}

	// Stream response headers and body directly back over TLS (supports SSE chunked streaming).
	if err := writeStreamedResponse(out, inReq.Method, resp, !canReuse); err != nil {
		return true, err
	}
	return !canReuse, nil
}

func (ep *EgressProxy) handlePlainHTTP(ctx context.Context, client net.Conn, req *http.Request) {
	// Strictly one-shot (Connection: close): do NOT defer req.Body.Close() (avoids unbounded drain).
	if req.URL.Scheme != "" && !strings.EqualFold(req.URL.Scheme, "http") {
		ep.notifyBlocked(req.Host, 0, "non_http_scheme")
		writeProxyError(client, http.StatusForbidden, "only http scheme is allowed")
		return
	}
	host := normalizeHost(req.URL.Hostname())
	if host == "" {
		h, _, splitErr := net.SplitHostPort(req.Host)
		if splitErr == nil {
			host = normalizeHost(h)
		} else {
			host = normalizeHost(req.Host)
		}
	}
	port := 80
	portStr := req.URL.Port()
	if portStr == "" {
		if _, p, splitErr := net.SplitHostPort(req.Host); splitErr == nil {
			portStr = p
		}
	}
	if portStr != "" {
		parsed, err := strconv.Atoi(portStr)
		if err != nil || parsed <= 0 || parsed > 65535 {
			writeProxyError(client, http.StatusBadRequest, "invalid HTTP port")
			return
		}
		port = parsed
	}
	if port != 80 {
		ep.notifyBlocked(host, port, "non_80_http")
		writeProxyError(client, http.StatusForbidden, "plain HTTP allowed only on port 80")
		return
	}
	if ep.Policy.IsGatewayHost(host) || !ep.Policy.IsAllowedConnectHost(host) {
		ep.notifyBlocked(host, port, "plain_http_blocked")
		writeProxyError(client, http.StatusForbidden, "host blocked by container egress policy")
		return
	}

	reqCtx, cancelReq := context.WithCancel(ctx)
	defer cancelReq()
	untrackCancel := ep.Policy.TrackCancel(host, cancelReq)
	untrackClient := ep.Policy.Track(host, client)
	defer untrackCancel()
	defer untrackClient()
	if !ep.Policy.IsAllowedConnectHost(host) {
		writeProxyError(client, http.StatusForbidden, "host revoked")
		return
	}

	targetURL, _, urlErr := buildGatewayTargetURL(host, "http://"+host, req.URL)
	if urlErr != nil {
		writeProxyError(client, http.StatusBadRequest, urlErr.Error())
		return
	}
	var upBody io.Reader = http.NoBody
	var db *detachableBody
	if req.Body != nil && req.Body != http.NoBody {
		// Wrap req.Body in detachableBody so dial failures and upstream resets NEVER trigger
		// Go stdlib's unbounded (*http.body).Close() drain, and stalled uploads hit a rolling idle deadline.
		db = newDetachableBody(req.Body, client, clientBodyIdleReadTimeout)
		defer db.Detach()
		upBody = db
	}
	upReq, err := http.NewRequestWithContext(reqCtx, req.Method, targetURL, upBody)
	if err != nil {
		writeProxyError(client, http.StatusBadRequest, "invalid HTTP request")
		return
	}
	upReq.ContentLength = req.ContentLength
	copyHeaders(upReq.Header, req.Header)
	upReq.Header.Del("Proxy-Connection")
	upReq.Header.Del("Proxy-Authorization")
	upReq, clearTrace := attachCloseNotifyTrace(upReq, db)
	resp, err := ep.upstreamClient().Do(upReq)
	clearTrace()
	if err != nil {
		writeProxyError(client, http.StatusBadGateway, "upstream request failed")
		return
	}
	defer resp.Body.Close()
	_ = writeStreamedResponse(client, req.Method, resp, true)
}

func (ep *EgressProxy) notifyBlocked(host string, port int, reason string) {
	if ep.OnBlockedHost != nil {
		ep.OnBlockedHost(host, port, reason)
	}
}

func writeProxyError(w io.Writer, status int, msg string) {
	_ = writeHTTPResponse(w, status, msg)
}

func writeHTTPResponse(w io.Writer, status int, msg string) error {
	body := fmt.Sprintf(`{"error":%s}`, strconv.Quote(msg))
	resp := fmt.Sprintf(
		"HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body,
	)
	_, err := io.WriteString(w, resp)
	return err
}

func writeHTTPResponseKeepAlive(w io.Writer, status int, msg string) error {
	body := fmt.Sprintf(`{"error":%s}`, strconv.Quote(msg))
	resp := fmt.Sprintf(
		"HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		status, http.StatusText(status), len(body), body,
	)
	_, err := io.WriteString(w, resp)
	return err
}

func isBodylessResponse(method string, statusCode int) bool {
	return method == http.MethodHead ||
		(statusCode >= 100 && statusCode < 200) ||
		statusCode == http.StatusNoContent ||
		statusCode == http.StatusNotModified
}

func writeStreamedResponse(w io.Writer, reqMethod string, resp *http.Response, closeConn bool) error {
	var head bytes.Buffer
	fmt.Fprintf(&head, "HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
	bodyless := isBodylessResponse(reqMethod, resp.StatusCode)
	chunked := !bodyless && resp.ContentLength < 0
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if lk == "transfer-encoding" || lk == "connection" || lk == "keep-alive" {
			continue
		}
		// Never emit Content-Length alongside Transfer-Encoding: chunked.
		if chunked && lk == "content-length" {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&head, "%s: %s\r\n", k, v)
		}
	}
	if chunked {
		head.WriteString("Transfer-Encoding: chunked\r\n")
	} else if !bodyless && resp.Header.Get("Content-Length") == "" {
		fmt.Fprintf(&head, "Content-Length: %d\r\n", resp.ContentLength)
	}
	if closeConn {
		head.WriteString("Connection: close\r\n")
	}
	head.WriteString("\r\n")
	if _, err := w.Write(head.Bytes()); err != nil {
		return err
	}
	if bodyless {
		return nil
	}
	if !chunked {
		_, err := io.Copy(w, resp.Body)
		return err
	}
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, err := fmt.Fprintf(w, "%x\r\n", n); err != nil {
				return err
			}
			if _, err := w.Write(buf[:n]); err != nil {
				return err
			}
			if _, err := io.WriteString(w, "\r\n"); err != nil {
				return err
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				_, err := io.WriteString(w, "0\r\n\r\n")
				return err
			}
			return rerr
		}
	}
}

func copyHeaders(dst, src http.Header) {
	skip := map[string]struct{}{
		"connection":          {},
		"keep-alive":          {},
		"proxy-authenticate":  {},
		"proxy-authorization": {},
		"proxy-connection":    {},
		"te":                  {},
		"trailer":             {},
		"transfer-encoding":   {},
		"upgrade":             {},
		"host":                {},
	}
	for _, connVal := range src.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if name := strings.ToLower(strings.TrimSpace(tok)); name != "" {
				skip[name] = struct{}{}
			}
		}
	}
	for k, vals := range src {
		if _, drop := skip[strings.ToLower(k)]; drop {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

// spliceConns bridges an upstream host/remote socket (`upstream`) with a yamux container stream (`client`).
// Because hashicorp/yamux.Stream does not implement CloseWrite(), closing `client` once `upstream`
// finishes writing sends yamux FIN so clients that hold stdin open while reading never deadlock.
func spliceConns(upstream, client net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, client)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = upstream.Close()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = client.Close()
		}
	}()
	wg.Wait()
}

// callIngressAuth is the shared host-stamped ContainerIngress client for /authorize-provider,
// /authorize-git, and /git-push-result. It enforces maxReqBytes before dialing and always stamps
// containerbridge.IngressProtocolVersion (1).
func callIngressAuth[Req any, Resp any](
	ctx context.Context,
	ingressSocket, threadID string,
	generation int64,
	channel, endpointPath string,
	reqBody Req,
	maxReqBytes int,
) (Resp, int, string, error) {
	var zero Resp
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return zero, 0, "", err
	}
	if maxReqBytes > 0 && len(raw) > maxReqBytes {
		return zero, 0, "", fmt.Errorf("%w: %d > %d", ErrAuthBodyTooLarge, len(raw), maxReqBytes)
	}
	conn, err := dialUnixSocket(ctx, ingressSocket)
	if err != nil {
		return zero, 0, "", err
	}
	defer conn.Close()
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	defer context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })()

	preface := containerbridge.IngressPreface{
		Version:     containerbridge.IngressProtocolVersion,
		ThreadID:    threadID,
		Generation:  generation,
		Confinement: "container",
		Channel:     channel,
	}
	if err := containerbridge.WriteJSONLine(conn, preface); err != nil {
		return zero, 0, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://noli-ingress"+endpointPath, bytes.NewReader(raw))
	if err != nil {
		return zero, 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = int64(len(raw))
	if err := req.Write(conn); err != nil {
		return zero, 0, "", err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return zero, 0, "", err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if err != nil {
		return zero, resp.StatusCode, "", err
	}
	rawStr := strings.TrimSpace(string(respBytes))
	if resp.StatusCode != http.StatusOK {
		return zero, resp.StatusCode, rawStr, nil
	}
	var out Resp
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return zero, resp.StatusCode, rawStr, err
	}
	return out, resp.StatusCode, rawStr, nil
}

// parseIngressDenyReason extracts the JSON deny_reason field from a non-200 ContainerIngress
// response body, falling back to the trimmed raw body if it is not valid JSON or deny_reason is empty.
func parseIngressDenyReason(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var body struct {
		DenyReason string `json:"deny_reason"`
	}
	if json.Unmarshal([]byte(trimmed), &body) == nil {
		if reason := strings.TrimSpace(body.DenyReason); reason != "" {
			return reason
		}
	}
	return trimmed
}

// AuthorizeViaIngress sends a ProviderAuthRequest over Node's owner-only ContainerIngress Unix socket.
func AuthorizeViaIngress(ingressSocket string) func(context.Context, ProviderAuthRequest) (ProviderAuthResponse, error) {
	return func(ctx context.Context, reqBody ProviderAuthRequest) (ProviderAuthResponse, error) {
		reqBody.Version = containerbridge.IngressProtocolVersion
		out, status, rawErr, err := callIngressAuth[ProviderAuthRequest, ProviderAuthResponse](
			ctx,
			ingressSocket,
			reqBody.ThreadID,
			reqBody.Generation,
			"authorize-provider",
			"/authorize-provider",
			reqBody,
			maxIngressAuthReqBytes,
		)
		if err != nil {
			return ProviderAuthResponse{}, err
		}
		if status != http.StatusOK {
			return ProviderAuthResponse{
				Allowed:    false,
				DenyStatus: status,
				DenyReason: parseIngressDenyReason(rawErr),
			}, nil
		}
		return out, nil
	}
}
