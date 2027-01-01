package containerbroker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

const (
	// Cap untrusted container HTTP request headers so one container cannot OOM the shared broker.
	maxProxyHeaderBytes = 64 * 1024
	proxyHeaderTimeout  = 15 * time.Second
	tlsHandshakeTimeout = 10 * time.Second
)

// ProviderAuthRequest is sent by the broker to Node's ContainerIngress Unix socket to authorize
// a scoped-TLS provider request and obtain short-lived upstream auth headers strictly per request.
type ProviderAuthRequest struct {
	Version     int    `json:"version"`
	ThreadID    string `json:"thread_id"`
	Generation  int64  `json:"generation"`
	Confinement string `json:"confinement"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	Path        string `json:"path"`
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

type trackedItem struct {
	conn   net.Conn
	cancel context.CancelFunc
}

// EgressPolicy holds a thread container's live allowlist and gateway-only vendor hosts.
type EgressPolicy struct {
	mu           sync.RWMutex
	allowedHosts map[string]struct{}
	gatewayHosts map[string]struct{}
	active       map[string]map[*trackedItem]struct{}
}

func NewEgressPolicy(allowed, gateway []string) *EgressPolicy {
	p := &EgressPolicy{
		allowedHosts: make(map[string]struct{}),
		gatewayHosts: make(map[string]struct{}),
		active:       make(map[string]map[*trackedItem]struct{}),
	}
	p.Update(allowed, gateway)
	return p
}

func (p *EgressPolicy) Update(allowed, gateway []string) {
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

	var toClose []*trackedItem
	p.mu.Lock()
	p.allowedHosts = nextAllowed
	p.gatewayHosts = nextGateway
	for host, items := range p.active {
		if !hostMatchesSet(host, nextAllowed) && !hostMatchesSet(host, nextGateway) {
			for item := range items {
				toClose = append(toClose, item)
			}
			delete(p.active, host)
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

func (p *EgressPolicy) IsAllowedConnectHost(host string) bool {
	host = normalizeHost(host)
	p.mu.RLock()
	defer p.mu.RUnlock()
	// Hard invariant: provider gateway hosts are NEVER reachable via generic CONNECT.
	if hostMatchesSet(host, p.gatewayHosts) {
		return false
	}
	return hostMatchesSet(host, p.allowedHosts)
}

func (p *EgressPolicy) Track(host string, c net.Conn) func() {
	return p.trackItem(host, &trackedItem{conn: c})
}

func (p *EgressPolicy) TrackCancel(host string, cancel context.CancelFunc) func() {
	return p.trackItem(host, &trackedItem{cancel: cancel})
}

func (p *EgressPolicy) trackItem(host string, item *trackedItem) func() {
	host = normalizeHost(host)
	p.mu.Lock()
	set := p.active[host]
	if set == nil {
		set = make(map[*trackedItem]struct{})
		p.active[host] = set
	}
	set[item] = struct{}{}
	p.mu.Unlock()
	return func() {
		p.mu.Lock()
		if s := p.active[host]; s != nil {
			delete(s, item)
			if len(s) == 0 {
				delete(p.active, host)
			}
		}
		p.mu.Unlock()
	}
}

func (p *EgressPolicy) CloseAll() {
	p.mu.Lock()
	var items []*trackedItem
	for _, set := range p.active {
		for item := range set {
			items = append(items, item)
		}
	}
	p.active = make(map[string]map[*trackedItem]struct{})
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
	ThreadID       string
	Generation     int64
	CA             *containerbridge.EphemeralCA
	Policy         *EgressPolicy
	Dialer         *net.Dialer
	Authorize      func(ctx context.Context, req ProviderAuthRequest) (ProviderAuthResponse, error)
	OnBlockedHost  func(host string, port int, reason string)
	UpstreamClient *http.Client

	clientOnce    sync.Once
	defaultClient *http.Client
}

func (ep *EgressProxy) upstreamClient() *http.Client {
	if ep.UpstreamClient != nil {
		return ep.UpstreamClient
	}
	ep.clientOnce.Do(func() {
		dialer := ep.Dialer
		if dialer == nil {
			dialer = containerbridge.NewPinnedDialer(15*time.Second, nil)
		}
		tr := &http.Transport{
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     false,
			MaxIdleConns:          32,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 0, // streaming SSE responses may wait on long prompts
		}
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

// readBoundedRequest reads an HTTP/1.1 request head with a strict byte cap and deadline so a
// hostile container cannot stall or OOM the shared broker via an endless header or slowloris.
func readBoundedRequest(conn net.Conn, br *bufio.Reader) (*http.Request, error) {
	_ = conn.SetReadDeadline(time.Now().Add(proxyHeaderTimeout))
	defer conn.SetReadDeadline(time.Time{})

	// Read header lines up to CRLFCRLF bounded by maxProxyHeaderBytes so the body stays streaming.
	var head bytes.Buffer
	for {
		line, err := br.ReadSlice('\n')
		if err != nil {
			return nil, err
		}
		if head.Len()+len(line) > maxProxyHeaderBytes {
			return nil, errors.New("HTTP request headers exceed limit")
		}
		head.Write(line)
		if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
			break
		}
	}
	// Parse headers from the bounded buffer, then attach the remaining unread stream as body reader.
	combined := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(head.Bytes()), br), 32*1024)
	return http.ReadRequest(combined)
}

// HandleConn serves one proxied connection coming from container 127.0.0.1:18080 over the bulk yamux lane.
func (ep *EgressProxy) HandleConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	br := bufio.NewReaderSize(client, 32*1024)
	req, err := readBoundedRequest(client, br)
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
	// strip container auth, inject host auth, stream SSE bytes directly upstream.
	if ep.Policy.IsGatewayHost(host) {
		if port != 443 {
			ep.notifyBlocked(host, port, "gateway_non_443")
			writeProxyError(client, http.StatusForbidden, "provider host allowed only on port 443")
			return
		}
		ep.handleScopedTLSGateway(ctx, client, br, host)
		return
	}

	// 2. General allowlisted HTTPS egress: check allowlist, enforce SNI == CONNECT host, pin IP via SafeDialer.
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
	untrack := ep.Policy.Track(host, tlsConn)
	defer untrack()

	tbr := bufio.NewReaderSize(tlsConn, 32*1024)
	upClient := ep.upstreamClient()

	for {
		req, err := readBoundedRequest(tlsConn, tbr)
		if err != nil {
			return
		}
		closed, err := ep.forwardGatewayRequest(ctx, host, req, tlsConn, upClient)
		if err != nil || closed || req.Close {
			return
		}
	}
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

func (ep *EgressProxy) forwardGatewayRequest(
	ctx context.Context,
	host string,
	inReq *http.Request,
	out io.Writer,
	upClient *http.Client,
) (bool, error) {
	defer inReq.Body.Close()

	if ep.Authorize == nil {
		return true, writeHTTPResponse(out, http.StatusForbidden, "provider authorization unavailable")
	}
	_, authPath, pathErr := buildGatewayTargetURL(host, "", inReq.URL)
	if pathErr != nil {
		return true, writeHTTPResponse(out, http.StatusBadRequest, pathErr.Error())
	}
	authResp, err := ep.Authorize(ctx, ProviderAuthRequest{
		Version:     containerbridge.ProtocolVersion,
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
		return true, writeHTTPResponse(out, status, reason)
	}

	targetURL, _, urlErr := buildGatewayTargetURL(host, authResp.UpstreamBaseURL, inReq.URL)
	if urlErr != nil {
		return true, writeHTTPResponse(out, http.StatusBadRequest, urlErr.Error())
	}

	// Forward request body byte-for-byte (never re-serialize JSON: preserves prompt cache).
	upReq, err := http.NewRequestWithContext(ctx, inReq.Method, targetURL, inReq.Body)
	if err != nil {
		return true, writeHTTPResponse(out, http.StatusBadRequest, "invalid upstream request")
	}
	upReq.ContentLength = inReq.ContentLength
	copyHeaders(upReq.Header, inReq.Header)

	// Always strip all container-supplied auth and proxy headers before injecting host credentials.
	upReq.Header.Del("Authorization")
	upReq.Header.Del("X-Api-Key")
	upReq.Header.Del("Proxy-Authorization")
	upReq.Header.Del("Proxy-Connection")
	for _, h := range authResp.StripHeaders {
		upReq.Header.Del(h)
	}
	for k, v := range authResp.InjectHeaders {
		upReq.Header.Set(k, v)
	}

	resp, err := upClient.Do(upReq)
	if err != nil {
		return true, writeHTTPResponse(out, http.StatusBadGateway, "upstream request failed")
	}
	defer resp.Body.Close()

	// Stream response headers and body directly back over TLS (supports SSE chunked streaming).
	if err := writeStreamedResponse(out, inReq.Method, resp); err != nil {
		return true, err
	}
	return false, nil
}

func (ep *EgressProxy) handlePlainHTTP(ctx context.Context, client net.Conn, req *http.Request) {
	defer req.Body.Close()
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
	upReq, err := http.NewRequestWithContext(reqCtx, req.Method, targetURL, req.Body)
	if err != nil {
		writeProxyError(client, http.StatusBadRequest, "invalid HTTP request")
		return
	}
	upReq.ContentLength = req.ContentLength
	copyHeaders(upReq.Header, req.Header)
	upReq.Header.Del("Proxy-Connection")
	upReq.Header.Del("Proxy-Authorization")
	resp, err := ep.upstreamClient().Do(upReq)
	if err != nil {
		writeProxyError(client, http.StatusBadGateway, "upstream request failed")
		return
	}
	defer resp.Body.Close()
	_ = writeStreamedResponse(client, req.Method, resp)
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

func isBodylessResponse(method string, statusCode int) bool {
	return method == http.MethodHead ||
		(statusCode >= 100 && statusCode < 200) ||
		statusCode == http.StatusNoContent ||
		statusCode == http.StatusNotModified
}

func writeStreamedResponse(w io.Writer, reqMethod string, resp *http.Response) error {
	var head bytes.Buffer
	fmt.Fprintf(&head, "HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
	bodyless := isBodylessResponse(reqMethod, resp.StatusCode)
	chunked := !bodyless && resp.ContentLength < 0
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if lk == "transfer-encoding" || lk == "connection" || lk == "keep-alive" {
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

// AuthorizeViaIngress sends a ProviderAuthRequest over Node's owner-only ContainerIngress Unix socket.
func AuthorizeViaIngress(ingressSocket string) func(context.Context, ProviderAuthRequest) (ProviderAuthResponse, error) {
	return func(ctx context.Context, reqBody ProviderAuthRequest) (ProviderAuthResponse, error) {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return ProviderAuthResponse{}, err
		}
		conn, err := dialUnixSocket(ctx, ingressSocket)
		if err != nil {
			return ProviderAuthResponse{}, err
		}
		defer conn.Close()
		deadline := time.Now().Add(10 * time.Second)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = conn.SetDeadline(deadline)
		// Write host-stamped preface line before HTTP request so ContainerIngress knows this came from the broker.
		preface := containerbridge.IngressPreface{
			Version:     containerbridge.ProtocolVersion,
			ThreadID:    reqBody.ThreadID,
			Generation:  reqBody.Generation,
			Confinement: "container",
			Channel:     "authorize-provider",
		}
		if err := containerbridge.WriteJSONLine(conn, preface); err != nil {
			return ProviderAuthResponse{}, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://noli-ingress/authorize-provider", bytes.NewReader(raw))
		if err != nil {
			return ProviderAuthResponse{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.ContentLength = int64(len(raw))
		if err := req.Write(conn); err != nil {
			return ProviderAuthResponse{}, err
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			return ProviderAuthResponse{}, err
		}
		defer resp.Body.Close()
		respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
		if err != nil {
			return ProviderAuthResponse{}, err
		}
		if resp.StatusCode != http.StatusOK {
			return ProviderAuthResponse{
				Allowed:    false,
				DenyStatus: resp.StatusCode,
				DenyReason: strings.TrimSpace(string(respBytes)),
			}, nil
		}
		var out ProviderAuthResponse
		if err := json.Unmarshal(respBytes, &out); err != nil {
			return ProviderAuthResponse{}, err
		}
		return out, nil
	}
}
