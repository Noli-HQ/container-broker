package containerbroker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

const (
	modelRoutePrefix         = "/model-server/"
	maxModelRawTargetBytes   = 1024
	maxModelServerIDBytes    = 128
	modelConnectTimeout      = 10 * time.Second
	maxModelFirstByteTimeout = 15 * time.Minute
	maxModelTrailingBytes    = 64 * 1024
)

var errModelRevoked = errors.New("model access was revoked")

var errModelFirstByteTimeout = errors.New("model server did not respond in time")

// ModelAuthRequest is sent to Node's ContainerIngress `/authorize-model` for every request.
type ModelAuthRequest struct {
	Version     int    `json:"version"`
	ThreadID    string `json:"thread_id"`
	Generation  int64  `json:"generation"`
	Confinement string `json:"confinement"`
	ServerID    string `json:"server_id"`
	Method      string `json:"method"`
	RawTarget   string `json:"raw_target"`
	Upgrade     string `json:"upgrade,omitempty"`
}

// ModelAuthResponse is Node's decision. UpstreamURL is complete: the broker never derives an
// upstream path from the container's request.
type ModelAuthResponse struct {
	Allowed               bool              `json:"allowed"`
	DenyStatus            int               `json:"deny_status,omitempty"`
	DenyReason            string            `json:"deny_reason,omitempty"`
	UpstreamURL           string            `json:"upstream_url,omitempty"`
	InjectHeaders         map[string]string `json:"inject_headers,omitempty"`
	StripHeaders          []string          `json:"strip_headers,omitempty"`
	AllowLoopbackDial     bool              `json:"allow_loopback_dial,omitempty"`
	DialIP                string            `json:"dial_ip,omitempty"`
	DialPort              int               `json:"dial_port,omitempty"`
	MaxFirstByteTimeoutMs int64             `json:"max_first_byte_timeout_ms,omitempty"`
}

// AuthorizeModelViaIngress authorizes one model-server request over the dedicated
// "authorize-model" ingress channel.
func AuthorizeModelViaIngress(ingressSocket string) func(context.Context, ModelAuthRequest) (ModelAuthResponse, error) {
	return func(ctx context.Context, reqBody ModelAuthRequest) (ModelAuthResponse, error) {
		reqBody.Version = containerbridge.IngressProtocolVersion
		reqBody.Confinement = "container"
		out, status, raw, err := callIngressAuth[ModelAuthRequest, ModelAuthResponse](
			ctx,
			ingressSocket,
			reqBody.ThreadID,
			reqBody.Generation,
			"authorize-model",
			"/authorize-model",
			reqBody,
			maxIngressAuthReqBytes,
		)
		if err != nil {
			return ModelAuthResponse{}, err
		}
		if status != http.StatusOK {
			// A non-200 reply is a refusal whatever its body claims; keep only Node's reason.
			denied := ModelAuthResponse{DenyStatus: status}
			var body struct {
				DenyReason string `json:"deny_reason"`
			}
			if json.Unmarshal([]byte(raw), &body) == nil {
				denied.DenyReason = body.DenyReason
			}
			return denied, nil
		}
		return out, nil
	}
}

func isModelServerID(id string) bool {
	if id == "" || len(id) > maxModelServerIDBytes {
		return false
	}
	for i := range len(id) {
		c := id[i]
		alnum := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
		if !alnum && (i == 0 || c != '.' && c != '_' && c != '-') {
			return false
		}
	}
	return true
}

// parseModelServerTarget validates the raw request target before any URL normalization and returns
// the server ID. Every accepted target is literally /model-server/<serverId>/v1/<segment>[/...].
// Node decides which /v1 operations and methods are allowed.
func parseModelServerTarget(raw string) (string, bool) {
	if len(raw) > maxModelRawTargetBytes || !strings.HasPrefix(raw, modelRoutePrefix) || strings.ContainsAny(raw, `\?#;%`) {
		return "", false
	}
	for i := range len(raw) {
		if raw[i] <= ' ' || raw[i] >= 0x7f {
			return "", false
		}
	}
	segments := strings.Split(raw[1:], "/")
	if len(segments) < 4 || segments[2] != "v1" || !isModelServerID(segments[1]) {
		return "", false
	}
	for _, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return "", false
		}
	}
	return segments[1], true
}

// ModelServerDialer is the only path from a container request to host loopback. It reaches exactly
// one literal loopback address that Node approved, and resolves no names. The general egress dialers
// in containerbridge/ippin.go keep blocking loopback.
type ModelServerDialer struct {
	target netip.AddrPort
	dialer net.Dialer
}

// NewModelServerDialer pins a dialer to dialIP:dialPort, which must be literal loopback.
func NewModelServerDialer(dialIP string, dialPort int) (*ModelServerDialer, error) {
	addr, err := netip.ParseAddr(dialIP)
	if err != nil || addr.Zone() != "" || addr.Is4In6() || !addr.IsLoopback() {
		return nil, errors.New("model server address must be literal loopback")
	}
	if dialPort < 1 || dialPort > 65535 {
		return nil, errors.New("invalid model server port")
	}
	target := netip.AddrPortFrom(addr, uint16(dialPort))
	return &ModelServerDialer{
		target: target,
		dialer: net.Dialer{
			Timeout: modelConnectTimeout,
			Control: func(_, address string, _ syscall.RawConn) error {
				if got, err := netip.ParseAddrPort(address); err != nil || got != target {
					return containerbridge.ErrBlockedIP
				}
				return nil
			},
		},
	}, nil
}

// DialContext ignores the requested address and always connects to the pinned target.
func (d *ModelServerDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	return d.dialer.DialContext(ctx, "tcp", d.target.String())
}

// modelRequest is one request in progress, tracked from before its authorization.
type modelRequest struct {
	serverID string
	client   net.Conn
	cancel   context.CancelCauseFunc
	revoked  atomic.Bool
}

type modelRequests struct {
	mu     sync.Mutex
	active map[*modelRequest]struct{}
}

func (r *modelRequests) track(req *modelRequest) (untrack func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active == nil {
		r.active = make(map[*modelRequest]struct{})
	}
	r.active[req] = struct{}{}
	return func() {
		r.mu.Lock()
		delete(r.active, req)
		r.mu.Unlock()
	}
}

// RevokeModel ends every request in progress for serverID, or for every server when it is empty.
// Node withdraws authorization first, so a request that starts afterwards is refused.
func (gp *GatewayProxy) RevokeModel(serverID string) {
	gp.models.mu.Lock()
	var matched []*modelRequest
	for req := range gp.models.active {
		if serverID == "" || req.serverID == serverID {
			matched = append(matched, req)
		}
	}
	gp.models.mu.Unlock()
	var wg sync.WaitGroup
	for _, req := range matched {
		// The mark comes first: the deadline can fail the upstream call before cancel gives it a cause,
		// and a yamux stream with window left ignores an expired write deadline.
		req.revoked.Store(true)
		_ = req.client.SetDeadline(time.Unix(1, 0))
		req.cancel(errModelRevoked)
		wg.Go(func() { containerbridge.AbortConn(req.client) })
	}
	wg.Wait()
}

// handleModelRevoke is idempotent: a thread with nothing attached or in progress has nothing left
// to revoke.
func (b *Broker) handleModelRevoke(req ControlRequest) ControlResponse {
	if req.ThreadID == "" || req.Generation != nil && !validGeneration(req.Generation) {
		return ControlResponse{ErrorCode: "invalid_request", Error: "thread_id is required and generation must be valid"}
	}
	b.mu.RLock()
	ac := b.containers[req.ThreadID]
	b.mu.RUnlock()
	if ac == nil || ac.gateway == nil {
		return ControlResponse{OK: true}
	}
	if req.Generation != nil && *req.Generation != ac.generation {
		return ControlResponse{ErrorCode: "generation_mismatch", Error: "container generation changed"}
	}
	ac.gateway.RevokeModel(req.ServerID)
	return ControlResponse{OK: true}
}

func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// modelUpstream validates Node's decision and returns the exact URL and the client allowed to reach
// it. Contradictory decisions are refused rather than interpreted.
func (gp *GatewayProxy) modelUpstream(auth ModelAuthResponse) (*url.URL, *http.Client, error) {
	target, err := url.Parse(auth.UpstreamURL)
	if err != nil || target.Hostname() == "" || target.User != nil || target.Opaque != "" ||
		target.RawQuery != "" || target.ForceQuery || target.Fragment != "" ||
		(target.Scheme != "http" && target.Scheme != "https") {
		return nil, nil, errors.New("invalid model upstream")
	}
	if !auth.AllowLoopbackDial {
		if target.Scheme != "https" {
			return nil, nil, errors.New("hosted model upstream requires https")
		}
		return target, gp.clientForUpstream(false), nil
	}

	dialer, err := NewModelServerDialer(auth.DialIP, auth.DialPort)
	if err != nil {
		return nil, nil, err
	}
	port := target.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[target.Scheme]
	}
	host, err := netip.ParseAddr(target.Hostname())
	if err != nil || host != dialer.target.Addr() || port != strconv.Itoa(auth.DialPort) {
		return nil, nil, errors.New("model upstream does not match its approved address")
	}
	return target, &http.Client{
		Transport: wrapTransportWithCloseNotify(&http.Transport{
			DialContext:         dialer.DialContext,
			DisableCompression:  true,
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: modelConnectTimeout,
		}),
		CheckRedirect: refuseRedirect,
	}, nil
}

func modelFirstByteTimeout(ms int64) time.Duration {
	if ms <= 0 || ms > maxModelFirstByteTimeout.Milliseconds() {
		return maxModelFirstByteTimeout
	}
	return time.Duration(ms) * time.Millisecond
}

// watchModelClient cancels the request once the container's client goes away. It may read client
// only after the request body ended, because both share one reader.
func watchModelClient(client net.Conn, reader io.Reader, db *detachableBody, cancel context.CancelCauseFunc) (stop func()) {
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		if db != nil {
			select {
			case <-db.eofCh:
			case <-done:
				return
			}
			db.mu.Lock()
			ended := db.sawEOF
			db.mu.Unlock()
			if !ended {
				return
			}
		}
		_, _ = io.CopyN(io.Discard, reader, maxModelTrailingBytes)
		cancel(context.Canceled)
	}()
	return func() {
		close(done)
		_ = client.SetReadDeadline(time.Unix(1, 0))
		<-finished
	}
}

func (gp *GatewayProxy) handleModelRequest(ctx context.Context, client net.Conn, reader io.Reader, inReq *http.Request) {
	serverID, ok := parseModelServerTarget(inReq.RequestURI)
	if !ok {
		_ = writeHTTPResponse(client, http.StatusForbidden, "model server path not allowed")
		return
	}
	expect := inReq.Header.Values("Expect")
	if len(expect) > 1 || len(expect) == 1 && !strings.EqualFold(strings.TrimSpace(expect[0]), "100-continue") {
		_ = writeHTTPResponse(client, http.StatusExpectationFailed, "unsupported Expect header")
		return
	}
	if gp.AuthorizeModel == nil {
		_ = writeHTTPResponse(client, http.StatusForbidden, "model authorization unavailable")
		return
	}
	reqCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	tracked := &modelRequest{serverID: serverID, client: client, cancel: cancel}
	defer gp.models.track(tracked)()
	// Once access is revoked, the client leaves or the container stops, there is nobody to answer. A
	// late error response would only make a revocation look like an upstream fault.
	abandoned := func() bool {
		return tracked.revoked.Load() || reqCtx.Err() != nil && !errors.Is(context.Cause(reqCtx), errModelFirstByteTimeout)
	}

	auth, err := gp.AuthorizeModel(reqCtx, ModelAuthRequest{
		Version:     containerbridge.IngressProtocolVersion,
		ThreadID:    gp.ThreadID,
		Generation:  gp.Generation,
		Confinement: "container",
		ServerID:    serverID,
		Method:      inReq.Method,
		RawTarget:   inReq.RequestURI,
	})
	if abandoned() {
		return
	}
	if err != nil {
		_ = writeHTTPResponse(client, http.StatusBadGateway, "model authorization failed")
		return
	}
	if !auth.Allowed {
		status, reason := auth.DenyStatus, auth.DenyReason
		if status < 400 || status > 599 {
			status = http.StatusForbidden
		}
		if reason == "" {
			reason = "model request denied by policy"
		}
		_ = writeHTTPResponse(client, status, reason)
		return
	}
	target, upstream, err := gp.modelUpstream(auth)
	if err != nil {
		_ = writeHTTPResponse(client, http.StatusBadGateway, err.Error())
		return
	}
	if len(expect) == 1 {
		if _, err := io.WriteString(client, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return
		}
	}

	var body io.Reader = http.NoBody
	var db *detachableBody
	if inReq.Body != nil && inReq.Body != http.NoBody {
		db = newDetachableBody(inReq.Body, client, clientBodyIdleReadTimeout)
		defer db.Detach()
		body = db
	}
	// The body is forwarded byte for byte so the provider's prompt cache stays valid.
	upReq, err := http.NewRequestWithContext(reqCtx, inReq.Method, target.String(), body)
	if err != nil {
		_ = writeHTTPResponse(client, http.StatusBadRequest, "invalid model request")
		return
	}
	upReq.ContentLength = inReq.ContentLength
	setModelHeaders(upReq.Header, inReq.Header, auth)

	stopWatching := watchModelClient(client, reader, db, cancel)
	defer stopWatching()

	firstByte := time.AfterFunc(modelFirstByteTimeout(auth.MaxFirstByteTimeoutMs), func() {
		cancel(errModelFirstByteTimeout)
	})
	upReq, clearTrace := attachCloseNotifyTrace(upReq, db)
	resp, err := upstream.Do(upReq)
	firstByte.Stop()
	clearTrace()
	if err != nil {
		if abandoned() {
			return
		}
		if errors.Is(context.Cause(reqCtx), errModelFirstByteTimeout) {
			_ = writeHTTPResponse(client, http.StatusGatewayTimeout, "model server did not respond in time")
			return
		}
		_ = writeHTTPResponse(client, http.StatusBadGateway, "model server request failed")
		return
	}
	defer resp.Body.Close()
	if abandoned() {
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		_ = writeHTTPResponse(client, http.StatusBadGateway, fmt.Sprintf("model server response %d rejected", resp.StatusCode))
		return
	}

	headers := make(http.Header, len(resp.Header))
	copyHeaders(headers, resp.Header)
	headers.Del("Set-Cookie")
	out := *resp
	out.Header = headers
	_ = writeStreamedResponse(client, inReq.Method, &out, true)
}

// setModelHeaders copies end-to-end request headers, drops every credential the container supplied,
// then applies Node's strip and inject lists in that order.
func setModelHeaders(dst, src http.Header, auth ModelAuthResponse) {
	copyHeaders(dst, src)
	for name := range dst {
		lower := strings.ToLower(name)
		switch lower {
		case "authorization", "x-api-key", "x-goog-api-key", "api-key", "cookie", "expect", "forwarded", "via":
			delete(dst, name)
			continue
		}
		if strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "proxy-") {
			delete(dst, name)
			continue
		}
		for _, strip := range auth.StripHeaders {
			if strings.EqualFold(name, strings.TrimSpace(strip)) {
				delete(dst, name)
				break
			}
		}
	}
	for name, value := range auth.InjectHeaders {
		dst.Set(name, value)
	}
}
