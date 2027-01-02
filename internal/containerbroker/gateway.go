package containerbroker

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

// GatewayProxy serves container 127.0.0.1:18082 over StreamKindGateway on LaneBulk.
// It strictly handles one HTTP/1.1 request per connection (Connection: close) and routes only
// /git/<host>/... and /model-server/<serverId>/v1/....
type GatewayProxy struct {
	ThreadID            string
	Generation          int64
	Policy              *EgressPolicy
	PublicDialer        *net.Dialer
	PrivateDialer       *net.Dialer
	AuthorizeGit        func(ctx context.Context, req GitAuthRequest) (GitAuthResponse, error)
	ReportGitPushResult func(ctx context.Context, req GitPushResultRequest) error
	AuthorizeModel      func(ctx context.Context, req ModelAuthRequest) (ModelAuthResponse, error)
	OnBlockedHost       func(host string, port int, reason string)

	// Test hook to override upstream transport (e.g. httptest.NewTLSServer's client transport).
	UpstreamTransport http.RoundTripper

	customOnce    sync.Once
	customClient  *http.Client
	publicOnce    sync.Once
	publicClient  *http.Client
	privateOnce   sync.Once
	privateClient *http.Client

	models modelRequests
}

func (gp *GatewayProxy) clientForUpstream(allowPrivate bool) *http.Client {
	if gp.UpstreamTransport != nil {
		gp.customOnce.Do(func() {
			gp.customClient = &http.Client{
				Transport: wrapTransportWithCloseNotify(gp.UpstreamTransport),
				CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		})
		return gp.customClient
	}
	if allowPrivate {
		gp.privateOnce.Do(func() {
			dialer := gp.PrivateDialer
			if dialer == nil {
				dialer = containerbridge.NewPrivateAllowedPinnedDialer(15*time.Second, nil)
			}
			tr := wrapTransportWithCloseNotify(&http.Transport{
				DialContext:         dialer.DialContext,
				DisableCompression:  true,
				ForceAttemptHTTP2:   false,
				MaxIdleConns:        16,
				IdleConnTimeout:     60 * time.Second,
				TLSHandshakeTimeout: 15 * time.Second,
			})
			gp.privateClient = &http.Client{
				Transport: tr,
				CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		})
		return gp.privateClient
	}

	gp.publicOnce.Do(func() {
		dialer := gp.PublicDialer
		if dialer == nil {
			dialer = containerbridge.NewPinnedDialer(15*time.Second, nil)
		}
		tr := wrapTransportWithCloseNotify(&http.Transport{
			DialContext:         dialer.DialContext,
			DisableCompression:  true,
			ForceAttemptHTTP2:   false,
			MaxIdleConns:        32,
			IdleConnTimeout:     60 * time.Second,
			TLSHandshakeTimeout: 15 * time.Second,
		})
		gp.publicClient = &http.Client{
			Transport: tr,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	})
	return gp.publicClient
}

// HandleConn handles strictly one HTTP/1.1 request per gateway stream and always closes afterwards.
func (gp *GatewayProxy) HandleConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	lr := newResettableLimitReader(client)
	br := bufio.NewReaderSize(lr, maxProxyHeaderBytes+4096)
	req, err := readBoundedRequest(client, br, lr)
	if err != nil {
		return
	}
	// Do NOT defer req.Body.Close(): GatewayProxy is strictly one-shot (Connection: close),
	// and (*http.body).Close() would unboundedly drain any unconsumed body before closing client.

	// Reject CONNECT, absolute-form proxy URLs, and protocol upgrades unconditionally on 18082.
	if req.Method == http.MethodConnect {
		_ = writeHTTPResponse(client, http.StatusForbidden, "CONNECT not allowed on gateway port")
		return
	}
	if req.URL == nil || req.URL.Scheme != "" || req.URL.Host != "" ||
		strings.HasPrefix(strings.ToLower(req.RequestURI), "http://") ||
		strings.HasPrefix(strings.ToLower(req.RequestURI), "https://") {
		_ = writeHTTPResponse(client, http.StatusForbidden, "absolute-form proxy URLs not allowed on gateway port")
		return
	}
	if isWebSocketUpgradeAttempt(req) {
		_ = writeHTTPResponse(client, http.StatusForbidden, "protocol upgrades not allowed on gateway port")
		return
	}

	if strings.HasPrefix(req.RequestURI, "/git/") {
		gp.handleGitRequest(ctx, client, req)
		return
	}
	if strings.HasPrefix(req.RequestURI, modelRoutePrefix) {
		gp.handleModelRequest(ctx, client, br, req)
		return
	}

	_ = writeHTTPResponse(client, http.StatusForbidden, "gateway path not allowed")
}

func (gp *GatewayProxy) notifyBlocked(host string, port int, reason string) {
	if gp.OnBlockedHost != nil {
		gp.OnBlockedHost(host, port, reason)
	}
}
