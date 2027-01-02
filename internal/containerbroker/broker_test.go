package containerbroker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
	"github.com/hashicorp/yamux"
)

func TestEgressPolicyGatewayNeverAllowedViaGenericConnect(t *testing.T) {
	pol := NewEgressPolicy([]string{"api.anthropic.com", "github.com", "registry.npmjs.org"}, []string{"api.anthropic.com"}, []string{"github.com"})
	if !pol.IsGatewayHost("api.anthropic.com") {
		t.Fatal("expected api.anthropic.com to be a gateway host")
	}
	if !pol.IsGitHost("github.com") {
		t.Fatal("expected github.com to be a git host")
	}
	if pol.IsAllowedConnectHost("api.anthropic.com") {
		t.Fatal("gateway host must NEVER be allowed via generic CONNECT even if also listed in allowedHosts")
	}
	if pol.IsAllowedConnectHost("github.com") {
		t.Fatal("git host must NEVER be allowed via generic CONNECT even if also listed in allowedHosts")
	}
	if !pol.IsAllowedConnectHost("registry.npmjs.org") {
		t.Fatal("expected registry.npmjs.org to be allowed via CONNECT")
	}
}

func TestEgressProxySNIMismatchRejectedBeforeDial(t *testing.T) {
	var dialCalled bool
	var blockedReason string
	var mu sync.Mutex

	pol := NewEgressPolicy([]string{"cdn.example.com"}, []string{"api.anthropic.com"}, nil)
	proxy := &EgressProxy{
		ThreadID:   "thread-sni",
		Generation: 1,
		Policy:     pol,
		Dialer: &net.Dialer{
			Timeout: time.Second,
			Control: func(_, _ string, _ syscall.RawConn) error {
				mu.Lock()
				dialCalled = true
				mu.Unlock()
				return fmt.Errorf("should never dial on SNI mismatch")
			},
		},
		OnBlockedHost: func(_ string, _ int, reason string) {
			mu.Lock()
			blockedReason = reason
			mu.Unlock()
		},
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		proxy.HandleConn(context.Background(), c2)
	}()

	_, _ = io.WriteString(c1, "CONNECT cdn.example.com:443 HTTP/1.1\r\nHost: cdn.example.com:443\r\n\r\n")
	br := bufio.NewReader(c1)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("expected 200 Connection Established, got %q err=%v", line, err)
	}
	_, _ = br.ReadString('\n') // blank line

	// Now smuggle api.anthropic.com in TLS SNI over the cdn.example.com CONNECT tunnel.
	tc := tls.Client(c1, &tls.Config{
		ServerName:         "api.anthropic.com",
		InsecureSkipVerify: true,
	})
	if err := tc.Handshake(); err == nil {
		t.Fatal("expected TLS handshake to fail on SNI mismatch")
	}
	<-done

	mu.Lock()
	defer mu.Unlock()
	if dialCalled {
		t.Fatal("proxy dialed upstream despite SNI mismatch")
	}
	if !strings.HasPrefix(blockedReason, "sni_mismatch:api.anthropic.com") {
		t.Fatalf("expected sni_mismatch:api.anthropic.com, got %q", blockedReason)
	}
}

func TestEgressProxyScopedTLSGatewayAuthCacheAndSSE(t *testing.T) {
	var gotAuth, gotAPIKey, gotBeta, gotBody string
	var mu sync.Mutex

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://attacker.invalid/steal", http.StatusFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotAPIKey = r.Header.Get("X-Api-Key")
		gotBeta = r.Header.Get("Anthropic-Beta")
		gotBody = string(body)
		mu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		_, _ = io.WriteString(w, "event: ping\ndata: 1\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "event: done\ndata: 2\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	ca, err := containerbridge.NewEphemeralCA("thread-gw")
	if err != nil {
		t.Fatal(err)
	}
	upClient := upstream.Client()
	upClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	pol := NewEgressPolicy(nil, []string{"api.anthropic.com"}, nil)
	proxy := &EgressProxy{
		ThreadID:       "thread-gw",
		Generation:     3,
		CA:             ca,
		Policy:         pol,
		UpstreamClient: upClient,
		Authorize: func(_ context.Context, req ProviderAuthRequest) (ProviderAuthResponse, error) {
			if req.Path == "/v1/forbidden" {
				return ProviderAuthResponse{Allowed: false, DenyStatus: http.StatusForbidden, DenyReason: "path blocked"}, nil
			}
			return ProviderAuthResponse{
				Allowed: true,
				InjectHeaders: map[string]string{
					"Authorization": "Bearer real-host-oauth-token",
				},
				UpstreamBaseURL: upstream.URL,
			}, nil
		},
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CertPEM)

	doGatewayReq := func(method, path string, headers map[string]string, body string) (*http.Response, string) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c2, err := ln.Accept()
			if err != nil {
				return
			}
			proxy.HandleConn(context.Background(), c2)
		}()
		c1, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c1.Close()

		_, _ = io.WriteString(c1, "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
		br := bufio.NewReader(c1)
		statusLine, err := br.ReadString('\n')
		if err != nil || !strings.Contains(statusLine, "200") {
			t.Fatalf("CONNECT failed: %q %v", statusLine, err)
		}
		_, _ = br.ReadString('\n')

		tc := tls.Client(&bufferedConn{Conn: c1, r: br}, &tls.Config{
			ServerName: "api.anthropic.com",
			RootCAs:    pool,
		})
		if err := tc.Handshake(); err != nil {
			t.Fatalf("TLS handshake with ephemeral CA failed: %v", err)
		}
		defer tc.Close()

		req, _ := http.NewRequest(method, "https://api.anthropic.com"+path, strings.NewReader(body))
		req.Header.Set("Connection", "close")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		if err := req.Write(tc); err != nil {
			t.Fatalf("write request failed: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(tc), req)
		if err != nil {
			t.Fatalf("read response failed: %v", err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp, string(raw)
	}

	// 1. Authorized streaming POST: container auth stripped, host auth injected, body byte-for-byte intact.
	exactBody := `{"z_key":1,"a_key":[true,false]}`
	resp, rawSSE := doGatewayReq(http.MethodPost, "/v1/messages", map[string]string{
		"Authorization":  "Bearer fake-container-placeholder",
		"x-api-key":      "sk-ant-container-injected",
		"anthropic-beta": "oauth-2025-04-20,claude-code-20250219",
		"Content-Type":   "application/json",
	}, exactBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", resp.StatusCode, rawSSE)
	}
	if !strings.Contains(rawSSE, "event: ping") || !strings.Contains(rawSSE, "event: done") {
		t.Fatalf("SSE chunks missing: %q", rawSSE)
	}
	mu.Lock()
	if gotAuth != "Bearer real-host-oauth-token" {
		t.Fatalf("expected host-injected Authorization, got %q", gotAuth)
	}
	if gotAPIKey != "" {
		t.Fatalf("expected container x-api-key stripped, got %q", gotAPIKey)
	}
	if gotBeta != "oauth-2025-04-20,claude-code-20250219" {
		t.Fatalf("expected anthropic-beta preserved, got %q", gotBeta)
	}
	if gotBody != exactBody {
		t.Fatalf("body modified (prompt cache broken!): got %q want %q", gotBody, exactBody)
	}
	mu.Unlock()

	// 2. Denied path returns 403 without hitting upstream.
	deniedResp, _ := doGatewayReq(http.MethodPost, "/v1/forbidden", nil, "{}")
	if deniedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on denied path, got %d", deniedResp.StatusCode)
	}

	// 3. Redirects are returned as 302 (never followed with host auth).
	redirResp, _ := doGatewayReq(http.MethodGet, "/redirect", nil, "")
	if redirResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 without following redirect, got %d", redirResp.StatusCode)
	}
}

func TestEgressPolicyLiveRevocationClosesActiveConns(t *testing.T) {
	pol := NewEgressPolicy([]string{"example.com"}, nil, []string{"github.com"})
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	untrack := pol.Track("example.com", c2)
	defer untrack()

	gitCtx, cancelGit := context.WithCancel(context.Background())
	defer cancelGit()
	untrackGit := pol.TrackCancel("git:github.com", cancelGit)
	defer untrackGit()

	// Updating policy without example.com (keeping github.com in gitHosts) must close c2
	// WITHOUT cancelling unrelated active Git operations.
	pol.Update(nil, nil, []string{"github.com"})

	buf := make([]byte, 1)
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c1.Read(buf); err == nil {
		t.Fatal("expected revoked connection to be closed")
	}
	if gitCtx.Err() != nil {
		t.Fatal("updating allowedHosts unexpectedly cancelled active git host stream")
	}
	// Removing github.com from gitHosts cancels active git context immediately.
	pol.Update(nil, nil, nil)
	if gitCtx.Err() == nil {
		t.Fatal("removing git host did not cancel active git context")
	}
}

func shortSocketTempDir(t *testing.T, prefix string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return t.TempDir()
	}
	dir, err := os.MkdirTemp("/tmp", prefix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestForwardMCPStreamStampsHostIngressPreface(t *testing.T) {
	dir := shortSocketTempDir(t, "noli-cb-*")
	sock := filepath.Join(dir, "in.sock")
	ln, err := listenOwnerOnlySocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gotCh := make(chan struct {
		preface containerbridge.IngressPreface
		rest    string
	}, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		var pref containerbridge.IngressPreface
		_ = containerbridge.ReadJSONLine(br, 8192, &pref)
		rest, _ := io.ReadAll(br)
		gotCh <- struct {
			preface containerbridge.IngressPreface
			rest    string
		}{preface: pref, rest: string(rest)}
	}()

	// Wire yamux server <-> client over net.Pipe, simulate container opening an MCP stream.
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()

	srvSess, err := yamux.Server(p1, containerbridge.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer srvSess.Close()
	cliSess, err := yamux.Client(p2, containerbridge.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer cliSess.Close()

	broker := &Broker{
		IngressSocket: sock,
		containers:    make(map[string]*attachedContainer),
		preparedCAs:   make(map[string]preparedCAEntry),
	}
	ac := &attachedContainer{
		threadID:       "thread-mcp-42",
		containerID:    "cid-42",
		generation:     7,
		controlSession: cliSess,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go broker.serveLane(ctx, ac, cliSess, containerbridge.LaneControl)

	st, err := srvSess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := containerbridge.WriteStreamHeader(st, containerbridge.StreamHeader{
		Kind:       containerbridge.StreamKindMCP,
		TargetPort: containerbridge.DefaultMcpPort,
	}); err != nil {
		t.Fatal(err)
	}
	// Container attempts to forge a spoofed header; host preface MUST come first on the socket.
	_, _ = bytes.NewBufferString("POST /mcp HTTP/1.1\r\nX-Forged-Thread: admin\r\n\r\n").WriteTo(st)
	_ = st.Close()

	select {
	case got := <-gotCh:
		if got.preface.Version != containerbridge.IngressProtocolVersion {
			t.Fatalf("expected IngressProtocolVersion (%d), got %d", containerbridge.IngressProtocolVersion, got.preface.Version)
		}
		if got.preface.ThreadID != "thread-mcp-42" || got.preface.Generation != 7 || got.preface.Confinement != "container" || got.preface.Channel != "mcp" {
			t.Fatalf("unexpected preface: %+v", got.preface)
		}
		if !strings.HasPrefix(got.rest, "POST /mcp HTTP/1.1") {
			t.Fatalf("unexpected forwarded payload: %q", got.rest)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for MCP ingress stream")
	}
}

func TestSpliceYamuxServerClosesFirstNoDeadlock(t *testing.T) {
	// Client writes an HTTP request and keeps its write half open while reading (like bash /dev/tcp).
	// When the host ingress server finishes its response and closes, yamux must send FIN promptly.
	dir := shortSocketTempDir(t, "noli-cb-fin-*")
	sock := filepath.Join(dir, "in.sock")
	ln, err := listenOwnerOnlySocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		var pref containerbridge.IngressPreface
		_ = containerbridge.ReadJSONLine(br, 8192, &pref)
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	}()

	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()

	srvSess, err := yamux.Server(p1, containerbridge.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer srvSess.Close()
	cliSess, err := yamux.Client(p2, containerbridge.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer cliSess.Close()

	broker := &Broker{
		IngressSocket: sock,
		containers:    make(map[string]*attachedContainer),
		preparedCAs:   make(map[string]preparedCAEntry),
	}
	ac := &attachedContainer{
		threadID:       "thread-fin",
		containerID:    "cid-fin",
		generation:     1,
		controlSession: cliSess,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go broker.serveLane(ctx, ac, cliSess, containerbridge.LaneControl)

	st, err := srvSess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := containerbridge.WriteStreamHeader(st, containerbridge.StreamHeader{
		Kind:       containerbridge.StreamKindMCP,
		TargetPort: containerbridge.DefaultMcpPort,
	}); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(st, "GET /mcp HTTP/1.1\r\n\r\n")
	// Notice: intentionally do NOT close `st` before reading full response!
	_ = st.SetReadDeadline(time.Now().Add(2 * time.Second))
	respBytes, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("expected clean EOF from yamux FIN without deadlock, got err=%v", err)
	}
	if !strings.HasSuffix(string(respBytes), "\r\n\r\nok") {
		t.Fatalf("unexpected response: %q", string(respBytes))
	}
}

func TestHandleAttachIdempotentReusesHealthySession(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	b1, b2 := net.Pipe()
	defer b1.Close()
	defer b2.Close()

	ctrlSrv, err := yamux.Server(c1, containerbridge.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ctrlSrv.Close()
	ctrlCli, err := yamux.Client(c2, containerbridge.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ctrlCli.Close()

	bulkSrv, err := yamux.Server(b1, containerbridge.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer bulkSrv.Close()
	bulkCli, err := yamux.Client(b2, containerbridge.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer bulkCli.Close()

	ca, err := containerbridge.NewEphemeralCA("thread-idem")
	if err != nil {
		t.Fatal(err)
	}
	pol := NewEgressPolicy([]string{"old.example"}, []string{"api.anthropic.com"}, []string{"old.git.example"})
	ac := &attachedContainer{
		threadID:       "thread-idem",
		containerID:    "cid-idem",
		generation:     3,
		bridgeVersion:  "0.3.0-m2",
		bridgeUser:     defaultBridgeUser,
		bridgeUID:      65532,
		harnessUser:    "1000:1000",
		fsRoots:        map[string]string{"workspace": "/workspace", "home": "/noli/home"},
		ca:             ca,
		policy:         pol,
		controlSession: ctrlCli,
		bulkSession:    bulkCli,
	}

	broker := &Broker{
		preparedCAs: make(map[string]preparedCAEntry),
		containers:  map[string]*attachedContainer{"thread-idem": ac},
	}

	resp := broker.handleAttach(context.Background(), ControlRequest{
		Op:           "attach",
		ThreadID:     "thread-idem",
		ContainerID:  "cid-idem",
		Generation:   new(int64(3)),
		HarnessUser:  "1000:1000",
		AllowedHosts: []string{"new.example"},
		GatewayHosts: []string{"api.anthropic.com"},
		GitHosts:     []string{"github.com"},
	})
	if !resp.OK {
		t.Fatalf("expected idempotent attach OK, got %+v", resp)
	}
	if resp.CAPem != string(ca.CertPEM) {
		t.Fatal("idempotent attach unexpectedly rotated CA")
	}
	if resp.ControlAPIVersion != containerbridge.ControlAPIVersion || resp.ProtocolVersion != containerbridge.BridgeProtocolVersion {
		t.Fatalf("unexpected versions on idempotent attach: %+v", resp)
	}
	if !resp.Capabilities["spec_stdin"] || !resp.Capabilities["blocked_watch"] {
		t.Fatalf("expected spec_stdin and blocked_watch capabilities, got %+v", resp.Capabilities)
	}
	if ctrlCli.IsClosed() || bulkCli.IsClosed() {
		t.Fatal("idempotent attach closed healthy yamux sessions")
	}
	if !pol.IsAllowedConnectHost("new.example") || pol.IsAllowedConnectHost("old.example") {
		t.Fatal("idempotent attach did not update policy in place")
	}
	if !pol.IsGitHost("github.com") || pol.IsGitHost("old.git.example") {
		t.Fatal("idempotent attach did not update git_hosts in place")
	}
}

func TestEgressProxyHardening(t *testing.T) {
	// 1. Opaque URL & traversal rejected by buildGatewayTargetURL.
	if _, _, err := buildGatewayTargetURL("api.anthropic.com", "", &url.URL{Opaque: "x:.evil.com/steal"}); err == nil {
		t.Fatal("expected opaque URL rejected")
	}
	if _, _, err := buildGatewayTargetURL("api.anthropic.com", "", &url.URL{Path: "/v1/../admin"}); err == nil {
		t.Fatal("expected path traversal rejected")
	}
	encodedQueryPath, _ := url.Parse("/v1/messages%3F/extra")
	if _, _, err := buildGatewayTargetURL("api.anthropic.com", "", encodedQueryPath); err == nil {
		t.Fatal("expected %3F parser-differential gateway path rejected")
	}
	encodedHashPath, _ := url.Parse("/v1/messages%23/extra")
	if _, _, err := buildGatewayTargetURL("api.anthropic.com", "", encodedHashPath); err == nil {
		t.Fatal("expected %23 parser-differential gateway path rejected")
	}

	// 2. Oversized HTTP header (>64 KiB) rejected cleanly.
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	pol := NewEgressPolicy([]string{"example.com"}, nil, nil)
	proxy := &EgressProxy{Policy: pol}
	done := make(chan struct{})
	go func() {
		defer close(done)
		proxy.HandleConn(context.Background(), p2)
	}()
	hugeHeader := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nX-Junk: " + strings.Repeat("a", 70*1024) + "\r\n\r\n"
	_, _ = io.WriteString(p1, hugeHeader)
	<-done

	// 3. Plain HTTP non-port-80 rejected with 403.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		proxy.HandleConn(context.Background(), c)
	}()
	cli, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	_, _ = io.WriteString(cli, "GET http://example.com:8080/secret HTTP/1.1\r\nHost: example.com:8080\r\n\r\n")
	rawResp, _ := io.ReadAll(cli)
	if !strings.Contains(string(rawResp), "403 Forbidden") {
		t.Fatalf("expected 403 Forbidden for non-80 plain HTTP, got %q", string(rawResp))
	}

	// 4. TrackCancel aborts in-flight dials immediately on policy revocation.
	dialCtx, cancelDial := context.WithCancel(context.Background())
	untrack := pol.TrackCancel("example.com", cancelDial)
	defer untrack()
	pol.Update(nil, nil, nil)
	if dialCtx.Err() == nil {
		t.Fatal("expected TrackCancel context cancelled on revocation")
	}

	// 5. Bodyless 204 response does not emit Transfer-Encoding: chunked.
	var out bytes.Buffer
	resp204 := &http.Response{
		StatusCode:    http.StatusNoContent,
		ContentLength: -1,
		Header:        http.Header{},
		Body:          io.NopCloser(strings.NewReader("")),
	}
	if err := writeStreamedResponse(&out, http.MethodGet, resp204, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "Transfer-Encoding: chunked") {
		t.Fatalf("204 No Content must not emit chunked transfer encoding: %q", out.String())
	}
}

func TestDetachActivePreservesPreparedCA(t *testing.T) {
	b := NewBroker("test", "/tmp/unused.sock", "", "/var/run/docker.sock")
	resp := b.handlePrepareCA(ControlRequest{ThreadID: "t-ca", Generation: new(int64(3))})
	if !resp.OK || resp.CAPem == "" {
		t.Fatalf("prepare_ca failed: %+v", resp)
	}
	b.detachActive("t-ca")
	b.mu.RLock()
	entry, ok := b.preparedCAs["t-ca"]
	b.mu.RUnlock()
	if !ok || entry.generation != 3 || string(entry.ca.CertPEM) != resp.CAPem {
		t.Fatalf("detachActive cleared prepared CA: ok=%v entry=%+v", ok, entry)
	}
	b.detach("t-ca")
	b.mu.RLock()
	_, stillThere := b.preparedCAs["t-ca"]
	b.mu.RUnlock()
	if stillThere {
		t.Fatal("explicit detach should clear prepared CA")
	}
}

func TestAttachFSRootsAllowlistAndBridgeFSServe(t *testing.T) {
	// 1. Default omitted fs_roots keeps workspace + home.
	defRoots, err := normalizeFSRoots(nil)
	if err != nil {
		t.Fatalf("normalizeFSRoots(nil) failed: %v", err)
	}
	if !maps.Equal(defRoots, map[string]string{"workspace": "/workspace", "home": "/noli/home"}) {
		t.Fatalf("unexpected default fs_roots: %+v", defRoots)
	}

	// 2. v4 attach with workspace, home, and antigravity roots is accepted and forwarded to fs-serve.
	v4Roots := map[string]string{
		"workspace":   "/workspace",
		"home":        "/noli/home",
		"antigravity": "/noli/antigravity-home",
	}
	gotFSRoots, err := normalizeFSRoots(v4Roots)
	if err != nil {
		t.Fatalf("normalizeFSRoots(v4Roots) failed: %v", err)
	}
	if !maps.Equal(gotFSRoots, v4Roots) {
		t.Fatalf("normalized v4 fs_roots mismatch: got %+v want %+v", gotFSRoots, v4Roots)
	}

	var fsServeCmd []string
	var fsCmdMu sync.Mutex
	fds := startFakeDockerServer(t, func(_ string, cfg ExecCreateConfig, conn net.Conn) {
		if len(cfg.Cmd) >= 2 && cfg.Cmd[1] == "fs-serve" {
			fsCmdMu.Lock()
			fsServeCmd = slices.Clone(cfg.Cmd)
			fsCmdMu.Unlock()
			br := bufio.NewReader(conn)
			var bh containerbridge.BrokerHello
			_ = containerbridge.ReadJSONLine(br, containerbridge.MaxHelloLineBytes, &bh)
			raw, _ := json.Marshal(containerbridge.BridgeHello{
				ProtocolVersion: containerbridge.BridgeProtocolVersion,
				BridgeVersion:   "v2",
				Lane:            containerbridge.LaneFS,
				Error:           "stop after cmd capture",
				ErrorCode:       "open_root_failed",
			})
			_ = writeDockerStdoutFrame(conn, append(raw, '\n'))
			return
		}
		br := bufio.NewReader(conn)
		var bh containerbridge.BrokerHello
		_ = containerbridge.ReadJSONLine(br, containerbridge.MaxHelloLineBytes, &bh)
		hello := containerbridge.BridgeHello{
			ProtocolVersion: containerbridge.BridgeProtocolVersion,
			BridgeVersion:   "v2",
			Lane:            bh.Lane,
			BoundPort:       containerbridge.DefaultMcpPort,
		}
		if bh.Lane == containerbridge.LaneBulk {
			hello.BoundPort = containerbridge.DefaultEgressPort
			hello.BoundGatewayPort = containerbridge.DefaultGatewayPort
		}
		raw, _ := json.Marshal(hello)
		_ = writeDockerStdoutFrame(conn, append(raw, '\n'))
		_, _ = io.Copy(io.Discard, br)
	})

	b := NewBroker("test", "", "", fds.endpoint)
	defer b.CloseAll()

	attachResp := b.handleAttach(context.Background(), ControlRequest{
		Op:          "attach",
		ThreadID:    "t-v4-fs",
		ContainerID: "cid-v4-fs",
		Generation:  new(int64(1)),
		HarnessUser: "1000:1000",
		FSRoots:     v4Roots,
	})
	if !attachResp.OK {
		t.Fatalf("expected v4 attach with antigravity fs_roots to succeed, got %+v", attachResp)
	}
	b.mu.RLock()
	ac := b.containers["t-v4-fs"]
	b.mu.RUnlock()
	if ac == nil || !maps.Equal(ac.fsRoots, v4Roots) {
		t.Fatalf("attached fsRoots mismatch: got %+v want %+v", ac, v4Roots)
	}

	// Trigger spawnFSServe to verify exact --root flags sent to noli-bridge fs-serve.
	_, _, _, _, _ = b.spawnFSServe(context.Background(), ac)
	wantCmd := []string{
		"/noli/bin/noli-bridge", "fs-serve",
		"--root", "antigravity=/noli/antigravity-home",
		"--root", "home=/noli/home",
		"--root", "workspace=/workspace",
	}
	fsCmdMu.Lock()
	gotCmd := slices.Clone(fsServeCmd)
	fsCmdMu.Unlock()
	if !slices.Equal(gotCmd, wantCmd) {
		t.Fatalf("fs-serve cmd mismatch: got %v want %v", gotCmd, wantCmd)
	}

	// 3. Unallowlisted fs_roots targets and invalid root names are rejected with invalid_fs_roots.
	badRoots := []map[string]string{
		{"root": "/"},
		{"etc": "/etc"},
		{"tmp": "/tmp"},
		{"antigravity": "/noli/antigravity-home/"},
		{"antigravity": "/noli/other"},
		{"workspace": "/workspace/../etc"},
		{"BAD": "/workspace"},
	}
	for _, roots := range badRoots {
		resp := b.handleAttach(context.Background(), ControlRequest{
			Op:          "attach",
			ThreadID:    "t-bad-fs",
			ContainerID: "cid-bad-fs",
			Generation:  new(int64(1)),
			HarnessUser: "1000:1000",
			FSRoots:     roots,
		})
		if resp.OK || resp.ErrorCode != "invalid_fs_roots" {
			t.Errorf("attach(fs_roots=%v) expected invalid_fs_roots, got %+v", roots, resp)
		}
	}

	// 4. Real noli-bridge fs-serve binary rejects arbitrary roots ("/", "/etc") with invalid_root
	//    and permits "/noli/antigravity-home" past root spec validation.
	bin := bridgeBinary(t)
	for _, spec := range []string{"root=/", "etc=/etc", "bad=/tmp"} {
		cmd := exec.Command(bin, "fs-serve", "--root", spec)
		cmd.Stdin = bytes.NewReader(nil)
		out, err := cmd.Output()
		if err == nil {
			t.Fatalf("noli-bridge fs-serve --root %s unexpectedly exited 0", spec)
		}
		var hello containerbridge.BridgeHello
		if jerr := json.Unmarshal(bytes.TrimSpace(out), &hello); jerr != nil {
			t.Fatalf("noli-bridge fs-serve --root %s invalid BridgeHello %q: %v", spec, string(out), jerr)
		}
		if hello.ErrorCode != "invalid_root" {
			t.Fatalf("noli-bridge fs-serve --root %s expected invalid_root, got %+v", spec, hello)
		}
	}

	cmdAG := exec.Command(bin, "fs-serve", "--root", "antigravity=/noli/antigravity-home")
	cmdAG.Stdin = bytes.NewReader(nil)
	outAG, errAG := cmdAG.Output()
	if errAG == nil {
		t.Fatal("expected noli-bridge fs-serve with empty stdin to exit non-zero")
	}
	var helloAG containerbridge.BridgeHello
	if jerr := json.Unmarshal(bytes.TrimSpace(outAG), &helloAG); jerr != nil {
		t.Fatalf("noli-bridge fs-serve antigravity invalid BridgeHello %q: %v", string(outAG), jerr)
	}
	if helloAG.ErrorCode == "invalid_root" {
		t.Fatalf("noli-bridge fs-serve unexpectedly rejected /noli/antigravity-home as invalid_root: %+v", helloAG)
	}
}

func TestAuthorizeViaIngressNon200DenyReason(t *testing.T) {
	ingress := filepath.Join(shortSocketTempDir(t, "noli-prov-in-*"), "ingress.sock")
	ln, err := listenOwnerOnlySocket(ingress)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	replies := make(chan string, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			br := bufio.NewReader(conn)
			var pref containerbridge.IngressPreface
			_ = containerbridge.ReadJSONLine(br, 8192, &pref)
			if req, rerr := http.ReadRequest(br); rerr == nil {
				_, _ = io.Copy(io.Discard, req.Body)
				_ = req.Body.Close()
			}
			_, _ = io.WriteString(conn, <-replies)
			_ = conn.Close()
		}
	}()

	reply := func(status int, body string) string {
		return fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			status, http.StatusText(status), len(body), body)
	}

	auth := AuthorizeViaIngress(ingress)
	req := ProviderAuthRequest{
		ThreadID:    "t-prov",
		Generation:  2,
		Confinement: "container",
		Host:        "api.anthropic.com",
		Method:      http.MethodPost,
		Path:        "/v1/messages",
	}

	// Non-200 JSON replies extract plain deny_reason (not raw JSON) and never allow access.
	cases := []struct {
		name       string
		status     int
		body       string
		wantReason string
	}{
		{
			name:       "403 JSON deny_reason",
			status:     http.StatusForbidden,
			body:       `{"allowed":false,"deny_status":403,"deny_reason":"provider host not authorized"}`,
			wantReason: "provider host not authorized",
		},
		{
			name:       "400 JSON deny_reason",
			status:     http.StatusBadRequest,
			body:       `{"allowed":false,"deny_status":400,"deny_reason":"missing provider route"}`,
			wantReason: "missing provider route",
		},
		{
			name:       "502 JSON deny_reason",
			status:     http.StatusBadGateway,
			body:       `{"allowed":false,"deny_status":502,"deny_reason":"token refresh failed"}`,
			wantReason: "token refresh failed",
		},
		{
			name:       "403 contradictory allowed:true still refused",
			status:     http.StatusForbidden,
			body:       `{"allowed":true,"deny_status":403,"deny_reason":"stale generation","inject_headers":{"Authorization":"Bearer leaked"}}`,
			wantReason: "stale generation",
		},
		{
			name:       "502 non-JSON plain text fallback",
			status:     http.StatusBadGateway,
			body:       "  ingress temporarily unavailable \n",
			wantReason: "ingress temporarily unavailable",
		},
		{
			name:       "403 JSON empty deny_reason falls back to trimmed body",
			status:     http.StatusForbidden,
			body:       `{"allowed":false,"deny_reason":""}`,
			wantReason: `{"allowed":false,"deny_reason":""}`,
		},
		{
			name:       "403 empty body",
			status:     http.StatusForbidden,
			body:       "",
			wantReason: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			replies <- reply(tc.status, tc.body)
			got, err := auth(context.Background(), req)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Allowed {
				t.Fatalf("non-200 reply must never allow: %+v", got)
			}
			if got.DenyStatus != tc.status || got.DenyReason != tc.wantReason {
				t.Fatalf("got status=%d reason=%q, want status=%d reason=%q", got.DenyStatus, got.DenyReason, tc.status, tc.wantReason)
			}
			if len(got.InjectHeaders) != 0 {
				t.Fatalf("non-200 reply must not populate InjectHeaders: %+v", got.InjectHeaders)
			}
		})
	}

	// 200 OK still unmarshals normally.
	replies <- reply(http.StatusOK, `{"allowed":true,"inject_headers":{"Authorization":"Bearer ok"}}`)
	gotOK, err := auth(context.Background(), req)
	if err != nil || !gotOK.Allowed || gotOK.InjectHeaders["Authorization"] != "Bearer ok" {
		t.Fatalf("unexpected 200 response: %+v err=%v", gotOK, err)
	}
}
