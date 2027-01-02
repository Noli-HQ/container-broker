package containerbroker

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

func allowLoopback(server *httptest.Server, path string) ModelAuthResponse {
	addr := netip.MustParseAddrPort(server.Listener.Addr().String())
	return ModelAuthResponse{
		Allowed: true, UpstreamURL: server.URL + path, AllowLoopbackDial: true,
		DialIP: addr.Addr().String(), DialPort: int(addr.Port()),
	}
}

func modelGateway(decision ModelAuthResponse) *GatewayProxy {
	return &GatewayProxy{
		ThreadID: "t-model", Generation: 3,
		AuthorizeModel: func(context.Context, ModelAuthRequest) (ModelAuthResponse, error) { return decision, nil },
	}
}

// gatewayConn serves one connection over TCP, so a client close is a real FIN.
func gatewayConn(t *testing.T, ctx context.Context, gp *GatewayProxy) *net.TCPConn {
	t.Helper()
	return dialPort(t, serveTCP(t, func(conn net.Conn) { gp.HandleConn(ctx, conn) }))
}

func TestModelTargetValidation(t *testing.T) {
	for _, target := range []string{
		"/model-server/acct-1/v1/models", "/model-server/A.b_c-9/v1/chat/completions", "/model-server/x/v1/responses",
	} {
		if _, ok := parseModelServerTarget(target); !ok {
			t.Errorf("refused %q", target)
		}
	}
	var asked atomic.Int64
	gp := &GatewayProxy{AuthorizeModel: func(context.Context, ModelAuthRequest) (ModelAuthResponse, error) {
		asked.Add(1)
		return ModelAuthResponse{}, nil
	}}
	for _, target := range []string{
		"/model-server/x/v1/models?limit=1", "/model-server/x/v1/models?", "/model-server/x/v1/models#a",
		"/model-server/x/v1/models;a=b", `/model-server/x/v1\models`, "/model-server//v1/models", "/model-server/x//v1/models",
		"/model-server/x/v1//models", "/model-server/x/v1/models/", "/model-server/x/v1/", "/model-server/x/v1", "/model-server/x",
		"/model-server/", "/model-server", "//model-server/x/v1/models", "/model-server/x/v1/../api/tags", "/model-server/x/v1/./models",
		"/model-server/../v1/models", "/model-server/./v1/models", "/model-server/x/v1/%2e%2e/api/tags", "/model-server/x/v1%2fmodels",
		"/model-server/x/v1/mod%65ls", "/model-server/-x/v1/models", "/model-server/x y/v1/models", "/model-server/x/v1/mod\u00e9ls",
		"/model-server/x/api/tags", "/model-server/x/api/generate", "/model-server/x/api/pull", "/model-server/x/v2/models", "/api/tags",
		"/model-server/" + strings.Repeat("a", 129) + "/v1/models", "/model-server/x/v1/" + strings.Repeat("a", 2000),
		"http://127.0.0.1:18082/model-server/x/v1/models", "HTTP://127.0.0.1/model-server/x/v1/models", "model-server/x/v1/models", "*",
	} {
		if _, ok := parseModelServerTarget(target); ok {
			t.Errorf("accepted %q", target)
		}
		client, server := net.Pipe()
		go gp.HandleConn(context.Background(), server)
		_ = client.SetDeadline(time.Now().Add(5 * time.Second))
		go func() { _, _ = fmt.Fprintf(client, "GET %s HTTP/1.1\r\nHost: x\r\n\r\n", target) }()
		resp, err := http.ReadResponse(bufio.NewReader(client), nil)
		// net/http refuses a few of these itself, and the connection just closes.
		if err == nil && resp.StatusCode != http.StatusForbidden {
			t.Errorf("%q: status %d", target, resp.StatusCode)
		}
		_ = client.Close()
	}
	if asked.Load() != 0 {
		t.Fatalf("%d invalid targets reached Node", asked.Load())
	}
}

func TestModelAuthorizationWire(t *testing.T) {
	ingress := filepath.Join(shortSocketTempDir(t, "noli-ing-*"), "ingress.sock")
	ln, err := listenOwnerOnlySocket(ingress)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type exchange struct {
		preface, body map[string]any
		path          string
	}
	seen := make(chan exchange, 1)
	replies := make(chan string, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var got exchange
			reader := bufio.NewReader(conn)
			line, _ := reader.ReadBytes('\n')
			_ = json.Unmarshal(line, &got.preface)
			req, err := http.ReadRequest(reader)
			if err == nil {
				got.path = req.Method + " " + req.URL.Path
				_ = json.NewDecoder(req.Body).Decode(&got.body)
			}
			seen <- got
			_, _ = io.WriteString(conn, <-replies)
			_ = conn.Close()
		}
	}()
	reply := func(status int, body string) string {
		return fmt.Sprintf("HTTP/1.1 %d X\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, len(body), body)
	}
	ask := ModelAuthRequest{ThreadID: "t%3A1", Generation: 4, ServerID: "acct", Method: "POST", RawTarget: "/model-server/acct/v1/chat/completions"}

	replies <- reply(200, `{"allowed":true,"upstream_url":"http://127.0.0.1:11434/v1/chat/completions","inject_headers":{"authorization":"Bearer k"},"strip_headers":["authorization"],"allow_loopback_dial":true,"dial_ip":"127.0.0.1","dial_port":11434,"max_first_byte_timeout_ms":900000}`)
	got, err := AuthorizeModelViaIngress(ingress)(context.Background(), ask)
	want := ModelAuthResponse{
		Allowed: true, UpstreamURL: "http://127.0.0.1:11434/v1/chat/completions", InjectHeaders: map[string]string{"authorization": "Bearer k"},
		StripHeaders: []string{"authorization"}, AllowLoopbackDial: true, DialIP: "127.0.0.1", DialPort: 11434, MaxFirstByteTimeoutMs: 900000,
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("decision: %+v %v", got, err)
	}
	wire := <-seen
	identity := map[string]any{"version": 1.0, "thread_id": "t%3A1", "generation": 4.0, "confinement": "container"}
	preface := map[string]any{"channel": "authorize-model"}
	body := map[string]any{"server_id": "acct", "method": "POST", "raw_target": ask.RawTarget}
	for k, v := range identity {
		preface[k], body[k] = v, v
	}
	if wire.path != "POST /authorize-model" || !reflect.DeepEqual(wire.preface, preface) || !reflect.DeepEqual(wire.body, body) {
		t.Fatalf("wire: %+v", wire)
	}

	replies <- reply(403, `{"allowed":true,"deny_status":403,"deny_reason":"no active model binding for thread","upstream_url":"http://127.0.0.1:1/v1/models"}`)
	got, err = AuthorizeModelViaIngress(ingress)(context.Background(), ask)
	<-seen
	if err != nil || got.Allowed || got.DenyStatus != 403 || got.DenyReason != "no active model binding for thread" {
		t.Fatalf("a non-200 reply must refuse: %+v %v", got, err)
	}
}

func TestModelServerDialerReachesOnlyItsPinnedLoopbackAddress(t *testing.T) {
	for _, ip := range []string{"", "localhost", "0.0.0.0", "10.0.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::ffff:127.0.0.1", "::", "::1%lo0", "fe80::1", "fd00::1", "8.8.8.8"} {
		if _, err := NewModelServerDialer(ip, 80); err == nil {
			t.Errorf("accepted %q", ip)
		}
	}
	for _, port := range []int{0, -1, 65536} {
		if _, err := NewModelServerDialer("127.0.0.1", port); err == nil {
			t.Errorf("accepted port %d", port)
		}
	}
	if _, err := NewModelServerDialer("::1", 80); err != nil {
		t.Error(err)
	}
	port := serveTCP(t, func(conn net.Conn) { _, _ = conn.Write([]byte("pinned")); _ = conn.Close() })
	dialer, err := NewModelServerDialer("127.0.0.1", port)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(conn); string(got) != "pinned" {
		t.Fatalf("got %q", got)
	}
	// The general egress dialer still blocks the same address.
	if _, err := containerbridge.NewPinnedDialer(time.Second, nil).Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); !errors.Is(err, containerbridge.ErrBlockedIP) {
		t.Fatalf("egress dialer: %v", err)
	}
}

func TestModelGatewayRefusesContradictoryOrPrivateUpstreams(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer server.Close()
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer tlsServer.Close()
	good := allowLoopback(server, "/v1/models")
	for name, change := range map[string]func(*ModelAuthResponse){
		"no url":                func(d *ModelAuthResponse) { d.UpstreamURL = "" },
		"wrong scheme":          func(d *ModelAuthResponse) { d.UpstreamURL = "file:///etc/passwd" },
		"userinfo":              func(d *ModelAuthResponse) { d.UpstreamURL = strings.Replace(d.UpstreamURL, "//", "//u:p@", 1) },
		"query":                 func(d *ModelAuthResponse) { d.UpstreamURL += "?a=b" },
		"private dial ip":       func(d *ModelAuthResponse) { d.DialIP = "192.168.1.5" },
		"name as dial ip":       func(d *ModelAuthResponse) { d.DialIP = "localhost" },
		"port mismatch":         func(d *ModelAuthResponse) { d.DialPort++ },
		"host mismatch":         func(d *ModelAuthResponse) { d.UpstreamURL = "https://api.example.com/v1/models" },
		"loopback not approved": func(d *ModelAuthResponse) { d.AllowLoopbackDial = false },
		"https loopback as host": func(d *ModelAuthResponse) {
			*d = ModelAuthResponse{Allowed: true, UpstreamURL: tlsServer.URL + "/v1/models"}
		},
		"metadata address": func(d *ModelAuthResponse) {
			*d = ModelAuthResponse{Allowed: true, UpstreamURL: "https://169.254.169.254/v1/models"}
		},
		"hosted http": func(d *ModelAuthResponse) {
			*d = ModelAuthResponse{Allowed: true, UpstreamURL: "http://example.com/v1/models"}
		},
	} {
		decision := good
		change(&decision)
		resp, body := sendGatewayRawHTTP(t, modelGateway(decision), "GET /model-server/x/v1/models HTTP/1.1\r\nHost: x\r\n\r\n")
		if resp.StatusCode != http.StatusBadGateway {
			t.Errorf("%s: %d %s", name, resp.StatusCode, body)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("%d requests reached a refused upstream", hits.Load())
	}
}

func TestModelGatewayForwardsHeadersBodyAndStream(t *testing.T) {
	const body = `{"model":"m",  "messages":[ ],"stream":true}`
	release := make(chan struct{})
	var got http.Header
	var gotBody, gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		got, gotBody, gotPath = r.Header.Clone(), string(raw), r.Method+" "+r.RequestURI
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Set-Cookie", "a=b")
		_, _ = io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "data: two\n\n")
	}))
	defer server.Close()
	decision := allowLoopback(server, "/openai/v1/chat/completions")
	decision.StripHeaders = []string{"X-Strip-Me", "authorization"}
	decision.InjectHeaders = map[string]string{"authorization": "Bearer host-key"}

	conn := gatewayConn(t, context.Background(), modelGateway(decision))
	_, _ = fmt.Fprintf(conn, "POST /model-server/x/v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:18082\r\n"+
		"Authorization: Bearer container\r\nX-API-Key: container\r\nX-Goog-Api-Key: container\r\nCookie: c=1\r\nx-strip-me: 1\r\nProxy-Authorization: p\r\n"+
		"X-Forwarded-For: 1.2.3.4\r\nConnection: X-Hop\r\nX-Hop: 1\r\nTE: trailers\r\nX-Keep: yes\r\nContent-Type: application/json\r\n"+
		"Content-Length: %d\r\n\r\n%s", len(body), body)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The first event arrives while the server is still holding the second.
	first := make([]byte, len("data: one\n\n"))
	if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "data: one\n\n" {
		t.Fatalf("first event: %q %v", first, err)
	}
	close(release)
	rest, err := io.ReadAll(resp.Body)
	if err != nil || string(rest) != "data: two\n\n" || resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("rest: %q %v %v", rest, err, resp.Header)
	}
	if gotPath != "POST /openai/v1/chat/completions" || gotBody != body {
		t.Fatalf("upstream saw %q %q", gotPath, gotBody)
	}
	if got.Get("Authorization") != "Bearer host-key" || got.Get("X-Keep") != "yes" {
		t.Fatalf("headers: %v", got)
	}
	for _, name := range []string{"X-Api-Key", "X-Goog-Api-Key", "Cookie", "X-Strip-Me", "Proxy-Authorization", "X-Forwarded-For", "X-Hop", "Te"} {
		if got.Get(name) != "" {
			t.Errorf("%s reached the upstream", name)
		}
	}
}

func TestModelGatewayHostedUpstreamAndRefusals(t *testing.T) {
	var redirected atomic.Int64
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Add(1) }))
	defer elsewhere.Close()
	var asked atomic.Int64
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	get := "GET /model-server/x/v1/models HTTP/1.1\r\nHost: x\r\n"
	if resp, _ := sendGatewayRawHTTP(t, modelGateway(allowLoopback(redirect, "/v1/models")), get+"\r\n"); resp.StatusCode != http.StatusBadGateway || asked.Load() != 1 || redirected.Load() != 0 {
		t.Fatalf("redirect: %d, %d requests, followed %d times", resp.StatusCode, asked.Load(), redirected.Load())
	}

	hosted := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hosted") }))
	defer hosted.Close()
	gp := modelGateway(ModelAuthResponse{Allowed: true, UpstreamURL: hosted.URL + "/v1/models"})
	gp.UpstreamTransport = hosted.Client().Transport
	if resp, body := sendGatewayRawHTTP(t, gp, get+"\r\n"); resp.StatusCode != 200 || body != "hosted" {
		t.Fatalf("hosted: %d %q", resp.StatusCode, body)
	}

	gp = modelGateway(ModelAuthResponse{DenyStatus: 401, DenyReason: "account has no key"})
	if resp, body := sendGatewayRawHTTP(t, gp, get+"\r\n"); resp.StatusCode != 401 || !strings.Contains(body, "account has no key") {
		t.Fatalf("denial: %d %q", resp.StatusCode, body)
	}
	gp = modelGateway(ModelAuthResponse{DenyStatus: 200})
	if resp, _ := sendGatewayRawHTTP(t, gp, get+"\r\n"); resp.StatusCode != 403 {
		t.Fatalf("a denial may never look like success: %d", resp.StatusCode)
	}
	gp = modelGateway(ModelAuthResponse{Allowed: true})
	gp.AuthorizeModel = func(context.Context, ModelAuthRequest) (ModelAuthResponse, error) {
		t.Error("an upgrade reached Node")
		return ModelAuthResponse{}, nil
	}
	if resp, _ := sendGatewayRawHTTP(t, gp, get+"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); resp.StatusCode != 403 {
		t.Fatalf("websocket: %d", resp.StatusCode)
	}
}

func TestModelGatewayCancelsUpstream(t *testing.T) {
	for _, tc := range []struct {
		name      string
		firstByte bool
		end       func(client net.Conn, teardown context.CancelFunc)
	}{
		{"client leaves before the first byte", false, func(client net.Conn, _ context.CancelFunc) { _ = client.Close() }},
		{"client leaves mid-stream", true, func(client net.Conn, _ context.CancelFunc) { _ = client.Close() }},
		{"container teardown", true, func(_ net.Conn, teardown context.CancelFunc) { teardown() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			started, cancelled := make(chan struct{}), make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.ReadAll(r.Body)
				if tc.firstByte {
					_, _ = io.WriteString(w, "data: one\n\n")
					w.(http.Flusher).Flush()
				}
				close(started)
				<-r.Context().Done()
				close(cancelled)
			}))
			defer server.Close()
			ctx, teardown := context.WithCancel(context.Background())
			defer teardown()
			conn := gatewayConn(t, ctx, modelGateway(allowLoopback(server, "/v1/chat/completions")))
			_, _ = io.WriteString(conn, "POST /model-server/x/v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}")
			within(t, "upstream request", started)
			tc.end(conn, teardown)
			within(t, "upstream cancellation", cancelled)
		})
	}
}

// The bridge must pass a client's close on at once: until the model answers, nothing else would.
func TestModelGatewayCancellationCrossesTheBridge(t *testing.T) {
	started, cancelled := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		close(started)
		<-r.Context().Done()
		close(cancelled)
	}))
	defer server.Close()
	b := newTestBroker()
	decision := allowLoopback(server, "/v1/chat/completions")
	b.AuthorizeModel = func(context.Context, ModelAuthRequest) (ModelAuthResponse, error) { return decision, nil }
	_, port := attachBridgePorts(t, b, "t", 1)
	conn := dialPort(t, port)
	_, _ = io.WriteString(conn, "POST /model-server/x/v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}")
	within(t, "upstream request", started)
	_ = conn.Close()
	within(t, "upstream cancellation", cancelled)
}

func TestModelGatewayFirstByteTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer server.Close()
	decision := allowLoopback(server, "/v1/models")
	decision.MaxFirstByteTimeoutMs = 50
	if resp, _ := sendGatewayRawHTTP(t, modelGateway(decision), "GET /model-server/x/v1/models HTTP/1.1\r\nHost: x\r\n\r\n"); resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for ms, want := range map[int64]time.Duration{0: 15 * time.Minute, -1: 15 * time.Minute, 1000: time.Second, 1 << 62: 15 * time.Minute} {
		if got := modelFirstByteTimeout(ms); got != want {
			t.Errorf("%d ms: %v", ms, got)
		}
	}
}

func TestModelRevokeEndsRequestsInEveryPhase(t *testing.T) {
	for _, phase := range []string{"authorizing", "before the first byte", "streaming"} {
		t.Run(phase, func(t *testing.T) {
			reached, ended := make(chan struct{}), make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.ReadAll(r.Body)
				if phase == "streaming" {
					_, _ = io.WriteString(w, "data: one\n\n")
					w.(http.Flusher).Flush()
				}
				close(reached)
				<-r.Context().Done()
				close(ended)
			}))
			defer server.Close()
			b := newTestBroker()
			decision := allowLoopback(server, "/v1/chat/completions")
			b.AuthorizeModel = func(ctx context.Context, _ ModelAuthRequest) (ModelAuthResponse, error) {
				if phase == "authorizing" {
					close(reached)
					<-ctx.Done()
					close(ended)
				}
				// Even an answer that still says yes must not be acted on.
				return decision, nil
			}
			_, port := attachBridgePorts(t, b, "t", 3)
			conn := dialPort(t, port)
			_, _ = io.WriteString(conn, "POST /model-server/acct/v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}")
			within(t, phase, reached)
			reader := bufio.NewReader(conn)
			if phase == "streaming" {
				if resp, err := http.ReadResponse(reader, nil); err != nil || resp.StatusCode != 200 {
					t.Fatalf("response: %v %v", resp, err)
				}
			}

			revoke := func(generation *int64, server string) ControlResponse {
				return control(t, b, ControlRequest{Op: "model_revoke", ThreadID: "t", Generation: generation, ServerID: server})
			}
			if resp := revoke(nil, "other"); !resp.OK {
				t.Fatalf("other server: %+v", resp)
			}
			if resp := revoke(new(int64(2)), ""); resp.ErrorCode != "generation_mismatch" {
				t.Fatalf("other generation: %+v", resp)
			}
			select {
			case <-ended:
				t.Fatal("an unrelated revocation ended the request")
			case <-time.After(50 * time.Millisecond):
			}
			server2 := map[string]string{"authorizing": "acct"}[phase] // otherwise every server
			if resp := revoke(new(int64(3)), server2); !resp.OK {
				t.Fatalf("model_revoke: %+v", resp)
			}
			within(t, "upstream end", ended)
			rest, _ := io.ReadAll(reader)
			if strings.Contains(string(rest), "0\r\n\r\n") || phase != "streaming" && len(rest) != 0 {
				t.Fatalf("a revoked request looked complete: %q", rest)
			}
			if resp := revoke(nil, ""); !resp.OK {
				t.Fatalf("repeated: %+v", resp)
			}
		})
	}
	b := newTestBroker()
	if resp := control(t, b, ControlRequest{Op: "model_revoke", ThreadID: "gone"}); !resp.OK {
		t.Fatalf("detached thread: %+v", resp)
	}
	if resp := control(t, b, ControlRequest{Op: "model_revoke"}); resp.ErrorCode != "invalid_request" {
		t.Fatalf("no thread: %+v", resp)
	}
	if !b.capabilities(nil)["model_revoke"] {
		t.Fatal("model_revoke is not advertised")
	}
}

// A revocation must also free a request whose real ingress call never gets an answer.
func TestModelAuthorizationEndsWithItsContext(t *testing.T) {
	ingress := filepath.Join(shortSocketTempDir(t, "noli-ing-*"), "ingress.sock")
	ln, err := listenOwnerOnlySocket(ingress)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	started := time.Now()
	if _, err := AuthorizeModelViaIngress(ingress)(ctx, ModelAuthRequest{ThreadID: "t", ServerID: "s"}); err == nil || time.Since(started) > 5*time.Second {
		t.Fatalf("err=%v after %v", err, time.Since(started))
	}
}

// yamuxLikeConn records writes and, like a yamux stream with window left, lets them through after an
// expired deadline. Expiring it pauses the caller, which holds open the gap inside a revocation.
type yamuxLikeConn struct {
	net.Conn
	written atomic.Int64
}

func (c *yamuxLikeConn) Write(p []byte) (int, error) {
	c.written.Add(int64(len(p)))
	return len(p), nil
}

func (c *yamuxLikeConn) SetDeadline(at time.Time) error {
	err := c.Conn.SetReadDeadline(at)
	if at.Before(time.Now()) {
		time.Sleep(100 * time.Millisecond)
	}
	return err
}

func TestModelRevokeNeverAnswersTheClient(t *testing.T) {
	for name, body := range map[string]string{"request sent": "{}", "request still uploading": "{"} {
		t.Run(name, func(t *testing.T) {
			reached := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				close(reached)
				_, _ = io.ReadAll(r.Body)
				<-r.Context().Done()
			}))
			defer server.Close()
			gp := modelGateway(allowLoopback(server, "/v1/chat/completions"))
			client, side := net.Pipe()
			defer client.Close()
			conn := &yamuxLikeConn{Conn: side}
			done := make(chan struct{})
			go func() {
				defer close(done)
				gp.HandleConn(context.Background(), conn)
			}()
			_, _ = io.WriteString(client, "POST /model-server/acct/v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n"+body)
			within(t, "upstream request", reached)
			gp.RevokeModel("")
			within(t, "the request to end", done)
			if n := conn.written.Load(); n != 0 {
				t.Fatalf("a revoked request was answered with %d bytes", n)
			}
		})
	}
}
