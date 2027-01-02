package containerbroker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
	"github.com/hashicorp/yamux"
)

func writeDockerStdoutFrame(w io.Writer, payload []byte) error {
	var hdr [8]byte
	hdr[0] = containerbridge.DockerStreamStdout
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// fakeDockerServer simulates the Docker Engine API over a Unix socket (or Windows named pipe)
// so broker attach/handshake/exec_stdio paths can be tested deterministically without Docker.
type fakeDockerServer struct {
	endpoint     string
	mu           sync.Mutex
	execConfigs  map[string]ExecCreateConfig
	inspectCount atomic.Int64
	onHijack     func(execID string, cfg ExecCreateConfig, conn net.Conn)
	onInspect    func(execID string) (status int, body string)
	closeFn      func()
}

func startFakeDockerServer(t *testing.T, onHijack func(execID string, cfg ExecCreateConfig, conn net.Conn)) *fakeDockerServer {
	t.Helper()
	dir := shortSocketTempDir(t, "noli-dkr-*")
	sock := filepath.Join(dir, "docker.sock")
	ln, err := listenOwnerOnlySocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	fds := &fakeDockerServer{
		endpoint:    ln.Addr().String(),
		execConfigs: make(map[string]ExecCreateConfig),
		onHijack:    onHijack,
		closeFn:     func() { _ = ln.Close() },
	}
	if runtime.GOOS != "windows" {
		fds.endpoint = "unix://" + sock
	}
	t.Cleanup(fds.closeFn)

	var seq atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				br := bufio.NewReader(c)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						_ = c.Close()
						return
					}
					switch {
					case req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/exec"):
						var cfg ExecCreateConfig
						_ = json.NewDecoder(req.Body).Decode(&cfg)
						_ = req.Body.Close()
						id := fmt.Sprintf("exec-%d", seq.Add(1))
						fds.mu.Lock()
						fds.execConfigs[id] = cfg
						fds.mu.Unlock()
						body := fmt.Sprintf(`{"Id":%q}`, id)
						_, _ = fmt.Fprintf(c, "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
					case req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/start"):
						_, _ = io.ReadAll(req.Body)
						_ = req.Body.Close()
						parts := strings.Split(strings.Trim(req.URL.Path, "/"), "/")
						execID := parts[len(parts)-2]
						fds.mu.Lock()
						cfg := fds.execConfigs[execID]
						fds.mu.Unlock()
						_, _ = io.WriteString(c, "HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
						if fds.onHijack != nil {
							fds.onHijack(execID, cfg, &bufferedConn{Conn: c, r: br})
						}
						_ = c.Close()
						return
					case req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/json"):
						_ = req.Body.Close()
						fds.inspectCount.Add(1)
						parts := strings.Split(strings.Trim(req.URL.Path, "/"), "/")
						execID := ""
						if len(parts) >= 2 {
							execID = parts[len(parts)-2]
						}
						status := http.StatusOK
						body := `{"ID":"exec","Running":false,"ExitCode":0,"Pid":0}`
						if fds.onInspect != nil {
							status, body = fds.onInspect(execID)
						}
						_, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", status, http.StatusText(status), len(body), body)
					default:
						_ = req.Body.Close()
						_, _ = io.WriteString(c, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
						_ = c.Close()
						return
					}
				}
			}(conn)
		}
	}()
	return fds
}

func TestAttachHandshakeVersionAndPortVerification(t *testing.T) {
	// 1. Version mismatch from bridge taints with version_mismatch.
	fdsVer := startFakeDockerServer(t, func(_ string, _ ExecCreateConfig, conn net.Conn) {
		br := bufio.NewReader(conn)
		var bh containerbridge.BrokerHello
		_ = containerbridge.ReadJSONLine(br, containerbridge.MaxHelloLineBytes, &bh)
		raw, _ := json.Marshal(containerbridge.BridgeHello{
			ProtocolVersion: 1,
			BridgeVersion:   "old-v1",
			Lane:            bh.Lane,
			BoundPort:       containerbridge.DefaultMcpPort,
		})
		_ = writeDockerStdoutFrame(conn, append(raw, '\n'))
	})
	b := NewBroker("test", "", "", fdsVer.endpoint)
	resp := b.handleAttach(context.Background(), ControlRequest{
		Op:          "attach",
		ThreadID:    "t-ver",
		ContainerID: "cid-ver",
		Generation:  new(int64(1)),
		HarnessUser: "1000:1000",
	})
	if resp.OK || !resp.Tainted || resp.TaintReason != "version_mismatch" || resp.ErrorCode != "version_mismatch" {
		t.Fatalf("expected tainted version_mismatch, got %+v", resp)
	}

	// 2. Bulk gateway port mismatch taints with bridge_error / port_mismatch.
	fdsPort := startFakeDockerServer(t, func(_ string, _ ExecCreateConfig, conn net.Conn) {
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
			if bh.GatewayPort != containerbridge.DefaultGatewayPort {
				t.Errorf("expected BrokerHello.GatewayPort=%d, got %d", containerbridge.DefaultGatewayPort, bh.GatewayPort)
			}
			hello.BoundPort = containerbridge.DefaultEgressPort
			hello.BoundGatewayPort = 19999 // wrong gateway port!
		}
		raw, _ := json.Marshal(hello)
		_ = writeDockerStdoutFrame(conn, append(raw, '\n'))
		if bh.Lane == containerbridge.LaneControl {
			// Keep control conn open briefly until broker closes it on bulk failure.
			_, _ = io.Copy(io.Discard, br)
		}
	})
	b2 := NewBroker("test", "", "", fdsPort.endpoint)
	resp2 := b2.handleAttach(context.Background(), ControlRequest{
		Op:          "attach",
		ThreadID:    "t-port",
		ContainerID: "cid-port",
		Generation:  new(int64(1)),
		HarnessUser: "1000:1000",
	})
	if resp2.OK || !resp2.Tainted || resp2.ErrorCode != "port_mismatch" || resp2.TaintReason != "bridge_error" {
		t.Fatalf("expected tainted port_mismatch/bridge_error, got %+v", resp2)
	}

	// 3. Port squat on 18082 taints with port_squat.
	fdsSquat := startFakeDockerServer(t, func(_ string, _ ExecCreateConfig, conn net.Conn) {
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
			hello.BoundPort = 0
			hello.Error = "bind 127.0.0.1:18082: address already in use"
			hello.ErrorCode = "port_squat"
		}
		raw, _ := json.Marshal(hello)
		_ = writeDockerStdoutFrame(conn, append(raw, '\n'))
		if bh.Lane == containerbridge.LaneControl {
			_, _ = io.Copy(io.Discard, br)
		}
	})
	b3 := NewBroker("test", "", "", fdsSquat.endpoint)
	resp3 := b3.handleAttach(context.Background(), ControlRequest{
		Op:          "attach",
		ThreadID:    "t-squat",
		ContainerID: "cid-squat",
		Generation:  new(int64(1)),
		HarnessUser: "1000:1000",
	})
	if resp3.OK || !resp3.Tainted || resp3.TaintReason != "port_squat" {
		t.Fatalf("expected tainted port_squat, got %+v", resp3)
	}
}

func TestStrictNumericHarnessUserAndExecStdioTTYAndAbortOnlyInspect(t *testing.T) {
	// 1. validateHarnessUser rejects all unsafe forms and accepts 655320:1000.
	badUsers := []string{"", "0", "0:0", "0:1000", "1000:0", "00:1000", "01000:1000", "root", "root:root", "65532:1000", "1000", "1000:1000:1000", "-1:1000"}
	for _, u := range badUsers {
		if err := validateHarnessUser(u, 65532); err == nil {
			t.Errorf("expected validateHarnessUser(%q, 65532) to reject", u)
		}
	}
	// Reserved UID 65532 MUST be rejected even when bridge_user is overridden to another UID!
	if err := validateHarnessUser("65532:1000", 65533); err == nil {
		t.Error("expected reserved UID 65532 rejected even when bridgeUID != 65532")
	}
	for _, u := range []string{"1000:1000", "501:20", "655320:1000"} {
		if err := validateHarnessUser(u, 65532); err != nil {
			t.Errorf("expected validateHarnessUser(%q, 65532) to accept, got %v", u, err)
		}
	}

	// 2. attach rejects missing or invalid harness_user.
	b := NewBroker("test", "", "", "/nonexistent")
	for _, bad := range []string{"", "0:0", "root", "65532:1000"} {
		r := b.handleAttach(context.Background(), ControlRequest{
			Op:          "attach",
			ThreadID:    "t-hu",
			ContainerID: "cid",
			Generation:  new(int64(1)),
			HarnessUser: bad,
		})
		if r.OK || r.ErrorCode != "invalid_harness_user" {
			t.Fatalf("attach(%q) expected invalid_harness_user, got %+v", bad, r)
		}
	}

	// 3. exec_stdio enforces strict harness_user equality, passes --tty flags + ExecFrameResize,
	//    and only calls ExecInspect on abort (not on fast normal exit — Amendment #7).
	gotResizeCh := make(chan [2]uint16, 1)
	gotCmdCh := make(chan ExecCreateConfig, 2)
	holdCh := make(chan struct{})

	fds := startFakeDockerServer(t, func(_ string, cfg ExecCreateConfig, conn net.Conn) {
		gotCmdCh <- cfg
		br := bufio.NewReader(conn)
		if strings.Contains(strings.Join(cfg.Cmd, " "), "hold-abort") {
			// Wait for abort signal/close from broker.
			_, _, _ = containerbridge.ReadExecFrame(br)
			close(holdCh)
			return
		}
		// Read resize frame sent from client through broker.
		kind, payload, err := containerbridge.ReadExecFrame(br)
		if err == nil && kind == containerbridge.ExecFrameResize {
			if c, r, perr := containerbridge.ParseExecResizePayload(payload); perr == nil {
				gotResizeCh <- [2]uint16{c, r}
			}
		}
		// Write ExecFrameExit(0) framed in Docker stdout stream.
		var frame bytes.Buffer
		var exitBuf [4]byte
		binary.BigEndian.PutUint32(exitBuf[:], 0)
		_ = containerbridge.WriteExecFrame(&frame, containerbridge.ExecFrameExit, exitBuf[:])
		_ = writeDockerStdoutFrame(conn, frame.Bytes())
	})

	broker := NewBroker("test", "", "", fds.endpoint)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	broker.containers["t-exec"] = &attachedContainer{
		threadID:    "t-exec",
		containerID: "cid-exec",
		generation:  1,
		bridgeUID:   65532,
		harnessUser: "655320:1000",
		ctx:         ctx,
		cancel:      cancel,
	}

	// Mismatched user rejected before Docker ExecCreate.
	p1, p2 := net.Pipe()
	go broker.handleControlConn(ctx, p2)
	_ = containerbridge.WriteJSONLine(p1, ControlRequest{
		Op:       "exec_stdio",
		ThreadID: "t-exec",
		User:     "1000:1000",
		Cmd:      []string{"/bin/true"},
	})
	var badResp ControlResponse
	if err := containerbridge.ReadJSONLine(bufio.NewReader(p1), 8192, &badResp); err != nil {
		t.Fatal(err)
	}
	_ = p1.Close()
	if badResp.OK || badResp.ErrorCode != "invalid_harness_user" {
		t.Fatalf("expected mismatched exec_stdio user rejected, got %+v", badResp)
	}

	// Normal TTY exec_stdio with resize: passes --tty --cols 110 --rows 35 --, Tty:false, and 0 ExecInspect calls!
	c1, c2 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		broker.handleControlConn(ctx, c2)
	}()
	_ = containerbridge.WriteJSONLine(c1, ControlRequest{
		Op:       "exec_stdio",
		ThreadID: "t-exec",
		TTY:      true,
		Cols:     110,
		Rows:     35,
		Cmd:      []string{"/bin/sh"},
	})
	c1BR := bufio.NewReader(c1)
	var okResp ControlResponse
	if err := containerbridge.ReadJSONLine(c1BR, 8192, &okResp); err != nil || !okResp.OK {
		t.Fatalf("expected TTY exec_stdio OK, got %+v err=%v", okResp, err)
	}
	if err := containerbridge.WriteExecResizeFrame(c1, 140, 44); err != nil {
		t.Fatal(err)
	}
	kind, payload, err := containerbridge.ReadExecFrame(c1BR)
	if err != nil || kind != containerbridge.ExecFrameExit || binary.BigEndian.Uint32(payload) != 0 {
		t.Fatalf("expected ExecFrameExit(0), got kind=%d payload=%x err=%v", kind, payload, err)
	}
	_ = c1.Close()
	<-done1

	cfg := <-gotCmdCh
	if cfg.Tty {
		t.Fatal("Docker ExecCreate MUST always use Tty:false even for --tty")
	}
	if cfg.User != "655320:1000" {
		t.Fatalf("expected harness_user 655320:1000, got %q", cfg.User)
	}
	wantCmd := "/noli/bin/noli-bridge run --tty --cols 110 --rows 35 -- /bin/sh"
	if strings.Join(cfg.Cmd, " ") != wantCmd {
		t.Fatalf("unexpected wrapped TTY cmd: got %q want %q", strings.Join(cfg.Cmd, " "), wantCmd)
	}
	if sz := <-gotResizeCh; sz != [2]uint16{140, 44} {
		t.Fatalf("expected forwarded resize [140 44], got %v", sz)
	}
	if fds.inspectCount.Load() != 0 {
		t.Fatalf("fast normal exit should make 0 ExecInspect calls (Amendment #7), got %d", fds.inspectCount.Load())
	}

	// Abort path (client disconnects before exit) MUST run bounded waitExecExit (ExecInspect >= 1).
	a1, a2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		broker.handleControlConn(ctx, a2)
	}()
	_ = containerbridge.WriteJSONLine(a1, ControlRequest{
		Op:       "exec_stdio",
		ThreadID: "t-exec",
		Cmd:      []string{"hold-abort"},
	})
	var okResp2 ControlResponse
	if err := containerbridge.ReadJSONLine(bufio.NewReader(a1), 8192, &okResp2); err != nil || !okResp2.OK {
		t.Fatalf("expected abort-test exec_stdio OK, got %+v err=%v", okResp2, err)
	}
	_ = a1.Close() // Disconnect before exit!
	<-holdCh
	<-done2
	if fds.inspectCount.Load() < 1 {
		t.Fatalf("expected abort path to call ExecInspect via waitExecExit, got %d", fds.inspectCount.Load())
	}
}

func TestTrueLaneIsolationAndBulkDropKeepsControlAndExecAlive(t *testing.T) {
	// Set up a mock ingress socket to verify MCP requests on LaneControl still succeed.
	dir := shortSocketTempDir(t, "noli-iso-*")
	inSock := filepath.Join(dir, "in.sock")
	inLn, err := listenOwnerOnlySocket(inSock)
	if err != nil {
		t.Fatal(err)
	}
	defer inLn.Close()
	go func() {
		for {
			c, err := inLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				var pref containerbridge.IngressPreface
				_ = containerbridge.ReadJSONLine(br, 8192, &pref)
				_, _ = br.ReadString('\n')
				_, _ = io.WriteString(conn, "mcp-alive")
			}(c)
		}
	}()

	// Wire control yamux pair and bulk yamux pair.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	ctrlSrv, _ := yamux.Server(c1, containerbridge.YamuxConfig())
	defer ctrlSrv.Close()
	ctrlCli, _ := yamux.Client(c2, containerbridge.YamuxConfig())
	defer ctrlCli.Close()

	b1, b2 := net.Pipe()
	defer b1.Close()
	defer b2.Close()
	bulkSrv, _ := yamux.Server(b1, containerbridge.YamuxConfig())
	defer bulkSrv.Close()
	bulkCli, _ := yamux.Client(b2, containerbridge.YamuxConfig())
	defer bulkCli.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bulkCtx, bulkCancel := context.WithCancel(ctx)

	broker := &Broker{
		IngressSocket: inSock,
		preparedCAs:   make(map[string]preparedCAEntry),
		containers:    make(map[string]*attachedContainer),
	}
	ac := &attachedContainer{
		threadID:       "t-iso",
		containerID:    "cid-iso",
		generation:     1,
		harnessUser:    "1000:1000",
		bridgeUID:      65532,
		policy:         NewEgressPolicy(nil, nil, nil),
		controlSession: ctrlCli,
		bulkSession:    bulkCli,
		bulkCancel:     bulkCancel,
		ctx:            ctx,
		cancel:         cancel,
		activeWake:     make(chan struct{}, 1),
		previews:       make(map[int]*previewBinding),
	}
	broker.containers["t-iso"] = ac

	go broker.serveLane(ctx, ac, ctrlCli, containerbridge.LaneControl)
	bulkExited := make(chan struct{})
	go func() {
		defer close(bulkExited)
		broker.serveLane(bulkCtx, ac, bulkCli, containerbridge.LaneBulk)
	}()

	// 1. Saturate bulk admission counters (simulate 192 bulk inbound + 64 dial_local)
	//    and verify LaneControl MCP & ping still succeed immediately.
	ac.bulkInboundActive.Store(containerbridge.MaxBulkInboundStreams)
	ac.dialLocalActive.Store(containerbridge.MaxDialLocalStreams)

	// Container -> Broker StreamKindDialLocal must be rejected (closed immediately without response).
	ac.bulkInboundActive.Store(0)
	badDialSt, err := bulkSrv.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	_ = containerbridge.WriteStreamHeader(badDialSt, containerbridge.StreamHeader{Kind: containerbridge.StreamKindDialLocal, TargetPort: 3000})
	_ = badDialSt.SetReadDeadline(time.Now().Add(2 * time.Second))
	if resp, rerr := io.ReadAll(badDialSt); rerr != nil || len(resp) != 0 {
		t.Fatalf("expected Container->Broker dial_local rejected with empty EOF, got %q err=%v", string(resp), rerr)
	}
	_ = badDialSt.Close()

	// Re-saturate bulk counters and test MCP + Ping on LaneControl.
	ac.bulkInboundActive.Store(containerbridge.MaxBulkInboundStreams)
	pingSt, err := ctrlSrv.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	_ = containerbridge.WriteStreamHeader(pingSt, containerbridge.StreamHeader{Kind: containerbridge.StreamKindPing})
	_ = pingSt.SetReadDeadline(time.Now().Add(2 * time.Second))
	pong, _ := io.ReadAll(pingSt)
	_ = pingSt.Close()
	if string(pong) != "pong" {
		t.Fatalf("LaneControl ping starved by bulk saturation: got %q", string(pong))
	}
	ac.bulkInboundActive.Store(0)
	ac.dialLocalActive.Store(0)

	// 2. Amendment #4: Drop LaneBulk completely! Attachment, ac.ctx (active execs), and LaneControl MCP MUST stay alive!
	_ = bulkSrv.Close()
	_ = b1.Close()
	_ = b2.Close()

	select {
	case <-bulkExited:
	case <-time.After(3 * time.Second):
		t.Fatal("bulk serveLane did not exit after bulk drop")
	}

	if ac.ctx.Err() != nil {
		t.Fatal("dropping LaneBulk cancelled ac.ctx (would kill active exec_stdio harnesses!)")
	}
	broker.mu.RLock()
	stillAttached := broker.containers["t-iso"]
	broker.mu.RUnlock()
	if stillAttached != ac {
		t.Fatal("dropping LaneBulk removed attachment from broker.containers")
	}
	if ctrlCli.IsClosed() {
		t.Fatal("dropping LaneBulk closed LaneControl session")
	}

	// Prove LaneControl MCP still works end-to-end after LaneBulk dropped!
	mcpSt, err := ctrlSrv.OpenStream()
	if err != nil {
		t.Fatalf("open MCP stream after bulk drop failed: %v", err)
	}
	_ = containerbridge.WriteStreamHeader(mcpSt, containerbridge.StreamHeader{Kind: containerbridge.StreamKindMCP})
	_, _ = io.WriteString(mcpSt, "POST /mcp\n")
	_ = mcpSt.SetReadDeadline(time.Now().Add(2 * time.Second))
	mcpResp, err := io.ReadAll(mcpSt)
	_ = mcpSt.Close()
	if err != nil || string(mcpResp) != "mcp-alive" {
		t.Fatalf("MCP failed after bulk lane dropped: resp=%q err=%v", string(mcpResp), err)
	}
}

func TestScopedTLSKeepAliveChunkedEarly401AndSmuggling(t *testing.T) {
	var upstreamReqCount atomic.Int64
	var gotCookies []string
	var mu sync.Mutex

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamReqCount.Add(1)
		mu.Lock()
		gotCookies = append(gotCookies, r.Header.Get("Cookie"))
		mu.Unlock()
		if r.URL.Path == "/early-401" {
			// Intentionally return 401 WITHOUT reading r.Body (unread request body!).
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"expired"}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "echo:%s:%s", r.URL.Path, string(body))
	}))
	defer upstream.Close()

	ca, err := containerbridge.NewEphemeralCA("thread-ka")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CertPEM)

	pol := NewEgressPolicy(nil, []string{"api.openai.com"}, nil)
	proxy := &EgressProxy{
		ThreadID:       "thread-ka",
		Generation:     1,
		CA:             ca,
		Policy:         pol,
		UpstreamClient: upstream.Client(),
		Authorize: func(_ context.Context, req ProviderAuthRequest) (ProviderAuthResponse, error) {
			if req.Version != containerbridge.IngressProtocolVersion {
				t.Errorf("expected IngressProtocolVersion=1, got %d", req.Version)
			}
			if req.Path == "/authz-401" {
				return ProviderAuthResponse{Allowed: false, DenyStatus: http.StatusUnauthorized, DenyReason: "token expired"}, nil
			}
			return ProviderAuthResponse{
				Allowed:         true,
				InjectHeaders:   map[string]string{"Authorization": "Bearer host-secret"},
				UpstreamBaseURL: upstream.URL,
			}, nil
		},
	}

	dialGatewayTLS := func(t *testing.T) *tls.Conn {
		t.Helper()
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			proxy.HandleConn(context.Background(), c)
		}()
		c1, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c1.Close() })
		_, _ = io.WriteString(c1, "CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
		br := bufio.NewReader(c1)
		if line, err := br.ReadString('\n'); err != nil || !strings.Contains(line, "200") {
			t.Fatalf("CONNECT failed: %q %v", line, err)
		}
		_, _ = br.ReadString('\n')
		tc := tls.Client(&bufferedConn{Conn: c1, r: br}, &tls.Config{
			ServerName: "api.openai.com",
			RootCAs:    pool,
		})
		if err := tc.Handshake(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tc.Close() })
		return tc
	}

	// Regression (a): Chunked POST followed by 2nd request on the SAME keep-alive TLS connection (Amendment #2).
	tc := dialGatewayTLS(t)
	tbr := bufio.NewReader(tc)
	chunkedReq := "POST /v1/chat HTTP/1.1\r\nHost: api.openai.com\r\nCookie: stolen=1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n-world\r\n0\r\n\r\n"
	if _, err := io.WriteString(tc, chunkedReq); err != nil {
		t.Fatal(err)
	}
	resp1, err := http.ReadResponse(tbr, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("chunked req 1 failed: %v", err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != 200 || string(body1) != "echo:/v1/chat:hello-world" {
		t.Fatalf("chunked req 1 mismatch: status=%d body=%q", resp1.StatusCode, string(body1))
	}

	// 2nd request on same TLS connection must succeed cleanly!
	req2 := "GET /v1/second HTTP/1.1\r\nHost: api.openai.com\r\nCookie: stolen=2\r\n\r\n"
	if _, err := io.WriteString(tc, req2); err != nil {
		t.Fatal(err)
	}
	resp2, err := http.ReadResponse(tbr, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("2nd keep-alive req after chunked POST failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != 200 || string(body2) != "echo:/v1/second:" {
		t.Fatalf("req 2 mismatch: status=%d body=%q", resp2.StatusCode, string(body2))
	}

	// Regression (b): Early 401 (both upstream early 401 AND authz early 401) with unread request body
	// followed by a subsequent request on the SAME keep-alive TLS connection (Amendment #2).
	earlyPayload := strings.Repeat("unread-body-data-", 100)
	earlyReq := fmt.Sprintf("POST /early-401 HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: %d\r\n\r\n%s", len(earlyPayload), earlyPayload)
	if _, err := io.WriteString(tc, earlyReq); err != nil {
		t.Fatal(err)
	}
	resp3, err := http.ReadResponse(tbr, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("early-401 req failed: %v", err)
	}
	_, _ = io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp3.StatusCode)
	}

	authzEarlyReq := fmt.Sprintf("POST /authz-401 HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: %d\r\n\r\n%s", len(earlyPayload), earlyPayload)
	if _, err := io.WriteString(tc, authzEarlyReq); err != nil {
		t.Fatal(err)
	}
	resp4, err := http.ReadResponse(tbr, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("authz early-401 req failed: %v", err)
	}
	_, _ = io.ReadAll(resp4.Body)
	_ = resp4.Body.Close()
	if resp4.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected authz 401, got %d", resp4.StatusCode)
	}

	// Follow-up request after BOTH early 401s must still parse cleanly on the same connection!
	if _, err := io.WriteString(tc, "GET /v1/after-401 HTTP/1.1\r\nHost: api.openai.com\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp5, err := http.ReadResponse(tbr, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("follow-up req after early 401 failed: %v", err)
	}
	body5, _ := io.ReadAll(resp5.Body)
	_ = resp5.Body.Close()
	if resp5.StatusCode != 200 || string(body5) != "echo:/v1/after-401:" {
		t.Fatalf("follow-up after early 401 mismatch: status=%d body=%q", resp5.StatusCode, string(body5))
	}

	// Verify Cookie was stripped on every upstream provider request.
	mu.Lock()
	for i, c := range gotCookies {
		if c != "" {
			t.Fatalf("Cookie leaked to upstream on req %d: %q", i, c)
		}
	}
	mu.Unlock()

	// Smuggling regression: simultaneous Content-Length + Transfer-Encoding: chunked MUST be rejected
	// BEFORE http.ReadRequest (0 upstream dials)!
	beforeCount := upstreamReqCount.Load()
	tcSmug := dialGatewayTLS(t)
	smugReq := "POST /v1/smug HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
	_, _ = io.WriteString(tcSmug, smugReq)
	_ = tcSmug.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, rerr := tcSmug.Read(buf)
	if rerr == nil && n > 0 {
		t.Fatalf("expected smuggled CL+TE connection rejected/closed, got %q", string(buf[:n]))
	}
	if upstreamReqCount.Load() != beforeCount {
		t.Fatal("smuggled CL+TE request reached upstream!")
	}
}

func TestScopedTLSWebSocketUpgradeSecurityAndLiveRevocation(t *testing.T) {
	var badAcceptMode atomic.Bool
	var upstreamDials atomic.Int64
	var gotAuth, gotCookie string
	var mu sync.Mutex

	// Start a raw TLS server that speaks HTTP/1.1 + RFC 6455 WebSocket upgrade echo.
	wsLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wsLn.Close()
	go func() {
		for {
			c, err := wsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				mu.Lock()
				gotAuth = req.Header.Get("Authorization")
				gotCookie = req.Header.Get("Cookie")
				mu.Unlock()

				if req.URL.Path == "/http-first" {
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
					return
				}

				key := req.Header.Get("Sec-WebSocket-Key")
				accept := computeWebSocketAccept(key)
				if badAcceptMode.Load() {
					accept = "INVALID-ACCEPT-VALUE"
				}
				_, _ = fmt.Fprintf(conn,
					"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
					accept,
				)
				// Echo raw bytes bidirectionally so pipelined WS frames & revocation can be tested.
				_, _ = io.Copy(conn, br)
			}(c)
		}
	}()

	ca, err := containerbridge.NewEphemeralCA("thread-ws")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CertPEM)

	pol := NewEgressPolicy(nil, []string{"chatgpt.com"}, nil)
	proxy := &EgressProxy{
		ThreadID:   "thread-ws",
		Generation: 5,
		CA:         ca,
		Policy:     pol,
		UpstreamClient: &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return net.Dial("tcp4", wsLn.Addr().String())
				},
			},
		},
		UpstreamDialTLS: func(ctx context.Context, _, _, _ string) (net.Conn, error) {
			upstreamDials.Add(1)
			return net.Dial("tcp4", wsLn.Addr().String())
		},
		Authorize: func(_ context.Context, req ProviderAuthRequest) (ProviderAuthResponse, error) {
			if req.Upgrade == "websocket" && !strings.HasPrefix(req.Path, "/backend-api/codex/") {
				return ProviderAuthResponse{Allowed: false, DenyStatus: http.StatusForbidden, DenyReason: "ws path denied"}, nil
			}
			return ProviderAuthResponse{
				Allowed:         true,
				InjectHeaders:   map[string]string{"Authorization": "Bearer real-codex-oauth"},
				UpstreamBaseURL: "http://" + wsLn.Addr().String(),
			}, nil
		},
	}

	openTLS := func(t *testing.T) *tls.Conn {
		t.Helper()
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			proxy.HandleConn(context.Background(), c)
		}()
		c1, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c1.Close() })
		_, _ = io.WriteString(c1, "CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\n")
		br := bufio.NewReader(c1)
		if line, err := br.ReadString('\n'); err != nil || !strings.Contains(line, "200") {
			t.Fatalf("CONNECT failed: %q %v", line, err)
		}
		_, _ = br.ReadString('\n')
		tc := tls.Client(&bufferedConn{Conn: c1, r: br}, &tls.Config{
			ServerName: "chatgpt.com",
			RootCAs:    pool,
		})
		if err := tc.Handshake(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tc.Close() })
		return tc
	}

	validKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))

	// 1. Invalid upgrade attacks rejected with 0 upstream dials: h2c, duplicate Upgrade, Host mismatch, body present, denied path.
	attackReqs := []string{
		"GET /backend-api/codex/responses HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + validKey + "\r\n\r\n",
		"GET /backend-api/codex/responses HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUpgrade: h2c\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + validKey + "\r\n\r\n",
		"GET /backend-api/codex/responses HTTP/1.1\r\nHost: evil.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + validKey + "\r\n\r\n",
		"GET /backend-api/codex/responses HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + validKey + "\r\nContent-Length: 4\r\n\r\nbody",
		"GET /forbidden-ws HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + validKey + "\r\n\r\n",
	}
	for idx, raw := range attackReqs {
		tc := openTLS(t)
		_, _ = io.WriteString(tc, raw)
		resp, err := http.ReadResponse(bufio.NewReader(tc), &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("attack %d read resp failed: %v", idx, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("attack %d expected 400/403, got %d", idx, resp.StatusCode)
		}
	}
	if upstreamDials.Load() != 0 {
		t.Fatalf("expected 0 upstream dials on invalid WS attacks, got %d", upstreamDials.Load())
	}

	// 2. Bad Sec-WebSocket-Accept from upstream fails closed with 502.
	badAcceptMode.Store(true)
	tcBad := openTLS(t)
	_, _ = io.WriteString(tcBad,
		"GET /backend-api/codex/responses HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "+validKey+"\r\n\r\n")
	badResp, err := http.ReadResponse(bufio.NewReader(tcBad), &http.Request{Method: http.MethodGet})
	if err != nil || badResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on bad Sec-WebSocket-Accept, got resp=%v err=%v", badResp, err)
	}
	badAcceptMode.Store(false)

	// 3. Prior keep-alive HTTP request + authorized wss:// upgrade with pipelined WS frame bytes,
	//    stripping Cookie + Authorization, injecting host Bearer, then live revocation via update_policy!
	tcOK := openTLS(t)
	brOK := bufio.NewReader(tcOK)
	// First, a normal HTTP keep-alive request on the same TLS conn (proves tbr stays unnested).
	_, _ = io.WriteString(tcOK, "GET /http-first HTTP/1.1\r\nHost: chatgpt.com\r\n\r\n")
	r1, err := http.ReadResponse(brOK, &http.Request{Method: http.MethodGet})
	if err != nil || r1.StatusCode != 200 {
		t.Fatalf("prior HTTP request failed: resp=%v err=%v", r1, err)
	}
	_, _ = io.ReadAll(r1.Body)
	_ = r1.Body.Close()

	// Immediately upgrade on the same TLS conn WITH pipelined WS frame bytes right after \r\n\r\n!
	pipelinedFrame := "PIPELINED-WS-FRAME-123"
	wsUpgrade := "GET /backend-api/codex/responses HTTP/1.1\r\n" +
		"Host: chatgpt.com\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: websocket\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Key: " + validKey + "\r\n" +
		"Authorization: Bearer fake-container\r\n" +
		"Cookie: session=evil\r\n\r\n" +
		pipelinedFrame
	if _, err := io.WriteString(tcOK, wsUpgrade); err != nil {
		t.Fatal(err)
	}
	rWS, err := http.ReadResponse(brOK, &http.Request{Method: http.MethodGet})
	if err != nil || rWS.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got resp=%v err=%v", rWS, err)
	}
	if rWS.Header.Get("Sec-WebSocket-Accept") != computeWebSocketAccept(validKey) {
		t.Fatalf("unexpected Sec-WebSocket-Accept: %q", rWS.Header.Get("Sec-WebSocket-Accept"))
	}

	// Verify pipelined WS frame echoed back intact!
	echoBuf := make([]byte, len(pipelinedFrame))
	_ = tcOK.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(brOK, echoBuf); err != nil {
		t.Fatalf("failed to read echoed pipelined WS frame: %v", err)
	}
	if string(echoBuf) != pipelinedFrame {
		t.Fatalf("pipelined WS frame corrupted: got %q want %q", string(echoBuf), pipelinedFrame)
	}

	mu.Lock()
	if gotAuth != "Bearer real-codex-oauth" || gotCookie != "" {
		t.Fatalf("auth/cookie hygiene failed on wss://: auth=%q cookie=%q", gotAuth, gotCookie)
	}
	mu.Unlock()

	// Live revocation: removing chatgpt.com from gatewayHosts severs the live WS tunnel immediately!
	pol.Update(nil, nil, nil)
	_ = tcOK.SetReadDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	if _, err := brOK.Read(one[:]); err == nil {
		t.Fatal("expected live wss:// connection severed immediately on update_policy revocation")
	}
}

func TestScopedTLSEarly401WithPausedClientBodyDoesNotHang(t *testing.T) {
	// Return a large 256 KiB early 413 error body WITHOUT reading r.Body to prove that
	// detachableBody does NOT prematurely close the upstream socket or truncate large error bodies.
	largeErrBody := `{"error":"` + strings.Repeat("E", 256*1024) + `"}`
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_, _ = io.WriteString(w, largeErrBody)
	}))
	defer upstream.Close()

	ca, err := containerbridge.NewEphemeralCA("thread-paused")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CertPEM)

	pol := NewEgressPolicy(nil, []string{"api.openai.com"}, nil)
	proxy := &EgressProxy{
		ThreadID:       "thread-paused",
		Generation:     1,
		CA:             ca,
		Policy:         pol,
		UpstreamClient: upstream.Client(),
		Authorize: func(_ context.Context, _ ProviderAuthRequest) (ProviderAuthResponse, error) {
			return ProviderAuthResponse{
				Allowed:         true,
				UpstreamBaseURL: upstream.URL,
			}, nil
		},
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		proxy.HandleConn(context.Background(), c)
	}()

	c1, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	_, _ = io.WriteString(c1, "CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
	br := bufio.NewReader(c1)
	if line, err := br.ReadString('\n'); err != nil || !strings.Contains(line, "200") {
		t.Fatalf("CONNECT failed: %q %v", line, err)
	}
	_, _ = br.ReadString('\n')
	tc := tls.Client(&bufferedConn{Conn: c1, r: br}, &tls.Config{
		ServerName: "api.openai.com",
		RootCAs:    pool,
	})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	defer tc.Close()

	// Declare Content-Length: 1048576 (1 MiB) and send ONLY 10 bytes, then pause forever without finishing!
	_, _ = io.WriteString(tc, "POST /v1/upload HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: 1048576\r\n\r\n0123456789")

	_ = tc.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(tc), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("early 413 response with paused client body failed or hung: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", resp.StatusCode)
	}
	if !resp.Close {
		t.Fatal("expected Connection: close when client paused mid-body")
	}
	gotBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading large early 413 response body failed (truncated?): %v", err)
	}
	if string(gotBody) != largeErrBody {
		t.Fatalf("early 413 body truncated/corrupted: got %d bytes, want %d bytes", len(gotBody), len(largeErrBody))
	}
	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("HandleConn did not unwind promptly after early 413 with paused client body")
	}
}

func TestPlainHTTPDialFailureWithPausedHugeBodyReturnsPromptly(t *testing.T) {
	pol := NewEgressPolicy([]string{"example.com"}, nil, nil)
	proxy := &EgressProxy{
		ThreadID:   "thread-plain-dialfail",
		Generation: 1,
		Policy:     pol,
		UpstreamClient: &http.Client{
			Transport: &http.Transport{
				DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
					return nil, errors.New("simulated dial refused")
				},
			},
		},
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		proxy.HandleConn(context.Background(), c)
	}()

	c1, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()

	// Send plain-HTTP POST claiming 1 GiB body and only write 8 bytes, pausing indefinitely.
	_, _ = io.WriteString(c1, "POST http://example.com/upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1000000000\r\n\r\n12345678")

	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c1), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("plain-HTTP dial failure with paused 1 GiB body hung or failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway, got %d", resp.StatusCode)
	}
	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("handlePlainHTTP hung draining paused 1 GiB body after dial failure")
	}
}

func TestUpstreamResetWithoutResponseWithPausedUploadUnblocksPromptly(t *testing.T) {
	// Raw TCP upstream accepts connection, reads request headers, and immediately closes/resets
	// WITHOUT sending any HTTP response while the client is paused mid-upload.
	upLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				br := bufio.NewReader(conn)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.SetLinger(0) // immediate RST without response
				}
				_ = conn.Close()
			}(c)
		}
	}()

	ca, err := containerbridge.NewEphemeralCA("thread-up-rst")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CertPEM)

	pol := NewEgressPolicy(nil, []string{"api.openai.com"}, nil)
	proxy := &EgressProxy{
		ThreadID:       "thread-up-rst",
		Generation:     1,
		CA:             ca,
		Policy:         pol,
		UpstreamClient: &http.Client{Transport: &http.Transport{}},
		Authorize: func(_ context.Context, _ ProviderAuthRequest) (ProviderAuthResponse, error) {
			return ProviderAuthResponse{
				Allowed:         true,
				UpstreamBaseURL: "http://" + upLn.Addr().String(),
			}, nil
		},
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		proxy.HandleConn(context.Background(), c)
	}()

	c1, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	_, _ = io.WriteString(c1, "CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
	br := bufio.NewReader(c1)
	if line, err := br.ReadString('\n'); err != nil || !strings.Contains(line, "200") {
		t.Fatalf("CONNECT failed: %q %v", line, err)
	}
	_, _ = br.ReadString('\n')
	tc := tls.Client(&bufferedConn{Conn: c1, r: br}, &tls.Config{
		ServerName: "api.openai.com",
		RootCAs:    pool,
	})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	defer tc.Close()

	// Send headers claiming 10 MiB upload and only 8 bytes, then pause indefinitely!
	_, _ = io.WriteString(tc, "POST /v1/upload HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: 10485760\r\n\r\n12345678")

	_ = tc.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(tc), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("upstream reset with paused upload hung or failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway on upstream reset, got %d", resp.StatusCode)
	}
	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("proxy handler / writeLoop hung after upstream reset with paused upload")
	}
}

func TestScopedTLSEarly413WhileClientActivelyUploadingCLAndChunked(t *testing.T) {
	largeErrBody := `{"error":"` + strings.Repeat("Z", 256*1024) + `"}`

	for _, tcMode := range []struct {
		name    string
		chunked bool
	}{
		{name: "content_length", chunked: false},
		{name: "chunked", chunked: true},
	} {
		t.Run(tcMode.name, func(t *testing.T) {
			var sawZeroChunkTerminator atomic.Bool
			upLn, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer upLn.Close()

			upDone := make(chan struct{})
			go func() {
				defer close(upDone)
				c, err := upLn.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				// Concurrently drain incoming upload bytes while immediately writing a 256 KiB early 413.
				// For chunked uploads, assert that the broker NEVER synthesizes a final `0\r\n\r\n` chunk!
				readDone := make(chan struct{})
				go func() {
					defer close(readDone)
					var seen bytes.Buffer
					buf := make([]byte, 4096)
					for {
						n, rerr := br.Read(buf)
						if n > 0 {
							seen.Write(buf[:n])
							if bytes.Contains(seen.Bytes(), []byte("\r\n0\r\n\r\n")) {
								sawZeroChunkTerminator.Store(true)
							}
						}
						if rerr != nil {
							return
						}
					}
				}()

				_, _ = fmt.Fprintf(c,
					"HTTP/1.1 413 Request Entity Too Large\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
					len(largeErrBody), largeErrBody,
				)
				if tcpC, ok := c.(*net.TCPConn); ok {
					_ = tcpC.CloseWrite()
				}
				_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				<-readDone
			}()

			ca, err := containerbridge.NewEphemeralCA("thread-active-" + tcMode.name)
			if err != nil {
				t.Fatal(err)
			}
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(ca.CertPEM)

			pol := NewEgressPolicy(nil, []string{"api.openai.com"}, nil)
			proxy := &EgressProxy{
				ThreadID:       "thread-active-" + tcMode.name,
				Generation:     1,
				CA:             ca,
				Policy:         pol,
				UpstreamClient: &http.Client{Transport: &http.Transport{}},
				Authorize: func(_ context.Context, _ ProviderAuthRequest) (ProviderAuthResponse, error) {
					return ProviderAuthResponse{
						Allowed:         true,
						UpstreamBaseURL: "http://" + upLn.Addr().String(),
					}, nil
				},
			}

			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			handlerDone := make(chan struct{})
			go func() {
				defer close(handlerDone)
				c, err := ln.Accept()
				if err != nil {
					return
				}
				proxy.HandleConn(context.Background(), c)
			}()

			c1, err := net.Dial("tcp4", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c1.Close()
			_, _ = io.WriteString(c1, "CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
			br := bufio.NewReader(c1)
			if line, err := br.ReadString('\n'); err != nil || !strings.Contains(line, "200") {
				t.Fatalf("CONNECT failed: %q %v", line, err)
			}
			_, _ = br.ReadString('\n')
			tc := tls.Client(&bufferedConn{Conn: c1, r: br}, &tls.Config{
				ServerName: "api.openai.com",
				RootCAs:    pool,
			})
			if err := tc.Handshake(); err != nil {
				t.Fatal(err)
			}
			defer tc.Close()

			stopUpload := make(chan struct{})
			uploadDone := make(chan struct{})
			if tcMode.chunked {
				_, _ = io.WriteString(tc, "POST /v1/upload HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n")
				go func() {
					defer close(uploadDone)
					chunk := "400\r\n" + strings.Repeat("C", 1024) + "\r\n"
					for {
						select {
						case <-stopUpload:
							return
						default:
							if _, err := io.WriteString(tc, chunk); err != nil {
								return
							}
							time.Sleep(5 * time.Millisecond)
						}
					}
				}()
			} else {
				const totalLen = 8 * 1024 * 1024
				_, _ = fmt.Fprintf(tc, "POST /v1/upload HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: %d\r\n\r\n", totalLen)
				go func() {
					defer close(uploadDone)
					chunk := bytes.Repeat([]byte("L"), 1024)
					sent := 0
					for sent < totalLen {
						select {
						case <-stopUpload:
							return
						default:
							if _, err := tc.Write(chunk); err != nil {
								return
							}
							sent += len(chunk)
							time.Sleep(5 * time.Millisecond)
						}
					}
				}()
			}

			_ = tc.SetReadDeadline(time.Now().Add(3 * time.Second))
			resp, err := http.ReadResponse(bufio.NewReader(tc), &http.Request{Method: http.MethodPost})
			if err != nil {
				close(stopUpload)
				t.Fatalf("reading early 413 response failed: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusRequestEntityTooLarge {
				close(stopUpload)
				t.Fatalf("expected 413, got %d", resp.StatusCode)
			}
			if !resp.Close {
				close(stopUpload)
				t.Fatal("expected Connection: close on active upload early 413")
			}
			gotBody, err := io.ReadAll(resp.Body)
			close(stopUpload)
			<-uploadDone
			if err != nil {
				t.Fatalf("reading 256 KiB early 413 body failed (truncated?): %v", err)
			}
			if string(gotBody) != largeErrBody {
				t.Fatalf("early 413 body mismatch: got %d bytes, want %d bytes", len(gotBody), len(largeErrBody))
			}

			select {
			case <-handlerDone:
			case <-time.After(2 * time.Second):
				t.Fatal("proxy handler hung after active upload early 413")
			}
			<-upDone
			if tcMode.chunked && sawZeroChunkTerminator.Load() {
				t.Fatal("broker emitted synthetic 0\\r\\n\\r\\n chunk terminator on aborted chunked upload!")
			}
		})
	}
}

func TestEgressPolicyCrossCategoryTransitions(t *testing.T) {
	pol := NewEgressPolicy([]string{"shared.example.com"}, []string{"gw.example.com"}, []string{"git.example.com"})

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	uConnect := pol.TrackCategory(policyCategoryConnect, "shared.example.com", c2)
	defer uConnect()

	g1, g2 := net.Pipe()
	defer g1.Close()
	defer g2.Close()
	uGW := pol.TrackCategory(policyCategoryProviderGateway, "gw.example.com", g2)
	defer uGW()

	gitCtx, cancelGit := context.WithCancel(context.Background())
	defer cancelGit()
	uGit := pol.TrackCancelCategory(policyCategoryGitGateway, "git.example.com", cancelGit)
	defer uGit()

	// 1. Move shared.example.com into gatewayHosts (even while keeping it in allowedHosts):
	//    stale generic CONNECT tunnel MUST close immediately!
	// 2. Remove gw.example.com from gatewayHosts while adding it to allowedHosts:
	//    stale provider_gateway tunnel MUST close immediately!
	// 3. Remove git.example.com from gitHosts while adding it to allowedHosts:
	//    stale git_gateway cancel MUST fire immediately!
	pol.Update(
		[]string{"shared.example.com", "gw.example.com", "git.example.com"},
		[]string{"shared.example.com"},
		nil,
	)

	var one [1]byte
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c1.Read(one[:]); err == nil {
		t.Fatal("generic CONNECT conn survived transition to gateway-only host")
	}
	_ = g1.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := g1.Read(one[:]); err == nil {
		t.Fatal("provider_gateway conn survived revocation even though host remained in allowedHosts")
	}
	if gitCtx.Err() == nil {
		t.Fatal("git_gateway context survived revocation even though host remained in allowedHosts")
	}
}

func TestBulkRecoverySingleFlightConcurrentAttachAndActiveExecSurvived(t *testing.T) {
	// Fake Docker server that supports control lane, bulk lane (drop + single-flight recovery),
	// AND an active long-running exec_stdio harness!
	var bulkAttempts atomic.Int64
	recoveryGate := make(chan struct{})
	bulkRecoveryStarted := make(chan struct{}, 1)
	var activeExecClosed atomic.Bool

	// Track active bulk server sessions so we can deliberately drop the first one.
	var bulkMu sync.Mutex
	var bulkSrvSessions []*yamux.Session
	var ctrlSrvSession *yamux.Session

	fds := startFakeDockerServer(t, func(_ string, cfg ExecCreateConfig, conn net.Conn) {
		cmdStr := strings.Join(cfg.Cmd, " ")
		if strings.Contains(cmdStr, " run ") {
			// Active exec_stdio harness: stays open until broker closes rawExec.
			br := bufio.NewReader(conn)
			_, _, _ = containerbridge.ReadExecFrame(br)
			activeExecClosed.Store(true)
			return
		}
		br := bufio.NewReader(conn)
		var bh containerbridge.BrokerHello
		if err := containerbridge.ReadJSONLine(br, containerbridge.MaxHelloLineBytes, &bh); err != nil {
			return
		}
		hello := containerbridge.BridgeHello{
			ProtocolVersion: containerbridge.BridgeProtocolVersion,
			BridgeVersion:   "v2",
			Lane:            bh.Lane,
			BoundPort:       containerbridge.DefaultMcpPort,
		}
		if bh.Lane == containerbridge.LaneBulk {
			attempt := bulkAttempts.Add(1)
			if attempt == 2 {
				select {
				case bulkRecoveryStarted <- struct{}{}:
				default:
				}
				<-recoveryGate
			}
			hello.BoundPort = containerbridge.DefaultEgressPort
			hello.BoundGatewayPort = containerbridge.DefaultGatewayPort
		}
		raw, _ := json.Marshal(hello)
		_ = writeDockerStdoutFrame(conn, append(raw, '\n'))

		// Speak yamux over Docker stdout framing (server writes stdout frames, reads raw stdin).
		rwc := &dockerStdoutFrameRWC{r: br, w: conn, c: conn}
		sess, err := yamux.Server(rwc, containerbridge.YamuxConfig())
		if err != nil {
			return
		}
		defer sess.Close()
		bulkMu.Lock()
		if bh.Lane == containerbridge.LaneControl {
			ctrlSrvSession = sess
		} else {
			bulkSrvSessions = append(bulkSrvSessions, sess)
		}
		bulkMu.Unlock()
		<-sess.CloseChan()
	})

	broker := NewBroker("test", "", "", fds.endpoint)
	broker.bulkRecoveryBackoffBase = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer broker.CloseAll()

	// 1. Initial attach succeeds.
	att := broker.handleAttach(ctx, ControlRequest{
		Op:          "attach",
		ThreadID:    "t-rec",
		ContainerID: "cid-rec",
		Generation:  new(int64(1)),
		HarnessUser: "1000:1000",
	})
	if !att.OK {
		t.Fatalf("initial attach failed: %+v", att)
	}
	firstEpoch := broker.listStates()[0].BulkEpoch

	// 2. Launch an active running exec_stdio harness.
	e1, e2 := net.Pipe()
	defer e1.Close()
	execDone := make(chan struct{})
	go func() {
		defer close(execDone)
		broker.handleControlConn(ctx, e2)
	}()
	_ = containerbridge.WriteJSONLine(e1, ControlRequest{
		Op:       "exec_stdio",
		ThreadID: "t-rec",
		Cmd:      []string{"/bin/sleep", "30"},
	})
	var execAck ControlResponse
	if err := containerbridge.ReadJSONLine(bufio.NewReader(e1), 8192, &execAck); err != nil || !execAck.OK {
		t.Fatalf("exec_stdio failed to start: %+v err=%v", execAck, err)
	}

	// 3. Drop the initial bulk session! Background recovery starts and pauses on recoveryGate.
	bulkMu.Lock()
	firstBulk := bulkSrvSessions[0]
	bulkMu.Unlock()
	_ = firstBulk.Close()

	select {
	case <-bulkRecoveryStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("background bulk recovery did not start")
	}

	// 4. Issue a CONCURRENT handleAttach WHILE recovery is in progress!
	//    Must await the single-flight bulkRecoverCh rather than detaching healthy control/exec!
	reattachDone := make(chan ControlResponse, 1)
	go func() {
		reattachDone <- broker.handleAttach(ctx, ControlRequest{
			Op:          "attach",
			ThreadID:    "t-rec",
			ContainerID: "cid-rec",
			Generation:  new(int64(1)),
			HarnessUser: "1000:1000",
		})
	}()
	time.Sleep(30 * time.Millisecond)
	close(recoveryGate)

	reResp := <-reattachDone
	if !reResp.OK {
		t.Fatalf("concurrent attach during bulk recovery failed: %+v", reResp)
	}
	if bulkAttempts.Load() != 2 {
		t.Fatalf("expected single-flight bulk recovery (exact 2 total bulk attempts), got %d", bulkAttempts.Load())
	}
	if states := broker.listStates(); len(states) != 1 || states[0].BulkEpoch <= firstEpoch {
		t.Fatalf("a recovered bulk lane must have a newer epoch than %d: %+v", firstEpoch, states)
	}

	if activeExecClosed.Load() {
		t.Fatal("active exec_stdio harness was killed during bulk drop + concurrent attach!")
	}
	bulkMu.Lock()
	ctrlStillUp := ctrlSrvSession != nil && !ctrlSrvSession.IsClosed()
	bulkMu.Unlock()
	if !ctrlStillUp {
		t.Fatal("LaneControl session was closed during bulk recovery!")
	}
	_ = e1.Close()
	<-execDone
}

type dockerStdoutFrameRWC struct {
	r io.Reader
	w io.Writer
	c io.Closer
}

func (d *dockerStdoutFrameRWC) Read(p []byte) (int, error) { return d.r.Read(p) }
func (d *dockerStdoutFrameRWC) Write(p []byte) (int, error) {
	if err := writeDockerStdoutFrame(d.w, p); err != nil {
		return 0, err
	}
	return len(p), nil
}
func (d *dockerStdoutFrameRWC) Close() error { return d.c.Close() }

func TestExecStdioWedgedWriteTeardownDoesNotDeadlock(t *testing.T) {
	// Simulate a SIGSTOP'd noli-bridge run that stops reading from rawExec (filling the pipe/socket),
	// then detach the container: handleExecStdio MUST unwind promptly without deadlocking on execWriteMu!
	bridgeUnblock := make(chan struct{})
	defer close(bridgeUnblock)

	fds := startFakeDockerServer(t, func(_ string, _ ExecCreateConfig, conn net.Conn) {
		// Intentionally NEVER read from conn (simulates SIGSTOP'd bridge) until test ends.
		<-bridgeUnblock
	})

	broker := NewBroker("test", "", "", fds.endpoint)
	acCtx, acCancel := context.WithCancel(context.Background())
	broker.containers["t-wedge"] = &attachedContainer{
		threadID:    "t-wedge",
		containerID: "cid-wedge",
		generation:  1,
		bridgeUID:   65532,
		harnessUser: "1000:1000",
		ctx:         acCtx,
		cancel:      acCancel,
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	execDone := make(chan struct{})
	go func() {
		defer close(execDone)
		broker.handleControlConn(context.Background(), c2)
	}()

	_ = containerbridge.WriteJSONLine(c1, ControlRequest{
		Op:       "exec_stdio",
		ThreadID: "t-wedge",
		Cmd:      []string{"/bin/cat"},
	})
	var ack ControlResponse
	if err := containerbridge.ReadJSONLine(bufio.NewReader(c1), 8192, &ack); err != nil || !ack.OK {
		t.Fatalf("exec_stdio ack failed: %+v err=%v", ack, err)
	}

	// Send stdin chunks so the writer goroutine hits a wedged write on rawExec.
	go func() {
		chunk := bytes.Repeat([]byte("X"), 64*1024)
		for range 8 {
			if err := containerbridge.WriteExecFrame(c1, containerbridge.ExecFrameStdin, chunk); err != nil {
				return
			}
		}
	}()
	time.Sleep(40 * time.Millisecond)

	// Detach container -> must interrupt wedged rawExec.Write and exit handleExecStdio promptly!
	acCancel()
	select {
	case <-execDone:
	case <-time.After(3 * time.Second):
		t.Fatal("handleExecStdio deadlocked on execWriteMu when rawExec write was wedged")
	}
}

func TestExecStdioOver64FramesBehindWedgedWriterClientDisconnectTeardown(t *testing.T) {
	// Send >64 frames (120 small frames, well within 16 MiB byte budget) while rawExec is wedged
	// (SIGSTOP'd noli-bridge run), then close the client socket: client disconnect MUST be observed
	// immediately and tear down the exec WITHOUT detaching the container!
	bridgeUnblock := make(chan struct{})
	defer close(bridgeUnblock)

	fds := startFakeDockerServer(t, func(_ string, _ ExecCreateConfig, conn net.Conn) {
		<-bridgeUnblock
	})

	broker := NewBroker("test", "", "", fds.endpoint)
	acCtx, acCancel := context.WithCancel(context.Background())
	defer acCancel()
	ac := &attachedContainer{
		threadID:    "t-over64",
		containerID: "cid-over64",
		generation:  1,
		bridgeUID:   65532,
		harnessUser: "1000:1000",
		ctx:         acCtx,
		cancel:      acCancel,
	}
	broker.containers["t-over64"] = ac

	c1, c2 := net.Pipe()
	execDone := make(chan struct{})
	go func() {
		defer close(execDone)
		broker.handleControlConn(context.Background(), c2)
	}()

	_ = containerbridge.WriteJSONLine(c1, ControlRequest{
		Op:       "exec_stdio",
		ThreadID: "t-over64",
		Cmd:      []string{"/bin/cat"},
	})
	var ack ControlResponse
	if err := containerbridge.ReadJSONLine(bufio.NewReader(c1), 8192, &ack); err != nil || !ack.OK {
		t.Fatalf("exec_stdio ack failed: %+v err=%v", ack, err)
	}

	// Write 120 small stdin frames (>64!) + a signal frame, then close c1 immediately.
	// With the old 64-slot channel, frame #66 would have blocked the reader goroutine forever
	// and hidden the subsequent client EOF!
	writeDone := make(chan error, 1)
	go func() {
		payload := bytes.Repeat([]byte("a"), 1024)
		for range 120 {
			if err := containerbridge.WriteExecFrame(c1, containerbridge.ExecFrameStdin, payload); err != nil {
				writeDone <- err
				return
			}
		}
		if err := containerbridge.WriteExecFrame(c1, containerbridge.ExecFrameSignal, []byte("INT")); err != nil {
			writeDone <- err
			return
		}
		writeDone <- c1.Close()
	}()

	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("writing 120 frames + close failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client blocked sending >64 frames behind wedged exec writer")
	}

	select {
	case <-execDone:
	case <-time.After(2 * time.Second):
		t.Fatal("handleExecStdio did not tear down promptly on client disconnect after >64 queued frames")
	}

	// Container must still be attached (disconnecting one exec must not detach the container).
	broker.mu.RLock()
	stillAttached := broker.containers["t-over64"] == ac && ac.ctx.Err() == nil
	broker.mu.RUnlock()
	if !stillAttached {
		t.Fatal("container was unexpectedly detached when exec client disconnected")
	}
}

func TestExecStdioOverflowWithNonReadingClientDoesNotHang(t *testing.T) {
	// Reproduce a client that stops reading stdout (blocking demux's writeToStub while holding
	// stubWriteMu) and then overflows the 16 MiB stdin queue behind a wedged Docker exec writer:
	// setting the client write deadline BEFORE acquiring stubWriteMu and retaining it through the
	// synthetic exit write must unwind both the blocked stdout write and handleExecStdio promptly!
	bridgeUnblock := make(chan struct{})
	defer close(bridgeUnblock)
	stdoutWritten := make(chan struct{})

	fds := startFakeDockerServer(t, func(_ string, _ ExecCreateConfig, conn net.Conn) {
		var frame bytes.Buffer
		_ = containerbridge.WriteExecFrame(&frame, containerbridge.ExecFrameStdout, []byte("blocked-stdout-frame"))
		_ = writeDockerStdoutFrame(conn, frame.Bytes())
		close(stdoutWritten)
		<-bridgeUnblock
	})

	broker := NewBroker("test", "", "", fds.endpoint)
	acCtx, acCancel := context.WithCancel(context.Background())
	defer acCancel()
	broker.containers["t-ovf-stall"] = &attachedContainer{
		threadID:    "t-ovf-stall",
		containerID: "cid-ovf-stall",
		generation:  1,
		bridgeUID:   65532,
		harnessUser: "1000:1000",
		ctx:         acCtx,
		cancel:      acCancel,
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	execDone := make(chan struct{})
	go func() {
		defer close(execDone)
		broker.handleControlConn(context.Background(), c2)
	}()

	_ = containerbridge.WriteJSONLine(c1, ControlRequest{
		Op:       "exec_stdio",
		ThreadID: "t-ovf-stall",
		Cmd:      []string{"/bin/cat"},
	})
	var ack ControlResponse
	if err := containerbridge.ReadJSONLine(bufio.NewReader(c1), 8192, &ack); err != nil || !ack.OK {
		t.Fatalf("exec_stdio ack failed: %+v err=%v", ack, err)
	}

	select {
	case <-stdoutWritten:
	case <-time.After(2 * time.Second):
		t.Fatal("fake docker exec did not emit stdout frame")
	}
	time.Sleep(30 * time.Millisecond)

	go func() {
		chunk := bytes.Repeat([]byte("Q"), 1024*1024)
		for range 18 {
			if err := containerbridge.WriteExecFrame(c1, containerbridge.ExecFrameStdin, chunk); err != nil {
				return
			}
		}
	}()

	select {
	case <-execDone:
	case <-time.After(3 * time.Second):
		t.Fatal("handleExecStdio hung on queue overflow with non-reading client holding stubWriteMu")
	}
}

func TestBulkRecoveryPortMismatchTaintsAndDetaches(t *testing.T) {
	var bulkAttempts atomic.Int32
	fds := startFakeDockerServer(t, func(_ string, cfg ExecCreateConfig, conn net.Conn) {
		isBulk := false
		for _, a := range cfg.Cmd {
			if a == string(containerbridge.LaneBulk) {
				isBulk = true
			}
		}
		br := bufio.NewReader(conn)
		var bh containerbridge.BrokerHello
		if err := containerbridge.ReadJSONLine(br, 8192, &bh); err != nil {
			return
		}
		if !isBulk {
			raw, _ := json.Marshal(containerbridge.BridgeHello{
				ProtocolVersion: containerbridge.BridgeProtocolVersion,
				BridgeVersion:   "test",
				Lane:            containerbridge.LaneControl,
				BoundPort:       containerbridge.DefaultMcpPort,
			})
			_ = writeDockerStdoutFrame(conn, append(raw, '\n'))
			sess, err := yamux.Server(&dockerStdoutFrameRWC{r: br, w: conn, c: conn}, containerbridge.YamuxConfig())
			if err != nil {
				return
			}
			<-sess.CloseChan()
			return
		}
		n := bulkAttempts.Add(1)
		if n == 1 {
			// Initial attach succeeds, then immediately drops bulk lane.
			raw, _ := json.Marshal(containerbridge.BridgeHello{
				ProtocolVersion:  containerbridge.BridgeProtocolVersion,
				BridgeVersion:    "test",
				Lane:             containerbridge.LaneBulk,
				BoundPort:        containerbridge.DefaultEgressPort,
				BoundGatewayPort: containerbridge.DefaultGatewayPort,
			})
			_ = writeDockerStdoutFrame(conn, append(raw, '\n'))
			sess, err := yamux.Server(&dockerStdoutFrameRWC{r: br, w: conn, c: conn}, containerbridge.YamuxConfig())
			if err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
			_ = sess.Close()
			return
		}
		// Recovery returns wrong BoundGatewayPort -> triggers port_mismatch!
		raw, _ := json.Marshal(containerbridge.BridgeHello{
			ProtocolVersion:  containerbridge.BridgeProtocolVersion,
			BridgeVersion:    "test",
			Lane:             containerbridge.LaneBulk,
			BoundPort:        containerbridge.DefaultEgressPort,
			BoundGatewayPort: 19999,
		})
		_ = writeDockerStdoutFrame(conn, append(raw, '\n'))
	})

	broker := NewBroker("test", "", "", fds.endpoint)
	broker.bulkRecoveryBackoffBase = 1 * time.Millisecond
	defer broker.CloseAll()

	ctx := context.Background()
	resp := broker.handleAttach(ctx, ControlRequest{
		Op:          "attach",
		ThreadID:    "t-pm",
		ContainerID: "cid-pm",
		Generation:  new(int64(1)),
		HarnessUser: "1000:1000",
	})
	if !resp.OK {
		t.Fatalf("initial attach failed: %+v", resp)
	}
	// Wait for bulk session to drop and initial background recovery attempt to fail with port_mismatch.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		broker.mu.RLock()
		ac := broker.containers["t-pm"]
		broker.mu.RUnlock()
		if ac != nil && ac.getBulkSession() == nil && bulkAttempts.Load() >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Re-attach must receive tainted port_mismatch and detach the compromised container!
	reResp := broker.handleAttach(ctx, ControlRequest{
		Op:          "attach",
		ThreadID:    "t-pm",
		ContainerID: "cid-pm",
		Generation:  new(int64(1)),
		HarnessUser: "1000:1000",
	})
	if reResp.OK || reResp.ErrorCode != "port_mismatch" || !reResp.Tainted {
		t.Fatalf("expected tainted port_mismatch on bulk recovery, got %+v", reResp)
	}
	broker.mu.RLock()
	_, stillPresent := broker.containers["t-pm"]
	broker.mu.RUnlock()
	if stillPresent {
		t.Fatal("expected container detached on bulk recovery port_mismatch taint")
	}
}

func TestScopedTLSWebSocketRejectsDuplicateAndOversizedUpstreamHeaders(t *testing.T) {
	var mode atomic.Int32 // 1 = duplicate Sec-WebSocket-Accept, 2 = >64 KiB header
	wsLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wsLn.Close()
	go func() {
		for {
			c, err := wsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				acc := computeWebSocketAccept(req.Header.Get("Sec-WebSocket-Key"))
				if mode.Load() == 1 {
					_, _ = fmt.Fprintf(conn,
						"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Accept: %s\r\n\r\n",
						acc, acc,
					)
				} else {
					_, _ = fmt.Fprintf(conn,
						"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nX-Huge: %s\r\n\r\n",
						acc, strings.Repeat("H", 70*1024),
					)
				}
			}(c)
		}
	}()

	ca, _ := containerbridge.NewEphemeralCA("thread-ws-hdr")
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CertPEM)
	pol := NewEgressPolicy(nil, []string{"chatgpt.com"}, nil)
	proxy := &EgressProxy{
		ThreadID:   "thread-ws-hdr",
		Generation: 1,
		CA:         ca,
		Policy:     pol,
		UpstreamDialTLS: func(_ context.Context, _, _, _ string) (net.Conn, error) {
			return net.Dial("tcp4", wsLn.Addr().String())
		},
		Authorize: func(_ context.Context, _ ProviderAuthRequest) (ProviderAuthResponse, error) {
			return ProviderAuthResponse{Allowed: true, UpstreamBaseURL: "http://" + wsLn.Addr().String()}, nil
		},
	}

	validKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	for _, m := range []int32{1, 2} {
		mode.Store(m)
		ln, _ := net.Listen("tcp4", "127.0.0.1:0")
		go func(l net.Listener) {
			c, err := l.Accept()
			if err == nil {
				proxy.HandleConn(context.Background(), c)
			}
		}(ln)
		c1, _ := net.Dial("tcp4", ln.Addr().String())
		_, _ = io.WriteString(c1, "CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\n")
		br := bufio.NewReader(c1)
		_, _ = br.ReadString('\n')
		_, _ = br.ReadString('\n')
		tc := tls.Client(&bufferedConn{Conn: c1, r: br}, &tls.Config{ServerName: "chatgpt.com", RootCAs: pool})
		if err := tc.Handshake(); err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(tc,
			"GET /backend-api/codex/responses HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "+validKey+"\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(tc), &http.Request{Method: http.MethodGet})
		_ = tc.Close()
		_ = c1.Close()
		_ = ln.Close()
		if err != nil || resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("mode %d expected 502 Bad Gateway, got resp=%v err=%v", m, resp, err)
		}
	}
}
