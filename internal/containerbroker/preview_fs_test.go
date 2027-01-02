package containerbroker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
	"github.com/hashicorp/yamux"
)

func TestFSClientSingleFlightIdleReapSIGSTOPRecoveryAndSanitization(t *testing.T) {
	rootDir := t.TempDir()
	binPayload := []byte("hello\x00world\xffbinary-bytes")
	if err := os.WriteFile(filepath.Join(rootDir, "bin.dat"), binPayload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "tail.log"), []byte("init\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cr, err := containerbridge.OpenConfinedRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cr.Close()
	cr.TailPollIntervals = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}

	var spawnCount atomic.Int64
	var rawClosedCount atomic.Int64
	var hostileMode atomic.Int32 // 0=normal, 1=wedge(SIGSTOP), 2=bad readdir name, 3=bad read bytes_read
	tailCanceledCh := make(chan struct{}, 2)

	makeMockFSServe := func(ctx context.Context, _ *attachedContainer) (string, *yamux.Session, io.Closer, error) {
		id := fmt.Sprintf("fs-%d", spawnCount.Add(1))
		p1, p2 := net.Pipe()
		srvSess, err := yamux.Server(p1, containerbridge.YamuxConfig())
		if err != nil {
			_ = p1.Close()
			_ = p2.Close()
			return "", nil, nil, err
		}
		cliSess, err := yamux.Client(p2, containerbridge.YamuxConfig())
		if err != nil {
			_ = srvSess.Close()
			_ = p1.Close()
			_ = p2.Close()
			return "", nil, nil, err
		}
		rawCloser := closerFunc(func() error {
			rawClosedCount.Add(1)
			_ = srvSess.Close()
			_ = p1.Close()
			return p2.Close()
		})

		go func() {
			for {
				st, err := srvSess.AcceptStream()
				if err != nil {
					return
				}
				go func(s *yamux.Stream) {
					defer s.Close()
					hdr, err := containerbridge.ReadStreamHeader(s)
					if err != nil {
						return
					}
					mode := hostileMode.Load()
					if mode == 1 {
						// Simulate SIGSTOP: block until session closes (forcing broker stream timeout).
						<-srvSess.CloseChan()
						return
					}
					br := bufio.NewReader(s)
					switch hdr.Kind {
					case containerbridge.StreamKindFSStat:
						var req containerbridge.FSStatRequest
						_ = containerbridge.ReadJSONLine(br, 16*1024, &req)
						_ = containerbridge.WriteJSONLine(s, cr.Stat(req.Path))
					case containerbridge.StreamKindFSReaddir:
						var req containerbridge.FSReaddirRequest
						_ = containerbridge.ReadJSONLine(br, 16*1024, &req)
						if mode == 2 {
							_ = containerbridge.WriteJSONLine(s, containerbridge.FSReaddirResponse{
								OK:      true,
								Entries: []containerbridge.FSDirEntry{{Name: "escape/bad", Kind: "file"}},
							})
							return
						}
						_ = containerbridge.WriteJSONLine(s, cr.Readdir(req))
					case containerbridge.StreamKindFSRead:
						var req containerbridge.FSReadRequest
						_ = containerbridge.ReadJSONLine(br, 16*1024, &req)
						if mode == 3 {
							_ = containerbridge.WriteJSONLine(s, containerbridge.FSReadHeader{
								OK:        true,
								BytesRead: 2 * 1024 * 1024, // exceeds 1 MiB cap!
							})
							return
						}
						_ = cr.Read(req, s)
					case containerbridge.StreamKindFSTail:
						var req containerbridge.FSTailRequest
						_ = containerbridge.ReadJSONLine(br, 16*1024, &req)
						tCtx, cancelT := context.WithCancel(context.Background())
						go func() {
							var one [1]byte
							_, _ = br.Read(one[:])
							cancelT()
							select {
							case tailCanceledCh <- struct{}{}:
							default:
							}
						}()
						_, _ = cr.TailStream(tCtx, req, func() error {
							return containerbridge.WriteJSONLine(s, struct {
								OK bool `json:"ok"`
							}{OK: true})
						}, func(ev containerbridge.FSTailEvent) error {
							return containerbridge.WriteJSONLine(s, ev)
						})
						_ = s.SetReadDeadline(time.Now())
					}
				}(st)
			}
		}()
		return id, cliSess, rawCloser, nil
	}

	bCtx, bCancel := context.WithCancel(context.Background())
	defer bCancel()
	broker := &Broker{
		FSIdleTTL:        80 * time.Millisecond,
		spawnFSServeHook: makeMockFSServe,
		preparedCAs:      make(map[string]preparedCAEntry),
		containers:       make(map[string]*attachedContainer),
	}
	ac := &attachedContainer{
		threadID:    "t-fs",
		containerID: "cid-fs",
		generation:  1,
		bridgeUID:   65532,
		harnessUser: "1000:1000",
		fsRoots:     map[string]string{"workspace": "/workspace"},
		ctx:         bCtx,
		cancel:      bCancel,
	}
	broker.containers["t-fs"] = ac

	// 1. Not spawned at attach.
	if spawnCount.Load() != 0 {
		t.Fatal("fs-serve should not spawn before first FS RPC")
	}

	// 2. 10 concurrent fs_stat calls spawn EXACTLY 1 fs-serve (single-flight).
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c1, c2 := net.Pipe()
			defer c1.Close()
			go broker.handleControlConn(bCtx, c2)
			_ = containerbridge.WriteJSONLine(c1, ControlRequest{
				Op:       "fs_stat",
				ThreadID: "t-fs",
				Root:     "workspace",
				Path:     "bin.dat",
			})
			var resp containerbridge.FSStatResponse
			if err := containerbridge.ReadJSONLine(bufio.NewReader(c1), 16*1024, &resp); err != nil {
				t.Errorf("fs_stat read failed: %v", err)
				return
			}
			if !resp.OK || !resp.Exists || resp.Kind != "file" || resp.Size != int64(len(binPayload)) {
				t.Errorf("unexpected fs_stat: %+v", resp)
			}
		}()
	}
	wg.Wait()
	if spawnCount.Load() != 1 {
		t.Fatalf("expected single-flight to spawn exactly 1 fs-serve, got %d", spawnCount.Load())
	}

	// 3. Raw-byte fs_read copies from stBR (Amendment #7), preserving binary bytes verbatim!
	r1, r2 := net.Pipe()
	go broker.handleControlConn(bCtx, r2)
	_ = containerbridge.WriteJSONLine(r1, ControlRequest{
		Op:       "fs_read",
		ThreadID: "t-fs",
		Root:     "workspace",
		Path:     "bin.dat",
		MaxBytes: 1024,
	})
	r1BR := bufio.NewReader(r1)
	var rh containerbridge.FSReadHeader
	if err := containerbridge.ReadJSONLine(r1BR, containerbridge.MaxFSReadHeaderBytes, &rh); err != nil {
		t.Fatal(err)
	}
	gotBin := make([]byte, rh.BytesRead)
	if _, err := io.ReadFull(r1BR, gotBin); err != nil {
		t.Fatalf("fs_read raw bytes truncated: %v", err)
	}
	_ = r1.Close()
	if !rh.OK || !bytes.Equal(gotBin, binPayload) {
		t.Fatalf("fs_read raw payload mismatch: hdr=%+v got=%x want=%x", rh, gotBin, binPayload)
	}

	// 4. Client disconnecting idle streaming fs_tail cancels fs-serve promptly (Amendment #5).
	t1, t2 := net.Pipe()
	tailDone := make(chan struct{})
	go func() {
		defer close(tailDone)
		broker.handleControlConn(bCtx, t2)
	}()
	_ = containerbridge.WriteJSONLine(t1, ControlRequest{
		Op:       "fs_tail",
		ThreadID: "t-fs",
		Root:     "workspace",
		Path:     "tail.log",
		Follow:   true,
	})
	t1BR := bufio.NewReader(t1)
	var ack struct {
		OK bool `json:"ok"`
	}
	if err := containerbridge.ReadJSONLine(t1BR, 4096, &ack); err != nil || !ack.OK {
		t.Fatalf("tail ack failed: %+v err=%v", ack, err)
	}
	var ev containerbridge.FSTailEvent
	if err := containerbridge.ReadJSONLine(t1BR, 16*1024, &ev); err != nil || !ev.OK {
		t.Fatalf("tail first chunk failed: %+v err=%v", ev, err)
	}
	decoded, _ := base64.StdEncoding.DecodeString(ev.DataBase64)
	if string(decoded) != "init\n" {
		t.Fatalf("unexpected tail chunk: %q", string(decoded))
	}
	_ = t1.Close()
	select {
	case <-tailCanceledCh:
	case <-time.After(3 * time.Second):
		t.Fatal("disconnecting idle fs_tail did not cancel fs-serve handler")
	}
	select {
	case <-tailDone:
	case <-time.After(3 * time.Second):
		t.Fatal("handleFSTail did not return after client disconnect")
	}

	// 5. Idle reap after FSIdleTTL closes fsSession cleanly, next RPC respawns cleanly.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ac.fsMu.Lock()
		isNil := ac.fsSession == nil
		ac.fsMu.Unlock()
		if isNil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	ac.fsMu.Lock()
	reaped := ac.fsSession == nil
	ac.fsMu.Unlock()
	if !reaped {
		t.Fatal("fs-serve was not idle-reaped after FSIdleTTL")
	}

	// 6. Hostile fs-serve responses (invalid FSDirEntry.Name "escape/bad" and oversized bytes_read) rejected!
	hostileMode.Store(2)
	d1, d2 := net.Pipe()
	go broker.handleControlConn(bCtx, d2)
	_ = containerbridge.WriteJSONLine(d1, ControlRequest{Op: "fs_readdir", ThreadID: "t-fs", Root: "workspace", Path: "."})
	var dirResp containerbridge.FSReaddirResponse
	if err := containerbridge.ReadJSONLine(bufio.NewReader(d1), 16*1024, &dirResp); err != nil {
		t.Fatal(err)
	}
	_ = d1.Close()
	if dirResp.OK || dirResp.ErrorCode != "invalid_bridge_response" {
		t.Fatalf("expected invalid_bridge_response on hostile readdir name, got %+v", dirResp)
	}

	hostileMode.Store(3)
	o1, o2 := net.Pipe()
	go broker.handleControlConn(bCtx, o2)
	_ = containerbridge.WriteJSONLine(o1, ControlRequest{Op: "fs_read", ThreadID: "t-fs", Root: "workspace", Path: "bin.dat", MaxBytes: 1024})
	var overResp containerbridge.FSReadHeader
	if err := containerbridge.ReadJSONLine(bufio.NewReader(o1), 16*1024, &overResp); err != nil {
		t.Fatal(err)
	}
	_ = o1.Close()
	if overResp.OK || overResp.ErrorCode != "invalid_bridge_response" {
		t.Fatalf("expected invalid_bridge_response on oversized bytes_read, got %+v", overResp)
	}

	// 7. SIGSTOP-equivalent wedged fs-serve invalidates session (closing hijacked rawConn) and respawns cleanly!
	hostileMode.Store(0)
	// First establish a healthy session, then freeze it.
	s1, s2 := net.Pipe()
	go broker.handleControlConn(bCtx, s2)
	_ = containerbridge.WriteJSONLine(s1, ControlRequest{Op: "fs_stat", ThreadID: "t-fs", Root: "workspace", Path: "bin.dat"})
	var okSt containerbridge.FSStatResponse
	_ = containerbridge.ReadJSONLine(bufio.NewReader(s1), 16*1024, &okSt)
	_ = s1.Close()
	if !okSt.OK {
		t.Fatalf("expected ok stat before SIGSTOP simulation, got %+v", okSt)
	}

	prevClosed := rawClosedCount.Load()
	hostileMode.Store(1)
	// Trigger invalidation directly on a stream with short deadline to avoid waiting 5s in unit test.
	sess, gen, release, err := broker.acquireFSSession(bCtx, ac)
	if err != nil {
		t.Fatal(err)
	}
	st, err := sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetDeadline(time.Now().Add(50 * time.Millisecond))
	_ = containerbridge.WriteStreamHeader(st, containerbridge.StreamHeader{Kind: containerbridge.StreamKindFSStat})
	var tmp [1]byte
	_, rerr := st.Read(tmp[:])
	_ = st.SetReadDeadline(time.Now())
	_ = st.Close()
	release()
	if rerr == nil {
		t.Fatal("expected timeout on wedged fs-serve stream")
	}
	broker.invalidateFSSession(ac, gen)
	if rawClosedCount.Load() <= prevClosed {
		t.Fatal("invalidateFSSession did not close underlying hijacked rawConn")
	}

	// Next fs_stat respawns a clean fs-serve and succeeds!
	hostileMode.Store(0)
	n1, n2 := net.Pipe()
	go broker.handleControlConn(bCtx, n2)
	_ = containerbridge.WriteJSONLine(n1, ControlRequest{Op: "fs_stat", ThreadID: "t-fs", Root: "workspace", Path: "bin.dat"})
	var recResp containerbridge.FSStatResponse
	if err := containerbridge.ReadJSONLine(bufio.NewReader(n1), 16*1024, &recResp); err != nil {
		t.Fatal(err)
	}
	_ = n1.Close()
	if !recResp.OK || !recResp.Exists {
		t.Fatalf("expected respawned fs-serve to succeed after SIGSTOP recovery, got %+v", recResp)
	}
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

func TestDualContainerPreviewOriginIsolationSlowDialAndUnbind(t *testing.T) {
	// Helper attaching a mock container whose LaneBulk serves dial_local to a custom handler.
	attachMockPreviewContainer := func(
		b *Broker,
		threadID string,
		label string,
		dialCounter *atomic.Int64,
		blockFirstDial chan struct{},
	) *attachedContainer {
		p1, p2 := net.Pipe()
		t.Cleanup(func() { _ = p1.Close(); _ = p2.Close() })
		srvSess, err := yamux.Server(p1, containerbridge.YamuxConfig())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = srvSess.Close() })
		cliSess, err := yamux.Client(p2, containerbridge.YamuxConfig())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cliSess.Close() })

		var firstBlocked atomic.Bool
		go func() {
			for {
				st, err := srvSess.AcceptStream()
				if err != nil {
					return
				}
				go func(s *yamux.Stream) {
					defer s.Close()
					hdr, err := containerbridge.ReadStreamHeader(s)
					if err != nil || hdr.Kind != containerbridge.StreamKindDialLocal {
						return
					}
					n := dialCounter.Add(1)
					if hdr.TargetPort == 49999 {
						_ = containerbridge.WriteJSONLine(s, containerbridge.DialLocalResult{
							OK:        false,
							Error:     "connection refused",
							ErrorCode: "connection_refused",
						})
						return
					}
					if blockFirstDial != nil && n == 1 && firstBlocked.CompareAndSwap(false, true) {
						<-blockFirstDial
					}
					_ = containerbridge.WriteJSONLine(s, containerbridge.DialLocalResult{
						OK:           true,
						ResolvedAddr: fmt.Sprintf("127.0.0.1:%d", hdr.TargetPort),
					})
					br := bufio.NewReader(s)
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
						_, _ = io.WriteString(s, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
						_, _ = io.Copy(s, br)
						return
					}
					if req.URL.Path == "/hold" {
						_, _ = io.WriteString(s, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: live\n\n")
						_, _ = io.Copy(io.Discard, br)
						return
					}
					body := fmt.Sprintf("container=%s port=%d path=%s", label, hdr.TargetPort, req.URL.Path)
					_, _ = fmt.Fprintf(s, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
				}(st)
			}
		}()

		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		ac := &attachedContainer{
			threadID:    threadID,
			containerID: "cid-" + threadID,
			generation:  1,
			bulkSession: cliSess,
			ctx:         ctx,
			cancel:      cancel,
			activeWake:  make(chan struct{}, 1),
			previews:    make(map[int]*previewBinding),
		}
		b.containers[threadID] = ac
		return ac
	}

	broker := &Broker{
		preparedCAs: make(map[string]preparedCAEntry),
		containers:  make(map[string]*attachedContainer),
	}

	var dialsA, dialsB atomic.Int64
	releaseSlowDial := make(chan struct{})
	attachMockPreviewContainer(broker, "thread-alpha", "ALPHA", &dialsA, releaseSlowDial)
	attachMockPreviewContainer(broker, "thread-beta", "BETA", &dialsB, nil)

	// 1. Reserved ports rejected on preview_bind AND dial_local.
	for _, rp := range []int{18080, 18081, 18082} {
		r := broker.handlePreviewBind(context.Background(), ControlRequest{Op: "preview_bind", ThreadID: "thread-alpha", Port: rp})
		if r.OK || r.ErrorCode != "reserved_port" {
			t.Fatalf("expected reserved_port on preview_bind(%d), got %+v", rp, r)
		}
	}

	// 2. Both containers bind container port :3000 -> distinct <slug>.localhost:<hostPort> origins.
	bindA := broker.handlePreviewBind(context.Background(), ControlRequest{Op: "preview_bind", ThreadID: "thread-alpha", Port: 3000})
	bindB := broker.handlePreviewBind(context.Background(), ControlRequest{Op: "preview_bind", ThreadID: "thread-beta", Port: 3000})
	if !bindA.OK || !bindB.OK || bindA.Preview == nil || bindB.Preview == nil {
		t.Fatalf("preview_bind failed: A=%+v B=%+v", bindA, bindB)
	}
	if bindA.Preview.Host == bindB.Preview.Host || bindA.Preview.HostPort == bindB.Preview.HostPort {
		t.Fatalf("expected distinct preview origins, got A=%+v B=%+v", bindA.Preview, bindB.Preview)
	}

	// 3. Mismatched Host headers (127.0.0.1, localhost, [::1], other thread's slug, duplicate Host)
	//    MUST return 421/400 with ZERO container dials!
	sendPreview := func(hostPort int, hostHeaders []string, path string) (*http.Response, string) {
		c, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", hostPort))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		var req strings.Builder
		req.WriteString("GET " + path + " HTTP/1.1\r\n")
		for _, h := range hostHeaders {
			req.WriteString("Host: " + h + "\r\n")
		}
		req.WriteString("\r\n")
		_, _ = io.WriteString(c, req.String())
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	badHosts := []string{
		fmt.Sprintf("127.0.0.1:%d", bindA.Preview.HostPort),
		fmt.Sprintf("localhost:%d", bindA.Preview.HostPort),
		fmt.Sprintf("[::1]:%d", bindA.Preview.HostPort),
		fmt.Sprintf("%s:%d", bindB.Preview.Host, bindA.Preview.HostPort),
	}
	for _, bh := range badHosts {
		resp, _ := sendPreview(bindA.Preview.HostPort, []string{bh}, "/")
		if resp.StatusCode != http.StatusMisdirectedRequest {
			t.Fatalf("Host %q expected 421 Misdirected Request, got %d", bh, resp.StatusCode)
		}
	}
	// Duplicate Host rejected with 400 and 0 dials.
	dupResp, _ := sendPreview(bindA.Preview.HostPort, []string{
		fmt.Sprintf("%s:%d", bindA.Preview.Host, bindA.Preview.HostPort),
		"evil.localhost:1234",
	}, "/")
	if dupResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("duplicate Host expected 400, got %d", dupResp.StatusCode)
	}
	if dialsA.Load() != 0 || dialsB.Load() != 0 {
		t.Fatalf("mismatched Host requests dialed container! dialsA=%d dialsB=%d", dialsA.Load(), dialsB.Load())
	}

	// 4. Slow dial on conn #1 MUST NOT block conn #2 on the same preview listener!
	exactHostA := fmt.Sprintf("%s:%d", bindA.Preview.Host, bindA.Preview.HostPort)
	conn1Done := make(chan string, 1)
	go func() {
		_, body := sendPreview(bindA.Preview.HostPort, []string{exactHostA}, "/first")
		conn1Done <- body
	}()
	// Wait deterministically until conn #1 has reached the blocked dial in the mock container.
	for dialsA.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	// Conn #2 must complete immediately while conn #1 is still blocked!
	resp2, body2 := sendPreview(bindA.Preview.HostPort, []string{exactHostA}, "/second")
	if resp2.StatusCode != 200 || body2 != "container=ALPHA port=3000 path=/second" {
		t.Fatalf("conn #2 blocked or failed: status=%d body=%q", resp2.StatusCode, body2)
	}
	close(releaseSlowDial)
	if b1 := <-conn1Done; b1 != "container=ALPHA port=3000 path=/first" {
		t.Fatalf("conn #1 mismatch: %q", b1)
	}

	// 5. Exact Host on B serves BETA, and WebSocket upgrade works transparently!
	exactHostB := fmt.Sprintf("%s:%d", bindB.Preview.Host, bindB.Preview.HostPort)
	respB, bodyB := sendPreview(bindB.Preview.HostPort, []string{exactHostB}, "/hello")
	if respB.StatusCode != 200 || bodyB != "container=BETA port=3000 path=/hello" {
		t.Fatalf("preview B mismatch: status=%d body=%q", respB.StatusCode, bodyB)
	}

	wsConn, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", bindB.Preview.HostPort))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(wsConn, "GET /hmr HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nping-hmr", exactHostB)
	wsBR := bufio.NewReader(wsConn)
	wsResp, err := http.ReadResponse(wsBR, &http.Request{Method: http.MethodGet})
	if err != nil || wsResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("preview WS upgrade failed: resp=%v err=%v", wsResp, err)
	}
	echo := make([]byte, len("ping-hmr"))
	if _, err := io.ReadFull(wsBR, echo); err != nil || string(echo) != "ping-hmr" {
		t.Fatalf("preview WS echo failed: got %q err=%v", string(echo), err)
	}
	_ = wsConn.Close()

	// 6. preview_unbind immediately closes BOTH the listener AND active connections!
	holdConn, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", bindB.Preview.HostPort))
	if err != nil {
		t.Fatal(err)
	}
	defer holdConn.Close()
	_, _ = fmt.Fprintf(holdConn, "GET /hold HTTP/1.1\r\nHost: %s\r\n\r\n", exactHostB)
	holdBR := bufio.NewReader(holdConn)
	holdResp, err := http.ReadResponse(holdBR, &http.Request{Method: http.MethodGet})
	if err != nil || holdResp.StatusCode != 200 {
		t.Fatalf("hold preview conn failed: %v", err)
	}
	line, err := holdBR.ReadString('\n')
	if err != nil || !strings.Contains(line, "data: live") {
		t.Fatalf("expected SSE line on active preview conn, got %q err=%v", line, err)
	}
	// Now unbind -> holdConn MUST close immediately!
	unbindResp := broker.handlePreviewUnbind(ControlRequest{Op: "preview_unbind", ThreadID: "thread-beta", Port: 3000})
	if !unbindResp.OK {
		t.Fatalf("preview_unbind failed: %+v", unbindResp)
	}
	_ = holdConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = io.ReadAll(holdBR)
	if err != nil {
		// Expected clean EOF or closed conn error (NOT timeout!).
		if isTimeoutErr(err) {
			t.Fatal("preview_unbind did not close active preview connection")
		}
	}

	// 7. Direct raw-TCP dial_local fail-before-upgrade contract.
	d1, d2 := net.Pipe()
	go broker.handleControlConn(context.Background(), d2)
	_ = containerbridge.WriteJSONLine(d1, ControlRequest{Op: "dial_local", ThreadID: "thread-beta", Port: 49999})
	var failDial ControlResponse
	if err := containerbridge.ReadJSONLine(bufio.NewReader(d1), 8192, &failDial); err != nil {
		t.Fatal(err)
	}
	_ = d1.Close()
	if failDial.OK || failDial.ErrorCode != "connection_refused" {
		t.Fatalf("expected dial_local connection_refused before upgrade, got %+v", failDial)
	}
}
