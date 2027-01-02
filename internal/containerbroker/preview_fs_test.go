package containerbroker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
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
	var allowKillConfirm atomic.Bool
	allowKillConfirm.Store(true)
	var killedPIDsMu sync.Mutex
	var killedPIDs []int
	tailCanceledCh := make(chan struct{}, 2)

	makeMockFSServe := func(ctx context.Context, _ *attachedContainer) (string, int, *yamux.Session, io.Closer, error) {
		n := spawnCount.Add(1)
		id := fmt.Sprintf("fs-%d", n)
		pid := int(4000 + n)
		p1, p2 := net.Pipe()
		srvSess, err := yamux.Server(p1, containerbridge.YamuxConfig())
		if err != nil {
			_ = p1.Close()
			_ = p2.Close()
			return "", 0, nil, nil, err
		}
		cliSess, err := yamux.Client(p2, containerbridge.YamuxConfig())
		if err != nil {
			_ = srvSess.Close()
			_ = p1.Close()
			_ = p2.Close()
			return "", 0, nil, nil, err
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
		return id, pid, cliSess, rawCloser, nil
	}

	bCtx, bCancel := context.WithCancel(context.Background())
	defer bCancel()
	broker := &Broker{
		FSIdleTTL:        80 * time.Millisecond,
		spawnFSServeHook: makeMockFSServe,
		killFSExecHook: func(_ context.Context, _ *attachedContainer, _ string, pid int) bool {
			killedPIDsMu.Lock()
			killedPIDs = append(killedPIDs, pid)
			killedPIDsMu.Unlock()
			return allowKillConfirm.Load()
		},
		preparedCAs: make(map[string]preparedCAEntry),
		containers:  make(map[string]*attachedContainer),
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

	// 7. SIGSTOP-equivalent wedged fs-serve invalidates session, refuses respawn while old exec is
	//    still running (fs_cleanup_pending — prevents PidsLimit leak), and respawns cleanly once killed!
	hostileMode.Store(0)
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
	allowKillConfirm.Store(false) // Old stopped process does NOT exit on EOF!
	sess, gen, release, _, err := broker.acquireFSSession(bCtx, ac, false)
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

	// While old stopped exec is STILL unresolved, broker MUST refuse respawn (fs_cleanup_pending)!
	spawnsBeforeRefuse := spawnCount.Load()
	hostileMode.Store(0)
	u1, u2 := net.Pipe()
	go broker.handleControlConn(bCtx, u2)
	_ = containerbridge.WriteJSONLine(u1, ControlRequest{Op: "fs_stat", ThreadID: "t-fs", Root: "workspace", Path: "bin.dat"})
	var pendResp containerbridge.FSStatResponse
	if err := containerbridge.ReadJSONLine(bufio.NewReader(u1), 16*1024, &pendResp); err != nil {
		t.Fatal(err)
	}
	_ = u1.Close()
	if pendResp.OK || pendResp.ErrorCode != "fs_cleanup_pending" {
		t.Fatalf("expected fs_cleanup_pending when old stopped fs-serve hasn't exited, got %+v", pendResp)
	}
	if spawnCount.Load() != spawnsBeforeRefuse {
		t.Fatal("broker spawned duplicate fs-serve despite unresolved stopped old exec!")
	}

	// Once kill confirms old exec exited, next fs_stat respawns cleanly and succeeds!
	allowKillConfirm.Store(true)
	n1, n2 := net.Pipe()
	go broker.handleControlConn(bCtx, n2)
	_ = containerbridge.WriteJSONLine(n1, ControlRequest{Op: "fs_stat", ThreadID: "t-fs", Root: "workspace", Path: "bin.dat"})
	var recResp containerbridge.FSStatResponse
	if err := containerbridge.ReadJSONLine(bufio.NewReader(n1), 16*1024, &recResp); err != nil {
		t.Fatal(err)
	}
	_ = n1.Close()
	if !recResp.OK || !recResp.Exists {
		t.Fatalf("expected respawned fs-serve to succeed after kill confirmed, got %+v", recResp)
	}
	killedPIDsMu.Lock()
	if len(killedPIDs) == 0 || killedPIDs[0] <= 1 {
		t.Fatalf("expected kill hook invoked with container PID, got %v", killedPIDs)
	}
	killedPIDsMu.Unlock()
}

func TestFSClient33rdConcurrentStreamReturnsLimitWithoutInvalidatingSession(t *testing.T) {
	// Hold 32 concurrent fs_stat streams open; 33rd MUST get typed stream_limit_exceeded
	// BEFORE touching yamux, without calling invalidateFSSession or breaking the 32 active streams!
	releaseAll := make(chan struct{})
	var spawnCount atomic.Int64
	var activeOnServer atomic.Int64
	all32Started := make(chan struct{})

	broker := &Broker{
		FSIdleTTL: 5 * time.Second,
		spawnFSServeHook: func(_ context.Context, _ *attachedContainer) (string, int, *yamux.Session, io.Closer, error) {
			n := spawnCount.Add(1)
			p1, p2 := net.Pipe()
			srv, _ := yamux.Server(p1, containerbridge.YamuxConfig())
			cli, _ := yamux.Client(p2, containerbridge.YamuxConfig())
			go func() {
				for {
					st, err := srv.AcceptStream()
					if err != nil {
						return
					}
					go func(s *yamux.Stream) {
						defer s.Close()
						_, _ = containerbridge.ReadStreamHeader(s)
						var req containerbridge.FSStatRequest
						_ = containerbridge.ReadJSONLine(bufio.NewReader(s), 8192, &req)
						if activeOnServer.Add(1) == containerbridge.MaxFSStreams {
							close(all32Started)
						}
						<-releaseAll
						_ = containerbridge.WriteJSONLine(s, containerbridge.FSStatResponse{OK: true, Exists: true, Kind: "file"})
					}(st)
				}
			}()
			return fmt.Sprintf("fs-%d", n), int(5000 + n), cli, closerFunc(func() error {
				_ = srv.Close()
				_ = p1.Close()
				return p2.Close()
			}), nil
		},
		preparedCAs: make(map[string]preparedCAEntry),
		containers:  make(map[string]*attachedContainer),
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ac := &attachedContainer{
		threadID:    "t-33",
		containerID: "cid-33",
		generation:  1,
		bridgeUID:   65532,
		harnessUser: "1000:1000",
		fsRoots:     map[string]string{"workspace": "/workspace"},
		ctx:         ctx,
		cancel:      cancel,
	}
	broker.containers["t-33"] = ac
	defer ac.close()

	var wg sync.WaitGroup
	errs := make(chan error, containerbridge.MaxFSStreams)
	for range containerbridge.MaxFSStreams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c1, c2 := net.Pipe()
			defer c1.Close()
			go broker.handleControlConn(ctx, c2)
			_ = containerbridge.WriteJSONLine(c1, ControlRequest{Op: "fs_stat", ThreadID: "t-33", Root: "workspace", Path: "a"})
			var resp containerbridge.FSStatResponse
			if err := containerbridge.ReadJSONLine(bufio.NewReader(c1), 8192, &resp); err != nil || !resp.OK {
				errs <- fmt.Errorf("active stream failed: resp=%+v err=%v", resp, err)
			}
		}()
	}

	select {
	case <-all32Started:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for 32 concurrent fs streams")
	}

	// 33rd concurrent stream MUST get stream_limit_exceeded without invalidating fsSession!
	c33a, c33b := net.Pipe()
	go broker.handleControlConn(ctx, c33b)
	_ = containerbridge.WriteJSONLine(c33a, ControlRequest{Op: "fs_stat", ThreadID: "t-33", Root: "workspace", Path: "a"})
	var resp33 containerbridge.FSStatResponse
	if err := containerbridge.ReadJSONLine(bufio.NewReader(c33a), 8192, &resp33); err != nil {
		t.Fatal(err)
	}
	_ = c33a.Close()
	if resp33.OK || resp33.ErrorCode != "stream_limit_exceeded" {
		t.Fatalf("expected 33rd stream to fail with stream_limit_exceeded, got %+v", resp33)
	}

	// Release all 32 active streams: ALL 32 must succeed on the SAME fs-serve session (spawnCount == 1)!
	close(releaseAll)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	if spawnCount.Load() != 1 {
		t.Fatalf("33rd stream unexpectedly invalidated fsSession (spawnCount=%d)", spawnCount.Load())
	}
}

func TestFSTailSlowControlClientTerminatesOnCancel(t *testing.T) {
	rootDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(rootDir, "slow.log"), []byte("line1\n"), 0o644)
	cr, _ := containerbridge.OpenConfinedRoot(rootDir)
	defer cr.Close()
	cr.TailPollIntervals = []time.Duration{5 * time.Millisecond}

	broker := &Broker{
		FSIdleTTL: 5 * time.Second,
		spawnFSServeHook: func(_ context.Context, _ *attachedContainer) (string, int, *yamux.Session, io.Closer, error) {
			p1, p2 := net.Pipe()
			srv, _ := yamux.Server(p1, containerbridge.YamuxConfig())
			cli, _ := yamux.Client(p2, containerbridge.YamuxConfig())
			go func() {
				for {
					st, err := srv.AcceptStream()
					if err != nil {
						return
					}
					go func(s *yamux.Stream) {
						defer s.Close()
						_, _ = containerbridge.ReadStreamHeader(s)
						var req containerbridge.FSTailRequest
						_ = containerbridge.ReadJSONLine(bufio.NewReader(s), 8192, &req)
						_, _ = cr.TailStream(context.Background(), req, func() error {
							return containerbridge.WriteJSONLine(s, struct {
								OK bool `json:"ok"`
							}{OK: true})
						}, func(ev containerbridge.FSTailEvent) error {
							return containerbridge.WriteJSONLine(s, ev)
						})
					}(st)
				}
			}()
			return "fs-slow", 5100, cli, closerFunc(func() error {
				_ = srv.Close()
				_ = p1.Close()
				return p2.Close()
			}), nil
		},
		preparedCAs: make(map[string]preparedCAEntry),
		containers:  make(map[string]*attachedContainer),
	}

	acCtx, acCancel := context.WithCancel(context.Background())
	defer acCancel()
	ac := &attachedContainer{
		threadID:    "t-tail-slow",
		containerID: "cid-tail-slow",
		generation:  1,
		bridgeUID:   65532,
		harnessUser: "1000:1000",
		fsRoots:     map[string]string{"workspace": "/workspace"},
		ctx:         acCtx,
		cancel:      acCancel,
	}
	broker.containers["t-tail-slow"] = ac
	defer ac.close()

	reqCtx, reqCancel := context.WithCancel(context.Background())
	c1, c2 := net.Pipe()
	defer c1.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		broker.handleControlConn(reqCtx, c2)
	}()
	_ = containerbridge.WriteJSONLine(c1, ControlRequest{
		Op: "fs_tail", ThreadID: "t-tail-slow", Root: "workspace", Path: "slow.log", Follow: true,
	})
	// Intentionally DO NOT read anything from c1 (stalled client on unbuffered net.Pipe!).
	time.Sleep(30 * time.Millisecond)
	reqCancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleFSTail stayed pinned on stalled/non-reading control client after ctx cancel")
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

	// 8. Preview header parser rejects obs-fold and whitespace before ':'.
	if _, _, err := readFirstHTTPHeadAndHost(bufio.NewReader(strings.NewReader("GET / HTTP/1.1\r\nHost: a.localhost:1\r\n folded: 1\r\n\r\n")), 65536); err == nil {
		t.Fatal("expected obs-fold rejected in preview head parser")
	}
	if _, _, err := readFirstHTTPHeadAndHost(bufio.NewReader(strings.NewReader("GET / HTTP/1.1\r\nHost : a.localhost:1\r\n\r\n")), 65536); err == nil {
		t.Fatal("expected whitespace before colon rejected in preview head parser")
	}
}

func TestFSServeStalledBeforeHelloRetainsPendingKillExecID(t *testing.T) {
	// Spawn fails AFTER creating execID (simulating fs-serve stalling before BridgeHello).
	// Because cleanupFSServeExec reports the stalled exec is still running, acquireFSSession
	// MUST retain execID in fsPendingKillExecID and refuse respawn with fs_cleanup_pending
	// until exit is confirmed!
	var spawnCalls atomic.Int32
	var execExited atomic.Bool

	broker := NewBroker("test", "", "", "")
	broker.spawnFSServeHook = func(_ context.Context, _ *attachedContainer) (string, int, *yamux.Session, io.Closer, error) {
		n := spawnCalls.Add(1)
		if n == 1 {
			return "exec-stalled-prehello", 0, nil, nil, errors.New("read fs-serve bridge hello: i/o timeout")
		}
		// Second spawn succeeds once exec-stalled-prehello has exited.
		c1, c2 := net.Pipe()
		srvSess, err := yamux.Server(c1, containerbridge.YamuxConfig())
		if err != nil {
			t.Fatal(err)
		}
		cliSess, err := yamux.Client(c2, containerbridge.YamuxConfig())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cliSess.Close()
			_ = srvSess.Close()
		})
		return "exec-healthy-2", 4242, cliSess, c2, nil
	}
	broker.killFSExecHook = func(_ context.Context, _ *attachedContainer, execID string, _ int) bool {
		if execID == "exec-stalled-prehello" {
			return execExited.Load()
		}
		return true
	}

	acCtx, acCancel := context.WithCancel(context.Background())
	defer acCancel()
	ac := &attachedContainer{
		threadID:    "t-prehello",
		containerID: "cid-prehello",
		generation:  1,
		bridgeUID:   65532,
		harnessUser: "1000:1000",
		fsRoots:     map[string]string{"workspace": "/workspace"},
		ctx:         acCtx,
		cancel:      acCancel,
	}

	// 1. First acquire fails before hello while exec is still running -> fs_cleanup_pending and retained!
	_, _, _, code1, err1 := broker.acquireFSSession(context.Background(), ac, false)
	if err1 == nil || code1 != "fs_cleanup_pending" {
		t.Fatalf("expected fs_cleanup_pending on pre-hello stall, got code=%q err=%v", code1, err1)
	}
	ac.fsMu.Lock()
	retained := ac.fsPendingKillExecID
	ac.fsMu.Unlock()
	if retained != "exec-stalled-prehello" {
		t.Fatalf("expected fsPendingKillExecID=%q retained, got %q", "exec-stalled-prehello", retained)
	}

	// 2. Subsequent request while stalled exec is still running MUST refuse respawn (no 2nd spawn)!
	_, _, _, code2, err2 := broker.acquireFSSession(context.Background(), ac, false)
	if err2 == nil || code2 != "fs_cleanup_pending" {
		t.Fatalf("expected fs_cleanup_pending on second attempt, got code=%q err=%v", code2, err2)
	}
	if spawnCalls.Load() != 1 {
		t.Fatalf("broker respawned fs-serve while pre-hello stalled exec was still pending! spawns=%d", spawnCalls.Load())
	}

	// 3. Once the old exec exits, respawn succeeds cleanly and clears fsPendingKillExecID.
	execExited.Store(true)
	sess, _, release, code3, err3 := broker.acquireFSSession(context.Background(), ac, false)
	if err3 != nil || sess == nil {
		t.Fatalf("expected respawn to succeed after pre-hello exec exited, got code=%q err=%v", code3, err3)
	}
	release()
	if spawnCalls.Load() != 2 {
		t.Fatalf("expected 2 total spawns, got %d", spawnCalls.Load())
	}
}

func TestFSServeInspect500DoesNotTreatAsExitedBut404Does(t *testing.T) {
	// Exercise the real cleanupFSServeExec + DockerClient.ExecInspect path:
	// - Docker HTTP 500 MUST NOT be treated as exited (returns false, refusing respawn).
	// - Docker HTTP 404 (exec absent) MUST be treated as confirmed exit (returns true).
	var inspectMode atomic.Int32 // 500 -> 500 Internal Server Error, 404 -> 404 Not Found, 200 -> Running:false
	inspectMode.Store(500)

	fds := startFakeDockerServer(t, nil)
	fds.onInspect = func(execID string) (int, string) {
		switch inspectMode.Load() {
		case 500:
			return http.StatusInternalServerError, `{"message":"daemon transient error"}`
		case 404:
			return http.StatusNotFound, `{"message":"no such exec"}`
		default:
			return http.StatusOK, `{"ID":"` + execID + `","Running":false,"ExitCode":0,"Pid":0}`
		}
	}

	broker := NewBroker("test", "", "", fds.endpoint)
	broker.fsCleanupFastWait = 60 * time.Millisecond
	broker.fsCleanupKillWait = 60 * time.Millisecond

	ac := &attachedContainer{
		threadID:    "t-inspect",
		containerID: "cid-inspect",
		harnessUser: "1000:1000",
		bridgeUID:   65532,
	}

	// HTTP 500 must NOT confirm exit!
	if broker.cleanupFSServeExec(context.Background(), ac, "exec-500", 0) {
		t.Fatal("cleanupFSServeExec treated Docker HTTP 500 as confirmed exit!")
	}
	if fds.inspectCount.Load() == 0 {
		t.Fatal("expected ExecInspect calls during HTTP 500 test")
	}

	// HTTP 404 (exec absent) confirms exit immediately!
	inspectMode.Store(404)
	if !broker.cleanupFSServeExec(context.Background(), ac, "exec-404", 0) {
		t.Fatal("cleanupFSServeExec failed to treat Docker HTTP 404 as confirmed exit")
	}
}
