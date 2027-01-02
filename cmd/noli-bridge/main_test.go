package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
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

type slowWriter struct {
	mu    sync.Mutex
	dst   io.Writer
	delay time.Duration
}

func (s *slowWriter) Write(p []byte) (int, error) {
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dst.Write(p)
}

type oneSlowBurstWriter struct {
	mu       sync.Mutex
	dst      io.Writer
	slowOnce atomic.Bool
	delay    time.Duration
}

func (w *oneSlowBurstWriter) Write(p []byte) (int, error) {
	if w.slowOnce.CompareAndSwap(false, true) {
		time.Sleep(w.delay)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.dst.Write(p)
}

type blockingWriter struct {
	release <-chan struct{}
}

func (b *blockingWriter) Write(p []byte) (int, error) {
	<-b.release
	return 0, errors.New("sink closed")
}

func readAllExecFrames(t *testing.T, r io.Reader) (stdout []byte, stderr []byte, exitCode int) {
	t.Helper()
	br := bufio.NewReader(r)
	exitCode = -1
	for {
		kind, payload, err := containerbridge.ReadExecFrame(br)
		if err != nil {
			if err == io.EOF {
				break
			}
			t.Fatalf("ReadExecFrame error: %v", err)
		}
		switch kind {
		case containerbridge.ExecFrameStdout:
			stdout = append(stdout, payload...)
		case containerbridge.ExecFrameStderr:
			stderr = append(stderr, payload...)
		case containerbridge.ExecFrameExit:
			if len(payload) == 4 {
				exitCode = int(binary.BigEndian.Uint32(payload))
			}
		}
	}
	return stdout, stderr, exitCode
}

func TestRunFramedExecDrainsCompleteOutputOnFastExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh test")
	}
	inR, inW := io.Pipe()
	go func() {
		_ = containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameEOF, nil)
	}()
	defer inW.Close()

	var outBuf bytes.Buffer
	sink := &slowWriter{dst: &outBuf, delay: 10 * time.Millisecond}

	rc := runFramedExecIO(
		[]string{"/bin/sh", "-c", "dd if=/dev/zero bs=1024 count=96 2>/dev/null | tr '\\0' 'X'; printf 'TAIL-MARKER'"},
		inR,
		sink,
		defaultMaxQueuedStdinBytes,
		defaultDrainIdleTimeout,
		defaultWriteWedgeTimeout,
		defaultMaxPostExitDrainBytes,
	)
	if rc != 0 {
		t.Fatalf("expected wrapper rc 0, got %d", rc)
	}
	stdout, stderr, exitCode := readAllExecFrames(t, &outBuf)
	if exitCode != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%q)", exitCode, string(stderr))
	}
	want := strings.Repeat("X", 96*1024) + "TAIL-MARKER"
	if string(stdout) != want {
		t.Fatalf("output truncated or corrupted: got %d bytes, want %d bytes", len(stdout), len(want))
	}
}

func TestRunFramedExecSingleSlowWriteExceedingIdleWindowPreservesAllOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh test")
	}
	inR, inW := io.Pipe()
	go func() {
		_ = containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameEOF, nil)
	}()
	defer inW.Close()

	// 48 KiB + 10 B (< 64 KiB OS pipe buffer, > 32 KiB pump read buffer) so the child exits
	// IMMEDIATELY during the 260ms stall on the first write, forcing drainLoop to observe the
	// slow write mid-drain (> 3x the 80ms idle window, < 1s wedge timeout).
	var outBuf bytes.Buffer
	sink := &oneSlowBurstWriter{dst: &outBuf, delay: 260 * time.Millisecond}

	rc := runFramedExecIO(
		[]string{"/bin/sh", "-c", "dd if=/dev/zero bs=1024 count=48 2>/dev/null | tr '\\0' 'Z'; printf 'FINAL-BYTE'"},
		inR,
		sink,
		defaultMaxQueuedStdinBytes,
		80*time.Millisecond,
		1*time.Second,
		defaultMaxPostExitDrainBytes,
	)
	if rc != 0 {
		t.Fatalf("expected wrapper rc 0, got %d", rc)
	}
	stdout, stderr, exitCode := readAllExecFrames(t, &outBuf)
	if exitCode != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%q)", exitCode, string(stderr))
	}
	want := strings.Repeat("Z", 48*1024) + "FINAL-BYTE"
	if string(stdout) != want {
		t.Fatalf("slow single write caused truncation: got %d bytes, want %d bytes", len(stdout), len(want))
	}
}

func TestRunFramedExecNoisyGrandchildBoundedByPostExitCap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh test")
	}
	inR, inW := io.Pipe()
	go func() {
		_ = containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameEOF, nil)
	}()
	defer inW.Close()

	var outBuf bytes.Buffer
	start := time.Now()
	// Use production default 256 KiB cap: cumulative non-write budget bounds a chatty grandchild
	// writing small bursts every 10ms within ~drainIdleTimeout instead of waiting for 256 KiB.
	rc := runFramedExecIO(
		[]string{"/bin/sh", "-c", "echo parent-ok; (i=0; while [ $i -lt 500 ]; do echo noisy-grandchild-line-0123456789; i=$((i+1)); sleep 0.01; done) &"},
		inR,
		&outBuf,
		defaultMaxQueuedStdinBytes,
		100*time.Millisecond,
		1*time.Second,
		defaultMaxPostExitDrainBytes,
	)
	elapsed := time.Since(start)
	if rc != 0 {
		t.Fatalf("expected wrapper rc 0, got %d", rc)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("noisy grandchild held drain open too long at default byte cap: %v", elapsed)
	}
	stdout, _, exitCode := readAllExecFrames(t, &outBuf)
	if exitCode != 0 || !strings.Contains(string(stdout), "parent-ok") {
		t.Fatalf("unexpected result: exit=%d stdout=%q", exitCode, string(stdout))
	}
}

func TestRunFramedExecHighOutputChildPermanentlyBlockedSinkDoesNotHang(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh test")
	}
	inR, inW := io.Pipe()
	go func() {
		_ = containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameEOF, nil)
	}()
	defer inW.Close()

	release := make(chan struct{})
	defer close(release)
	sink := &blockingWriter{release: release}

	done := make(chan int, 1)
	start := time.Now()
	go func() {
		// Child writes 256 KiB (> 64 KiB OS pipe buffer), blocking BEFORE exit while sink is wedged;
		// pre-exit write-wedge watchdog must kill the child and unwind cleanly.
		done <- runFramedExecIO(
			[]string{"/bin/sh", "-c", "dd if=/dev/zero bs=1024 count=256 2>/dev/null | tr '\\0' 'W'"},
			inR,
			sink,
			defaultMaxQueuedStdinBytes,
			50*time.Millisecond,
			120*time.Millisecond,
			defaultMaxPostExitDrainBytes,
		)
	}()

	select {
	case rc := <-done:
		if rc == 0 {
			t.Fatalf("expected non-zero wrapper rc on high-output wedged sink, got 0")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("high-output wedged sink took too long to unwind: %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("runFramedExecIO hung before cmd.Wait() on high-output child with wedged sink")
	}
}

func TestRunFramedExecPermanentlyBlockedSinkDoesNotHang(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh test")
	}
	inR, inW := io.Pipe()
	go func() {
		_ = containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameEOF, nil)
	}()
	defer inW.Close()

	release := make(chan struct{})
	defer close(release)
	sink := &blockingWriter{release: release}

	done := make(chan int, 1)
	start := time.Now()
	go func() {
		done <- runFramedExecIO(
			[]string{"/bin/sh", "-c", "echo wedged-output"},
			inR,
			sink,
			defaultMaxQueuedStdinBytes,
			50*time.Millisecond,
			120*time.Millisecond,
			defaultMaxPostExitDrainBytes,
		)
	}()

	select {
	case rc := <-done:
		if rc == 0 {
			t.Fatalf("expected non-zero wrapper rc on permanently wedged sink, got 0")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("wedged sink took too long to unwind: %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("runFramedExecIO deadlocked on permanently blocked sink")
	}
}

func TestRunFramedExecSilentChildPermanentlyBlockedSinkDoesNotHang(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh test")
	}
	inR, inW := io.Pipe()
	go func() {
		_ = containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameEOF, nil)
	}()
	defer inW.Close()

	release := make(chan struct{})
	defer close(release)
	sink := &blockingWriter{release: release}

	done := make(chan int, 1)
	start := time.Now()
	go func() {
		// Silent child finishes pumps immediately; final ExecFrameExit write must still be bounded.
		done <- runFramedExecIO(
			[]string{"/bin/true"},
			inR,
			sink,
			defaultMaxQueuedStdinBytes,
			50*time.Millisecond,
			120*time.Millisecond,
			defaultMaxPostExitDrainBytes,
		)
	}()

	select {
	case rc := <-done:
		if rc == 0 {
			t.Fatalf("expected non-zero wrapper rc when final ExecFrameExit timed out, got 0")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("silent child wedged exit took too long: %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("runFramedExecIO hung writing final ExecFrameExit on permanently blocked sink")
	}
}

func TestRunFramedExecBoundedDrainWithInheritedGrandchildFD(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh test")
	}
	inR, inW := io.Pipe()
	go func() {
		_ = containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameEOF, nil)
	}()
	defer inW.Close()
	var outBuf bytes.Buffer

	start := time.Now()
	rc := runFramedExecIO(
		[]string{"/bin/sh", "-c", "echo parent-done; (sleep 30) &"},
		inR,
		&outBuf,
		defaultMaxQueuedStdinBytes,
		defaultDrainIdleTimeout,
		defaultWriteWedgeTimeout,
		defaultMaxPostExitDrainBytes,
	)
	elapsed := time.Since(start)
	if rc != 0 {
		t.Fatalf("expected wrapper rc 0, got %d", rc)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("inherited grandchild fd stalled exit: elapsed=%v", elapsed)
	}
	stdout, _, exitCode := readAllExecFrames(t, &outBuf)
	if exitCode != 0 || !strings.Contains(string(stdout), "parent-done") {
		t.Fatalf("unexpected result: exit=%d stdout=%q", exitCode, string(stdout))
	}
}

func TestRunFramedExecFailsExplicitlyOnStdinOverflow(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh test")
	}
	inR, inW := io.Pipe()
	var outBuf bytes.Buffer

	done := make(chan int, 1)
	go func() {
		done <- runFramedExecIO(
			[]string{"/bin/sh", "-c", "exec sleep 30"},
			inR,
			&outBuf,
			64*1024,
			defaultDrainIdleTimeout,
			defaultWriteWedgeTimeout,
			defaultMaxPostExitDrainBytes,
		)
	}()

	go func() {
		chunk := bytes.Repeat([]byte("A"), 32*1024)
		for range 16 {
			if err := containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameStdin, chunk); err != nil {
				break
			}
		}
		_ = inW.Close()
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stdin overflow did not terminate exec")
	}

	_, stderr, exitCode := readAllExecFrames(t, &outBuf)
	if exitCode == 0 {
		t.Fatalf("expected non-zero exit code on stdin overflow, got 0 (stderr=%q)", string(stderr))
	}
	if !strings.Contains(string(stderr), "stdin buffer exceeded") {
		t.Fatalf("expected explicit overflow error on stderr, got %q", string(stderr))
	}
}

func TestRunFramedExecIgnoresUnknownSignalWINCH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh test")
	}
	inR, inW := io.Pipe()
	var outBuf bytes.Buffer

	done := make(chan int, 1)
	go func() {
		done <- runFramedExecIO(
			[]string{"/bin/sh", "-c", "echo ready; read line; echo got:$line"},
			inR,
			&outBuf,
			defaultMaxQueuedStdinBytes,
			defaultDrainIdleTimeout,
			defaultWriteWedgeTimeout,
			defaultMaxPostExitDrainBytes,
		)
	}()

	// Send unknown signal "WINCH" — must be ignored (never translated to SIGTERM!).
	if err := containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameSignal, []byte("WINCH")); err != nil {
		t.Fatal(err)
	}
	if err := containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameSignal, []byte("USR1")); err != nil {
		t.Fatal(err)
	}
	if err := containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameStdin, []byte("alive\n")); err != nil {
		t.Fatal(err)
	}
	if err := containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameEOF, nil); err != nil {
		t.Fatal(err)
	}
	defer inW.Close()

	select {
	case rc := <-done:
		if rc != 0 {
			t.Fatalf("expected rc 0, got %d", rc)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("exec timed out")
	}

	stdout, stderr, exitCode := readAllExecFrames(t, &outBuf)
	if exitCode != 0 || !strings.Contains(string(stdout), "got:alive") {
		t.Fatalf("WINCH/USR1 killed child unexpectedly: exit=%d stdout=%q stderr=%q", exitCode, string(stdout), string(stderr))
	}
}

func freeTCP4Port(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestRunAgentVersionMismatchAndGatewayPortSquat(t *testing.T) {
	// 1. Version mismatch returns BridgeHello error_code="version_mismatch".
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan int, 1)
	go func() {
		done <- runAgentIO(containerbridge.LaneBulk, freeTCP4Port(t), inR, outW)
		_ = outW.Close()
	}()
	_ = containerbridge.WriteJSONLine(inW, containerbridge.BrokerHello{
		ProtocolVersion: 1,
		Lane:            containerbridge.LaneBulk,
		Generation:      1,
		BrokerVersion:   "test",
		GatewayPort:     freeTCP4Port(t),
	})
	_ = inW.Close()
	var hello containerbridge.BridgeHello
	if err := containerbridge.ReadJSONLine(bufio.NewReader(outR), containerbridge.MaxHelloLineBytes, &hello); err != nil {
		t.Fatal(err)
	}
	if hello.ErrorCode != "version_mismatch" || hello.ProtocolVersion != containerbridge.BridgeProtocolVersion {
		t.Fatalf("expected version_mismatch with protocol v2, got %+v", hello)
	}
	if rc := <-done; rc == 0 {
		t.Fatal("expected non-zero rc on version_mismatch")
	}

	if runtime.GOOS == "windows" {
		return
	}

	// 2. Squatting gateway port returns port_squat and closes the primary port listener too.
	squatLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer squatLn.Close()
	squatPort := squatLn.Addr().(*net.TCPAddr).Port
	primaryPort := freeTCP4Port(t)

	inR2, inW2 := io.Pipe()
	outR2, outW2 := io.Pipe()
	done2 := make(chan int, 1)
	go func() {
		done2 <- runAgentIO(containerbridge.LaneBulk, primaryPort, inR2, outW2)
		_ = outW2.Close()
	}()
	_ = containerbridge.WriteJSONLine(inW2, containerbridge.BrokerHello{
		ProtocolVersion: containerbridge.BridgeProtocolVersion,
		Lane:            containerbridge.LaneBulk,
		Generation:      1,
		BrokerVersion:   "test",
		GatewayPort:     squatPort,
	})
	_ = inW2.Close()
	var hello2 containerbridge.BridgeHello
	if err := containerbridge.ReadJSONLine(bufio.NewReader(outR2), containerbridge.MaxHelloLineBytes, &hello2); err != nil {
		t.Fatal(err)
	}
	if hello2.ErrorCode != "port_squat" {
		t.Fatalf("expected port_squat when gateway port is occupied, got %+v", hello2)
	}
	if rc := <-done2; rc == 0 {
		t.Fatal("expected non-zero rc on port_squat")
	}
}

func TestRunAgentBulkDualStackDialLocalAndReservedPorts(t *testing.T) {
	// Start an IPv4 loopback test server.
	v4Ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer v4Ln.Close()
	v4Port := v4Ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := v4Ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "v4-ok")
			}(c)
		}
	}()

	// Optional IPv6-only loopback test server (skip IPv6 subcheck only if host lacks ::1).
	v6Ln, v6Err := net.Listen("tcp6", "[::1]:0")
	v6Port := 0
	if v6Err == nil {
		defer v6Ln.Close()
		v6Port = v6Ln.Addr().(*net.TCPAddr).Port
		go func() {
			for {
				c, err := v6Ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_, _ = io.WriteString(conn, "v6-ok")
				}(c)
			}
		}()
	}

	egressPort := freeTCP4Port(t)
	gwPort := freeTCP4Port(t)
	for gwPort == egressPort {
		gwPort = freeTCP4Port(t)
	}

	c2bR, c2bW := io.Pipe()
	b2cR, b2cW := io.Pipe()
	agentDone := make(chan int, 1)
	go func() {
		agentDone <- runAgentIO(containerbridge.LaneBulk, egressPort, b2cR, c2bW)
		_ = c2bW.Close()
	}()

	if err := containerbridge.WriteJSONLine(b2cW, containerbridge.BrokerHello{
		ProtocolVersion: containerbridge.BridgeProtocolVersion,
		Lane:            containerbridge.LaneBulk,
		Generation:      2,
		BrokerVersion:   "test",
		GatewayPort:     gwPort,
	}); err != nil {
		t.Fatal(err)
	}

	br := bufio.NewReader(c2bR)
	var hello containerbridge.BridgeHello
	if err := containerbridge.ReadJSONLine(br, containerbridge.MaxHelloLineBytes, &hello); err != nil {
		t.Fatal(err)
	}
	if hello.Error != "" || hello.BoundPort != egressPort || hello.BoundGatewayPort != gwPort {
		t.Fatalf("unexpected bulk hello: %+v", hello)
	}

	cliSess, err := yamux.Client(&stdioRWC{
		r: br,
		w: b2cW,
		closeFn: func() error {
			_ = b2cW.Close()
			_ = c2bR.Close()
			return nil
		},
	}, containerbridge.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cliSess.Close()
		<-agentDone
	}()

	dialOverMux := func(port int) (containerbridge.DialLocalResult, string) {
		st, err := cliSess.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		if err := containerbridge.WriteStreamHeader(st, containerbridge.StreamHeader{
			Kind:       containerbridge.StreamKindDialLocal,
			TargetPort: port,
		}); err != nil {
			t.Fatal(err)
		}
		stBR := bufio.NewReader(st)
		var res containerbridge.DialLocalResult
		if err := containerbridge.ReadJSONLine(stBR, 8192, &res); err != nil {
			t.Fatal(err)
		}
		if !res.OK {
			return res, ""
		}
		body, _ := io.ReadAll(stBR)
		return res, string(body)
	}

	// 1. IPv4 dial succeeds.
	res4, body4 := dialOverMux(v4Port)
	if !res4.OK || body4 != "v4-ok" {
		t.Fatalf("v4 dial_local failed: res=%+v body=%q", res4, body4)
	}

	// 2. IPv6-only fallback succeeds when ::1 is available.
	if v6Port > 0 {
		res6, body6 := dialOverMux(v6Port)
		if !res6.OK || body6 != "v6-ok" {
			t.Fatalf("v6 dial_local failed: res=%+v body=%q", res6, body6)
		}
	}

	// 3. Reserved bridge ports (18080/18081/18082 + bound ports) are refused.
	for _, rp := range []int{containerbridge.DefaultEgressPort, containerbridge.DefaultMcpPort, containerbridge.DefaultGatewayPort, egressPort, gwPort} {
		resR, _ := dialOverMux(rp)
		if resR.OK || resR.ErrorCode != "reserved_port" {
			t.Fatalf("expected reserved_port for port %d, got %+v", rp, resR)
		}
	}
}

func TestRunFSServeRawReadAndIdleTailDisconnectCancel(t *testing.T) {
	dir := t.TempDir()
	content := []byte("binary\x00payload\xff12345")
	if err := os.WriteFile(filepath.Join(dir, "data.bin"), content, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "idle.log"), []byte("start\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cr, err := containerbridge.OpenConfinedRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cr.Close()
	cr.TailPollIntervals = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}

	c2bR, c2bW := io.Pipe()
	b2cR, b2cW := io.Pipe()
	stopCh := make(chan struct{})
	srvDone := make(chan int, 1)
	go func() {
		srvDone <- runFSServeIO(map[string]*containerbridge.ConfinedRoot{"workspace": cr}, b2cR, c2bW, stopCh)
		_ = c2bW.Close()
	}()

	if err := containerbridge.WriteJSONLine(b2cW, containerbridge.BrokerHello{
		ProtocolVersion: containerbridge.BridgeProtocolVersion,
		Lane:            containerbridge.LaneFS,
		Generation:      1,
		BrokerVersion:   "test",
	}); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c2bR)
	var hello containerbridge.BridgeHello
	if err := containerbridge.ReadJSONLine(br, containerbridge.MaxHelloLineBytes, &hello); err != nil {
		t.Fatal(err)
	}
	if hello.Error != "" || hello.ProtocolVersion != containerbridge.BridgeProtocolVersion {
		t.Fatalf("unexpected fs-serve hello: %+v", hello)
	}

	cliSess, err := yamux.Client(&stdioRWC{
		r: br,
		w: b2cW,
		closeFn: func() error {
			_ = b2cW.Close()
			_ = c2bR.Close()
			return nil
		},
	}, containerbridge.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}

	// 1. Raw-byte fs_read preserves NUL and non-UTF8 bytes verbatim.
	st, err := cliSess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	_ = containerbridge.WriteStreamHeader(st, containerbridge.StreamHeader{Kind: containerbridge.StreamKindFSRead})
	_ = containerbridge.WriteJSONLine(st, containerbridge.FSReadRequest{Root: "workspace", Path: "data.bin"})
	stBR := bufio.NewReader(st)
	var hdr containerbridge.FSReadHeader
	if err := containerbridge.ReadJSONLine(stBR, containerbridge.MaxFSReadHeaderBytes, &hdr); err != nil {
		t.Fatal(err)
	}
	gotRaw := make([]byte, hdr.BytesRead)
	if _, err := io.ReadFull(stBR, gotRaw); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if !hdr.OK || !bytes.Equal(gotRaw, content) {
		t.Fatalf("raw fs_read mismatch: hdr=%+v got=%x want=%x", hdr, gotRaw, content)
	}

	// 2. Idle streaming fs_tail cancels promptly when client closes stream.
	tailSt, err := cliSess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	_ = containerbridge.WriteStreamHeader(tailSt, containerbridge.StreamHeader{Kind: containerbridge.StreamKindFSTail})
	_ = containerbridge.WriteJSONLine(tailSt, containerbridge.FSTailRequest{Root: "workspace", Path: "idle.log", Follow: true})
	tailBR := bufio.NewReader(tailSt)
	var ack struct {
		OK bool `json:"ok"`
	}
	if err := containerbridge.ReadJSONLine(tailBR, 4096, &ack); err != nil || !ack.OK {
		t.Fatalf("expected tail ack ok, got %+v err=%v", ack, err)
	}
	var firstEv containerbridge.FSTailEvent
	if err := containerbridge.ReadJSONLine(tailBR, containerbridge.MaxFSTailStreamLineBytes, &firstEv); err != nil || firstEv.Event != "chunk" {
		t.Fatalf("expected first tail chunk, got %+v err=%v", firstEv, err)
	}
	// Disconnect while idle, then close session; server must exit cleanly without hanging.
	_ = tailSt.Close()
	_ = cliSess.Close()
	_ = b2cW.Close()
	_ = c2bR.Close()

	select {
	case rc := <-srvDone:
		if rc != 0 {
			t.Fatalf("expected fs-serve rc 0, got %d", rc)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("fs-serve did not exit promptly after idle fs_tail disconnect")
	}
}
