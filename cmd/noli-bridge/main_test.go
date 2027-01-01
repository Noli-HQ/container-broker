package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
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
