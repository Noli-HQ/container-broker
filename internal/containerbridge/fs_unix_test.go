//go:build unix

package containerbridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestConfinedRootUnixFIFONonBlockingAndAtomicRenameSwap(t *testing.T) {
	rootDir := t.TempDir()
	fifoPath := filepath.Join(rootDir, "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}

	cr, err := OpenConfinedRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cr.Close()
	cr.TailPollIntervals = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}

	// 1. Reading a FIFO must return not_regular_file immediately without blocking for a writer.
	var buf bytes.Buffer
	doneRead := make(chan error, 1)
	go func() {
		doneRead <- cr.Read(FSReadRequest{Path: "pipe.fifo"}, &buf)
	}()
	select {
	case err := <-doneRead:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read on FIFO blocked instead of returning immediately via O_NONBLOCK")
	}
	var hdr FSReadHeader
	if err := ReadJSONLine(bufio.NewReader(&buf), MaxFSReadHeaderBytes, &hdr); err != nil {
		t.Fatal(err)
	}
	if hdr.OK || hdr.ErrorCode != "not_regular_file" {
		t.Fatalf("expected not_regular_file for FIFO, got %+v", hdr)
	}

	// 2. TailOneShot on FIFO also refuses immediately.
	evFifo := cr.TailOneShot(FSTailRequest{Path: "pipe.fifo"})
	if evFifo.OK || evFifo.ErrorCode != "not_regular_file" {
		t.Fatalf("expected not_regular_file for TailOneShot on FIFO, got %+v", evFifo)
	}

	// 3. TailStream detects atomic rename replacement, then fails closed if swapped to a FIFO.
	logPath := filepath.Join(rootDir, "rot.log")
	if err := os.WriteFile(logPath, []byte("gen1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	events := make(chan FSTailEvent, 16)
	ready := make(chan struct{})
	done := make(chan string, 1)
	go func() {
		code, _ := cr.TailStream(ctx, FSTailRequest{Path: "rot.log", Follow: true}, func() error {
			close(ready)
			return nil
		}, func(ev FSTailEvent) error {
			events <- ev
			return nil
		})
		done <- code
	}()

	<-ready
	ev1 := <-events
	d1, _ := base64.StdEncoding.DecodeString(ev1.DataBase64)
	if ev1.Event != "chunk" || string(d1) != "gen1\n" {
		t.Fatalf("unexpected initial event: %+v data=%q", ev1, string(d1))
	}

	// Atomic rename replacement with a new regular file
	tmpPath := filepath.Join(rootDir, "rot.log.new")
	if err := os.WriteFile(tmpPath, []byte("gen2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpPath, logPath); err != nil {
		t.Fatal(err)
	}

	evReset := <-events
	if evReset.Event != "reset" || evReset.Reason != "replaced" {
		t.Fatalf("expected reset(replaced), got %+v", evReset)
	}
	ev2 := <-events
	d2, _ := base64.StdEncoding.DecodeString(ev2.DataBase64)
	if ev2.Event != "chunk" || string(d2) != "gen2\n" {
		t.Fatalf("expected gen2 chunk after replacement, got %+v data=%q", ev2, string(d2))
	}

	// Now atomically swap rot.log to a FIFO -> TailStream must fail closed with not_regular_file!
	swapFifo := filepath.Join(rootDir, "swap.fifo")
	if err := syscall.Mkfifo(swapFifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(swapFifo, logPath); err != nil {
		t.Fatal(err)
	}

	select {
	case code := <-done:
		if code != "not_regular_file" {
			t.Fatalf("expected TailStream to fail closed with not_regular_file, got %q", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("TailStream did not fail closed when rotated file was swapped with FIFO")
	}
}
