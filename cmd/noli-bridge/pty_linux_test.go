//go:build linux

package main

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

func TestRunFramedExecLinuxPTYResizeSignalAndCleanup(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	done := make(chan int, 1)
	go func() {
		done <- runFramedExecIOOpts(
			[]string{"/bin/sh", "-c", "stty size; read _; stty size; echo DONE"},
			true,
			80,
			24,
			inR,
			outW,
			defaultMaxQueuedStdinBytes,
			defaultDrainIdleTimeout,
			defaultWriteWedgeTimeout,
			defaultMaxPostExitDrainBytes,
		)
		_ = outW.Close()
	}()

	var output bytes.Buffer
	gotInitial := make(chan struct{})
	exitCh := make(chan int, 1)
	go func() {
		br := bufio.NewReader(outR)
		signaled := false
		for {
			kind, payload, err := containerbridge.ReadExecFrame(br)
			if err != nil {
				exitCh <- -1
				return
			}
			if kind == containerbridge.ExecFrameStdout {
				output.Write(payload)
				if !signaled && strings.Contains(output.String(), "24 80") {
					signaled = true
					close(gotInitial)
				}
			} else if kind == containerbridge.ExecFrameExit && len(payload) == 4 {
				exitCh <- int(payload[3])
				return
			}
		}
	}()

	select {
	case <-gotInitial:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for initial PTY size '24 80'; got %q", output.String())
	}

	// Send in-band resize to 132x43, then press enter so shell re-prints `stty size`.
	if err := containerbridge.WriteExecResizeFrame(inW, 132, 43); err != nil {
		t.Fatal(err)
	}
	if err := containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameStdin, []byte("\n")); err != nil {
		t.Fatal(err)
	}
	defer inW.Close()

	select {
	case code := <-exitCh:
		if code != 0 {
			t.Fatalf("expected exit 0, got %d output=%q", code, output.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for PTY exit; output=%q", output.String())
	}
	if rc := <-done; rc != 0 {
		t.Fatalf("expected wrapper rc 0, got %d", rc)
	}
	if !strings.Contains(output.String(), "43 132") || !strings.Contains(output.String(), "DONE") {
		t.Fatalf("expected resized PTY '43 132' and DONE, got %q", output.String())
	}
}
