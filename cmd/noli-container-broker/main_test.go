package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

func TestPumpExecFramesEnforcesMaxStdoutBytes(t *testing.T) {
	var wire bytes.Buffer
	_ = containerbridge.WriteExecFrame(&wire, containerbridge.ExecFrameStdout, bytes.Repeat([]byte("a"), 600))
	_ = containerbridge.WriteExecFrame(&wire, containerbridge.ExecFrameStdout, bytes.Repeat([]byte("b"), 600))
	var exitBuf [4]byte
	binary.BigEndian.PutUint32(exitBuf[:], 0)
	_ = containerbridge.WriteExecFrame(&wire, containerbridge.ExecFrameExit, exitBuf[:])

	var out, errBuf bytes.Buffer
	limitCalled := false
	code := pumpExecFrames(bufio.NewReader(&wire), &out, &errBuf, 1024, func() {
		limitCalled = true
	})
	if code != exitCodeStdoutLimitExceeded {
		t.Fatalf("expected exit code %d, got %d", exitCodeStdoutLimitExceeded, code)
	}
	if !limitCalled {
		t.Fatal("expected onLimit callback to fire when stdout cap exceeded")
	}
	if out.Len() != 600 {
		t.Fatalf("expected only first chunk written before abort, got %d bytes", out.Len())
	}
	if !strings.Contains(errBuf.String(), "exceeded limit of 1024 bytes") {
		t.Fatalf("expected clear limit error on stderr, got %q", errBuf.String())
	}
}
