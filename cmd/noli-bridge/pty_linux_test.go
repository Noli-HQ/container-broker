//go:build linux

package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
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
			false,
			inR,
			outW,
			defaultMaxQueuedStdinBytes,
			defaultDrainIdleTimeout,
			defaultWriteWedgeTimeout,
			defaultMaxPostExitDrainBytes,
		)
		_ = outW.Close()
	}()

	var (
		outputMu sync.Mutex
		output   bytes.Buffer
	)
	outputString := func() string {
		outputMu.Lock()
		defer outputMu.Unlock()
		return output.String()
	}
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
				outputMu.Lock()
				output.Write(payload)
				cur := output.String()
				outputMu.Unlock()
				if !signaled && strings.Contains(cur, "24 80") {
					signaled = true
					close(gotInitial)
				}
			} else if kind == containerbridge.ExecFrameExit && len(payload) == 4 {
				exitCh <- int(binary.BigEndian.Uint32(payload))
				return
			}
		}
	}()

	select {
	case <-gotInitial:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for initial PTY size '24 80'; got %q", outputString())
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
			t.Fatalf("expected exit 0, got %d output=%q", code, outputString())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for PTY exit; output=%q", outputString())
	}
	if rc := <-done; rc != 0 {
		t.Fatalf("expected wrapper rc 0, got %d", rc)
	}
	if got := outputString(); !strings.Contains(got, "43 132") || !strings.Contains(got, "DONE") {
		t.Fatalf("expected resized PTY '43 132' and DONE, got %q", got)
	}
}

func TestRunFramedExecLinuxPTYCtrlCDisconnectAndSurvivingChildCleanup(t *testing.T) {
	// 1. Ctrl-C (ExecFrameSignal("INT")) interrupts running PTY foreground process (zero fork race via exec).
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan int, 1)
	go func() {
		done <- runFramedExecIOOpts(
			[]string{"/bin/sh", "-c", "echo READY; exec sleep 30"},
			true, 80, 24, false, inR, outW,
			defaultMaxQueuedStdinBytes, defaultDrainIdleTimeout, defaultWriteWedgeTimeout, defaultMaxPostExitDrainBytes,
		)
		_ = outW.Close()
	}()

	var (
		outMu sync.Mutex
		out   bytes.Buffer
	)
	outString := func() string {
		outMu.Lock()
		defer outMu.Unlock()
		return out.String()
	}
	readyCh := make(chan struct{})
	exitCh := make(chan int, 1)
	go func() {
		br := bufio.NewReader(outR)
		seenReady := false
		for {
			kind, payload, err := containerbridge.ReadExecFrame(br)
			if err != nil {
				exitCh <- -1
				return
			}
			if kind == containerbridge.ExecFrameStdout {
				outMu.Lock()
				out.Write(payload)
				cur := out.String()
				outMu.Unlock()
				if !seenReady && strings.Contains(cur, "READY") {
					seenReady = true
					close(readyCh)
				}
			} else if kind == containerbridge.ExecFrameExit && len(payload) == 4 {
				exitCh <- int(binary.BigEndian.Uint32(payload))
				return
			}
		}
	}()
	select {
	case <-readyCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for READY; out=%q", outString())
	}
	_ = containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameSignal, []byte("INT"))
	defer inW.Close()
	select {
	case code := <-exitCh:
		if code != 130 {
			t.Fatalf("expected INT exit 130, got %d out=%q", code, outString())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("Ctrl-C did not interrupt PTY child; out=%q", outString())
	}
	<-done

	// 1b. Raw Ctrl-C byte (0x03) over PTY stdin also interrupts foreground process via kernel line discipline.
	inR1b, inW1b := io.Pipe()
	outR1b, outW1b := io.Pipe()
	done1b := make(chan int, 1)
	go func() {
		done1b <- runFramedExecIOOpts(
			[]string{"/bin/sh", "-c", "echo READY_RAW; exec sleep 30"},
			true, 80, 24, false, inR1b, outW1b,
			defaultMaxQueuedStdinBytes, defaultDrainIdleTimeout, defaultWriteWedgeTimeout, defaultMaxPostExitDrainBytes,
		)
		_ = outW1b.Close()
	}()
	ready1b := make(chan struct{})
	exit1b := make(chan int, 1)
	go func() {
		br := bufio.NewReader(outR1b)
		var buf bytes.Buffer
		seen := false
		for {
			kind, payload, err := containerbridge.ReadExecFrame(br)
			if err != nil {
				exit1b <- -1
				return
			}
			if kind == containerbridge.ExecFrameStdout {
				buf.Write(payload)
				if !seen && strings.Contains(buf.String(), "READY_RAW") {
					seen = true
					close(ready1b)
				}
			} else if kind == containerbridge.ExecFrameExit && len(payload) == 4 {
				exit1b <- int(binary.BigEndian.Uint32(payload))
				return
			}
		}
	}()
	select {
	case <-ready1b:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for READY_RAW")
	}
	_ = containerbridge.WriteExecFrame(inW1b, containerbridge.ExecFrameStdin, []byte{0x03})
	defer inW1b.Close()
	select {
	case code := <-exit1b:
		if code != 130 {
			t.Fatalf("expected raw Ctrl-C exit 130, got %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("raw Ctrl-C byte (0x03) did not interrupt PTY child")
	}
	<-done1b

	// 2. Client disconnect kills PTY session + surviving background child cleanly.
	pidFile := t.TempDir() + "/bg.pid"
	inR2, inW2 := io.Pipe()
	outR2, outW2 := io.Pipe()
	done2 := make(chan int, 1)
	go func() {
		done2 <- runFramedExecIOOpts(
			[]string{"/bin/sh", "-c", "(sleep 30) & echo $! > " + pidFile + "; echo SPAWNED; sleep 30"},
			true, 80, 24, false, inR2, outW2,
			defaultMaxQueuedStdinBytes, defaultDrainIdleTimeout, defaultWriteWedgeTimeout, defaultMaxPostExitDrainBytes,
		)
		_ = outW2.Close()
	}()
	spawnedCh := make(chan struct{})
	go func() {
		br := bufio.NewReader(outR2)
		var buf bytes.Buffer
		signaled := false
		for {
			kind, payload, err := containerbridge.ReadExecFrame(br)
			if err != nil {
				return
			}
			if kind == containerbridge.ExecFrameStdout {
				buf.Write(payload)
				if !signaled && strings.Contains(buf.String(), "SPAWNED") {
					signaled = true
					close(spawnedCh)
				}
			}
		}
	}()
	select {
	case <-spawnedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for background child SPAWNED")
	}
	_ = inW2.Close() // Simulate abrupt host broker disconnect!
	select {
	case <-done2:
	case <-time.After(5 * time.Second):
		t.Fatal("PTY disconnect cleanup hung")
	}
	rawPID, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read bg pid file: %v", err)
	}
	bgPID, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil || bgPID <= 1 {
		t.Fatalf("invalid bg pid %q: %v", string(rawPID), err)
	}
	// Verify background child in session was terminated (treat Z/X zombie as terminated when
	// test binary runs as PID 1 without an init reaper).
	isAlive := func(pid int) bool {
		if err := syscall.Kill(pid, 0); err != nil {
			return false
		}
		data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			return false
		}
		s := string(data)
		rp := strings.LastIndexByte(s, ')')
		if rp < 0 || rp+2 >= len(s) {
			return false
		}
		fields := strings.Fields(s[rp+2:])
		if len(fields) == 0 || fields[0] == "Z" || fields[0] == "X" {
			return false
		}
		return true
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !isAlive(bgPID) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if isAlive(bgPID) {
		_ = syscall.Kill(bgPID, syscall.SIGKILL)
		t.Fatalf("surviving PTY session child PID %d was not cleaned up on disconnect", bgPID)
	}

	// 3. Normal PTY leader exit kills a surviving background child that ignores HUP/TERM
	//    via post-exit session cleanup before returning.
	pidFile3 := t.TempDir() + "/stubborn.pid"
	inR3, inW3 := io.Pipe()
	outR3, outW3 := io.Pipe()
	defer inW3.Close()
	go func() {
		_, _ = io.Copy(io.Discard, outR3)
	}()
	done3 := make(chan int, 1)
	go func() {
		done3 <- runFramedExecIOOpts(
			[]string{"/bin/sh", "-c", "(trap '' HUP TERM; exec sleep 30) </dev/null >/dev/null 2>&1 & echo $! > " + pidFile3 + "; exit 0"},
			true, 80, 24, false, inR3, outW3,
			defaultMaxQueuedStdinBytes, defaultDrainIdleTimeout, defaultWriteWedgeTimeout, defaultMaxPostExitDrainBytes,
		)
		_ = outW3.Close()
	}()
	select {
	case rc := <-done3:
		if rc != 0 {
			t.Fatalf("expected rc 0 for post-exit survivor cleanup, got %d", rc)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("post-exit PTY survivor cleanup hung")
	}
	rawPID3, err := os.ReadFile(pidFile3)
	if err != nil {
		t.Fatalf("read stubborn bg pid file: %v", err)
	}
	stubbornPID, err := strconv.Atoi(strings.TrimSpace(string(rawPID3)))
	if err != nil || stubbornPID <= 1 {
		t.Fatalf("invalid stubborn bg pid %q: %v", string(rawPID3), err)
	}
	deadline3 := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline3) {
		if !isAlive(stubbornPID) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if isAlive(stubbornPID) {
		_ = syscall.Kill(stubbornPID, syscall.SIGKILL)
		t.Fatalf("HUP/TERM-ignoring surviving PTY child PID %d was not SIGKILLed on leader exit", stubbornPID)
	}
}
