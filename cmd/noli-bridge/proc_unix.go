//go:build !windows

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// listenLoopbackNoReusePort binds 127.0.0.1:<port> with SO_REUSEADDR only (NEVER SO_REUSEPORT)
// so a container process squatting the loopback bridge port causes EADDRINUSE and triggers tainting.
func listenLoopbackNoReusePort(addr string) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var setErr error
			if err := c.Control(func(fd uintptr) {
				setErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			}); err != nil {
				return err
			}
			return setErr
		},
	}
	return lc.Listen(context.Background(), "tcp4", addr)
}

func isAddrInUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
}

func isConnRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

func isPtyEOF(err error) bool {
	return errors.Is(err, syscall.EIO)
}

func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killProcessGroup(pid int, sigName string) {
	if pid <= 0 {
		return
	}
	sig, ok := parseSignal(sigName)
	if !ok {
		return
	}
	_ = syscall.Kill(-pid, sig)
}

// parseSignal strictly allowlists HUP, INT, TERM, KILL, QUIT (rejecting unknown signals like WINCH).
func parseSignal(name string) (syscall.Signal, bool) {
	switch strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(name), "SIG")) {
	case "HUP":
		return syscall.SIGHUP, true
	case "INT":
		return syscall.SIGINT, true
	case "TERM":
		return syscall.SIGTERM, true
	case "KILL":
		return syscall.SIGKILL, true
	case "QUIT":
		return syscall.SIGQUIT, true
	default:
		return 0, false
	}
}

func exitCodeFromWaitErr(waitErr error) int {
	if waitErr == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(waitErr, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		if code := ee.ExitCode(); code >= 0 {
			return code
		}
	}
	return 1
}

// runKillFS sends SIGKILL to a stopped/stalled noli-bridge fs-serve PID in the container's PID namespace
// after verifying /proc/<pid>/cmdline belongs to fs-serve so a spoofed PID cannot target unrelated tasks.
func runKillFS(args []string) int {
	fs := flag.NewFlagSet("kill-fs", flag.ContinueOnError)
	pid := fs.Int("pid", 0, "container-namespace PID of stalled fs-serve process")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *pid <= 1 || *pid == os.Getpid() {
		return 2
	}
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", *pid))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0 // already exited
		}
		return 1
	}
	parts := bytes.Split(bytes.TrimRight(cmdline, "\x00"), []byte{0})
	if len(parts) < 2 || filepath.Base(string(parts[0])) != "noli-bridge" || string(parts[1]) != "fs-serve" {
		return 1
	}
	if err := syscall.Kill(*pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return 1
	}
	return 0
}
