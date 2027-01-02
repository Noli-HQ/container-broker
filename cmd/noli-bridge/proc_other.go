//go:build windows

package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
)

func listenLoopbackNoReusePort(addr string) (net.Listener, error) {
	return net.Listen("tcp4", addr)
}

func isAddrInUse(_ error) bool {
	return false
}

func isConnRefused(_ error) bool {
	return false
}

func isPtyEOF(_ error) bool {
	return false
}

func setProcessGroup(_ *exec.Cmd) {}

func isAllowedSignalName(name string) bool {
	switch strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(name), "SIG")) {
	case "HUP", "INT", "TERM", "KILL", "QUIT":
		return true
	default:
		return false
	}
}

func killProcessGroup(pid int, sigName string) {
	if !isAllowedSignalName(sigName) {
		return
	}
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}

func exitCodeFromWaitErr(waitErr error) int {
	if waitErr == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(waitErr, &ee) {
		if code := ee.ExitCode(); code >= 0 {
			return code
		}
	}
	return 1
}

func runKillFS(_ []string) int {
	return 1
}
