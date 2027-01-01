//go:build windows

package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
)

func listenLoopbackNoReusePort(addr string) (net.Listener, error) {
	return net.Listen("tcp4", addr)
}

func isAddrInUse(_ error) bool {
	return false
}

func setProcessGroup(_ *exec.Cmd) {}

func killProcessGroup(pid int, _ string) {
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
