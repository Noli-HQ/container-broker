//go:build !linux

package main

import (
	"errors"
	"os"
	"os/exec"
)

var errPTYUnsupported = errors.New("--tty is only supported on Linux")

func openLinuxPTY(_, _ uint16) (*os.File, *os.File, error) {
	return nil, nil, errPTYUnsupported
}

func configurePTYCmd(_ *exec.Cmd, _ *os.File) {}

func resizeLinuxPTY(_ *os.File, _, _ uint16) error {
	return errPTYUnsupported
}

func signalPtySession(_ *os.File, childPID int, sigName string) {
	killProcessGroup(childPID, sigName)
}

func cleanupPtySession(masterClose func(), childPID int, _ <-chan struct{}, _ bool) {
	if masterClose != nil {
		masterClose()
	}
	killProcessGroup(childPID, "TERM")
}
