//go:build linux

package main

import (
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

func runInit(grace time.Duration) int {
	_ = containerbridge.SetNonDumpable()

	sigCh := make(chan os.Signal, 16)
	signal.Notify(sigCh, syscall.SIGCHLD, syscall.SIGTERM, syscall.SIGINT)

	for {
		sig := <-sigCh
		switch sig {
		case syscall.SIGCHLD:
			reapZombies()
		case syscall.SIGTERM, syscall.SIGINT:
			// Broadcast SIGTERM to every other process in the container PID namespace.
			// Requires `--cap-add=KILL` so PID 1 (UID 0) can signal non-root harness UIDs.
			_ = syscall.Kill(-1, syscall.SIGTERM)
			deadline := time.Now().Add(grace)
			for time.Now().Before(deadline) {
				reapZombies()
				if !hasOtherProcesses() {
					return 0
				}
				time.Sleep(25 * time.Millisecond)
			}
			_ = syscall.Kill(-1, syscall.SIGKILL)
			reapZombies()
			return 0
		}
	}
}

func reapZombies() {
	for {
		var status syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &status, syscall.WNOHANG, nil)
		if pid <= 0 || err != nil {
			return
		}
	}
}

func hasOtherProcesses() bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	myPID := os.Getpid()
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == myPID {
			continue
		}
		return true
	}
	return false
}
