//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// openLinuxPTY allocates a Linux PTY pair directly via /dev/ptmx without helper processes or sockets.
// The master FD is opened with O_NONBLOCK so os.NewFile registers it with Go's netpoller (enabling
// Close() to immediately interrupt blocking Read() and fire kernel SIGHUP), while the slave FD stays
// blocking for the child process.
func openLinuxPTY(cols, rows uint16) (*os.File, *os.File, error) {
	masterFD, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}

	if err := unix.IoctlSetPointerInt(masterFD, unix.TIOCSPTLCK, 0); err != nil {
		_ = unix.Close(masterFD)
		return nil, nil, fmt.Errorf("TIOCSPTLCK: %w", err)
	}

	// Open slave atomically via TIOCGPTPEER (Linux 4.13+, immune to /dev/pts path races),
	// invoking unix.Syscall directly because unix.IoctlRetInt only takes 2 args.
	slaveFlags := uintptr(unix.O_RDWR | unix.O_NOCTTY | unix.O_CLOEXEC)
	r1, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(masterFD), uintptr(unix.TIOCGPTPEER), slaveFlags)
	var slaveFD int
	if errno == 0 {
		slaveFD = int(r1)
	} else if errno == unix.ENOTTY || errno == unix.EINVAL || errno == unix.ENOSYS {
		ptn, nerr := unix.IoctlGetUint32(masterFD, unix.TIOCGPTN)
		if nerr != nil {
			_ = unix.Close(masterFD)
			return nil, nil, fmt.Errorf("TIOCGPTN: %w", nerr)
		}
		sfd, serr := unix.Open(fmt.Sprintf("/dev/pts/%d", ptn), unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
		if serr != nil {
			_ = unix.Close(masterFD)
			return nil, nil, fmt.Errorf("open /dev/pts/%d: %w", ptn, serr)
		}
		slaveFD = sfd
	} else {
		_ = unix.Close(masterFD)
		return nil, nil, fmt.Errorf("TIOCGPTPEER: %w", errno)
	}

	masterFile := os.NewFile(uintptr(masterFD), "/dev/ptmx")
	slaveFile := os.NewFile(uintptr(slaveFD), "/dev/pts/slave")
	if masterFile == nil || slaveFile == nil {
		if masterFile != nil {
			_ = masterFile.Close()
		} else {
			_ = unix.Close(masterFD)
		}
		if slaveFile != nil {
			_ = slaveFile.Close()
		} else {
			_ = unix.Close(slaveFD)
		}
		return nil, nil, errors.New("failed to wrap PTY file descriptors")
	}

	if err := resizeLinuxPTY(masterFile, cols, rows); err != nil {
		_ = masterFile.Close()
		_ = slaveFile.Close()
		return nil, nil, fmt.Errorf("set initial PTY size: %w", err)
	}
	return masterFile, slaveFile, nil
}

func configurePTYCmd(cmd *exec.Cmd, slaveFile *os.File) {
	cmd.Stdin = slaveFile
	cmd.Stdout = slaveFile
	cmd.Stderr = slaveFile
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}
}

// resizeLinuxPTY applies TIOCSWINSZ exclusively through SyscallConn() so masterFile never leaves
// Go's non-blocking netpoller mode and never races Close().
func resizeLinuxPTY(masterFile *os.File, cols, rows uint16) error {
	if masterFile == nil {
		return errors.New("nil pty master")
	}
	rc, err := masterFile.SyscallConn()
	if err != nil {
		return err
	}
	var ioctlErr error
	if err := rc.Control(func(fd uintptr) {
		ws := &unix.Winsize{Row: rows, Col: cols}
		ioctlErr = unix.IoctlSetWinsize(int(fd), unix.TIOCSWINSZ, ws)
	}); err != nil {
		return err
	}
	return ioctlErr
}

// getPtyForegroundPgrp queries TIOCGPGRP exclusively through SyscallConn().
func getPtyForegroundPgrp(masterFile *os.File) (int, error) {
	if masterFile == nil {
		return 0, errors.New("nil pty master")
	}
	rc, err := masterFile.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pgrp int
	var ioctlErr error
	if err := rc.Control(func(fd uintptr) {
		pgrp, ioctlErr = unix.IoctlGetInt(int(fd), unix.TIOCGPGRP)
	}); err != nil {
		return 0, err
	}
	return pgrp, ioctlErr
}

func listSessionPIDs(targetSID int) []int {
	if targetSID <= 1 {
		return nil
	}
	selfPID := os.Getpid()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var pids []int
	for _, de := range entries {
		if !de.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(de.Name())
		if err != nil || pid <= 1 || pid == selfPID {
			continue
		}
		data, err := os.ReadFile("/proc/" + de.Name() + "/stat")
		if err != nil {
			continue
		}
		s := string(data)
		rp := strings.LastIndexByte(s, ')')
		if rp < 0 || rp+2 >= len(s) {
			continue
		}
		fields := strings.Fields(s[rp+2:])
		// /proc/<pid>/stat after ') ': [0]=state [1]=ppid [2]=pgrp [3]=session
		if len(fields) < 4 {
			continue
		}
		// Skip zombies/dead tasks so post-exit cleanup does not spin waiting on an unreaped Z task.
		if fields[0] == "Z" || fields[0] == "X" {
			continue
		}
		sid, err := strconv.Atoi(fields[3])
		if err == nil && sid == targetSID {
			pids = append(pids, pid)
		}
	}
	return pids
}

func signalSessionPIDs(targetSID int, sig syscall.Signal) {
	for _, pid := range listSessionPIDs(targetSID) {
		_ = syscall.Kill(pid, sig)
	}
}

func signalPtySession(masterFile *os.File, childPID int, sigName string) {
	if childPID <= 0 {
		return
	}
	sig, ok := parseSignal(sigName)
	if !ok {
		return
	}
	_ = syscall.Kill(-childPID, sig)
	myPGID := syscall.Getpgrp()
	if fgPgrp, err := getPtyForegroundPgrp(masterFile); err == nil && fgPgrp > 1 && fgPgrp != childPID && fgPgrp != myPGID {
		_ = syscall.Kill(-fgPgrp, sig)
	}
	if sig == syscall.SIGKILL {
		signalSessionPIDs(childPID, syscall.SIGKILL)
	}
}

// cleanupPtySession performs bounded zero-fork session teardown: close(master) -> SIGHUP/SIGTERM ->
// grace -> SIGKILL to the session and process group.
func cleanupPtySession(masterClose func(), childPID int, doneCh <-chan struct{}, postExit bool) {
	if masterClose != nil {
		masterClose()
	}
	if childPID <= 1 {
		return
	}
	if !postExit {
		_ = syscall.Kill(-childPID, syscall.SIGHUP)
		_ = syscall.Kill(-childPID, syscall.SIGTERM)
		signalSessionPIDs(childPID, syscall.SIGHUP)
		signalSessionPIDs(childPID, syscall.SIGTERM)
		select {
		case <-doneCh:
		case <-time.After(1 * time.Second):
		}
		_ = syscall.Kill(-childPID, syscall.SIGKILL)
		signalSessionPIDs(childPID, syscall.SIGKILL)
		return
	}

	// Post-exit: fast path returns immediately if no surviving processes remain in the PTY session.
	survivors := listSessionPIDs(childPID)
	if len(survivors) == 0 {
		return
	}
	_ = syscall.Kill(-childPID, syscall.SIGHUP)
	_ = syscall.Kill(-childPID, syscall.SIGTERM)
	for _, pid := range survivors {
		_ = syscall.Kill(pid, syscall.SIGHUP)
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
	deadline := time.Now().Add(250 * time.Millisecond)
	for time.Now().Before(deadline) {
		if len(listSessionPIDs(childPID)) == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = syscall.Kill(-childPID, syscall.SIGKILL)
	signalSessionPIDs(childPID, syscall.SIGKILL)
}
