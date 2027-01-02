//go:build !windows

package containerbroker

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

func listenUnixOwnerOnly(socketPath string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return nil, fmt.Errorf("create socket dir: %w", err)
	}
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, fmt.Errorf("chmod socket: %w", err)
	}
	return ln, nil
}

// listenRestrictedSocket additionally requires what Mesh verifies before it connects: an absolute
// path in a directory only this user can enter. Failing here beats an endpoint Mesh silently refuses.
func listenRestrictedSocket(socketPath string) (net.Listener, error) {
	if !filepath.IsAbs(socketPath) {
		return nil, errors.New("restricted socket path must be absolute")
	}
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create socket dir: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("inspect socket dir: %w", err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0o700 || int(st.Uid) != os.Getuid() {
		return nil, errors.New("restricted socket directory must be owned by this user with mode 0700")
	}
	if existing, err := os.Lstat(socketPath); err == nil && existing.Mode()&os.ModeSocket == 0 {
		return nil, errors.New("restricted socket path is occupied by another file")
	}
	return listenUnixOwnerOnly(socketPath)
}
