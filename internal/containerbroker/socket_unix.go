//go:build !windows

package containerbroker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ownedSocket removes its socket file on Close only while the path still names that same file, so a
// broker that is slow to stop never deletes its successor's endpoint.
type ownedSocket struct {
	*net.UnixListener
	path  string
	bound os.FileInfo
	once  sync.Once
}

func (l *ownedSocket) Close() error {
	err := net.ErrClosed
	l.once.Do(func() {
		if current, statErr := os.Lstat(l.path); statErr == nil && os.SameFile(current, l.bound) {
			_ = os.Remove(l.path)
		}
		err = l.UnixListener.Close()
	})
	return err
}

// bindOwnerOnly listens on a path the caller has already cleared.
func bindOwnerOnly(socketPath string) (net.Listener, error) {
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false)
	fail := func(err error) (net.Listener, error) {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, err
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		return fail(fmt.Errorf("chmod socket: %w", err))
	}
	bound, err := os.Lstat(socketPath)
	if err != nil {
		return fail(fmt.Errorf("inspect socket: %w", err))
	}
	return &ownedSocket{UnixListener: ln, path: socketPath, bound: bound}, nil
}

// listenUnixOwnerOnly takes over the path unconditionally: a restarted broker must get its control
// socket even while its predecessor is still stopping.
func listenUnixOwnerOnly(socketPath string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return nil, fmt.Errorf("create socket dir: %w", err)
	}
	_ = os.Remove(socketPath)
	return bindOwnerOnly(socketPath)
}

// listenRestrictedSocket additionally requires what Mesh verifies before it connects, and never
// replaces anything but this user's own dead socket.
func listenRestrictedSocket(socketPath string) (net.Listener, error) {
	if !filepath.IsAbs(socketPath) || strings.HasSuffix(socketPath, "/") || slices.Contains(strings.Split(socketPath, "/"), "..") {
		return nil, errors.New("restricted socket path must be absolute, without parent traversal")
	}
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create socket dir: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("inspect socket dir: %w", err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 || !ownedByUser(info) {
		return nil, errors.New("restricted socket directory must be owned by this user with mode 0700")
	}
	existing, err := os.Lstat(socketPath)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("inspect restricted socket: %w", err)
	case existing.Mode()&os.ModeSocket == 0 || !ownedByUser(existing):
		return nil, errors.New("restricted socket path is occupied by another file")
	default:
		// Only a refused connection proves nobody listens. A live socket may also be too busy to answer.
		probe, err := net.DialTimeout("unix", socketPath, time.Second)
		if err == nil {
			_ = probe.Close()
		}
		if !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("restricted socket is already in use")
		}
		if err := os.Remove(socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("replace stale restricted socket: %w", err)
		}
	}
	return bindOwnerOnly(socketPath)
}

func ownedByUser(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

// verifyPeer requires the process at the other end of a Unix socket to run as this user.
func verifyPeer(conn net.Conn) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("not a Unix socket connection")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return err
	}
	var uid uint32
	var credErr error
	if err := raw.Control(func(fd uintptr) { uid, credErr = peerUID(fd) }); err != nil {
		return err
	}
	if credErr != nil {
		return fmt.Errorf("read peer credentials: %w", credErr)
	}
	return checkPeerUID(uid, os.Getuid())
}

func checkPeerUID(peer uint32, self int) error {
	if int(peer) != self {
		return errors.New("socket peer is another user")
	}
	return nil
}

func dialVerified(ctx context.Context, socketPath string) (net.Conn, error) {
	conn, err := dialUnixSocket(ctx, socketPath)
	if err != nil {
		return nil, err
	}
	if err := verifyPeer(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// canonicalEndpoint resolves symlinked directories, so two spellings of one endpoint compare equal.
func canonicalEndpoint(path string) string {
	cleaned := filepath.Clean(path)
	if dir, err := filepath.EvalSymlinks(filepath.Dir(cleaned)); err == nil {
		return filepath.Join(dir, filepath.Base(cleaned))
	}
	return cleaned
}
