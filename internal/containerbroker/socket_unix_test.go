//go:build !windows

package containerbroker

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestRestrictedListenerReplacesOnlyItsOwnDeadSocket(t *testing.T) {
	dir := shortSocketTempDir(t, "noli-own-*")
	_ = os.Chmod(dir, 0o700)
	path := filepath.Join(dir, "mesh.sock")
	refuse := func(path, want string) {
		t.Helper()
		if ln, err := listenRestrictedSocket(path); err == nil || !strings.Contains(err.Error(), want) {
			if err == nil {
				_ = ln.Close()
			}
			t.Errorf("%s: %v, want %q", path, err, want)
		}
	}
	refuse("mesh.sock", "absolute")
	refuse(dir+"/x/../mesh.sock", "parent traversal")
	refuse(path+"/", "absolute")

	live, err := listenRestrictedSocket(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode: %v %v", info, err)
	}
	refuse(path, "in use")
	_ = live.Close()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("closing left the socket: %v", err)
	}

	// A socket whose owner died without unlinking it is replaced.
	dead, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	dead.SetUnlinkOnClose(false)
	_ = dead.Close()
	replacement, err := listenRestrictedSocket(path)
	if err != nil {
		t.Fatalf("dead socket: %v", err)
	}
	_ = replacement.Close()

	_ = os.Chmod(dir, 0o755)
	refuse(path, "0700")
}

func TestListenerNeverRemovesItsSuccessor(t *testing.T) {
	path := filepath.Join(shortSocketTempDir(t, "noli-own-*"), "control.sock")
	old, err := listenOwnerOnlySocket(path)
	if err != nil {
		t.Fatal(err)
	}
	successor, err := listenOwnerOnlySocket(path)
	if err != nil {
		t.Fatal(err)
	}
	defer successor.Close()
	_ = old.Close()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("the old broker removed its successor's socket: %v", err)
	}
	_ = conn.Close()
}

func TestPeerCredentials(t *testing.T) {
	path := filepath.Join(shortSocketTempDir(t, "noli-peer-*"), "x.sock")
	ln, err := listenOwnerOnlySocket(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			err = verifyPeer(conn)
			_ = conn.Close()
		}
		accepted <- err
	}()
	conn, err := dialVerified(context.Background(), path)
	if err != nil {
		t.Fatalf("dialed side: %v", err)
	}
	_ = conn.Close()
	if err := <-accepted; err != nil {
		t.Fatalf("accepted side: %v", err)
	}
	if checkPeerUID(uint32(os.Getuid()), os.Getuid()) != nil || checkPeerUID(uint32(os.Getuid())+1, os.Getuid()) == nil {
		t.Fatal("the peer must be exactly this user")
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	if verifyPeer(left) == nil {
		t.Fatal("a connection without credentials was trusted")
	}
}

func TestCanonicalEndpointSeesThroughLinks(t *testing.T) {
	dir := shortSocketTempDir(t, "noli-canon-*")
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if a, b := canonicalEndpoint(filepath.Join(real, "x")), canonicalEndpoint(filepath.Join(dir, "link", ".", "x")); a != b {
		t.Fatalf("%s != %s", a, b)
	}
}

// flakyListener fails with each of errs before accepting normally.
type flakyListener struct {
	net.Listener
	errs  []error
	calls atomic.Int64
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if n := int(l.calls.Add(1)); n <= len(l.errs) {
		return nil, &net.OpError{Op: "accept", Net: "unix", Err: l.errs[n-1]}
	}
	return l.Listener.Accept()
}

func TestAcceptSurvivesTemporaryErrors(t *testing.T) {
	path := filepath.Join(shortSocketTempDir(t, "noli-acc-*"), "x.sock")
	ln, err := listenOwnerOnlySocket(path)
	if err != nil {
		t.Fatal(err)
	}
	accept := func(name string, err error) error { return os.NewSyscallError(name, err) }
	flaky := &flakyListener{Listener: ln, errs: []error{accept("accept", syscall.EMFILE), accept("accept", syscall.ENFILE), accept("accept", syscall.ECONNABORTED)}}
	ctx, cancel := context.WithCancel(context.Background())
	handled, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- acceptUntilDone(ctx, flaky, func(_ context.Context, conn net.Conn) { _ = conn.Close(); close(handled) })
	}()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case <-handled:
	case <-time.After(5 * time.Second):
		t.Fatal("never accepted after temporary errors")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	permanent := &flakyListener{Listener: ln, errs: []error{syscall.EBADF}}
	if err := acceptUntilDone(context.Background(), permanent, nil); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("permanent error: %v", err)
	}
}
