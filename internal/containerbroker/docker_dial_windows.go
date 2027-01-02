//go:build windows

package containerbroker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/tailscale/go-winio"
	"golang.org/x/sys/windows"
)

// go-winio's default of no buffer makes every write wait for the peer's read.
const pipeBufferBytes = 64 << 10

func dialDockerEndpoint(ctx context.Context, endpoint string) (net.Conn, error) {
	if strings.HasPrefix(endpoint, "npipe://") {
		p := strings.TrimPrefix(endpoint, "npipe://")
		return winio.DialPipeContext(ctx, p)
	}
	if strings.HasPrefix(endpoint, `\\.\pipe\`) {
		return winio.DialPipeContext(ctx, endpoint)
	}
	path := strings.TrimPrefix(endpoint, "unix://")
	var d net.Dialer
	return d.DialContext(ctx, "unix", path)
}

// dialUnixSocket connects to an owner-only endpoint: a pipe name, or a key file that names one. The
// pipe must belong to this user, because unlike a process ID its owner cannot be forged or reused.
func dialUnixSocket(ctx context.Context, socketPath string) (net.Conn, error) {
	name := socketPath
	if !strings.HasPrefix(socketPath, `\\.\pipe\`) {
		file, err := openPath(socketPath, windows.GENERIC_READ, shareAll, windows.OPEN_EXISTING, 0, nil)
		if err != nil {
			return nil, err
		}
		key, err := readPipeKey(file)
		_ = file.Close()
		if err != nil {
			return nil, err
		}
		name = meshPipeName(socketPath, key)
	}
	conn, err := winio.DialPipeAccessImpLevel(ctx, name, windows.GENERIC_READ|windows.GENERIC_WRITE, winio.PipeImpLevelIdentification)
	if err != nil {
		return nil, err
	}
	if err := verifyPipeOwner(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func verifyPipeOwner(conn net.Conn) error {
	pipe, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("not a named pipe connection")
	}
	owner, err := handleOwner(windows.Handle(pipe.Fd()), windows.SE_KERNEL_OBJECT)
	if err != nil {
		return err
	}
	owned, err := ownedByCurrentUser(owner)
	if err == nil && !owned {
		err = errors.New("endpoint is served by another user")
	}
	return err
}

// dialVerified needs nothing more here: dialUnixSocket verifies every pipe's owner.
func dialVerified(ctx context.Context, socketPath string) (net.Conn, error) {
	return dialUnixSocket(ctx, socketPath)
}

// verifyPeer needs nothing either: the pipe's DACL admits only this user, and remote clients are
// rejected by the kernel.
func verifyPeer(net.Conn) error { return nil }

func canonicalEndpoint(path string) string {
	return strings.ToLower(filepath.Clean(path))
}

// keyFileListener removes its own key file, and never a successor's, on Close.
type keyFileListener struct {
	net.Listener
	path string
	key  string
	once sync.Once
}

func (l *keyFileListener) Close() error {
	l.once.Do(func() { removeKeyFile(l.path, l.key) })
	return l.Listener.Close()
}

func newPipeKey() string {
	var raw [pipeKeyLength / 2]byte
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

func listenOwnerOnlyPipe(name string) (net.Listener, error) {
	descriptor, err := ownerOnlyPipe()
	if err != nil {
		return nil, err
	}
	return winio.ListenPipe(name, &winio.PipeConfig{
		SecurityDescriptor: descriptor,
		InputBufferSize:    pipeBufferBytes,
		OutputBufferSize:   pipeBufferBytes,
	})
}

// listenOwnerOnlySocket takes over the path unconditionally: a restarted broker must get its control
// endpoint even while its predecessor is still stopping. A directory it creates is owner-only, because
// the restricted endpoint may share it.
func listenOwnerOnlySocket(socketPath string) (net.Listener, error) {
	if strings.HasPrefix(socketPath, `\\.\pipe\`) {
		return listenOwnerOnlyPipe(socketPath)
	}
	if err := createPrivateDir(filepath.Dir(socketPath)); err != nil {
		return nil, err
	}
	key := newPipeKey()
	ln, err := listenOwnerOnlyPipe(meshPipeName(socketPath, key))
	if err != nil {
		return nil, err
	}
	_ = os.Remove(socketPath)
	if err := os.WriteFile(socketPath, []byte(key), 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return &keyFileListener{Listener: ln, path: socketPath, key: key}, nil
}

// listenRestrictedSocket publishes the endpoint the way Mesh verifies it, and never replaces anything
// but this user's own dead endpoint. The key file is claimed exclusively, without delete sharing,
// and stays empty until the pipe is listening.
func listenRestrictedSocket(socketPath string) (net.Listener, error) {
	if err := validateWindowsControlPath(socketPath); err != nil {
		return nil, err
	}
	if err := privateDir(filepath.Dir(socketPath)); err != nil {
		return nil, errors.New("restricted socket directory must be owned by and private to this user")
	}
	if err := replaceStaleKeyFile(socketPath); err != nil {
		return nil, err
	}
	descriptor, err := ownerOnlyDescriptor(false)
	if err != nil {
		return nil, fmt.Errorf("build key file descriptor: %w", err)
	}
	file, err := openPath(socketPath, windows.GENERIC_WRITE|windows.DELETE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, descriptor)
	if err != nil {
		return nil, fmt.Errorf("create key file: %w", err)
	}
	defer file.Close()
	key := newPipeKey()
	ln, err := listenOwnerOnlyPipe(meshPipeName(socketPath, key))
	if err == nil {
		err = checkPrivate(file, false)
	}
	if err == nil {
		_, err = file.WriteString(key)
	}
	if err == nil {
		err = file.Sync()
	}
	if err != nil {
		if ln != nil {
			_ = ln.Close()
		}
		_ = deleteByHandle(file)
		return nil, err
	}
	return &keyFileListener{Listener: ln, path: socketPath, key: key}, nil
}
