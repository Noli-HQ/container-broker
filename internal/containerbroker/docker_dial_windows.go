//go:build windows

package containerbroker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/tailscale/go-winio"
	"golang.org/x/sys/windows"
)

func meshPipeName(endpoint, key string) string {
	sum := sha256.Sum256([]byte(endpoint))
	return fmt.Sprintf(`\\.\pipe\noli-%s-%s`, hex.EncodeToString(sum[:]), key)
}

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

func dialUnixSocket(ctx context.Context, socketPath string) (net.Conn, error) {
	if strings.HasPrefix(socketPath, `\\.\pipe\`) {
		return winio.DialPipeContext(ctx, socketPath)
	}
	// Match Node's meshEndpoint key-file contract on Windows when given a file path.
	if keyBytes, err := os.ReadFile(socketPath); err == nil {
		key := strings.TrimSpace(string(keyBytes))
		if len(key) == 32 {
			return winio.DialPipeContext(ctx, meshPipeName(socketPath, key))
		}
	}
	var d net.Dialer
	return d.DialContext(ctx, "unix", socketPath)
}

func listenOwnerOnlySocket(socketPath string) (net.Listener, error) {
	cfg := &winio.PipeConfig{
		// Protected DACL granting full control only to the pipe owner.
		SecurityDescriptor: "D:P(A;;GA;;;OW)",
	}
	if strings.HasPrefix(socketPath, `\\.\pipe\`) {
		return winio.ListenPipe(socketPath, cfg)
	}
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return nil, err
	}
	var keyBuf [16]byte
	if _, err := rand.Read(keyBuf[:]); err != nil {
		return nil, err
	}
	key := hex.EncodeToString(keyBuf[:])
	pipeName := meshPipeName(socketPath, key)
	ln, err := winio.ListenPipe(pipeName, cfg)
	if err != nil {
		return nil, err
	}
	_ = os.Remove(socketPath)
	if err := os.WriteFile(socketPath, []byte(key), 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

// listenRestrictedSocket publishes the endpoint the way Mesh verifies it: the key file and the pipe
// are both owned by this user's SID with a protected DACL that grants nobody else, and the key
// appears only once the pipe is listening.
func listenRestrictedSocket(socketPath string) (net.Listener, error) {
	if !filepath.IsAbs(socketPath) || strings.HasPrefix(socketPath, `\\`) {
		return nil, errors.New("restricted socket must be an absolute local key file path")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("read current user: %w", err)
	}
	sid := user.User.Sid.String()
	descriptor, err := windows.SecurityDescriptorFromString(fmt.Sprintf("O:%sD:P(A;;FA;;;%s)", sid, sid))
	if err != nil {
		return nil, fmt.Errorf("build key file descriptor: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return nil, err
	}
	if err := os.Remove(socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("replace stale key file: %w", err)
	}
	name, err := windows.UTF16PtrFromString(socketPath)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("create key file: %w", err)
	}
	file := os.NewFile(uintptr(handle), socketPath)

	var keyBuf [16]byte
	_, _ = rand.Read(keyBuf[:])
	key := hex.EncodeToString(keyBuf[:])
	ln, err := winio.ListenPipe(meshPipeName(socketPath, key), &winio.PipeConfig{
		SecurityDescriptor: fmt.Sprintf("O:%sD:P(A;;GA;;;%s)", sid, sid),
		InputBufferSize:    64 << 10,
		OutputBufferSize:   64 << 10,
	})
	if err == nil {
		_, err = file.WriteString(key)
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		if ln != nil {
			_ = ln.Close()
		}
		_ = os.Remove(socketPath)
		return nil, err
	}
	return ln, nil
}
