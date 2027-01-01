//go:build windows

package containerbroker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/tailscale/go-winio"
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
