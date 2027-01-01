//go:build !windows

package containerbroker

import (
	"context"
	"net"
	"strings"
)

func dialDockerEndpoint(ctx context.Context, endpoint string) (net.Conn, error) {
	path := strings.TrimPrefix(endpoint, "unix://")
	var d net.Dialer
	return d.DialContext(ctx, "unix", path)
}

func dialUnixSocket(ctx context.Context, socketPath string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", socketPath)
}

func listenOwnerOnlySocket(socketPath string) (net.Listener, error) {
	return listenUnixOwnerOnly(socketPath)
}
