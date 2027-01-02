package containerbroker

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

// Rootless Podman serves the Docker-compatible API from a per-user socket, answers an exec start
// with either 101 or a bare 200, and forgets finished exec sessions.
func TestPodmanCompatibleExec(t *testing.T) {
	for name, hijack := range map[string]string{
		"upgraded":  "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n",
		"plain 200": "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.raw-stream\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			socket := filepath.Join(shortSocketTempDir(t, "noli-pod-*"), "podman.sock")
			ln, err := listenOwnerOnlySocket(socket)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					go func() {
						defer conn.Close()
						reader := bufio.NewReader(conn)
						for {
							req, err := http.ReadRequest(reader)
							if err != nil {
								return
							}
							_, _ = io.Copy(io.Discard, req.Body)
							switch {
							case strings.HasSuffix(req.URL.Path, "/exec"):
								_, _ = io.WriteString(conn, "HTTP/1.1 201 Created\r\nContent-Length: 12\r\n\r\n{\"Id\":\"abc\"}")
							case strings.HasSuffix(req.URL.Path, "/start"):
								// The first output frame shares a write with the response head.
								_, _ = io.WriteString(conn, hijack+"\x01\x00\x00\x00\x00\x00\x00\x02hi")
								line, _ := reader.ReadString('\n')
								_ = writeDockerStdoutFrame(conn, []byte(line))
								return
							default:
								body := `{"cause":"no such exec session","message":"no such exec session","response":404}`
								_, _ = fmt.Fprintf(conn, "HTTP/1.1 404 Not Found\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
							}
						}
					}()
				}
			}()
			endpoint := "unix://" + socket
			if runtime.GOOS == "windows" {
				endpoint = ln.Addr().String()
			}
			docker := NewDockerClient(endpoint)
			ctx := context.Background()
			id, err := docker.ExecCreate(ctx, "cid", ExecCreateConfig{User: "1000:1000", Cmd: []string{"x"}})
			if err != nil || id != "abc" {
				t.Fatalf("create: %q %v", id, err)
			}
			conn, reader, err := docker.ExecStartHijack(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_, _ = io.WriteString(conn, "ping\n")
			out, _ := io.ReadAll(containerbridge.NewDockerDemuxConn(conn, reader, nil))
			if string(out) != "hiping\n" {
				t.Fatalf("output %q", out)
			}
			if _, err := docker.ExecInspect(ctx, id); !isDockerNotFound(err) {
				t.Fatalf("a forgotten exec session must count as exited: %v", err)
			}
		})
	}
}
