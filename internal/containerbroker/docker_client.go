package containerbroker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const dockerAPIVersion = "v1.47"

// DockerClient talks directly to the local Docker Engine endpoint (never through agent-facing DockerProxy).
type DockerClient struct {
	endpoint   string
	httpClient *http.Client
}

func NewDockerClient(endpoint string) *DockerClient {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialDockerEndpoint(ctx, endpoint)
		},
		MaxIdleConns:    16,
		IdleConnTimeout: 30 * time.Second,
	}
	return &DockerClient{
		endpoint: endpoint,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
		},
	}
}

type ExecCreateConfig struct {
	AttachStdin  bool     `json:"AttachStdin"`
	AttachStdout bool     `json:"AttachStdout"`
	AttachStderr bool     `json:"AttachStderr"`
	Tty          bool     `json:"Tty"`
	User         string   `json:"User,omitempty"`
	WorkingDir   string   `json:"WorkingDir,omitempty"`
	Env          []string `json:"Env,omitempty"`
	Cmd          []string `json:"Cmd"`
}

type ExecInspectResult struct {
	ID       string `json:"ID"`
	Running  bool   `json:"Running"`
	ExitCode int    `json:"ExitCode"`
	Pid      int    `json:"Pid"`
}

func (c *DockerClient) ExecCreate(ctx context.Context, containerID string, cfg ExecCreateConfig) (string, error) {
	body, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		fmt.Sprintf("http://docker/%s/containers/%s/exec", dockerAPIVersion, url.PathEscape(containerID)),
		bytes.NewReader(body),
	)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("docker exec create: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("docker exec create status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		ID string `json:"Id"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.ID == "" {
		return "", fmt.Errorf("docker exec create missing id: %s", string(raw))
	}
	return out.ID, nil
}

// ExecStartHijack starts an exec instance in hijacked non-TTY mode, returning the raw connection
// and buffered reader positioned immediately after the HTTP 101 Switching Protocols response headers.
func (c *DockerClient) ExecStartHijack(ctx context.Context, execID string) (net.Conn, *bufio.Reader, error) {
	conn, err := dialDockerEndpoint(ctx, c.endpoint)
	if err != nil {
		return nil, nil, fmt.Errorf("dial docker for exec start: %w", err)
	}
	payload := `{"Detach":false,"Tty":false}`
	reqText := fmt.Sprintf(
		"POST /%s/exec/%s/start HTTP/1.1\r\nHost: docker\r\nContent-Type: application/json\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: %d\r\n\r\n%s",
		dockerAPIVersion, url.PathEscape(execID), len(payload), payload,
	)
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := io.WriteString(conn, reqText); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("write exec start: %w", err)
	}
	br := bufio.NewReaderSize(conn, 64*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("read exec start response: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols && resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, nil, fmt.Errorf("docker exec start status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, br, nil
}

type dockerStatusError struct {
	op         string
	statusCode int
	body       string
}

func (e *dockerStatusError) Error() string {
	return fmt.Sprintf("docker %s status %d: %s", e.op, e.statusCode, e.body)
}

func isDockerNotFound(err error) bool {
	var se *dockerStatusError
	return errors.As(err, &se) && se.statusCode == http.StatusNotFound
}

func (c *DockerClient) ExecInspect(ctx context.Context, execID string) (ExecInspectResult, error) {
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		fmt.Sprintf("http://docker/%s/exec/%s/json", dockerAPIVersion, url.PathEscape(execID)),
		nil,
	)
	if err != nil {
		return ExecInspectResult{}, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return ExecInspectResult{}, fmt.Errorf("docker exec inspect: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return ExecInspectResult{}, &dockerStatusError{
			op:         "exec inspect",
			statusCode: resp.StatusCode,
			body:       strings.TrimSpace(string(raw)),
		}
	}
	var res ExecInspectResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return ExecInspectResult{}, err
	}
	return res, nil
}
