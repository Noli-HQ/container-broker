package containerbroker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

// meshReply is the exact reply type of noli-mesh-core's RestrictedBrokerClient, which decodes it
// with DisallowUnknownFields: any extra field makes Mesh treat the broker as unavailable.
type meshReply struct {
	OK            bool     `json:"ok"`
	Error         string   `json:"error,omitempty"`
	ErrorCode     string   `json:"error_code,omitempty"`
	MeshBrokerAPI int      `json:"mesh_broker_api,omitempty"`
	Ops           []string `json:"ops,omitempty"`
}

// meshRequest sends one raw request line the way that client does and returns the open stream.
// Any early bytes go out in the same write as the request.
func meshRequest(t *testing.T, endpoint, line string, early ...byte) (net.Conn, *bufio.Reader, meshReply) {
	t.Helper()
	conn, err := dialUnixSocket(context.Background(), endpoint)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := conn.Write(append([]byte(line+"\n"), early...)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReaderSize(conn, 4096)
	raw, err := reader.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	var reply meshReply
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&reply); err != nil {
		t.Fatalf("Mesh would reject reply %q: %v", raw, err)
	}
	return conn, reader, reply
}

// serveRestricted runs Broker.Serve with both endpoints and returns the restricted one.
func serveRestricted(t *testing.T, b *Broker) string {
	t.Helper()
	dir := shortSocketTempDir(t, "noli-rst-*")
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b.ControlSocket = filepath.Join(dir, "control.sock")
	b.RestrictedSocket = filepath.Join(dir, "mesh.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- b.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
		if _, err := os.Lstat(b.RestrictedSocket); err == nil {
			t.Error("restricted socket left behind")
		}
	})
	for range 200 {
		if conn, err := dialUnixSocket(ctx, b.RestrictedSocket); err == nil {
			_ = conn.Close()
			return b.RestrictedSocket
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("restricted endpoint never came up")
	return ""
}

func dialRequest(purpose, thread string, generation int64, port int) string {
	return fmt.Sprintf(`{"version":1,"op":"dial_local","purpose":%q,"framed":true,"thread_id":%q,"generation":%d,"target_port":%d}`, purpose, thread, generation, port)
}

func TestRestrictedEndpointRefusesEverythingOutsideItsContract(t *testing.T) {
	b := newTestBroker()
	endpoint := serveRestricted(t, b)
	attachBridge(t, b, "t%3A1", 5)

	if runtime.GOOS != "windows" {
		info, err := os.Lstat(endpoint)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("restricted socket mode: %v %v", info, err)
		}
	}
	_, reader, reply := meshRequest(t, endpoint, `{"version":1,"op":"capabilities"}`)
	if !reply.OK || reply.MeshBrokerAPI != 1 || !slices.Equal(reply.Ops, []string{"dial_local", "exec_stdio", "sftp_stdio"}) {
		t.Fatalf("capabilities: %+v", reply)
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatalf("capabilities must close the connection: %v", err)
	}

	for _, op := range []string{
		"ping", "status", "prepare_ca", "attach", "detach", "update_policy", "preview_bind", "preview_unbind",
		"preview_list", "fs_stat", "fs_readdir", "fs_read", "fs_tail", "blocked_watch", "c2c_bind", "c2c_unbind", "pty_stdio",
	} {
		if _, _, reply := meshRequest(t, endpoint, fmt.Sprintf(`{"version":1,"op":%q,"thread_id":"t%%3A1"}`, op)); reply.OK || reply.ErrorCode != "unknown_op" {
			t.Errorf("%s: %+v", op, reply)
		}
	}
	for _, port := range []int{0, 4096, 18080, 18081, 18082} {
		if _, _, reply := meshRequest(t, endpoint, dialRequest("c2c", "t%3A1", 5, port)); reply.ErrorCode != "reserved_port" {
			t.Errorf("port %d: %+v", port, reply)
		}
	}
	execWith := func(extra string) string {
		return `{"version":1,"op":"exec_stdio","thread_id":"t%3A1","generation":5,` + extra + `}`
	}
	for name, tc := range map[string]struct{ line, code string }{
		"not json":               {`hello`, "invalid_request"},
		"version 2":              {`{"version":2,"op":"capabilities"}`, "invalid_request"},
		"extra field":            {`{"version":1,"op":"capabilities","x":1}`, "invalid_request"},
		"duplicate key":          {`{"version":1,"op":"capabilities","op":"capabilities"}`, "invalid_request"},
		"case-folded key":        {`{"version":1,"OP":"capabilities"}`, "unknown_op"},
		"trailing data":          {`{"version":1,"op":"capabilities"}{}`, "invalid_request"},
		"invalid utf-8":          {"{\"version\":1,\"op\":\"sftp_stdio\",\"thread_id\":\"\xff\",\"generation\":5}", "invalid_request"},
		"lone surrogate":         {`{"version":1,"op":"sftp_stdio","thread_id":"\ud800","generation":5}`, "invalid_request"},
		"no generation":          {`{"version":1,"op":"sftp_stdio","thread_id":"t%3A1"}`, "invalid_request"},
		"long short request":     {`{"version":1,"op":"capabilities","x":"` + strings.Repeat("a", 5000) + `"}`, "invalid_request"},
		"unframed dial":          {strings.Replace(dialRequest("c2c", "t%3A1", 5, 3000), `"framed":true`, `"framed":false`, 1), "invalid_request"},
		"unknown purpose":        {dialRequest("preview", "t%3A1", 5, 3000), "invalid_request"},
		"stale generation":       {dialRequest("c2c", "t%3A1", 4, 3000), "generation_mismatch"},
		"unknown thread":         {dialRequest("c2c", "other", 5, 3000), "not_attached"},
		"container id":           {execWith(`"command":"id","container_id":"x"`), "invalid_request"},
		"exec user":              {execWith(`"command":"id","user":"0:0"`), "invalid_request"},
		"working dir":            {execWith(`"command":"id","working_dir":"/"`), "invalid_request"},
		"argv":                   {execWith(`"cmd":["id"]`), "invalid_request"},
		"shell and command":      {execWith(`"shell":true,"command":"id"`), "invalid_request"},
		"neither":                {execWith(`"tty":false`), "invalid_request"},
		"nul in command":         {execWith(`"command":"a\u0000b"`), "invalid_request"},
		"oversized command":      {execWith(`"command":"` + strings.Repeat("a", 200<<10) + `"`), "command_too_long"},
		"size without tty":       {execWith(`"command":"id","cols":80,"rows":24`), "invalid_request"},
		"oversized tty":          {execWith(`"shell":true,"tty":true,"cols":1001,"rows":24`), "invalid_pty_size"},
		"sftp with a path":       {`{"version":1,"op":"sftp_stdio","thread_id":"t%3A1","generation":5,"path":"/x"}`, "invalid_request"},
		"refused container port": {dialRequest("ssh_forward", "t%3A1", 5, unusedPort(t)), "connection_refused"},
	} {
		if runtime.GOOS == "windows" && name == "refused container port" {
			continue
		}
		if _, _, reply := meshRequest(t, endpoint, tc.line); reply.OK || reply.ErrorCode != tc.code {
			t.Errorf("%s: got %+v, want %s", name, reply, tc.code)
		}
	}

	// Node's own socket still reaches the OpenCode port that the restricted one refuses.
	if resp := control(t, b, ControlRequest{Op: "dial_local", ThreadID: "t%3A1", Port: 4096}); resp.ErrorCode == "reserved_port" {
		t.Fatalf("control dial_local must allow 4096: %+v", resp)
	}
}

func TestRestrictedExecEnvironment(t *testing.T) {
	env, err := restrictedEnv([]string{"LANG=de_DE.UTF-8", "LC_ALL=C", "TERM=tmux", "COLORTERM=truecolor"}, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range append(slices.Clone(restrictedExecEnv), "LANG=de_DE.UTF-8", "LC_ALL=C", "TERM=tmux", "COLORTERM=truecolor") {
		if !slices.Contains(env, want) {
			t.Errorf("missing %s in %v", want, env)
		}
	}
	for _, bad := range []string{
		"LD_PRELOAD=/x.so", "LD_LIBRARY_PATH=/x", "PATH=/evil", "SSL_CERT_FILE=/x", "HTTPS_PROXY=http://x", "https_proxy=http://x",
		"NO_PROXY=*", "HOME=/x", "BASH_ENV=/x", "NODE_OPTIONS=--x", "LC_EVIL=1", "lang=C", "LANG", "=x", "", "LANG=a\x00b",
		"LANG=a\nb", "LANG=" + strings.Repeat("a", 4097),
	} {
		if _, err := restrictedEnv([]string{bad}, false); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := restrictedEnv([]string{"LANG=a", "LANG=b"}, false); err == nil {
		t.Error("accepted a duplicate variable")
	}
}

func TestRestrictedDialRelaysFramesAndRevokesOnDetach(t *testing.T) {
	b := newTestBroker()
	endpoint := serveRestricted(t, b)
	attachBridge(t, b, "t", 2)
	port := serveTCP(t, func(conn net.Conn) {
		defer conn.Close()
		body, _ := io.ReadAll(conn)
		_, _ = conn.Write(bytes.ToUpper(body))
	})

	// Frames may follow the request without waiting for the reply.
	conn, reader, reply := meshRequest(t, endpoint, dialRequest("ssh_forward", "t", 2, port), frame(1, "half ")...)
	if !reply.OK {
		t.Fatalf("dial: %+v", reply)
	}
	_, _ = conn.Write(append(frame(1, "close"), frame(6, "")...))
	var got []byte
	for {
		kind, payload, err := containerbridge.ReadExecFrame(reader)
		if err != nil {
			t.Fatalf("stream ended without EOF(6): %v", err)
		}
		if kind == 6 {
			break
		}
		if kind != 1 || len(payload) == 0 || len(payload) > 32<<10 {
			t.Fatalf("Mesh rejects frame kind=%d len=%d", kind, len(payload))
		}
		got = append(got, payload...)
	}
	if string(got) != "HALF CLOSE" {
		t.Fatalf("got %q", got)
	}

	// Malformed records end the connection.
	for name, raw := range map[string][]byte{
		"empty data":     frame(1, ""),
		"oversized data": frame(1, strings.Repeat("a", 32<<10+1)),
		"exec frame":     frame(2, "x"),
		"eof payload":    frame(6, "x"),
		"data after eof": append(frame(6, ""), frame(1, "x")...),
	} {
		hold := serveTCP(t, func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn); time.Sleep(time.Second); _ = conn.Close() })
		conn, reader, reply := meshRequest(t, endpoint, dialRequest("c2c", "t", 2, hold))
		if !reply.OK {
			t.Fatalf("%s: %+v", name, reply)
		}
		_, _ = conn.Write(raw)
		if kind, _, err := containerbridge.ReadExecFrame(reader); err == nil {
			t.Errorf("%s: relay continued with frame %d", name, kind)
		}
	}

	hold := serveTCP(t, func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn); _ = conn.Close() })
	_, reader, reply = meshRequest(t, endpoint, dialRequest("c2c", "t", 2, hold))
	if !reply.OK {
		t.Fatalf("dial: %+v", reply)
	}
	b.detach("t")
	if _, err := reader.ReadByte(); err == nil || os.IsTimeout(err) {
		t.Fatalf("connection outlived its container: %v", err)
	}
}

// startBridgeDocker is a Docker API whose execs run on this host through the real `noli-bridge run`.
func startBridgeDocker(t *testing.T, seen chan<- ExecCreateConfig) *fakeDockerServer {
	t.Helper()
	bridge := bridgeBinary(t)
	return startFakeDockerServer(t, func(_ string, cfg ExecCreateConfig, conn net.Conn) {
		seen <- cfg
		args := slices.Clone(cfg.Cmd[1:])
		if args[len(args)-1] == sftpServerPath {
			args[len(args)-1] = "/bin/cat"
		}
		cmd := exec.Command(bridge, args...)
		cmd.Env = cfg.Env
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil || cmd.Start() != nil {
			return
		}
		go func() {
			_, _ = io.Copy(stdin, conn)
			_ = stdin.Close()
		}()
		buf := make([]byte, 32*1024)
		for {
			n, err := stdout.Read(buf)
			if n > 0 && writeDockerStdoutFrame(conn, buf[:n]) != nil {
				break
			}
			if err != nil {
				break
			}
		}
		_ = stdout.Close()
		_ = cmd.Wait()
	})
}

func readExec(t *testing.T, reader io.Reader) (stdout, stderr []byte, exit int) {
	t.Helper()
	for {
		kind, payload, err := containerbridge.ReadExecFrame(reader)
		if err != nil {
			t.Fatalf("exec ended without an exit frame: %v", err)
		}
		switch kind {
		case containerbridge.ExecFrameStdout:
			stdout = append(stdout, payload...)
		case containerbridge.ExecFrameStderr:
			stderr = append(stderr, payload...)
		case containerbridge.ExecFrameExit:
			return stdout, stderr, int(binary.BigEndian.Uint32(payload))
		case containerbridge.ExecFrameEOF:
		default:
			t.Fatalf("Mesh rejects exec frame kind %d", kind)
		}
	}
}

func restrictedExecBroker(t *testing.T) (*Broker, string, chan ExecCreateConfig) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("runs /bin/sh through noli-bridge")
	}
	seen := make(chan ExecCreateConfig, 64)
	docker := startBridgeDocker(t, seen)
	b := newTestBroker()
	b.Docker = NewDockerClient(docker.endpoint)
	endpoint := serveRestricted(t, b)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	b.mu.Lock()
	b.containers["t"] = &attachedContainer{
		threadID: "t", containerID: "cid", generation: 1, bridgeUID: reservedBridgeUID, harnessUser: "1000:1000",
		capabilities: []string{containerbridge.CapExecFlowControl}, ctx: ctx, cancel: cancel,
	}
	b.mu.Unlock()
	return b, endpoint, seen
}

func TestRestrictedExecAndSFTPArePinned(t *testing.T) {
	_, endpoint, seen := restrictedExecBroker(t)

	command := `printf '%s|' "$0" "$LANG" "$HOME"; cat; echo oops >&2; exit 7`
	raw, _ := json.Marshal(command)
	conn, reader, reply := meshRequest(t, endpoint, `{"version":1,"op":"exec_stdio","thread_id":"t","generation":1,"command":`+string(raw)+`,"env":["LANG=C"]}`)
	if !reply.OK {
		t.Fatalf("exec: %+v", reply)
	}
	_, _ = conn.Write(append(frame(1, "stdin"), frame(6, "")...))
	stdout, stderr, exit := readExec(t, reader)
	if !strings.HasSuffix(string(stdout), "|C|/noli/home|stdin") || string(stderr) != "oops\n" || exit != 7 {
		t.Fatalf("stdout=%q stderr=%q exit=%d", stdout, stderr, exit)
	}
	cfg := <-seen
	if cfg.User != "1000:1000" || cfg.WorkingDir != "/workspace" || cfg.Tty || cfg.Cmd[0] != "/noli/bin/noli-bridge" ||
		!slices.Equal(cfg.Cmd[len(cfg.Cmd)-3:], []string{"-c", "--", command}) || !slices.Contains(cfg.Cmd, "--flow-control") {
		t.Fatalf("exec config: %+v", cfg)
	}

	// A command that starts with a dash is run (and not found), not read as a shell option.
	_, reader, reply = meshRequest(t, endpoint, `{"version":1,"op":"exec_stdio","thread_id":"t","generation":1,"command":"-no-such-command"}`)
	if !reply.OK {
		t.Fatalf("dash command: %+v", reply)
	}
	if _, stderr, exit := readExec(t, reader); exit != 127 {
		t.Fatalf("dash command: exit %d, %s", exit, stderr)
	}
	<-seen

	_, _, reply = meshRequest(t, endpoint, `{"version":1,"op":"exec_stdio","thread_id":"t","generation":1,"shell":true,"tty":true,"cols":120,"rows":40}`)
	if !reply.OK {
		t.Fatalf("shell: %+v", reply)
	}
	cfg = <-seen
	if got := strings.Join(cfg.Cmd[:8], " "); got != "/noli/bin/noli-bridge run --tty --cols 120 --rows 40 --flow-control" ||
		cfg.Cmd[len(cfg.Cmd)-1] != "noli-shell" || !slices.Contains(cfg.Env, "TERM=xterm-256color") {
		t.Fatalf("shell config: %+v", cfg)
	}

	conn, reader, reply = meshRequest(t, endpoint, `{"version":1,"op":"sftp_stdio","thread_id":"t","generation":1}`)
	if !reply.OK {
		t.Fatalf("sftp: %+v", reply)
	}
	cfg = <-seen
	if got := strings.Join(cfg.Cmd, " "); got != "/noli/bin/noli-bridge run --flow-control -- /noli/bin/sftp-server" ||
		cfg.User != "1000:1000" || cfg.WorkingDir != "/workspace" {
		t.Fatalf("sftp config: %+v", cfg)
	}
	_, _ = conn.Write(append(frame(1, "\x00\x01binary"), frame(6, "")...))
	if stdout, _, exit := readExec(t, reader); string(stdout) != "\x00\x01binary" || exit != 0 {
		t.Fatalf("sftp bytes %q exit %d", stdout, exit)
	}
}

func TestRestrictedExecGetsNodeGitSettings(t *testing.T) {
	b, endpoint, seen := restrictedExecBroker(t)
	git := []string{"GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=credential.helper", "GIT_CONFIG_VALUE_0=",
		"GIT_CONFIG_KEY_1=url.http://127.0.0.1:18082/git/example.com/.insteadOf", "GIT_CONFIG_VALUE_1=https://example.com/", "GIT_TERMINAL_PROMPT=0"}
	b.containers["t"].policy = NewEgressPolicy(nil, nil, nil)
	update := func(env []string) ControlResponse {
		return control(t, b, ControlRequest{Op: "update_policy", ThreadID: "t", RestrictedEnv: env})
	}
	execEnv := func() []string {
		_, reader, reply := meshRequest(t, endpoint, `{"version":1,"op":"exec_stdio","thread_id":"t","generation":1,"command":"printf %s \"$GIT_CONFIG_COUNT\""}`)
		if !reply.OK {
			t.Fatalf("exec: %+v", reply)
		}
		readExec(t, reader)
		return (<-seen).Env
	}
	if resp := update(git); !resp.OK {
		t.Fatalf("update_policy: %+v", resp)
	}
	// An update that does not mention the settings keeps them.
	if resp := update(nil); !resp.OK {
		t.Fatal(resp)
	}
	env := execEnv()
	for _, want := range append(slices.Clone(git), restrictedExecEnv...) {
		if !slices.Contains(env, want) {
			t.Errorf("missing %s", want)
		}
	}

	for name, bad := range map[string][]string{
		"foreign key":     append(slices.Clone(git), "LD_PRELOAD=/x"),
		"pinned key":      {"PATH=/x"},
		"other git key":   {"GIT_SSH_COMMAND=/x"},
		"uncounted pair":  append(slices.Clone(git), "GIT_CONFIG_KEY_2=a.b", "GIT_CONFIG_VALUE_2=c"),
		"missing value":   {"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=a.b"},
		"no count":        {"GIT_CONFIG_KEY_0=a.b", "GIT_CONFIG_VALUE_0=c"},
		"padded index":    {"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_00=a.b", "GIT_CONFIG_VALUE_00=c"},
		"bad count":       {"GIT_CONFIG_COUNT=+1", "GIT_CONFIG_KEY_0=a.b", "GIT_CONFIG_VALUE_0=c"},
		"huge count":      {"GIT_CONFIG_COUNT=100000"},
		"duplicate":       {"GIT_TERMINAL_PROMPT=0", "GIT_TERMINAL_PROMPT=0"},
		"prompt value":    {"GIT_TERMINAL_PROMPT=yes"},
		"control byte":    {"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=a.b", "GIT_CONFIG_VALUE_0=c\nd"},
		"invalid utf-8":   {"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=a.b", "GIT_CONFIG_VALUE_0=\xff"},
		"oversized value": {"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=a.b", "GIT_CONFIG_VALUE_0=" + strings.Repeat("a", 5000)},
		"no equals":       {"GIT_TERMINAL_PROMPT"},
	} {
		if err := validateRestrictedGitEnv(bad); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	bad := []string{"LD_PRELOAD=/x"}
	if resp := update(bad); resp.ErrorCode != "invalid_restricted_env" {
		t.Errorf("update_policy: %+v", resp)
	}
	if resp := control(t, b, ControlRequest{Op: "attach", ThreadID: "new", ContainerID: "c", HarnessUser: "1000:1000", RestrictedEnv: bad}); resp.ErrorCode != "invalid_restricted_env" {
		t.Errorf("attach: %+v", resp)
	}
	// Mesh can neither send the field nor set the variables.
	for _, extra := range []string{`"restricted_env":["GIT_TERMINAL_PROMPT=0"]`, `"env":["GIT_CONFIG_COUNT=0"]`} {
		if _, _, reply := meshRequest(t, endpoint, `{"version":1,"op":"exec_stdio","thread_id":"t","generation":1,"command":"id",`+extra+`}`); reply.OK {
			t.Errorf("accepted %s from Mesh", extra)
		}
	}

	// An explicit empty list clears them. omitempty would drop it, so this goes out as raw JSON.
	var cleared ControlRequest
	_ = json.Unmarshal([]byte(`{"op":"update_policy","thread_id":"t","restricted_env":[]}`), &cleared)
	if resp := b.handleUpdatePolicy(cleared); !resp.OK {
		t.Fatal(resp)
	}
	if env := execEnv(); slices.Contains(env, git[0]) {
		t.Fatal("cleared settings are still applied")
	}
}

// A client that writes everything before it reads anything must not deadlock while the command still
// consumes its input, even with more output waiting than every buffer holds.
func TestRestrictedExecFullDuplexWithAPausedReader(t *testing.T) {
	_, endpoint, _ := restrictedExecBroker(t)
	const input, output = 20 << 20, 6 << 20
	conn, reader, reply := meshRequest(t, endpoint, fmt.Sprintf(
		`{"version":1,"op":"exec_stdio","thread_id":"t","generation":1,"command":"head -c %d /dev/zero & wc -c >&2; wait"}`, output))
	if !reply.OK {
		t.Fatalf("exec: %+v", reply)
	}
	chunk := frame(1, strings.Repeat("x", 32<<10))
	for range input / (32 << 10) {
		if _, err := conn.Write(chunk); err != nil {
			t.Fatalf("upload stalled behind unread output: %v", err)
		}
	}
	_, _ = conn.Write(frame(6, ""))
	stdout, stderr, exit := readExec(t, reader)
	if len(stdout) != output || strings.TrimSpace(string(stderr)) != fmt.Sprint(input) || exit != 0 {
		t.Fatalf("stdout %d bytes, stderr %q, exit %d", len(stdout), stderr, exit)
	}
}

func TestRestrictedExecControlFramesOvertakeAnUpload(t *testing.T) {
	// A bridge that never acknowledges stdin, as for a command that never reads it.
	got := make(chan byte, 16)
	docker := startFakeDockerServer(t, func(_ string, _ ExecCreateConfig, conn net.Conn) {
		for {
			kind, _, err := containerbridge.ReadExecFrame(conn)
			if err != nil {
				return
			}
			if kind != containerbridge.ExecFrameStdin {
				got <- kind
			}
		}
	})
	b := newTestBroker()
	b.Docker = NewDockerClient(docker.endpoint)
	endpoint := serveRestricted(t, b)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.mu.Lock()
	b.containers["t"] = &attachedContainer{
		threadID: "t", containerID: "cid", generation: 1, bridgeUID: reservedBridgeUID, harnessUser: "1000:1000",
		capabilities: []string{containerbridge.CapExecFlowControl}, ctx: ctx, cancel: cancel,
	}
	b.mu.Unlock()
	conn, _, reply := meshRequest(t, endpoint, `{"version":1,"op":"exec_stdio","thread_id":"t","generation":1,"shell":true,"tty":true,"cols":80,"rows":24}`)
	if !reply.OK {
		t.Fatalf("exec: %+v", reply)
	}
	chunk := frame(1, strings.Repeat("x", 32<<10))
	for range (execStdinWindowBytes + execStdinHighWaterBytes/2) / (32 << 10) {
		if _, err := conn.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = conn.Write(frame(7, "\x00\x64\x00\x20"))
	_, _ = conn.Write(frame(4, "INT"))
	for _, want := range []byte{7, 4} {
		select {
		case kind := <-got:
			if kind != want {
				t.Fatalf("frame %d, want %d", kind, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("frame %d is stuck behind stdin", want)
		}
	}
}

func TestRestrictedExecHoldsBackStdinForASlowCommand(t *testing.T) {
	_, endpoint, _ := restrictedExecBroker(t)
	// 40 MiB into a command that starts reading late. Without flow control this aborts at 16 MiB.
	const total = 40 << 20
	conn, reader, reply := meshRequest(t, endpoint, `{"version":1,"op":"exec_stdio","thread_id":"t","generation":1,"command":"sleep 1; wc -c"}`)
	if !reply.OK {
		t.Fatalf("exec: %+v", reply)
	}
	sent := make(chan error, 1)
	go func() {
		chunk := frame(1, strings.Repeat("x", 32<<10))
		for range total / (32 << 10) {
			if _, err := conn.Write(chunk); err != nil {
				sent <- err
				return
			}
		}
		_, err := conn.Write(frame(6, ""))
		sent <- err
	}()
	stdout, stderr, exit := readExec(t, reader)
	if err := <-sent; err != nil {
		t.Fatalf("client write: %v", err)
	}
	if strings.TrimSpace(string(stdout)) != fmt.Sprint(total) || exit != 0 {
		t.Fatalf("stdout=%q stderr=%q exit=%d", stdout, stderr, exit)
	}
}

func TestRestrictedExecEndsWhenAStalledClientDisconnects(t *testing.T) {
	b, endpoint, _ := restrictedExecBroker(t)
	marker := filepath.Join(t.TempDir(), "term")
	// The command never reads stdin, so the broker stops reading the connection.
	command, _ := json.Marshal(`trap 'echo > ` + marker + `; exit 0' TERM; while :; do sleep 0.05; done`)
	conn, _, reply := meshRequest(t, endpoint, `{"version":1,"op":"exec_stdio","thread_id":"t","generation":1,"command":`+string(command)+`}`)
	if !reply.OK {
		t.Fatalf("exec: %+v", reply)
	}
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	chunk := frame(1, strings.Repeat("x", 32<<10))
	for {
		if _, err := conn.Write(chunk); err != nil {
			break
		}
	}
	_ = conn.Close()
	deadline := time.Now().Add(15 * time.Second)
	for {
		_, err := os.Stat(marker)
		b.mu.RLock()
		active := b.containers["t"].restrictedExecActive.Load()
		b.mu.RUnlock()
		if err == nil && active == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("command survived its client: marker=%v active=%d", err, active)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// serveWithBrokenRestricted runs Serve with a restricted endpoint that cannot start, and returns its
// capabilities as Node sees them.
func serveWithBrokenRestricted(t *testing.T, b *Broker) func() map[string]bool {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- b.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	ping := func() map[string]bool {
		conn, err := dialUnixSocket(ctx, b.ControlSocket)
		if err != nil {
			return nil
		}
		defer conn.Close()
		_ = containerbridge.WriteJSONLine(conn, ControlRequest{Op: "ping"})
		var resp ControlResponse
		_ = containerbridge.ReadJSONLine(bufio.NewReader(conn), 64*1024, &resp)
		return resp.Capabilities
	}
	for range 200 {
		if ping() != nil {
			return ping
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the control socket must come up without the restricted one")
	return nil
}

// A control request can be waiting the moment Serve starts accepting, so the capability must be right
// as soon as startup returns rather than once the endpoint's goroutine runs.
func TestRestrictedCapabilityIsKnownAtStartup(t *testing.T) {
	for _, usable := range []bool{true, false} {
		b := newTestBroker()
		dir := shortSocketTempDir(t, "noli-rst-*")
		_ = os.Chmod(dir, 0o700)
		b.RestrictedSocket = filepath.Join(dir, "mesh.sock")
		if !usable {
			b.ControlSocket = b.RestrictedSocket
		}
		ctx, cancel := context.WithCancel(context.Background())
		var running sync.WaitGroup
		b.startRestrictedEndpoint(ctx, &running)
		if got := b.capabilities(nil)["restricted_mesh"]; got != usable {
			t.Errorf("restricted_mesh is %v with a usable endpoint: %v", got, usable)
		}
		cancel()
		running.Wait()
	}
}

func TestRestrictedEndpointFailureLeavesTheBrokerRunning(t *testing.T) {
	newBroker := func(t *testing.T) (*Broker, string) {
		b := newTestBroker()
		b.restrictedRetryBase = 10 * time.Millisecond
		dir := shortSocketTempDir(t, "noli-rst-*")
		_ = os.Chmod(dir, 0o700)
		b.ControlSocket = filepath.Join(dir, "control.sock")
		b.RestrictedSocket = filepath.Join(dir, "mesh.sock")
		return b, dir
	}
	t.Run("same path as the control socket", func(t *testing.T) {
		b, dir := newBroker(t)
		b.RestrictedSocket = dir + string(filepath.Separator) + "." + string(filepath.Separator) + "control.sock"
		if ping := serveWithBrokenRestricted(t, b); ping()["restricted_mesh"] || !ping()["c2c"] {
			t.Fatalf("capabilities: %v", ping())
		}
	})
	t.Run("an occupied path is kept", func(t *testing.T) {
		b, _ := newBroker(t)
		if err := os.WriteFile(b.RestrictedSocket, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if ping := serveWithBrokenRestricted(t, b); ping()["restricted_mesh"] {
			t.Fatal("restricted_mesh reported without an endpoint")
		}
		if kept, err := os.ReadFile(b.RestrictedSocket); err != nil || string(kept) != "keep" {
			t.Fatalf("existing file was replaced: %q %v", kept, err)
		}
	})
	t.Run("a stopping predecessor is waited for", func(t *testing.T) {
		b, _ := newBroker(t)
		predecessor, err := listenRestrictedSocket(b.RestrictedSocket)
		if err != nil {
			t.Fatal(err)
		}
		ping := serveWithBrokenRestricted(t, b)
		if ping()["restricted_mesh"] {
			t.Fatal("took over a live endpoint")
		}
		_ = predecessor.Close()
		for range 500 {
			if ping()["restricted_mesh"] {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("the endpoint never recovered")
	})
}
