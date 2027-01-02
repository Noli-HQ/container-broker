package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
	"github.com/Noli-HQ/container-broker/internal/containerbroker"
)

func TestPumpExecFramesEnforcesMaxStdoutBytes(t *testing.T) {
	var wire bytes.Buffer
	_ = containerbridge.WriteExecFrame(&wire, containerbridge.ExecFrameStdout, bytes.Repeat([]byte("a"), 600))
	_ = containerbridge.WriteExecFrame(&wire, containerbridge.ExecFrameStdout, bytes.Repeat([]byte("b"), 600))
	var exitBuf [4]byte
	binary.BigEndian.PutUint32(exitBuf[:], 0)
	_ = containerbridge.WriteExecFrame(&wire, containerbridge.ExecFrameExit, exitBuf[:])

	var out, errBuf bytes.Buffer
	limitCalled := false
	code := pumpExecFrames(bufio.NewReader(&wire), &out, &errBuf, 1024, func() {
		limitCalled = true
	})
	if code != exitCodeStdoutLimitExceeded {
		t.Fatalf("expected exit code %d, got %d", exitCodeStdoutLimitExceeded, code)
	}
	if !limitCalled {
		t.Fatal("expected onLimit callback to fire when stdout cap exceeded")
	}
	if out.Len() != 600 {
		t.Fatalf("expected only first chunk written before abort, got %d bytes", out.Len())
	}
	if !strings.Contains(errBuf.String(), "exceeded limit of 1024 bytes") {
		t.Fatalf("expected clear limit error on stderr, got %q", errBuf.String())
	}
}

func startFakeExecBrokerSocket(t *testing.T) (string, <-chan struct {
	req   containerbroker.ControlRequest
	stdin []byte
}) {
	t.Helper()
	var dir string
	if runtime.GOOS == "windows" {
		dir = t.TempDir()
	} else {
		var err error
		dir, err = os.MkdirTemp("/tmp", "noli-cli-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
	}
	sock := filepath.Join(dir, "ctl.sock")
	if runtime.GOOS == "windows" {
		t.Skip("unix control socket test helper")
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	gotCh := make(chan struct {
		req   containerbroker.ControlRequest
		stdin []byte
	}, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		var req containerbroker.ControlRequest
		if err := containerbridge.ReadJSONLine(br, 64*1024, &req); err != nil {
			return
		}
		_ = containerbridge.WriteJSONLine(conn, containerbroker.ControlResponse{OK: true})
		var stdinData []byte
		for {
			kind, payload, err := containerbridge.ReadExecFrame(br)
			if err != nil {
				break
			}
			if kind == containerbridge.ExecFrameStdin {
				stdinData = append(stdinData, payload...)
			} else if kind == containerbridge.ExecFrameEOF {
				break
			}
		}
		gotCh <- struct {
			req   containerbroker.ControlRequest
			stdin []byte
		}{req: req, stdin: stdinData}

		_ = containerbridge.WriteExecFrame(conn, containerbridge.ExecFrameStdout, []byte("ok-out"))
		var exitBuf [4]byte
		binary.BigEndian.PutUint32(exitBuf[:], 0)
		_ = containerbridge.WriteExecFrame(conn, containerbridge.ExecFrameExit, exitBuf[:])
	}()

	return sock, gotCh
}

func TestExecStdioSpecStdinPreservesBufferedPayloadAndEnv(t *testing.T) {
	// Direct unit check on readExecSpecFromStdin with trailing binary bytes in the same buffer.
	specLine := `{"env":["MCP_TOKEN=super-secret-bearer-123","FOO=bar=baz"],"cmd":["/bin/echo","hello"]}` + "\n"
	trailing := []byte("immediate-stdin-payload\x00\xff\nline2")
	combined := append([]byte(specLine), trailing...)

	env, cmd, restBR, err := readExecSpecFromStdin(bytes.NewReader(combined))
	if err != nil {
		t.Fatalf("readExecSpecFromStdin failed: %v", err)
	}
	if len(env) != 2 || env[0] != "MCP_TOKEN=super-secret-bearer-123" || env[1] != "FOO=bar=baz" {
		t.Fatalf("unexpected env: %v", env)
	}
	if len(cmd) != 2 || cmd[0] != "/bin/echo" || cmd[1] != "hello" {
		t.Fatalf("unexpected cmd: %v", cmd)
	}
	gotRest, err := io.ReadAll(restBR)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotRest, trailing) {
		t.Fatalf("buffered trailing stdin bytes lost: got %x want %x", gotRest, trailing)
	}

	if runtime.GOOS == "windows" {
		return
	}

	// End-to-end through runExecStdioIO over control socket.
	sock, gotCh := startFakeExecBrokerSocket(t)
	var stdout, stderr bytes.Buffer
	rc := runExecStdioIO(
		[]string{"--control", sock, "--thread", "t-spec", "--user", "1000:1000", "--spec-stdin"},
		bytes.NewReader(combined),
		&stdout,
		&stderr,
	)
	if rc != 0 {
		t.Fatalf("expected rc 0, got %d stderr=%q", rc, stderr.String())
	}
	if stdout.String() != "ok-out" {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}
	got := <-gotCh
	if len(got.req.Env) != 2 || got.req.Env[0] != "MCP_TOKEN=super-secret-bearer-123" {
		t.Fatalf("broker did not receive env from spec-stdin: %+v", got.req.Env)
	}
	if len(got.req.Cmd) != 2 || got.req.Cmd[0] != "/bin/echo" {
		t.Fatalf("broker did not receive cmd from spec-stdin: %+v", got.req.Cmd)
	}
	if !bytes.Equal(got.stdin, trailing) {
		t.Fatalf("broker did not receive buffered trailing stdin payload: got %x want %x", got.stdin, trailing)
	}
}

func TestExecStdioSpecStdinRejectionsAndSecretFreeErrors(t *testing.T) {
	const secret = "SECRET-BEARER-TOKEN-DO-NOT-LEAK-987654"

	// 1. Oversized (> 256 KiB) spec line rejected without leaking secret.
	huge := `{"env":["TOKEN=` + secret + strings.Repeat("x", maxSpecStdinBytes) + `"],"cmd":["true"]}` + "\n"
	_, _, _, err := readExecSpecFromStdin(strings.NewReader(huge))
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("expected secret-free error on >256KiB spec, got: %v", err)
	}

	// 2. EOF before newline rejected without leaking secret.
	noNewline := `{"env":["TOKEN=` + secret + `"],"cmd":["true"]}`
	_, _, _, err = readExecSpecFromStdin(strings.NewReader(noNewline))
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("expected secret-free error on EOF before newline, got: %v", err)
	}

	// 3. Invalid JSON containing secret never echoes raw JSON or secret.
	badJSON := `{"env":["TOKEN=` + secret + `"],"cmd":` + "\n"
	_, _, _, err = readExecSpecFromStdin(strings.NewReader(badJSON))
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("expected secret-free error on invalid JSON, got: %v", err)
	}

	// 4. Empty cmd rejected.
	_, _, _, err = readExecSpecFromStdin(strings.NewReader(`{"env":["A=1"],"cmd":[]}` + "\n"))
	if err == nil {
		t.Fatal("expected empty cmd rejected")
	}

	// 5. Invalid env entry (missing '=') never echoes value/secret.
	badEnv := `{"env":["NO_EQUALS_` + secret + `"],"cmd":["true"]}` + "\n"
	_, _, _, err = readExecSpecFromStdin(strings.NewReader(badEnv))
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("expected secret-free error on invalid env entry, got: %v", err)
	}

	// 6. NUL byte in env rejected without echoing secret.
	nulEnv := `{"env":["K=` + secret + `\u0000x"],"cmd":["true"]}` + "\n"
	_, _, _, err = readExecSpecFromStdin(strings.NewReader(nulEnv))
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("expected secret-free error on NUL in env, got: %v", err)
	}

	// 7. Mutual exclusion with --env flag and trailing positional command args.
	var out, errBuf bytes.Buffer
	rc := runExecStdioIO(
		[]string{"--control", "/tmp/unused.sock", "--thread", "t1", "--spec-stdin", "--env", "A=1"},
		strings.NewReader(`{"cmd":["true"]}`+"\n"),
		&out,
		&errBuf,
	)
	if rc != 2 {
		t.Fatalf("expected rc 2 when combining --spec-stdin with --env, got %d", rc)
	}

	errBuf.Reset()
	rc = runExecStdioIO(
		[]string{"--control", "/tmp/unused.sock", "--thread", "t1", "--spec-stdin", "--", "/bin/true"},
		strings.NewReader(`{"cmd":["true"]}`+"\n"),
		&out,
		&errBuf,
	)
	if rc != 2 {
		t.Fatalf("expected rc 2 when combining --spec-stdin with positional cmd, got %d", rc)
	}
}

func TestExecStdioArgvModeCompatibility(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix control socket test helper")
	}
	sock, gotCh := startFakeExecBrokerSocket(t)
	var stdout, stderr bytes.Buffer
	rc := runExecStdioIO(
		[]string{"--control", sock, "--thread", "t-argv", "--env", "A=1", "--", "git-upload-pack", "/workspace"},
		strings.NewReader("argv-stdin"),
		&stdout,
		&stderr,
	)
	if rc != 0 {
		t.Fatalf("expected rc 0 in argv mode, got %d stderr=%q", rc, stderr.String())
	}
	got := <-gotCh
	if len(got.req.Env) != 1 || got.req.Env[0] != "A=1" || len(got.req.Cmd) != 2 || got.req.Cmd[0] != "git-upload-pack" {
		t.Fatalf("argv mode request mismatch: %+v", got.req)
	}
	if string(got.stdin) != "argv-stdin" {
		t.Fatalf("argv mode stdin mismatch: %q", string(got.stdin))
	}
}

func TestExecStdioSpecStdin240KiBAndSecretFreeBrokerReject(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix control socket test helper")
	}
	const secretToken = "SUPER-SECRET-TOKEN-DO-NOT-REFLECT-777"

	// 1. Broker rejecting --spec-stdin with a secret in resp.Error must NOT reflect resp.Error to stderr!
	dir, err := os.MkdirTemp("/tmp", "noli-cli-rej-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	rejSock := filepath.Join(dir, "rej.sock")
	ln, err := net.Listen("unix", rejSock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var req containerbroker.ControlRequest
		_ = containerbridge.ReadJSONLine(bufio.NewReader(conn), 512*1024, &req)
		_ = containerbridge.WriteJSONLine(conn, containerbroker.ControlResponse{
			OK:        false,
			ErrorCode: "not_attached",
			Error:     "backend leaked " + secretToken,
		})
	}()

	var out, errBuf bytes.Buffer
	rc := runExecStdioIO(
		[]string{"--control", rejSock, "--thread", "t-rej", "--spec-stdin"},
		strings.NewReader(`{"env":["TOK=`+secretToken+`"],"cmd":["/bin/true"]}`+"\n"),
		&out,
		&errBuf,
	)
	if rc != 125 {
		t.Fatalf("expected rc 125, got %d", rc)
	}
	if strings.Contains(errBuf.String(), secretToken) {
		t.Fatalf("--spec-stdin echoed secret from broker rejection: %q", errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "not_attached") {
		t.Fatalf("expected error_code reported, got %q", errBuf.String())
	}

	// 2. Real broker Serve() accepts a ~240 KiB --spec-stdin payload over the control socket
	//    (exceeds old 128 KiB limit, fits inside new 512 KiB limit).
	realSock := filepath.Join(dir, "real.sock")
	broker := containerbroker.NewBroker("test", realSock, "", "/nonexistent")
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = broker.Serve(srvCtx)
	}()
	for range 50 {
		if _, err := os.Stat(realSock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	bigVal := strings.Repeat("Z", 240*1024)
	spec240 := `{"env":["BIG=` + bigVal + `"],"cmd":["/bin/true"]}` + "\n"
	errBuf.Reset()
	rc2 := runExecStdioIO(
		[]string{"--control", realSock, "--thread", "unattached-thread", "--spec-stdin"},
		strings.NewReader(spec240),
		&out,
		&errBuf,
	)
	srvCancel()
	<-srvDone
	if rc2 != 125 {
		t.Fatalf("expected rc 125 (not_attached) for 240 KiB spec, got %d stderr=%q", rc2, errBuf.String())
	}
	// Crucial check: broker parsed the 240 KiB JSON line cleanly and reached handleExecStdio ("not_attached"),
	// rather than failing with "line exceeds limit of 131072 bytes"!
	if !strings.Contains(errBuf.String(), "not_attached") {
		t.Fatalf("expected 240 KiB spec to pass control line cap and return not_attached, got %q", errBuf.String())
	}
}

func TestExecStdioSpecStdin240KiBHTMLCharsNotBloated(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix control socket test helper")
	}
	dir, err := os.MkdirTemp("/tmp", "noli-cli-html-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	realSock := filepath.Join(dir, "real-html.sock")
	broker := containerbroker.NewBroker("test", realSock, "", "/nonexistent")
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = broker.Serve(srvCtx)
	}()
	for range 50 {
		if _, err := os.Stat(realSock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// ~240 KiB of `<>&` characters: standard json.Marshal would HTML-escape them 6x (~1.44 MiB),
	// blowing past the 512 KiB broker control line limit. SetEscapeHTML(false) keeps it ~240 KiB.
	htmlRich := strings.Repeat("<>&", 80*1024)
	spec := `{"env":["HTML=` + htmlRich + `"],"cmd":["/bin/true"]}` + "\n"
	var out, errBuf bytes.Buffer
	rc := runExecStdioIO(
		[]string{"--control", realSock, "--thread", "unattached-html", "--spec-stdin"},
		strings.NewReader(spec),
		&out,
		&errBuf,
	)
	srvCancel()
	<-srvDone
	if rc != 125 {
		t.Fatalf("expected rc 125 (not_attached) for 240 KiB <>& spec, got %d stderr=%q", rc, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "not_attached") {
		t.Fatalf("expected 240 KiB <>& spec to pass control line cap without 6x HTML-escape bloat, got %q", errBuf.String())
	}
}
