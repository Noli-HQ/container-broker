package containerbroker

import (
	"bufio"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

// The restricted endpoint is everything Mesh may ask of this broker. It has its own socket, its own
// strict parser and its own three operations, and shares no dispatcher with the Node control socket,
// so an administrative op is unknown here rather than merely denied.
//
// Mesh gives up on any reply after 7s and discards every error detail, so refusals carry a stable
// code and a fixed message, never engine or container text.
const (
	meshBrokerAPIVersion = 1

	// Both limits match Mesh's client and include the newline.
	maxRestrictedLineBytes     = 4096
	maxRestrictedExecLineBytes = 1<<20 + 64<<10

	restrictedReadTimeout  = 5 * time.Second
	restrictedStartTimeout = 6 * time.Second
	maxRestrictedPending   = 32

	restrictedRetryBase         = 250 * time.Millisecond
	maxRestrictedListenAttempts = 9
	maxRestrictedConns          = 256

	maxRestrictedExecs = 32 // per container, exec and sftp together
	// Linux refuses a longer single argument, and the command is passed as one.
	maxRestrictedCommandBytes  = 128<<10 - 1
	maxRestrictedEnvEntries    = 16
	maxRestrictedEnvValueBytes = 4096

	restrictedWorkingDir = "/workspace"
	sftpServerPath       = "/noli/bin/sftp-server"

	// The shell is chosen inside the container. Commands arrive as an argument, never as script text.
	restrictedShellScript = `if [ -x /bin/bash ]; then exec /bin/bash "$@"; fi; exec /bin/sh "$@"`
)

// restrictedExecEnv is the environment of every restricted exec. It is the one Node gives its own
// container terminals: a Mesh caller cannot supply these, and without them an editor session would
// have no home directory and no route to the egress proxy.
var restrictedExecEnv = []string{
	"HOME=/noli/home",
	"TMPDIR=/noli/home/.noli-tmp",
	"PATH=/noli/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	"HTTPS_PROXY=http://127.0.0.1:18080",
	"HTTP_PROXY=http://127.0.0.1:18080",
	"NO_PROXY=127.0.0.1,localhost",
	"SSL_CERT_FILE=/noli/ca/combined.crt",
	"NODE_EXTRA_CA_CERTS=/noli/ca/ca.pem",
}

type restrictedReply struct {
	OK            bool     `json:"ok"`
	Error         string   `json:"error,omitempty"`
	ErrorCode     string   `json:"error_code,omitempty"`
	MeshBrokerAPI int      `json:"mesh_broker_api,omitzero"`
	Ops           []string `json:"ops,omitempty"`
}

type restrictedHeader struct {
	Version int    `json:"version"`
	Op      string `json:"op"`
}

type restrictedTarget struct {
	ThreadID   string `json:"thread_id"`
	Generation *int64 `json:"generation"`
}

type restrictedCapabilitiesRequest struct {
	restrictedHeader
}

type restrictedDialRequest struct {
	restrictedHeader
	restrictedTarget
	Purpose    string `json:"purpose"`
	Framed     bool   `json:"framed"`
	TargetPort uint16 `json:"target_port"`
}

type restrictedExecRequest struct {
	restrictedHeader
	restrictedTarget
	Shell   bool     `json:"shell"`
	Command string   `json:"command"`
	Env     []string `json:"env"`
	TTY     bool     `json:"tty"`
	Cols    int      `json:"cols"`
	Rows    int      `json:"rows"`
}

type restrictedSFTPRequest struct {
	restrictedHeader
	restrictedTarget
}

type restrictedServer struct {
	broker  *Broker
	pending chan struct{}
	conns   chan struct{}
}

func (b *Broker) newRestrictedServer() *restrictedServer {
	return &restrictedServer{
		broker:  b,
		pending: make(chan struct{}, maxRestrictedPending),
		conns:   make(chan struct{}, maxRestrictedConns),
	}
}

func (b *Broker) listenRestricted() (net.Listener, error) {
	for _, other := range []string{b.ControlSocket, b.IngressSocket} {
		if other != "" && canonicalEndpoint(other) == canonicalEndpoint(b.RestrictedSocket) {
			return nil, errors.New("restricted socket must differ from the control and ingress sockets")
		}
	}
	return listenRestrictedSocket(b.RestrictedSocket)
}

// startRestrictedEndpoint makes the first listen attempt and records its result before it returns, so
// even the first control reply reports restricted_mesh correctly.
func (b *Broker) startRestrictedEndpoint(ctx context.Context, running *sync.WaitGroup) {
	ln, err := b.listenRestricted()
	b.restrictedUp.Store(err == nil)
	running.Go(func() { b.serveRestrictedEndpoint(ctx, ln, err) })
}

// serveRestrictedEndpoint keeps the Mesh-facing endpoint up until ctx ends, starting from the result
// of a first listen. A failure is retried with backoff for about a minute, long enough for a
// predecessor that is still stopping, and then left alone: the broker keeps serving Node and
// restricted_mesh stays false.
func (b *Broker) serveRestrictedEndpoint(ctx context.Context, ln net.Listener, err error) {
	server := b.newRestrictedServer()
	base := b.restrictedRetryBase
	if base <= 0 {
		base = restrictedRetryBase
	}
	delay := base
	for attempt := 1; ; attempt++ {
		if err == nil {
			started := time.Now()
			b.restrictedUp.Store(true)
			err = acceptUntilDone(ctx, ln, server.serveConn)
			b.restrictedUp.Store(false)
			_ = ln.Close()
			if time.Since(started) > time.Minute {
				attempt, delay = 1, base
			}
		}
		if ctx.Err() != nil {
			return
		}
		fmt.Fprintf(os.Stderr, "noli-container-broker: restricted endpoint unavailable: %v\n", err)
		if attempt == maxRestrictedListenAttempts {
			return
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return
		}
		delay *= 2
		ln, err = b.listenRestricted()
	}
}

func replyRestricted(conn net.Conn, reply restrictedReply) error {
	_ = conn.SetWriteDeadline(time.Now().Add(restrictedReadTimeout))
	err := containerbridge.WriteJSONLine(conn, reply)
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

func refuseRestricted(conn net.Conn, code, message string) {
	_ = replyRestricted(conn, restrictedReply{ErrorCode: code, Error: message})
}

// serveConn handles one request per connection. ctx ends it on broker shutdown.
func (s *restrictedServer) serveConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	if verifyPeer(conn) != nil {
		return
	}

	select {
	case s.conns <- struct{}{}:
		defer func() { <-s.conns }()
	default:
		return
	}
	select {
	case s.pending <- struct{}{}:
	default:
		refuseRestricted(conn, "busy", "too many pending requests")
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(restrictedReadTimeout))
	reader := bufio.NewReaderSize(conn, 32*1024)
	line, err := readRestrictedLine(reader)
	_ = conn.SetReadDeadline(time.Time{})
	<-s.pending
	if err != nil {
		refuseRestricted(conn, "invalid_request", "invalid request")
		return
	}

	// The header names the strict type the whole line must match.
	var header restrictedHeader
	if json.Unmarshal(line, &header) != nil || header.Version != 1 ||
		len(line) > maxRestrictedLineBytes && header.Op != "exec_stdio" {
		refuseRestricted(conn, "invalid_request", "invalid request")
		return
	}
	switch header.Op {
	case "capabilities":
		if _, ok := decodeRestricted[restrictedCapabilitiesRequest](line); !ok {
			refuseRestricted(conn, "invalid_request", "invalid request")
			return
		}
		_ = replyRestricted(conn, restrictedReply{
			OK:            true,
			MeshBrokerAPI: meshBrokerAPIVersion,
			Ops:           []string{"dial_local", "exec_stdio", "sftp_stdio"},
		})
	case "dial_local":
		req, ok := decodeRestricted[restrictedDialRequest](line)
		if !ok || !req.valid() || !req.Framed || req.Purpose != "c2c" && req.Purpose != "ssh_forward" {
			refuseRestricted(conn, "invalid_request", "invalid request")
			return
		}
		s.broker.restrictedDial(ctx, conn, reader, req)
	case "exec_stdio":
		req, ok := decodeRestricted[restrictedExecRequest](line)
		if !ok || !req.valid() {
			refuseRestricted(conn, "invalid_request", "invalid request")
			return
		}
		spec, code, err := req.execSpec()
		if err != nil {
			refuseRestricted(conn, code, err.Error())
			return
		}
		s.broker.restrictedExec(conn, reader, req.restrictedTarget, spec)
	case "sftp_stdio":
		req, ok := decodeRestricted[restrictedSFTPRequest](line)
		if !ok || !req.valid() {
			refuseRestricted(conn, "invalid_request", "invalid request")
			return
		}
		s.broker.restrictedExec(conn, reader, req.restrictedTarget, execSpec{
			env: append([]string{"LANG=C.UTF-8"}, restrictedExecEnv...),
			cmd: []string{sftpServerPath},
		})
	default:
		refuseRestricted(conn, "unknown_op", "unknown operation")
	}
}

// readRestrictedLine reads one newline-terminated request. An unterminated line is an error.
func readRestrictedLine(reader *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := reader.ReadSlice('\n')
		if len(line)+len(part) > maxRestrictedExecLineBytes {
			return nil, errors.New("request too large")
		}
		line = append(line, part...)
		if err == nil {
			return line, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

// decodeRestricted relies on encoding/json/v2, which already rejects duplicate and case-folded keys,
// invalid UTF-8 and trailing data.
func decodeRestricted[T any](line []byte) (T, bool) {
	var req T
	err := json.Unmarshal(line, &req, json.RejectUnknownMembers(true))
	return req, err == nil
}

func (t restrictedTarget) valid() bool {
	return validThreadID(t.ThreadID) && validGeneration(t.Generation)
}

// execSpec validates an exec request and pins everything the caller does not choose.
func (r restrictedExecRequest) execSpec() (execSpec, string, error) {
	spec := execSpec{cmd: []string{"/bin/sh", "-c", restrictedShellScript, "noli-shell"}, tty: r.TTY}
	switch {
	case r.Shell && r.Command != "" || !r.Shell && r.Command == "":
		return spec, "invalid_request", errors.New("exactly one of shell or command is required")
	case len(r.Command) > maxRestrictedCommandBytes:
		return spec, "command_too_long", errors.New("command is too long")
	case strings.ContainsRune(r.Command, 0):
		return spec, "invalid_request", errors.New("invalid command")
	case !r.Shell:
		// "--" keeps a command that starts with a dash from being read as a shell option.
		spec.cmd = append(spec.cmd, "-c", "--", r.Command)
	}
	if r.TTY {
		spec.cols, spec.rows = r.Cols, r.Rows
		if r.Cols == 0 && r.Rows == 0 {
			spec.cols, spec.rows = 80, 24
		}
		if _, _, err := containerbridge.ValidatePTYSize(spec.cols, spec.rows); err != nil {
			return spec, "invalid_pty_size", errors.New("invalid terminal size")
		}
	} else if r.Cols != 0 || r.Rows != 0 {
		return spec, "invalid_request", errors.New("terminal size requires tty")
	}
	env, err := restrictedEnv(r.Env, r.TTY)
	if err != nil {
		return spec, "invalid_env", err
	}
	spec.env = env
	return spec, "", nil
}

const maxRestrictedGitConfigs = 256

// validateRestrictedGitEnv accepts only the settings that route Git through the container's gateway,
// which Node computes per thread. It requires exactly what Git does: GIT_CONFIG_COUNT with one KEY
// and one VALUE for every index below it.
func validateRestrictedGitEnv(env []string) error {
	if len(env) > 2*maxRestrictedGitConfigs+2 {
		return errors.New("restricted_env has too many entries")
	}
	values := make(map[string]string, len(env))
	for _, entry := range env {
		name, value, found := strings.Cut(entry, "=")
		if _, duplicate := values[name]; !found || duplicate {
			return errors.New("restricted_env entries must be unique NAME=value pairs")
		}
		if len(value) > maxRestrictedEnvValueBytes || !utf8.ValidString(value) || hasControlByte(value) {
			return errors.New("restricted_env value is invalid")
		}
		values[name] = value
	}
	pairs := len(values)
	if terminal, ok := values["GIT_TERMINAL_PROMPT"]; ok {
		if terminal != "0" && terminal != "1" {
			return errors.New("GIT_TERMINAL_PROMPT must be 0 or 1")
		}
		pairs--
	}
	count := 0
	if raw, ok := values["GIT_CONFIG_COUNT"]; ok {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 || parsed > maxRestrictedGitConfigs || strconv.Itoa(parsed) != raw {
			return errors.New("GIT_CONFIG_COUNT is invalid")
		}
		count = parsed
		pairs--
	}
	for i := range count {
		index := strconv.Itoa(i)
		_, hasValue := values["GIT_CONFIG_VALUE_"+index]
		if values["GIT_CONFIG_KEY_"+index] == "" || !hasValue {
			return errors.New("restricted_env must define every Git setting it counts")
		}
	}
	// Everything accounted for above is allowed, so anything left over is not.
	if pairs != 2*count {
		return errors.New("restricted_env may contain only GIT_CONFIG_* and GIT_TERMINAL_PROMPT")
	}
	return nil
}

func (ac *attachedContainer) setRestrictedEnv(env []string) {
	if env != nil {
		cloned := slices.Clone(env)
		ac.restrictedEnv.Store(&cloned)
	}
}

// restrictedEnv accepts only locale and terminal variables. Anything else refuses the request: a
// caller asking for LD_PRELOAD or PATH is broken or hostile, and dropping it silently hides that.
func restrictedEnv(requested []string, tty bool) ([]string, error) {
	if len(requested) > maxRestrictedEnvEntries {
		return nil, errors.New("too many environment variables")
	}
	values := map[string]string{"LANG": "C.UTF-8"}
	if tty {
		values["TERM"] = "xterm-256color"
	}
	seen := make(map[string]bool, len(requested))
	for _, entry := range requested {
		name, value, found := strings.Cut(entry, "=")
		if !found || seen[name] || !allowedRestrictedEnvName(name) ||
			len(value) > maxRestrictedEnvValueBytes || !utf8.ValidString(value) || hasControlByte(value) {
			return nil, errors.New("environment variable is not allowed")
		}
		seen[name] = true
		values[name] = value
	}
	env := make([]string, 0, len(restrictedExecEnv)+len(values))
	env = append(env, restrictedExecEnv...)
	for name, value := range values {
		env = append(env, name+"="+value)
	}
	return env, nil
}

func allowedRestrictedEnvName(name string) bool {
	switch name {
	case "TERM", "COLORTERM", "LANG", "LC_ALL", "LC_CTYPE", "LC_COLLATE", "LC_MESSAGES", "LC_MONETARY",
		"LC_NUMERIC", "LC_TIME", "LC_PAPER", "LC_NAME", "LC_ADDRESS", "LC_TELEPHONE", "LC_MEASUREMENT",
		"LC_IDENTIFICATION":
		return true
	default:
		return false
	}
}

func (b *Broker) restrictedDial(ctx context.Context, conn net.Conn, reader *bufio.Reader, req restrictedDialRequest) {
	dialCtx, cancel := context.WithTimeout(ctx, restrictedStartTimeout)
	stream, release, code, err := b.dialRestricted(dialCtx, req.ThreadID, *req.Generation, int(req.TargetPort))
	cancel()
	if err != nil {
		refuseRestricted(conn, code, err.Error())
		return
	}
	defer release()
	if replyRestricted(conn, restrictedReply{OK: true}) != nil {
		containerbridge.AbortConn(stream)
		return
	}
	// The stream ends with the container's bulk lane, so a detach or generation change ends it too.
	containerbridge.RelayFramed(ctx, &bufferedConn{Conn: conn, r: reader}, stream, containerbridge.DefaultHalfCloseTimeout)
}

// restrictedExec runs spec as the container's pinned harness user in its workspace.
func (b *Broker) restrictedExec(conn net.Conn, reader *bufio.Reader, target restrictedTarget, spec execSpec) {
	ac, code, err := b.attachedGeneration(target.ThreadID, *target.Generation)
	if err != nil {
		refuseRestricted(conn, code, err.Error())
		return
	}
	if validateHarnessUser(ac.harnessUser, ac.bridgeUID) != nil {
		refuseRestricted(conn, "invalid_harness_user", "container has no valid harness user")
		return
	}
	if !ac.hasBridgeCapability(containerbridge.CapExecFlowControl) {
		refuseRestricted(conn, "bridge_unsupported", "container bridge does not support restricted exec")
		return
	}
	defer ac.restrictedExecActive.Add(-1)
	if ac.restrictedExecActive.Add(1) > maxRestrictedExecs {
		refuseRestricted(conn, "exec_limit_exceeded", "too many sessions in this container")
		return
	}
	spec.user = ac.harnessUser
	spec.workingDir = restrictedWorkingDir
	spec.flowControl = true
	if gitEnv := ac.restrictedEnv.Load(); gitEnv != nil {
		spec.env = append(slices.Clone(*gitEnv), spec.env...)
	}

	startCtx, cancel := context.WithTimeout(ac.context(), restrictedStartTimeout)
	execID, rawExec, execBR, err := b.startExec(startCtx, ac, spec)
	cancel()
	if err != nil {
		refuseRestricted(conn, "exec_failed", "container exec failed to start")
		return
	}
	b.relayExec(ac.context(), conn, reader, execID, rawExec, execBR, spec)
}
