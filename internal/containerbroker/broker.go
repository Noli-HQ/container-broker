package containerbroker

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
	"github.com/hashicorp/yamux"
)

type ControlRequest struct {
	Op           string   `json:"op"`
	ThreadID     string   `json:"thread_id,omitempty"`
	ContainerID  string   `json:"container_id,omitempty"`
	Generation   int64    `json:"generation,omitempty"`
	BridgeUser   string   `json:"bridge_user,omitempty"`
	AllowedHosts []string `json:"allowed_hosts,omitempty"`
	GatewayHosts []string `json:"gateway_hosts,omitempty"`
	// For exec_stdio:
	User       string   `json:"user,omitempty"`
	WorkingDir string   `json:"working_dir,omitempty"`
	Env        []string `json:"env,omitempty"`
	Cmd        []string `json:"cmd,omitempty"`
}

type ControlResponse struct {
	OK            bool                 `json:"ok"`
	Error         string               `json:"error,omitempty"`
	ErrorCode     string               `json:"error_code,omitempty"`
	Version       string               `json:"version,omitempty"`
	CAPem         string               `json:"ca_pem,omitempty"`
	BridgeVersion string               `json:"bridge_version,omitempty"`
	Tainted       bool                 `json:"tainted,omitempty"`
	TaintReason   string               `json:"taint_reason,omitempty"`
	Containers    []ContainerStateInfo `json:"containers,omitempty"`
}

type ContainerStateInfo struct {
	ThreadID    string `json:"thread_id"`
	ContainerID string `json:"container_id"`
	Generation  int64  `json:"generation"`
	Tainted     bool   `json:"tainted"`
	TaintReason string `json:"taint_reason,omitempty"`
}

type preparedCAEntry struct {
	generation int64
	ca         *containerbridge.EphemeralCA
}

type attachedContainer struct {
	threadID      string
	containerID   string
	generation    int64
	bridgeVersion string
	ca            *containerbridge.EphemeralCA
	policy        *EgressPolicy
	proxy         *EgressProxy

	controlExecID  string
	bulkExecID     string
	controlSession *yamux.Session
	bulkSession    *yamux.Session
	ctx            context.Context
	cancel         context.CancelFunc

	activeCount atomic.Int64
	activeWake  chan struct{}
}

func (ac *attachedContainer) close() {
	if ac.cancel != nil {
		ac.cancel()
	}
	if ac.policy != nil {
		ac.policy.CloseAll()
	}
	if ac.controlSession != nil {
		_ = ac.controlSession.Close()
	}
	if ac.bulkSession != nil {
		_ = ac.bulkSession.Close()
	}
}

type Broker struct {
	Version       string
	ControlSocket string
	IngressSocket string
	Docker        *DockerClient
	Dialer        *net.Dialer
	Authorize     func(context.Context, ProviderAuthRequest) (ProviderAuthResponse, error)

	mu          sync.RWMutex
	preparedCAs map[string]preparedCAEntry    // key: threadID (latest generation only)
	containers  map[string]*attachedContainer // key: threadID
}

func NewBroker(version, controlSocket, ingressSocket, dockerEndpoint string) *Broker {
	return &Broker{
		Version:       version,
		ControlSocket: controlSocket,
		IngressSocket: ingressSocket,
		Docker:        NewDockerClient(dockerEndpoint),
		Dialer:        containerbridge.NewPinnedDialer(15*time.Second, nil),
		Authorize:     AuthorizeViaIngress(ingressSocket),
		preparedCAs:   make(map[string]preparedCAEntry),
		containers:    make(map[string]*attachedContainer),
	}
}

// DialControlSocket connects to a running broker's owner-only control socket (or Windows named pipe).
func DialControlSocket(ctx context.Context, socketPath string) (net.Conn, error) {
	return dialUnixSocket(ctx, socketPath)
}

// Serve listens on the owner-only control socket until ctx is cancelled.
func (b *Broker) Serve(ctx context.Context) error {
	ln, err := listenOwnerOnlySocket(b.ControlSocket)
	if err != nil {
		return fmt.Errorf("listen control socket: %w", err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(b.ControlSocket)
		b.CloseAll()
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go b.handleControlConn(ctx, conn)
	}
}

func (b *Broker) CloseAll() {
	b.mu.Lock()
	all := make([]*attachedContainer, 0, len(b.containers))
	for _, ac := range b.containers {
		all = append(all, ac)
	}
	b.containers = make(map[string]*attachedContainer)
	b.preparedCAs = make(map[string]preparedCAEntry)
	b.mu.Unlock()
	for _, ac := range all {
		ac.close()
	}
}

func (b *Broker) handleControlConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReaderSize(conn, 64*1024)
	var req ControlRequest
	if err := containerbridge.ReadJSONLine(br, 128*1024, &req); err != nil {
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: false, Error: err.Error()})
		return
	}

	switch req.Op {
	case "ping":
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: true, Version: b.Version})
	case "status":
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{
			OK:         true,
			Version:    b.Version,
			Containers: b.listStates(),
		})
	case "prepare_ca":
		resp := b.handlePrepareCA(req)
		_ = containerbridge.WriteJSONLine(conn, resp)
	case "attach":
		resp := b.handleAttach(ctx, req)
		_ = containerbridge.WriteJSONLine(conn, resp)
	case "detach":
		b.detach(req.ThreadID)
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: true})
	case "update_policy":
		resp := b.handleUpdatePolicy(req)
		_ = containerbridge.WriteJSONLine(conn, resp)
	case "exec_stdio":
		b.handleExecStdio(ctx, conn, br, req)
	default:
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: false, Error: "unknown op: " + req.Op})
	}
}

func (b *Broker) handlePrepareCA(req ControlRequest) ControlResponse {
	if req.ThreadID == "" {
		return ControlResponse{OK: false, Error: "thread_id is required"}
	}
	ca, err := containerbridge.NewEphemeralCA(req.ThreadID)
	if err != nil {
		return ControlResponse{OK: false, Error: err.Error()}
	}
	b.mu.Lock()
	b.preparedCAs[req.ThreadID] = preparedCAEntry{generation: req.Generation, ca: ca}
	b.mu.Unlock()
	return ControlResponse{OK: true, CAPem: string(ca.CertPEM)}
}

func (b *Broker) handleAttach(parentCtx context.Context, req ControlRequest) ControlResponse {
	if req.ThreadID == "" || req.ContainerID == "" {
		return ControlResponse{OK: false, Error: "thread_id and container_id are required"}
	}

	// Reuse a healthy existing attachment for the same container and generation so repeated turns
	// never tear down active MCP/egress streams, rotate the CA, or race on bridge port rebind.
	b.mu.RLock()
	existing := b.containers[req.ThreadID]
	b.mu.RUnlock()
	if existing != nil &&
		existing.containerID == req.ContainerID &&
		existing.generation == req.Generation &&
		existing.controlSession != nil && !existing.controlSession.IsClosed() &&
		existing.bulkSession != nil && !existing.bulkSession.IsClosed() {
		if _, err := existing.controlSession.Ping(); err == nil {
			existing.policy.Update(req.AllowedHosts, req.GatewayHosts)
			return ControlResponse{
				OK:            true,
				CAPem:         string(existing.ca.CertPEM),
				BridgeVersion: existing.bridgeVersion,
			}
		}
	}

	// Otherwise detach any stale attachment (preserving any CA just prepared for this generation)
	// and wait briefly for old bridge execs to release ports.
	b.detachActive(req.ThreadID)

	b.mu.Lock()
	var ca *containerbridge.EphemeralCA
	if entry, ok := b.preparedCAs[req.ThreadID]; ok && entry.generation == req.Generation {
		ca = entry.ca
	}
	delete(b.preparedCAs, req.ThreadID)
	b.mu.Unlock()
	if ca == nil {
		var err error
		ca, err = containerbridge.NewEphemeralCA(req.ThreadID)
		if err != nil {
			return ControlResponse{OK: false, Error: err.Error()}
		}
	}

	bridgeUser := req.BridgeUser
	if bridgeUser == "" {
		bridgeUser = "65532:1000"
	}

	// Open dual-lane hijacked exec sessions: control lane (MCP + pings) and bulk lane (egress/TLS proxy).
	controlExecID, controlSess, controlHello, err := b.openLane(parentCtx, req.ContainerID, bridgeUser, req.Generation, containerbridge.LaneControl, containerbridge.DefaultMcpPort)
	if err != nil {
		code := ""
		if controlHello.ErrorCode != "" {
			code = controlHello.ErrorCode
		}
		return ControlResponse{
			OK:          false,
			Error:       err.Error(),
			ErrorCode:   code,
			Tainted:     code == "port_squat" || code == "version_mismatch",
			TaintReason: code,
		}
	}
	bulkExecID, bulkSess, bulkHello, err := b.openLane(parentCtx, req.ContainerID, bridgeUser, req.Generation, containerbridge.LaneBulk, containerbridge.DefaultEgressPort)
	if err != nil {
		_ = controlSess.Close()
		b.waitExecExit(controlExecID)
		code := ""
		if bulkHello.ErrorCode != "" {
			code = bulkHello.ErrorCode
		}
		return ControlResponse{
			OK:          false,
			Error:       err.Error(),
			ErrorCode:   code,
			Tainted:     code == "port_squat" || code == "version_mismatch",
			TaintReason: code,
		}
	}

	ctx, cancel := context.WithCancel(parentCtx)
	policy := NewEgressPolicy(req.AllowedHosts, req.GatewayHosts)
	proxy := &EgressProxy{
		ThreadID:   req.ThreadID,
		Generation: req.Generation,
		CA:         ca,
		Policy:     policy,
		Dialer:     b.Dialer,
		Authorize:  b.Authorize,
	}
	ac := &attachedContainer{
		threadID:       req.ThreadID,
		containerID:    req.ContainerID,
		generation:     req.Generation,
		bridgeVersion:  controlHello.BridgeVersion,
		ca:             ca,
		policy:         policy,
		proxy:          proxy,
		controlExecID:  controlExecID,
		bulkExecID:     bulkExecID,
		controlSession: controlSess,
		bulkSession:    bulkSess,
		ctx:            ctx,
		cancel:         cancel,
		activeWake:     make(chan struct{}, 1),
	}

	b.mu.Lock()
	b.containers[req.ThreadID] = ac
	b.mu.Unlock()

	go b.serveLane(ctx, ac, controlSess, containerbridge.LaneControl)
	go b.serveLane(ctx, ac, bulkSess, containerbridge.LaneBulk)
	go b.heartbeatWhenActive(ctx, ac)

	return ControlResponse{
		OK:            true,
		CAPem:         string(ca.CertPEM),
		BridgeVersion: ac.bridgeVersion,
	}
}

func (b *Broker) openLane(
	ctx context.Context,
	containerID, bridgeUser string,
	generation int64,
	lane containerbridge.Lane,
	port int,
) (string, *yamux.Session, containerbridge.BridgeHello, error) {
	args := []string{"/noli/bin/noli-bridge", "agent", "--lane", string(lane), "--port", fmt.Sprintf("%d", port)}
	execID, err := b.Docker.ExecCreate(ctx, containerID, ExecCreateConfig{
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
		Tty:          false,
		User:         bridgeUser,
		Cmd:          args,
	})
	if err != nil {
		return "", nil, containerbridge.BridgeHello{}, fmt.Errorf("create %s lane exec: %w", lane, err)
	}
	rawConn, br, err := b.Docker.ExecStartHijack(ctx, execID)
	if err != nil {
		return execID, nil, containerbridge.BridgeHello{}, fmt.Errorf("start %s lane exec: %w", lane, err)
	}
	// Bound hello handshake so a hung container cannot stall attach forever.
	_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))
	demux := containerbridge.NewDockerDemuxConn(rawConn, br, nil)
	if err := containerbridge.WriteJSONLine(demux, containerbridge.BrokerHello{
		ProtocolVersion: containerbridge.ProtocolVersion,
		Lane:            lane,
		Generation:      generation,
		BrokerVersion:   b.Version,
	}); err != nil {
		_ = demux.Close()
		return execID, nil, containerbridge.BridgeHello{}, fmt.Errorf("send broker hello (%s): %w", lane, err)
	}
	helloReader := bufio.NewReaderSize(demux, 8*1024)
	var hello containerbridge.BridgeHello
	if err := containerbridge.ReadJSONLine(helloReader, containerbridge.MaxHelloLineBytes, &hello); err != nil {
		_ = demux.Close()
		return execID, nil, hello, fmt.Errorf("read bridge hello (%s): %w", lane, err)
	}
	_ = rawConn.SetDeadline(time.Time{})
	if hello.Error != "" {
		_ = demux.Close()
		return execID, nil, hello, fmt.Errorf("bridge %s error (%s): %s", lane, hello.ErrorCode, hello.Error)
	}
	if hello.ProtocolVersion < containerbridge.MinProtocolVersion || hello.ProtocolVersion > containerbridge.MaxProtocolVersion {
		_ = demux.Close()
		hello.ErrorCode = "version_mismatch"
		return execID, nil, hello, fmt.Errorf("bridge protocol version %d unsupported", hello.ProtocolVersion)
	}

	rwc := &bufferedRWC{r: helloReader, w: demux, c: demux}
	sess, err := yamux.Client(rwc, containerbridge.YamuxConfig())
	if err != nil {
		_ = demux.Close()
		return execID, nil, hello, fmt.Errorf("start yamux client (%s): %w", lane, err)
	}
	return execID, sess, hello, nil
}

func (b *Broker) serveLane(ctx context.Context, ac *attachedContainer, sess *yamux.Session, lane containerbridge.Lane) {
	defer func() {
		b.mu.Lock()
		if b.containers[ac.threadID] == ac {
			delete(b.containers, ac.threadID)
		}
		b.mu.Unlock()
		ac.close()
	}()
	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return
		}
		count := ac.activeCount.Add(1)
		if count > containerbridge.MaxConcurrentStreams {
			ac.activeCount.Add(-1)
			_ = stream.Close()
			continue
		}
		if count == 1 && ac.activeWake != nil {
			select {
			case ac.activeWake <- struct{}{}:
			default:
			}
		}
		go func(st *yamux.Stream) {
			defer ac.activeCount.Add(-1)
			defer st.Close()
			hdr, err := containerbridge.ReadStreamHeader(st)
			if err != nil {
				return
			}
			switch hdr.Kind {
			case containerbridge.StreamKindMCP:
				if lane != containerbridge.LaneControl {
					return
				}
				b.forwardMCPStream(ctx, ac, st)
			case containerbridge.StreamKindEgress:
				if lane != containerbridge.LaneBulk {
					return
				}
				ac.proxy.HandleConn(ctx, st)
			case containerbridge.StreamKindPing:
				_, _ = st.Write([]byte("pong"))
			}
		}(stream)
	}
}

// heartbeatWhenActive stays completely asleep (zero timers, zero wakeups) while activeCount == 0
// (Noli Rule #6), and only runs a 15-second ping timer while streams are open to detect sleep/half-open pipes.
func (b *Broker) heartbeatWhenActive(ctx context.Context, ac *attachedContainer) {
	for {
		if ac.activeCount.Load() == 0 {
			select {
			case <-ctx.Done():
				return
			case <-ac.activeWake:
				continue
			}
		}
		timer := time.NewTimer(15 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			if ac.activeCount.Load() == 0 {
				continue
			}
			if _, err := ac.controlSession.Ping(); err != nil {
				ac.close()
				return
			}
		}
	}
}

func (b *Broker) forwardMCPStream(ctx context.Context, ac *attachedContainer, stream net.Conn) {
	if b.IngressSocket == "" {
		return
	}
	up, err := dialUnixSocket(ctx, b.IngressSocket)
	if err != nil {
		return
	}
	defer up.Close()
	preface := containerbridge.IngressPreface{
		Version:     containerbridge.ProtocolVersion,
		ThreadID:    ac.threadID,
		Generation:  ac.generation,
		Confinement: "container",
		Channel:     "mcp",
	}
	if err := containerbridge.WriteJSONLine(up, preface); err != nil {
		return
	}
	spliceConns(up, stream)
}

func (b *Broker) waitExecExit(execID string) {
	if execID == "" || b.Docker == nil {
		return
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		info, err := b.Docker.ExecInspect(ctx, execID)
		cancel()
		if err != nil || !info.Running {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (b *Broker) detachActive(threadID string) {
	b.mu.Lock()
	existing := b.containers[threadID]
	delete(b.containers, threadID)
	b.mu.Unlock()
	if existing != nil {
		existing.close()
		b.waitExecExit(existing.controlExecID)
		b.waitExecExit(existing.bulkExecID)
	}
}

func (b *Broker) detach(threadID string) {
	b.detachActive(threadID)
	b.mu.Lock()
	delete(b.preparedCAs, threadID)
	b.mu.Unlock()
}

func (b *Broker) handleUpdatePolicy(req ControlRequest) ControlResponse {
	b.mu.RLock()
	ac := b.containers[req.ThreadID]
	b.mu.RUnlock()
	if ac == nil {
		return ControlResponse{OK: false, Error: "container not attached"}
	}
	ac.policy.Update(req.AllowedHosts, req.GatewayHosts)
	return ControlResponse{OK: true}
}

func (b *Broker) listStates() []ContainerStateInfo {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]ContainerStateInfo, 0, len(b.containers))
	for _, ac := range b.containers {
		out = append(out, ContainerStateInfo{
			ThreadID:    ac.threadID,
			ContainerID: ac.containerID,
			Generation:  ac.generation,
		})
	}
	return out
}

// handleExecStdio runs a harness command inside the thread's attached container via
// `/noli/bin/noli-bridge run -- <cmd...>` and relays binary-framed stdin/stdout/stderr/signals/exit-code
// to `noli-container-broker exec-stdio`. Because `noli-bridge run` manages a container process group
// (-pgid) and speaks the same frame protocol, signals hit the exact container process group and
// in-band EOF works identically on Linux, Docker Desktop, and Windows named pipes.
func (b *Broker) handleExecStdio(ctx context.Context, conn net.Conn, br *bufio.Reader, req ControlRequest) {
	b.mu.RLock()
	ac := b.containers[req.ThreadID]
	b.mu.RUnlock()
	if ac == nil {
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: false, Error: "container not attached for thread"})
		return
	}
	if len(req.Cmd) == 0 {
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: false, Error: "cmd is required"})
		return
	}

	execCtx := ctx
	if ac.ctx != nil {
		execCtx = ac.ctx
	}
	wrappedCmd := make([]string, 0, len(req.Cmd)+3)
	wrappedCmd = append(wrappedCmd, "/noli/bin/noli-bridge", "run", "--")
	wrappedCmd = append(wrappedCmd, req.Cmd...)

	execID, err := b.Docker.ExecCreate(execCtx, ac.containerID, ExecCreateConfig{
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
		Tty:          false,
		User:         req.User,
		WorkingDir:   req.WorkingDir,
		Env:          req.Env,
		Cmd:          wrappedCmd,
	})
	if err != nil {
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: false, Error: err.Error()})
		return
	}
	rawExec, execBR, err := b.Docker.ExecStartHijack(execCtx, execID)
	if err != nil {
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: false, Error: err.Error()})
		return
	}
	defer rawExec.Close()

	if err := containerbridge.WriteJSONLine(conn, ControlResponse{OK: true}); err != nil {
		return
	}

	var stubWriteMu sync.Mutex
	writeToStub := func(kind byte, payload []byte) error {
		stubWriteMu.Lock()
		defer stubWriteMu.Unlock()
		return containerbridge.WriteExecFrame(conn, kind, payload)
	}

	var execWriteMu sync.Mutex
	writeToExec := func(kind byte, payload []byte) error {
		execWriteMu.Lock()
		defer execWriteMu.Unlock()
		return containerbridge.WriteExecFrame(rawExec, kind, payload)
	}

	// If the container is detached while exec_stdio is running, signal TERM and close rawExec.
	execDone := make(chan struct{})
	defer close(execDone)
	go func() {
		select {
		case <-execCtx.Done():
			_ = writeToExec(containerbridge.ExecFrameSignal, []byte("TERM"))
			_ = rawExec.Close()
		case <-execDone:
		}
	}()

	var gotExit atomic.Bool
	// Relay stdin / EOF / signal frames from host exec-stdio stub to in-container `noli-bridge run`.
	go func() {
		for {
			kind, payload, err := containerbridge.ReadExecFrame(br)
			if err != nil {
				if !gotExit.Load() {
					_ = writeToExec(containerbridge.ExecFrameSignal, []byte("TERM"))
					_ = rawExec.Close()
				}
				return
			}
			switch kind {
			case containerbridge.ExecFrameStdin, containerbridge.ExecFrameEOF, containerbridge.ExecFrameSignal:
				if err := writeToExec(kind, payload); err != nil {
					return
				}
			}
		}
	}()

	// Demux Docker exec frames: stdout carries `noli-bridge run` binary frames, stderr carries
	// any bridge startup error (forwarded as ExecFrameStderr).
	demux := containerbridge.NewDockerDemuxConn(rawExec, execBR, func(stderr []byte) {
		_ = writeToStub(containerbridge.ExecFrameStderr, stderr)
	})
	for {
		kind, payload, err := containerbridge.ReadExecFrame(demux)
		if err != nil {
			break
		}
		if kind == containerbridge.ExecFrameExit {
			gotExit.Store(true)
		}
		if werr := writeToStub(kind, payload); werr != nil {
			return
		}
		if kind == containerbridge.ExecFrameExit {
			return
		}
	}

	if !gotExit.Load() {
		var codeBuf [4]byte
		binary.BigEndian.PutUint32(codeBuf[:], uint32(1))
		_ = writeToStub(containerbridge.ExecFrameExit, codeBuf[:])
	}
}

type bufferedRWC struct {
	r io.Reader
	w io.Writer
	c io.Closer
}

func (b *bufferedRWC) Read(p []byte) (int, error)  { return b.r.Read(p) }
func (b *bufferedRWC) Write(p []byte) (int, error) { return b.w.Write(p) }
func (b *bufferedRWC) Close() error                { return b.c.Close() }
