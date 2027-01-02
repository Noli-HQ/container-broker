package containerbroker

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
	"github.com/hashicorp/yamux"
)

const (
	fsStatTimeout      = 5 * time.Second
	fsReaddirTimeout   = 10 * time.Second
	fsReadTimeout      = 10 * time.Second
	fsTailReadyTimeout = 5 * time.Second
	fsHandshakeTimeout = 10 * time.Second
)

func (ac *attachedContainer) getFSExecID() string {
	ac.fsMu.Lock()
	defer ac.fsMu.Unlock()
	if ac.fsExecID != "" {
		return ac.fsExecID
	}
	return ac.fsPendingKillExecID
}

func (ac *attachedContainer) closeFSSessionNow() {
	ac.fsMu.Lock()
	if ac.fsIdleTimer != nil {
		ac.fsIdleTimer.Stop()
		ac.fsIdleTimer = nil
	}
	sess := ac.fsSession
	rawConn := ac.fsRawConn
	ac.fsSession = nil
	ac.fsRawConn = nil
	ac.fsExecID = ""
	ac.fsPID = 0
	ac.fsActive = 0
	ac.fsTailActive = 0
	ac.fsGen++
	ac.fsMu.Unlock()

	if sess != nil {
		_ = sess.Close()
	}
	if rawConn != nil {
		_ = rawConn.Close()
	}
}

func (b *Broker) fsIdleTTL() time.Duration {
	if b.FSIdleTTL > 0 {
		return b.FSIdleTTL
	}
	return defaultFSIdleTTL
}

// cleanupFSServeExec ensures a previously closed/stalled fs-serve exec has actually exited before
// allowing respawn (preventing stopped-process leaks under PidsLimit). If closing rawConn didn't
// exit the exec promptly (e.g. SIGSTOP), it invokes best-effort `noli-bridge kill-fs --pid <pid>`
// and waits boundedly for ExecInspect to confirm !Running.
func (b *Broker) cleanupFSServeExec(ctx context.Context, ac *attachedContainer, execID string, pid int) bool {
	if execID == "" {
		return true
	}
	if b.killFSExecHook != nil {
		return b.killFSExecHook(ctx, ac, execID, pid)
	}
	if b.Docker == nil {
		return true
	}

	checkExited := func(wait time.Duration) bool {
		deadline := time.Now().Add(wait)
		for {
			iCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			info, err := b.Docker.ExecInspect(iCtx, execID)
			cancel()
			// Treat ONLY Running==false or Docker HTTP 404 (exec absent) as confirmed exit.
			// Never treat inspect timeout, transport error, or Docker 5xx as exited.
			if (err == nil && !info.Running) || isDockerNotFound(err) {
				return true
			}
			if time.Now().After(deadline) {
				return false
			}
			time.Sleep(25 * time.Millisecond)
		}
	}

	fastWait := b.fsCleanupFastWait
	if fastWait <= 0 {
		fastWait = 250 * time.Millisecond
	}
	killWait := b.fsCleanupKillWait
	if killWait <= 0 {
		killWait = 1500 * time.Millisecond
	}

	// Fast path: normal EOF already terminated fs-serve.
	if checkExited(fastWait) {
		return true
	}

	// Stalled / SIGSTOP'd fs-serve still running: send targeted SIGKILL inside container PID namespace.
	if pid > 1 && ac != nil && ac.containerID != "" && ac.harnessUser != "" {
		kCtx, kCancel := context.WithTimeout(context.Background(), 2*time.Second)
		killExecID, err := b.Docker.ExecCreate(kCtx, ac.containerID, ExecCreateConfig{
			AttachStdin:  false,
			AttachStdout: true,
			AttachStderr: true,
			Tty:          false,
			User:         ac.harnessUser,
			Cmd:          []string{"/noli/bin/noli-bridge", "kill-fs", "--pid", strconv.Itoa(pid)},
		})
		if err == nil {
			if kConn, kBR, serr := b.Docker.ExecStartHijack(kCtx, killExecID); serr == nil {
				_ = kConn.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = io.Copy(io.Discard, io.LimitReader(kBR, 4096))
				_ = kConn.Close()
			}
		}
		kCancel()
	}

	return checkExited(killWait)
}

// acquireFSSession lazily spawns at most one noli-bridge fs-serve exec per attachedContainer
// (single-flight), enforces MaxFSStreams (and optional MaxFSTailStreams) BEFORE opening yamux
// streams, serializes stalled-exec cleanup under the single-flight gate, and refuses respawn
// while an unresolved old exec is still running.
func (b *Broker) acquireFSSession(ctx context.Context, ac *attachedContainer, isFollowTail bool) (*yamux.Session, uint64, func(), string, error) {
	if ac.harnessUser == "" || validateHarnessUser(ac.harnessUser, ac.bridgeUID) != nil {
		return nil, 0, nil, "invalid_harness_user", errors.New("container has no valid harness_user")
	}

	for {
		ac.fsMu.Lock()
		if ac.ctx != nil && ac.ctx.Err() != nil {
			ac.fsMu.Unlock()
			return nil, 0, nil, "not_attached", errors.New("container detached")
		}
		if ac.fsSession != nil && !ac.fsSession.IsClosed() {
			if ac.fsActive >= containerbridge.MaxFSStreams {
				ac.fsMu.Unlock()
				return nil, 0, nil, "stream_limit_exceeded", errors.New("too many concurrent fs streams")
			}
			if isFollowTail && ac.fsTailActive >= containerbridge.MaxFSTailStreams {
				ac.fsMu.Unlock()
				return nil, 0, nil, "tail_limit_exceeded", errors.New("too many concurrent fs_tail streams")
			}
			if ac.fsIdleTimer != nil {
				ac.fsIdleTimer.Stop()
				ac.fsIdleTimer = nil
			}
			ac.fsActive++
			if isFollowTail {
				ac.fsTailActive++
			}
			sess := ac.fsSession
			gen := ac.fsGen
			ac.fsMu.Unlock()
			return sess, gen, func() { b.releaseFSSession(ac, gen, isFollowTail) }, "", nil
		}
		if ac.fsStarting != nil {
			waitCh := ac.fsStarting
			ac.fsMu.Unlock()
			var acDone <-chan struct{}
			if ac.ctx != nil {
				acDone = ac.ctx.Done()
			}
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, 0, nil, "fs_timeout", ctx.Err()
			case <-acDone:
				return nil, 0, nil, "not_attached", errors.New("container detached")
			}
		}

		// Clean up any closed stale fsSession or unresolved pending-kill exec under the single-flight gate.
		staleSess := ac.fsSession
		staleRaw := ac.fsRawConn
		staleExecID := ac.fsExecID
		stalePID := ac.fsPID
		if staleExecID == "" {
			staleExecID = ac.fsPendingKillExecID
			stalePID = ac.fsPendingKillPID
		}
		ac.fsSession = nil
		ac.fsRawConn = nil
		ac.fsExecID = ""
		ac.fsPID = 0
		ac.fsActive = 0
		ac.fsTailActive = 0
		if ac.fsIdleTimer != nil {
			ac.fsIdleTimer.Stop()
			ac.fsIdleTimer = nil
		}

		starting := make(chan struct{})
		ac.fsStarting = starting
		nextGen := ac.fsGen + 1
		ac.fsMu.Unlock()

		if staleSess != nil {
			_ = staleSess.Close()
		}
		if staleRaw != nil {
			_ = staleRaw.Close()
		}

		spawnCtx := ctx
		if ac.ctx != nil {
			spawnCtx = ac.ctx
		}

		// Amendment #5: verify old exec has exited (killing if SIGSTOP'd) BEFORE respawning.
		if staleExecID != "" {
			if !b.cleanupFSServeExec(spawnCtx, ac, staleExecID, stalePID) {
				ac.fsMu.Lock()
				ac.fsPendingKillExecID = staleExecID
				ac.fsPendingKillPID = stalePID
				ac.fsStarting = nil
				close(starting)
				ac.fsMu.Unlock()
				return nil, 0, nil, "fs_cleanup_pending", errors.New("previous fs-serve process still running; refusing respawn")
			}
			ac.fsMu.Lock()
			if ac.fsPendingKillExecID == staleExecID {
				ac.fsPendingKillExecID = ""
				ac.fsPendingKillPID = 0
			}
			ac.fsMu.Unlock()
		}

		execID, pid, sess, rawConn, err := b.spawnFSServe(spawnCtx, ac)
		if err != nil {
			// Retain any created startup execID in fsPendingKillExecID under the active fsStarting gate
			// if it has not confirmed exit (e.g. stalled before BridgeHello), refusing respawn until exit.
			if execID != "" {
				exited := b.cleanupFSServeExec(context.Background(), ac, execID, pid)
				ac.fsMu.Lock()
				if !exited {
					ac.fsPendingKillExecID = execID
					ac.fsPendingKillPID = pid
				}
				ac.fsStarting = nil
				close(starting)
				ac.fsMu.Unlock()
				if !exited {
					return nil, 0, nil, "fs_cleanup_pending", fmt.Errorf("fs-serve startup failed and exec %s still running: %w", execID, err)
				}
				return nil, 0, nil, "fs_unavailable", err
			}
			ac.fsMu.Lock()
			ac.fsStarting = nil
			close(starting)
			ac.fsMu.Unlock()
			return nil, 0, nil, "fs_unavailable", err
		}

		ac.fsMu.Lock()
		if ac.ctx != nil && ac.ctx.Err() != nil {
			ac.fsMu.Unlock()
			_ = sess.Close()
			if rawConn != nil {
				_ = rawConn.Close()
			}
			exited := b.cleanupFSServeExec(context.Background(), ac, execID, pid)
			ac.fsMu.Lock()
			if !exited {
				ac.fsPendingKillExecID = execID
				ac.fsPendingKillPID = pid
			}
			ac.fsStarting = nil
			close(starting)
			ac.fsMu.Unlock()
			return nil, 0, nil, "not_attached", errors.New("container detached during fs-serve startup")
		}
		ac.fsSession = sess
		ac.fsRawConn = rawConn
		ac.fsExecID = execID
		ac.fsPID = pid
		ac.fsGen = nextGen
		ac.fsActive = 1
		if isFollowTail {
			ac.fsTailActive = 1
		}
		ac.fsStarting = nil
		close(starting)
		ac.fsMu.Unlock()
		return sess, nextGen, func() { b.releaseFSSession(ac, nextGen, isFollowTail) }, "", nil
	}
}

func (b *Broker) releaseFSSession(ac *attachedContainer, gen uint64, isFollowTail bool) {
	ac.fsMu.Lock()
	if ac.fsGen == gen {
		if ac.fsActive > 0 {
			ac.fsActive--
		}
		if isFollowTail && ac.fsTailActive > 0 {
			ac.fsTailActive--
		}
		if ac.fsActive == 0 && ac.fsSession != nil {
			if ac.fsIdleTimer != nil {
				ac.fsIdleTimer.Stop()
			}
			ttl := b.fsIdleTTL()
			ac.fsIdleTimer = time.AfterFunc(ttl, func() {
				b.reapFSIfIdle(ac, gen)
			})
		}
	}
	ac.fsMu.Unlock()
}

func (b *Broker) reapFSIfIdle(ac *attachedContainer, gen uint64) {
	ac.fsMu.Lock()
	if ac.fsGen != gen || ac.fsActive != 0 || ac.fsSession == nil {
		ac.fsMu.Unlock()
		return
	}
	if ac.fsStarting != nil {
		// Another startup/cleanup owns the single-flight gate.
		ac.fsMu.Unlock()
		return
	}
	sess := ac.fsSession
	rawConn := ac.fsRawConn
	execID := ac.fsExecID
	pid := ac.fsPID
	ac.fsSession = nil
	ac.fsRawConn = nil
	ac.fsExecID = ""
	ac.fsPID = 0
	ac.fsIdleTimer = nil
	ac.fsGen++
	ac.fsPendingKillExecID = execID
	ac.fsPendingKillPID = pid
	var cleanupGate chan struct{}
	if execID != "" {
		cleanupGate = make(chan struct{})
		ac.fsStarting = cleanupGate
	}
	ac.fsMu.Unlock()

	_ = sess.Close()
	if rawConn != nil {
		_ = rawConn.Close()
	}
	if cleanupGate != nil {
		exited := b.cleanupFSServeExec(context.Background(), ac, execID, pid)
		ac.fsMu.Lock()
		if exited && ac.fsPendingKillExecID == execID {
			ac.fsPendingKillExecID = ""
			ac.fsPendingKillPID = 0
		}
		ac.fsStarting = nil
		close(cleanupGate)
		ac.fsMu.Unlock()
	}
}

// invalidateFSSession tears down a stalled/broken fs-serve session (e.g. same-UID SIGSTOP),
// closes both the yamux session and underlying Docker hijacked connection, and serializes
// bounded kill/wait cleanup under the FS single-flight gate (Amendment #5).
func (b *Broker) invalidateFSSession(ac *attachedContainer, gen uint64) {
	ac.fsMu.Lock()
	if ac.fsGen != gen || ac.fsSession == nil {
		ac.fsMu.Unlock()
		return
	}
	if ac.fsIdleTimer != nil {
		ac.fsIdleTimer.Stop()
		ac.fsIdleTimer = nil
	}
	sess := ac.fsSession
	rawConn := ac.fsRawConn
	execID := ac.fsExecID
	pid := ac.fsPID
	ac.fsSession = nil
	ac.fsRawConn = nil
	ac.fsExecID = ""
	ac.fsPID = 0
	ac.fsActive = 0
	ac.fsTailActive = 0
	ac.fsGen++
	ac.fsPendingKillExecID = execID
	ac.fsPendingKillPID = pid

	// Serialize cleanup under fsStarting if no startup/cleanup is already holding it.
	var cleanupGate chan struct{}
	if execID != "" && ac.fsStarting == nil {
		cleanupGate = make(chan struct{})
		ac.fsStarting = cleanupGate
	}
	ac.fsMu.Unlock()

	_ = sess.Close()
	if rawConn != nil {
		_ = rawConn.Close()
	}

	if cleanupGate != nil {
		exited := b.cleanupFSServeExec(context.Background(), ac, execID, pid)
		ac.fsMu.Lock()
		if exited && ac.fsPendingKillExecID == execID {
			ac.fsPendingKillExecID = ""
			ac.fsPendingKillPID = 0
		}
		ac.fsStarting = nil
		close(cleanupGate)
		ac.fsMu.Unlock()
	}
}

func (b *Broker) spawnFSServe(ctx context.Context, ac *attachedContainer) (string, int, *yamux.Session, io.Closer, error) {
	if b.spawnFSServeHook != nil {
		return b.spawnFSServeHook(ctx, ac)
	}
	if b.Docker == nil {
		return "", 0, nil, nil, errors.New("docker client unavailable")
	}

	rootNames := make([]string, 0, len(ac.fsRoots))
	for name := range ac.fsRoots {
		rootNames = append(rootNames, name)
	}
	sort.Strings(rootNames)

	cmd := make([]string, 0, 2+2*len(rootNames))
	cmd = append(cmd, "/noli/bin/noli-bridge", "fs-serve")
	for _, name := range rootNames {
		cmd = append(cmd, "--root", name+"="+ac.fsRoots[name])
	}

	execID, err := b.Docker.ExecCreate(ctx, ac.containerID, ExecCreateConfig{
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
		Tty:          false,
		User:         ac.harnessUser,
		Cmd:          cmd,
	})
	if err != nil {
		return "", 0, nil, nil, fmt.Errorf("create fs-serve exec: %w", err)
	}
	rawConn, br, err := b.Docker.ExecStartHijack(ctx, execID)
	if err != nil {
		return execID, 0, nil, nil, fmt.Errorf("start fs-serve exec: %w", err)
	}

	_ = rawConn.SetDeadline(time.Now().Add(fsHandshakeTimeout))
	demux := containerbridge.NewDockerDemuxConn(rawConn, br, nil)
	if err := containerbridge.WriteJSONLine(demux, containerbridge.BrokerHello{
		ProtocolVersion: containerbridge.BridgeProtocolVersion,
		Lane:            containerbridge.LaneFS,
		Generation:      ac.generation,
		BrokerVersion:   b.Version,
	}); err != nil {
		_ = demux.Close()
		return execID, 0, nil, nil, fmt.Errorf("send fs-serve broker hello: %w", err)
	}
	helloBR := bufio.NewReaderSize(demux, 8*1024)
	var hello containerbridge.BridgeHello
	if err := containerbridge.ReadJSONLine(helloBR, containerbridge.MaxHelloLineBytes, &hello); err != nil {
		_ = demux.Close()
		return execID, 0, nil, nil, fmt.Errorf("read fs-serve bridge hello: %w", err)
	}
	_ = rawConn.SetDeadline(time.Time{})

	if hello.Error != "" {
		_ = demux.Close()
		return execID, hello.PID, nil, nil, fmt.Errorf("fs-serve error (%s): %s", hello.ErrorCode, hello.Error)
	}
	if hello.ProtocolVersion != containerbridge.BridgeProtocolVersion {
		_ = demux.Close()
		return execID, hello.PID, nil, nil, fmt.Errorf("fs-serve protocol version %d != required %d", hello.ProtocolVersion, containerbridge.BridgeProtocolVersion)
	}

	rwc := &bufferedRWC{r: helloBR, w: demux, c: demux}
	sess, err := yamux.Client(rwc, containerbridge.YamuxConfig())
	if err != nil {
		_ = demux.Close()
		return execID, hello.PID, nil, nil, fmt.Errorf("start fs-serve yamux: %w", err)
	}
	return execID, hello.PID, sess, rawConn, nil
}

func (b *Broker) lookupFSContainer(threadID, root string) (*attachedContainer, string, error) {
	b.mu.RLock()
	ac := b.containers[threadID]
	b.mu.RUnlock()
	if ac == nil {
		return nil, "not_attached", errors.New("container not attached")
	}
	if ac.harnessUser == "" || validateHarnessUser(ac.harnessUser, ac.bridgeUID) != nil {
		return nil, "invalid_harness_user", errors.New("container has no valid harness_user")
	}
	if root == "" {
		return nil, "invalid_request", errors.New("root is required")
	}
	if _, ok := ac.fsRoots[root]; !ok {
		return nil, "unknown_root", fmt.Errorf("unknown root %q", root)
	}
	return ac, "", nil
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (b *Broker) openFSStream(
	ctx context.Context,
	ac *attachedContainer,
	kind containerbridge.StreamKind,
	timeout time.Duration,
	isFollowTail bool,
) (*yamux.Stream, uint64, func(), string, error) {
	sess, gen, release, code, err := b.acquireFSSession(ctx, ac, isFollowTail)
	if err != nil {
		return nil, 0, nil, code, err
	}
	st, err := sess.OpenStream()
	if err != nil {
		release()
		b.invalidateFSSession(ac, gen)
		return nil, 0, nil, "fs_unavailable", err
	}
	if timeout > 0 {
		_ = st.SetDeadline(time.Now().Add(timeout))
	}
	if err := containerbridge.WriteStreamHeader(st, containerbridge.StreamHeader{Kind: kind}); err != nil {
		_ = st.SetReadDeadline(time.Now())
		_ = st.Close()
		release()
		b.invalidateFSSession(ac, gen)
		return nil, 0, nil, "fs_timeout", err
	}
	return st, gen, release, "", nil
}

func (b *Broker) handleFSStat(ctx context.Context, conn net.Conn, req ControlRequest) {
	ac, code, err := b.lookupFSContainer(req.ThreadID, req.Root)
	if err != nil {
		_ = containerbridge.WriteJSONLine(conn, containerbridge.FSStatResponse{OK: false, ErrorCode: code, Error: err.Error()})
		return
	}
	if _, err := containerbridge.ValidateRelativePath(req.Path); err != nil {
		_ = containerbridge.WriteJSONLine(conn, containerbridge.FSStatResponse{OK: false, ErrorCode: "invalid_path", Error: err.Error()})
		return
	}

	st, gen, release, code, err := b.openFSStream(ctx, ac, containerbridge.StreamKindFSStat, fsStatTimeout, false)
	if err != nil {
		_ = containerbridge.WriteJSONLine(conn, containerbridge.FSStatResponse{OK: false, ErrorCode: code, Error: err.Error()})
		return
	}
	defer release()
	defer st.Close()

	if err := containerbridge.WriteJSONLine(st, containerbridge.FSStatRequest{
		Root: req.Root,
		Path: req.Path,
	}); err != nil {
		_ = st.SetReadDeadline(time.Now())
		b.invalidateFSSession(ac, gen)
		_ = containerbridge.WriteJSONLine(conn, containerbridge.FSStatResponse{OK: false, ErrorCode: "fs_timeout", Error: err.Error()})
		return
	}

	stBR := bufio.NewReaderSize(st, 8*1024)
	var resp containerbridge.FSStatResponse
	if err := containerbridge.ReadJSONLine(stBR, 16*1024, &resp); err != nil {
		_ = st.SetReadDeadline(time.Now())
		b.invalidateFSSession(ac, gen)
		errCode := "fs_error"
		if isTimeoutErr(err) {
			errCode = "fs_timeout"
		}
		_ = containerbridge.WriteJSONLine(conn, containerbridge.FSStatResponse{OK: false, ErrorCode: errCode, Error: err.Error()})
		return
	}
	_ = containerbridge.WriteJSONLine(conn, resp)
}

func (b *Broker) handleFSReaddir(ctx context.Context, conn net.Conn, req ControlRequest) {
	ac, code, err := b.lookupFSContainer(req.ThreadID, req.Root)
	if err != nil {
		_ = containerbridge.WriteJSONLine(conn, containerbridge.FSReaddirResponse{OK: false, ErrorCode: code, Error: err.Error(), Entries: []containerbridge.FSDirEntry{}})
		return
	}
	if _, err := containerbridge.ValidateRelativePath(req.Path); err != nil {
		_ = containerbridge.WriteJSONLine(conn, containerbridge.FSReaddirResponse{OK: false, ErrorCode: "invalid_path", Error: err.Error(), Entries: []containerbridge.FSDirEntry{}})
		return
	}

	maxEntries := req.MaxEntries
	if maxEntries <= 0 {
		maxEntries = containerbridge.DefaultFSReaddirEntries
	}
	if maxEntries > containerbridge.MaxFSReaddirEntries {
		maxEntries = containerbridge.MaxFSReaddirEntries
	}

	st, gen, release, code, err := b.openFSStream(ctx, ac, containerbridge.StreamKindFSReaddir, fsReaddirTimeout, false)
	if err != nil {
		_ = containerbridge.WriteJSONLine(conn, containerbridge.FSReaddirResponse{OK: false, ErrorCode: code, Error: err.Error(), Entries: []containerbridge.FSDirEntry{}})
		return
	}
	defer release()
	defer st.Close()

	if err := containerbridge.WriteJSONLine(st, containerbridge.FSReaddirRequest{
		Root:        req.Root,
		Path:        req.Path,
		Cursor:      req.Cursor,
		MaxEntries:  maxEntries,
		StatEntries: req.StatEntries,
	}); err != nil {
		_ = st.SetReadDeadline(time.Now())
		b.invalidateFSSession(ac, gen)
		_ = containerbridge.WriteJSONLine(conn, containerbridge.FSReaddirResponse{OK: false, ErrorCode: "fs_timeout", Error: err.Error(), Entries: []containerbridge.FSDirEntry{}})
		return
	}

	stBR := bufio.NewReaderSize(st, 32*1024)
	var resp containerbridge.FSReaddirResponse
	if err := containerbridge.ReadJSONLine(stBR, containerbridge.MaxFSReaddirResponseBytes, &resp); err != nil {
		_ = st.SetReadDeadline(time.Now())
		b.invalidateFSSession(ac, gen)
		errCode := "fs_error"
		if isTimeoutErr(err) {
			errCode = "fs_timeout"
		}
		_ = containerbridge.WriteJSONLine(conn, containerbridge.FSReaddirResponse{OK: false, ErrorCode: errCode, Error: err.Error(), Entries: []containerbridge.FSDirEntry{}})
		return
	}

	// Normalize Entries to a non-nil empty slice BEFORE checking resp.OK so error responses never emit "entries":null.
	if resp.Entries == nil {
		resp.Entries = []containerbridge.FSDirEntry{}
	}

	// Host-side untrusted-output sanitization: validate every returned entry name and count.
	if resp.OK {
		if len(resp.Entries) > maxEntries {
			b.invalidateFSSession(ac, gen)
			_ = containerbridge.WriteJSONLine(conn, containerbridge.FSReaddirResponse{
				OK:        false,
				ErrorCode: "invalid_bridge_response",
				Error:     "fs-serve returned more directory entries than requested",
				Entries:   []containerbridge.FSDirEntry{},
			})
			return
		}
		for _, de := range resp.Entries {
			if err := containerbridge.ValidateSingleSegment(de.Name); err != nil {
				b.invalidateFSSession(ac, gen)
				_ = containerbridge.WriteJSONLine(conn, containerbridge.FSReaddirResponse{
					OK:        false,
					ErrorCode: "invalid_bridge_response",
					Error:     "fs-serve returned invalid directory entry name",
					Entries:   []containerbridge.FSDirEntry{},
				})
				return
			}
		}
	}
	_ = containerbridge.WriteJSONLine(conn, resp)
}

func (b *Broker) handleFSRead(ctx context.Context, conn net.Conn, req ControlRequest) {
	ac, code, err := b.lookupFSContainer(req.ThreadID, req.Root)
	if err != nil {
		_ = containerbridge.WriteJSONLine(conn, containerbridge.FSReadHeader{OK: false, ErrorCode: code, Error: err.Error()})
		return
	}
	if _, err := containerbridge.ValidateRelativePath(req.Path); err != nil {
		_ = containerbridge.WriteJSONLine(conn, containerbridge.FSReadHeader{OK: false, ErrorCode: "invalid_path", Error: err.Error()})
		return
	}
	var offset int64
	if req.Offset != nil {
		offset = *req.Offset
		if offset < 0 {
			_ = containerbridge.WriteJSONLine(conn, containerbridge.FSReadHeader{OK: false, ErrorCode: "invalid_argument", Error: "offset must be >= 0"})
			return
		}
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = containerbridge.DefaultFSReadBytes
	}
	if maxBytes > containerbridge.MaxFSReadBytes {
		maxBytes = containerbridge.MaxFSReadBytes
	}

	st, gen, release, code, err := b.openFSStream(ctx, ac, containerbridge.StreamKindFSRead, fsReadTimeout, false)
	if err != nil {
		_ = containerbridge.WriteJSONLine(conn, containerbridge.FSReadHeader{OK: false, ErrorCode: code, Error: err.Error()})
		return
	}
	defer release()
	defer st.Close()

	if err := containerbridge.WriteJSONLine(st, containerbridge.FSReadRequest{
		Root:     req.Root,
		Path:     req.Path,
		Offset:   offset,
		MaxBytes: maxBytes,
	}); err != nil {
		_ = st.SetReadDeadline(time.Now())
		b.invalidateFSSession(ac, gen)
		_ = containerbridge.WriteJSONLine(conn, containerbridge.FSReadHeader{OK: false, ErrorCode: "fs_timeout", Error: err.Error()})
		return
	}

	stBR := bufio.NewReaderSize(st, 32*1024)
	var hdr containerbridge.FSReadHeader
	if err := containerbridge.ReadJSONLine(stBR, containerbridge.MaxFSReadHeaderBytes, &hdr); err != nil {
		_ = st.SetReadDeadline(time.Now())
		b.invalidateFSSession(ac, gen)
		errCode := "fs_error"
		if isTimeoutErr(err) {
			errCode = "fs_timeout"
		}
		_ = containerbridge.WriteJSONLine(conn, containerbridge.FSReadHeader{OK: false, ErrorCode: errCode, Error: err.Error()})
		return
	}
	if !hdr.OK {
		_ = containerbridge.WriteJSONLine(conn, hdr)
		return
	}

	// Host-side untrusted-output sanitization: enforce 0 <= BytesRead <= requested maxBytes <= 1 MiB.
	if hdr.BytesRead < 0 || hdr.BytesRead > maxBytes || hdr.BytesRead > containerbridge.MaxFSReadBytes {
		b.invalidateFSSession(ac, gen)
		_ = containerbridge.WriteJSONLine(conn, containerbridge.FSReadHeader{
			OK:        false,
			ErrorCode: "invalid_bridge_response",
			Error:     "fs-serve returned out-of-range bytes_read",
		})
		return
	}

	if err := containerbridge.WriteJSONLine(conn, hdr); err != nil {
		return
	}
	if hdr.BytesRead > 0 {
		// Amendment #7: ALWAYS copy raw payload bytes from stBR (NOT st directly) so buffered bytes after \n are preserved!
		if _, err := io.CopyN(conn, stBR, int64(hdr.BytesRead)); err != nil {
			_ = st.SetReadDeadline(time.Now())
			if isTimeoutErr(err) {
				b.invalidateFSSession(ac, gen)
			}
			return
		}
	}
}

func validateTailEvent(ev containerbridge.FSTailEvent, maxChunkBytes int) error {
	if !ev.OK {
		return nil
	}
	if ev.Event != "chunk" && ev.Event != "reset" {
		return fmt.Errorf("invalid fs_tail event %q", ev.Event)
	}
	if ev.Reason != "" && ev.Reason != "truncated" && ev.Reason != "replaced" {
		return fmt.Errorf("invalid fs_tail reason %q", ev.Reason)
	}
	if ev.BytesRead < 0 || ev.BytesRead > maxChunkBytes {
		return fmt.Errorf("fs_tail bytes_read %d out of range", ev.BytesRead)
	}
	if ev.DataBase64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(ev.DataBase64)
		if err != nil {
			return fmt.Errorf("invalid fs_tail base64: %w", err)
		}
		if len(decoded) > maxChunkBytes || len(decoded) != ev.BytesRead {
			return errors.New("fs_tail decoded length mismatch")
		}
	} else if ev.BytesRead != 0 {
		return errors.New("fs_tail missing data_base64 for non-zero bytes_read")
	}
	return nil
}

func (b *Broker) handleFSTail(ctx context.Context, conn net.Conn, req ControlRequest) {
	ac, code, err := b.lookupFSContainer(req.ThreadID, req.Root)
	if err != nil {
		_ = writeControlJSONBounded(ctx, nil, conn, containerbridge.FSTailEvent{OK: false, ErrorCode: code, Error: err.Error()})
		return
	}
	if _, err := containerbridge.ValidateRelativePath(req.Path); err != nil {
		_ = writeControlJSONBounded(ctx, nil, conn, containerbridge.FSTailEvent{OK: false, ErrorCode: "invalid_path", Error: err.Error()})
		return
	}

	maxChunk := req.MaxBytes
	if req.Follow {
		if maxChunk <= 0 || maxChunk > containerbridge.MaxFSTailStreamChunkBytes {
			maxChunk = containerbridge.MaxFSTailStreamChunkBytes
		}
	} else {
		if maxChunk <= 0 || maxChunk > containerbridge.MaxFSTailOneShotBytes {
			maxChunk = containerbridge.MaxFSTailOneShotBytes
		}
	}

	st, gen, release, code, err := b.openFSStream(ctx, ac, containerbridge.StreamKindFSTail, fsTailReadyTimeout, req.Follow)
	if err != nil {
		_ = writeControlJSONBounded(ctx, nil, conn, containerbridge.FSTailEvent{OK: false, ErrorCode: code, Error: err.Error()})
		return
	}
	defer release()
	defer st.Close()

	if err := containerbridge.WriteJSONLine(st, containerbridge.FSTailRequest{
		Root:          req.Root,
		Path:          req.Path,
		Offset:        req.Offset,
		FromEndBytes:  req.FromEndBytes,
		ExpectedIno:   req.ExpectedIno,
		MaxBytes:      maxChunk,
		Follow:        req.Follow,
		MaxDurationMs: req.MaxDurationMs,
	}); err != nil {
		_ = st.SetReadDeadline(time.Now())
		b.invalidateFSSession(ac, gen)
		_ = writeControlJSONBounded(ctx, nil, conn, containerbridge.FSTailEvent{OK: false, ErrorCode: "fs_timeout", Error: err.Error()})
		return
	}

	stBR := bufio.NewReaderSize(st, 32*1024)
	if !req.Follow {
		var ev containerbridge.FSTailEvent
		if err := containerbridge.ReadJSONLine(stBR, containerbridge.MaxFSTailOneShotLineBytes, &ev); err != nil {
			_ = st.SetReadDeadline(time.Now())
			b.invalidateFSSession(ac, gen)
			errCode := "fs_error"
			if isTimeoutErr(err) {
				errCode = "fs_timeout"
			}
			_ = writeControlJSONBounded(ctx, nil, conn, containerbridge.FSTailEvent{OK: false, ErrorCode: errCode, Error: err.Error()})
			return
		}
		if err := validateTailEvent(ev, maxChunk); err != nil {
			b.invalidateFSSession(ac, gen)
			_ = writeControlJSONBounded(ctx, nil, conn, containerbridge.FSTailEvent{OK: false, ErrorCode: "invalid_bridge_response", Error: err.Error()})
			return
		}
		_ = writeControlJSONBounded(ctx, nil, conn, ev)
		return
	}

	// Streaming follow:true — read initial ready/error line within fsTailReadyTimeout (5s).
	var ack containerbridge.FSTailEvent
	if err := containerbridge.ReadJSONLine(stBR, 16*1024, &ack); err != nil {
		_ = st.SetReadDeadline(time.Now())
		b.invalidateFSSession(ac, gen)
		errCode := "fs_error"
		if isTimeoutErr(err) {
			errCode = "fs_timeout"
		}
		_ = writeControlJSONBounded(ctx, nil, conn, containerbridge.FSTailEvent{OK: false, ErrorCode: errCode, Error: err.Error()})
		return
	}
	if !ack.OK {
		_ = writeControlJSONBounded(ctx, nil, conn, ack)
		return
	}
	_ = st.SetDeadline(time.Time{})

	// Enforce max_duration_ms, client disconnect, ctx cancel, and container detach via immediate
	// deadlines on BOTH st (yamux Read) AND conn (stalled/non-reading control client Write).
	maxDur := containerbridge.ClampFSTailDuration(req.MaxDurationMs)
	streamDone := make(chan struct{})
	var canceled atomic.Bool
	interruptBoth := func() {
		canceled.Store(true)
		_ = st.SetReadDeadline(time.Now())
		_ = st.Close()
		_ = conn.SetWriteDeadline(time.Now())
	}

	durTimer := time.AfterFunc(maxDur, interruptBoth)
	defer durTimer.Stop()

	var acDone <-chan struct{}
	if ac.ctx != nil {
		acDone = ac.ctx.Done()
	}
	cancelDone := make(chan struct{})
	go func() {
		defer close(cancelDone)
		select {
		case <-ctx.Done():
			interruptBoth()
		case <-acDone:
			interruptBoth()
		case <-streamDone:
		}
	}()
	defer func() {
		close(streamDone)
		<-cancelDone
	}()

	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		var one [1]byte
		_, _ = conn.Read(one[:])
		interruptBoth()
	}()
	defer func() {
		_ = conn.SetReadDeadline(time.Now())
		<-watchDone
	}()

	if err := writeControlJSONBounded(ctx, &canceled, conn, struct {
		OK bool `json:"ok"`
	}{OK: true}); err != nil {
		interruptBoth()
		return
	}

	for {
		var ev containerbridge.FSTailEvent
		if err := containerbridge.ReadJSONLine(stBR, containerbridge.MaxFSTailStreamLineBytes, &ev); err != nil {
			return
		}
		if err := validateTailEvent(ev, maxChunk); err != nil {
			b.invalidateFSSession(ac, gen)
			return
		}
		if err := writeControlJSONBounded(ctx, &canceled, conn, ev); err != nil {
			interruptBoth()
			return
		}
		if !ev.OK {
			return
		}
	}
}
