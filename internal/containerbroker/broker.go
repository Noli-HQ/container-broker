package containerbroker

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
	"github.com/hashicorp/yamux"
)

const (
	defaultBridgeUser                   = "65532:1000"
	reservedBridgeUID            uint64 = 65532
	defaultFSIdleTTL                    = 60 * time.Second
	streamHeaderTimeout                 = 5 * time.Second
	heartbeatInterval                   = 15 * time.Second
	heartbeatPingLimit                  = 10 * time.Second
	maxControlRequestLineBytes          = 512 * 1024
	maxBrokerExecStdinQueueBytes        = 16 * 1024 * 1024
	defaultExecFrameWriteTimeout        = 15 * time.Second
	defaultBulkBackoffBase              = 100 * time.Millisecond
	maxBulkBackoff                      = 5 * time.Second

	// Flow-controlled exec: how much stdin may sit in the bridge, and in the broker, unconsumed.
	// Signals and resizes overtake all of it.
	execStdinWindowBytes    = 4 * 1024 * 1024
	execStdinHighWaterBytes = 4 * 1024 * 1024
	execOutputAckBytes      = containerbridge.ExecOutputWindowBytes / 4
	execClientProbeInterval = 2 * time.Second
	execClientProbeTimeout  = 1 * time.Second
)

// ControlRequest is the single JSON line sent by Node or `noli-container-broker exec-stdio`
// over the owner-only broker control socket.
//
// Host Node streaming handoff contract (`openControlStream` for `exec_stdio`, `fs_read`, `fs_tail`,
// `dial_local`): Node MUST call `socket.pause()` BEFORE removing handshake listeners and calling
// `socket.unshift(rest)`, handing off the paused socket so flowing-mode reads never drop binary
// payload bytes that arrived in the same read as the ControlResponse/FSReadHeader JSON line.
type ControlRequest struct {
	Op          string `json:"op"`
	ThreadID    string `json:"thread_id,omitempty"`
	ContainerID string `json:"container_id,omitempty"`
	// Generation is a pointer so dial_local can tell an omitted generation from 0. Ops that always
	// treated the two alike read it through generation().
	Generation   *int64            `json:"generation,omitempty"`
	BridgeUser   string            `json:"bridge_user,omitempty"`
	HarnessUser  string            `json:"harness_user,omitempty"`
	FSRoots      map[string]string `json:"fs_roots,omitempty"`
	AllowedHosts []string          `json:"allowed_hosts,omitempty"`
	GatewayHosts []string          `json:"gateway_hosts,omitempty"`
	GitHosts     []string          `json:"git_hosts,omitempty"`

	// For exec_stdio (non-TTY and --tty):
	User       string   `json:"user,omitempty"`
	WorkingDir string   `json:"working_dir,omitempty"`
	Env        []string `json:"env,omitempty"`
	Cmd        []string `json:"cmd,omitempty"`
	TTY        bool     `json:"tty,omitempty"`
	Cols       int      `json:"cols,omitempty"`
	Rows       int      `json:"rows,omitempty"`

	// For dial_local / preview_bind / preview_unbind:
	Port int `json:"port,omitempty"`

	// For attach / update_policy: per-thread Git settings for restricted Mesh execs (restrictedGitEnv).
	// Omitted keeps the current set and an empty list clears it.
	RestrictedEnv []string `json:"restricted_env,omitempty"`

	// For model_revoke. Empty revokes every model server of the thread.
	ServerID string `json:"server_id,omitempty"`

	// For c2c_bind / c2c_unbind. Generations are pointers so an omitted one is never read as 0.
	GrantID          string `json:"grant_id,omitempty"`
	Mode             string `json:"mode,omitempty"`
	SourceThreadID   string `json:"source_thread_id,omitempty"`
	SourceGeneration *int64 `json:"source_generation,omitempty"`
	TargetThreadID   string `json:"target_thread_id,omitempty"`
	TargetGeneration *int64 `json:"target_generation,omitempty"`
	TargetPort       int    `json:"target_port,omitempty"`
	MeshC2CEndpoint  string `json:"mesh_c2c_endpoint,omitempty"`

	// For fs_stat / fs_readdir / fs_read / fs_tail:
	Root          string  `json:"root,omitempty"`
	Path          string  `json:"path,omitempty"`
	Cursor        string  `json:"cursor,omitempty"`
	MaxEntries    int     `json:"max_entries,omitempty"`
	StatEntries   bool    `json:"stat_entries,omitempty"`
	Offset        *int64  `json:"offset,omitempty"`
	FromEndBytes  *int64  `json:"from_end_bytes,omitempty"`
	ExpectedIno   *uint64 `json:"expected_ino,omitempty"`
	MaxBytes      int     `json:"max_bytes,omitempty"`
	Follow        bool    `json:"follow,omitempty"`
	MaxDurationMs int64   `json:"max_duration_ms,omitempty"`
}

func (r ControlRequest) generation() int64 {
	if r.Generation == nil {
		return 0
	}
	return *r.Generation
}

type PreviewBindingInfo struct {
	ThreadID      string `json:"thread_id"`
	ContainerPort int    `json:"container_port"`
	Host          string `json:"host"`
	HostPort      int    `json:"host_port"`
	URL           string `json:"url"`
}

type ControlResponse struct {
	OK                bool                 `json:"ok"`
	Error             string               `json:"error,omitempty"`
	ErrorCode         string               `json:"error_code,omitempty"`
	Version           string               `json:"version,omitempty"`
	ControlAPIVersion int                  `json:"control_api_version,omitempty"`
	ProtocolVersion   int                  `json:"protocol_version,omitempty"`
	CAPem             string               `json:"ca_pem,omitempty"`
	BridgeVersion     string               `json:"bridge_version,omitempty"`
	Capabilities      map[string]bool      `json:"capabilities,omitempty"`
	Tainted           bool                 `json:"tainted,omitempty"`
	TaintReason       string               `json:"taint_reason,omitempty"`
	Containers        []ContainerStateInfo `json:"containers,omitempty"`
	Preview           *PreviewBindingInfo  `json:"preview,omitempty"`
	Previews          []PreviewBindingInfo `json:"previews,omitempty"`
	ListenPort        int                  `json:"listen_port,omitempty"`
	BulkEpoch         int64                `json:"bulk_epoch,omitempty"`
	C2CBindings       []C2CBindingInfo     `json:"c2c_bindings,omitempty"`
}

// brokerCapabilitiesMap reports broker features. Once a bridge is attached (bridgeCaps != nil) the
// features that need its help reflect what that bridge advertised, since a container can outlive
// the broker version that created it.
func brokerCapabilitiesMap(bridgeCaps []string) map[string]bool {
	caps := map[string]bool{
		"spec_stdin":           true,
		"blocked_watch":        true,
		"fs_serve":             true,
		"pty_inband":           true,
		"gateway_git":          true,
		"gateway_model":        true,
		"model_revoke":         true,
		"dial_local":           true,
		"wss_upgrade":          true,
		"restricted_mesh":      true,
		containerbridge.CapC2C: true,
	}
	if bridgeCaps != nil {
		caps[containerbridge.CapC2C] = false
		caps["restricted_mesh"] = slices.Contains(bridgeCaps, containerbridge.CapDialLocalFramed) &&
			slices.Contains(bridgeCaps, containerbridge.CapExecFlowControl)
	}
	for _, c := range bridgeCaps {
		if c != "" {
			caps[c] = true
		}
	}
	return caps
}

// capabilities adds what depends on this broker's state: restricted_mesh is true only while the
// Mesh-facing endpoint is actually listening.
func (b *Broker) capabilities(bridgeCaps []string) map[string]bool {
	caps := brokerCapabilitiesMap(bridgeCaps)
	caps["restricted_mesh"] = caps["restricted_mesh"] && b.restrictedUp.Load()
	return caps
}

type ContainerStateInfo struct {
	ThreadID    string `json:"thread_id"`
	ContainerID string `json:"container_id"`
	Generation  int64  `json:"generation"`
	Tainted     bool   `json:"tainted"`
	TaintReason string `json:"taint_reason,omitempty"`

	// BulkEpoch changes whenever the bulk lane is replaced, which drops every C2C listener.
	BulkEpoch   int64            `json:"bulk_epoch"`
	C2CBindings []C2CBindingInfo `json:"c2c_bindings,omitempty"`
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
	bridgeUser    string
	bridgeUID     uint64
	harnessUser   string
	fsRoots       map[string]string
	capabilities  []string
	restrictedEnv atomic.Pointer[[]string]

	ca      *containerbridge.EphemeralCA
	policy  *EgressPolicy
	proxy   *EgressProxy
	gateway *GatewayProxy
	blocked *blockedHostTracker

	controlExecID  string
	controlSession *yamux.Session

	bulkMu            sync.Mutex
	bulkExecID        string
	bulkSession       *yamux.Session
	bulkCancel        context.CancelFunc
	bulkRetiringCh    chan struct{}
	bulkRecoverCh     chan struct{}
	bulkRecoverErr    error
	bulkRecoverCode   string
	bulkFailStreak    int
	bulkLastRecovered time.Time

	bulkEpoch  atomic.Int64
	c2cChanges changeNotifier

	ctx    context.Context
	cancel context.CancelFunc

	// Independent per-lane / per-kind admission counters (true lane isolation).
	controlActive     atomic.Int64
	bulkInboundActive atomic.Int64
	egressActive      atomic.Int64
	gatewayActive     atomic.Int64
	dialLocalActive   atomic.Int64
	c2cInboundActive  atomic.Int64
	// Shares of the limits above that restricted Mesh and C2C callers may use, so a peer can never
	// starve Node's own dials or exhaust the container's process limit.
	restrictedDialActive atomic.Int64
	restrictedExecActive atomic.Int64
	activeWake           chan struct{}

	// Lazy single-flight fs-serve state.
	fsMu                sync.Mutex
	fsSession           *yamux.Session
	fsRawConn           io.Closer
	fsExecID            string
	fsPID               int
	fsGen               uint64
	fsStarting          chan struct{}
	fsActive            int
	fsTailActive        int
	fsIdleTimer         *time.Timer
	fsPendingKillExecID string
	fsPendingKillPID    int

	// Cookie-safe local preview bindings.
	previewMu          sync.Mutex
	previews           map[int]*previewBinding
	previewHeadPending atomic.Int64
}

func (ac *attachedContainer) hasBridgeCapability(name string) bool {
	return slices.Contains(ac.capabilities, name)
}

func (ac *attachedContainer) context() context.Context {
	if ac.ctx != nil {
		return ac.ctx
	}
	return context.Background()
}

func (ac *attachedContainer) notifyActive() {
	if ac.activeWake != nil {
		select {
		case ac.activeWake <- struct{}{}:
		default:
		}
	}
}

func (ac *attachedContainer) anyActive() bool {
	return ac.controlActive.Load() > 0 ||
		ac.bulkInboundActive.Load() > 0 ||
		ac.dialLocalActive.Load() > 0
}

func (ac *attachedContainer) getBulkSession() *yamux.Session {
	ac.bulkMu.Lock()
	defer ac.bulkMu.Unlock()
	return ac.bulkSession
}

func (ac *attachedContainer) getBulkExecID() string {
	ac.bulkMu.Lock()
	defer ac.bulkMu.Unlock()
	return ac.bulkExecID
}

func (ac *attachedContainer) close() {
	if ac.cancel != nil {
		ac.cancel()
	}
	if ac.blocked != nil {
		ac.blocked.Close()
	}
	ac.closePreviewBindings()
	ac.closeFSSessionNow()
	if ac.policy != nil {
		ac.policy.CloseAll()
	}
	if ac.controlSession != nil {
		_ = ac.controlSession.Close()
	}
	ac.bulkMu.Lock()
	bulkSess := ac.bulkSession
	bulkCancel := ac.bulkCancel
	ac.bulkSession = nil
	ac.bulkCancel = nil
	ac.bulkMu.Unlock()
	if bulkCancel != nil {
		bulkCancel()
	}
	if bulkSess != nil {
		_ = bulkSess.Close()
	}
}

type Broker struct {
	Version             string
	ControlSocket       string
	IngressSocket       string
	RestrictedSocket    string // optional owner-only Mesh-facing endpoint (restricted_ipc.go)
	Docker              *DockerClient
	Dialer              *net.Dialer
	PrivateDialer       *net.Dialer
	Authorize           func(context.Context, ProviderAuthRequest) (ProviderAuthResponse, error)
	AuthorizeGit        func(context.Context, GitAuthRequest) (GitAuthResponse, error)
	ReportGitPushResult func(context.Context, GitPushResultRequest) error
	AuthorizeModel      func(context.Context, ModelAuthRequest) (ModelAuthResponse, error)
	FSIdleTTL           time.Duration

	// Test hooks to override fs-serve spawning/cleanup and bulk recovery backoff without real Docker.
	spawnFSServeHook        func(ctx context.Context, ac *attachedContainer) (string, int, *yamux.Session, io.Closer, error)
	killFSExecHook          func(ctx context.Context, ac *attachedContainer, execID string, pid int) bool
	bulkRecoveryBackoffBase time.Duration
	restrictedRetryBase     time.Duration
	execFrameWriteTimeout   time.Duration
	fsCleanupFastWait       time.Duration
	fsCleanupKillWait       time.Duration

	mu          sync.RWMutex
	preparedCAs map[string]preparedCAEntry    // key: threadID (latest generation only)
	containers  map[string]*attachedContainer // key: threadID

	restrictedUp atomic.Bool // the Mesh-facing endpoint is listening

	c2c       c2cRegistry
	bulkEpoch atomic.Int64 // broker-wide, so a container's epoch rises across reattachment too
}

func NewBroker(version, controlSocket, ingressSocket, dockerEndpoint string) *Broker {
	return &Broker{
		Version:             version,
		ControlSocket:       controlSocket,
		IngressSocket:       ingressSocket,
		Docker:              NewDockerClient(dockerEndpoint),
		Dialer:              containerbridge.NewPinnedDialer(15*time.Second, nil),
		PrivateDialer:       containerbridge.NewPrivateAllowedPinnedDialer(15*time.Second, nil),
		Authorize:           AuthorizeViaIngress(ingressSocket),
		AuthorizeGit:        AuthorizeGitViaIngress(ingressSocket),
		ReportGitPushResult: ReportGitPushResultViaIngress(ingressSocket),
		AuthorizeModel:      AuthorizeModelViaIngress(ingressSocket),
		FSIdleTTL:           defaultFSIdleTTL,
		preparedCAs:         make(map[string]preparedCAEntry),
		containers:          make(map[string]*attachedContainer),
	}
}

// parseNumericUser strictly requires ^[1-9][0-9]*:[1-9][0-9]*$ (non-zero decimal uid:gid, no leading zeros).
func parseNumericUser(spec string) (uint64, uint64, error) {
	colon := strings.IndexByte(spec, ':')
	if colon <= 0 || colon == len(spec)-1 || strings.IndexByte(spec[colon+1:], ':') >= 0 {
		return 0, 0, fmt.Errorf("user %q must be numeric uid:gid", spec)
	}
	uidStr := spec[:colon]
	gidStr := spec[colon+1:]
	if !isStrictPositiveDecimal(uidStr) || !isStrictPositiveDecimal(gidStr) {
		return 0, 0, fmt.Errorf("user %q must be strict non-zero decimal uid:gid", spec)
	}
	uid, err := strconv.ParseUint(uidStr, 10, 32)
	if err != nil || uid == 0 {
		return 0, 0, fmt.Errorf("invalid uid in %q", spec)
	}
	gid, err := strconv.ParseUint(gidStr, 10, 32)
	if err != nil || gid == 0 {
		return 0, 0, fmt.Errorf("invalid gid in %q", spec)
	}
	return uid, gid, nil
}

func isStrictPositiveDecimal(s string) bool {
	if len(s) == 0 || s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// validateHarnessUser enforces strict non-root numeric uid:gid distinct from bridgeUID and reserved UID 65532.
func validateHarnessUser(spec string, bridgeUID uint64) error {
	uid, _, err := parseNumericUser(spec)
	if err != nil {
		return err
	}
	if uid == bridgeUID || uid == reservedBridgeUID {
		return fmt.Errorf("harness_user uid %d must not equal bridge uid %d or reserved uid %d", uid, bridgeUID, reservedBridgeUID)
	}
	return nil
}

var allowedFSRootTargets = map[string]struct{}{
	"/workspace": {},
	"/noli/home": {},
}

func normalizeFSRoots(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return map[string]string{
			"workspace": "/workspace",
			"home":      "/noli/home",
		}, nil
	}
	out := make(map[string]string, len(in))
	for name, target := range in {
		if !containerbridge.ValidateFSRootName(name) {
			return nil, fmt.Errorf("invalid fs_roots name %q", name)
		}
		if _, ok := allowedFSRootTargets[target]; !ok {
			return nil, fmt.Errorf("fs_roots target %q is not allowlisted", target)
		}
		out[name] = target
	}
	return out, nil
}

// DialControlSocket connects to a running broker's owner-only control socket (or Windows named pipe).
func DialControlSocket(ctx context.Context, socketPath string) (net.Conn, error) {
	return dialUnixSocket(ctx, socketPath)
}

// Serve listens on the owner-only control socket until ctx is cancelled. The restricted Mesh-facing
// endpoint runs beside it when configured and never brings it down.
func (b *Broker) Serve(ctx context.Context) error {
	ln, err := listenOwnerOnlySocket(b.ControlSocket)
	if err != nil {
		return fmt.Errorf("listen control socket: %w", err)
	}
	defer func() {
		_ = ln.Close()
		b.CloseAll()
	}()

	ctx, cancel := context.WithCancel(ctx)
	var restricted sync.WaitGroup
	defer restricted.Wait()
	defer cancel()
	if b.RestrictedSocket != "" {
		// The first attempt finishes before any control reply reports whether it worked.
		first, err := b.listenRestricted()
		restricted.Go(func() { b.serveRestrictedEndpoint(ctx, first, err) })
	}
	return acceptUntilDone(ctx, ln, b.handleControlConn)
}

// isTemporaryAcceptError reports running out of descriptors, or a client that left before accept.
// net's own Temporary misses a wrapped ECONNABORTED.
func isTemporaryAcceptError(err error) bool {
	temporary, ok := errors.AsType[interface {
		error
		Temporary() bool
	}](err)
	return ok && temporary.Temporary() || errors.Is(err, syscall.ECONNABORTED)
}

func acceptUntilDone(ctx context.Context, ln net.Listener, handle func(context.Context, net.Conn)) error {
	defer context.AfterFunc(ctx, func() { _ = ln.Close() })()
	var backoff time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if !isTemporaryAcceptError(err) {
				return err
			}
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
			}
			continue
		}
		backoff = 0
		go handle(ctx, conn)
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
		b.closeC2CForContainer(ac)
		ac.close()
	}
}

func (b *Broker) handleControlConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReaderSize(conn, 64*1024)
	var req ControlRequest
	if err := containerbridge.ReadJSONLine(br, maxControlRequestLineBytes, &req); err != nil {
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: false, Error: err.Error()})
		return
	}

	switch req.Op {
	case "ping":
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{
			OK:                true,
			Version:           b.Version,
			ControlAPIVersion: containerbridge.ControlAPIVersion,
			ProtocolVersion:   containerbridge.BridgeProtocolVersion,
			Capabilities:      b.capabilities(nil),
		})
	case "status":
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{
			OK:                true,
			Version:           b.Version,
			ControlAPIVersion: containerbridge.ControlAPIVersion,
			ProtocolVersion:   containerbridge.BridgeProtocolVersion,
			Capabilities:      b.capabilities(nil),
			Containers:        b.listStates(),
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
	case "dial_local":
		b.handleDialLocal(ctx, conn, br, req)
	case "c2c_bind":
		_ = containerbridge.WriteJSONLine(conn, b.handleC2CBind(ctx, req))
	case "c2c_unbind":
		_ = containerbridge.WriteJSONLine(conn, b.handleC2CUnbind(req))
	case "c2c_list":
		_ = containerbridge.WriteJSONLine(conn, b.handleC2CList(req))
	case "c2c_watch":
		b.handleC2CWatch(ctx, conn, req)
	case "model_revoke":
		_ = containerbridge.WriteJSONLine(conn, b.handleModelRevoke(req))
	case "preview_bind":
		resp := b.handlePreviewBind(ctx, req)
		_ = containerbridge.WriteJSONLine(conn, resp)
	case "preview_unbind":
		resp := b.handlePreviewUnbind(req)
		_ = containerbridge.WriteJSONLine(conn, resp)
	case "preview_list":
		resp := b.handlePreviewList(req)
		_ = containerbridge.WriteJSONLine(conn, resp)
	case "fs_stat":
		b.handleFSStat(ctx, conn, req)
	case "fs_readdir":
		b.handleFSReaddir(ctx, conn, req)
	case "fs_read":
		b.handleFSRead(ctx, conn, req)
	case "fs_tail":
		b.handleFSTail(ctx, conn, req)
	case "blocked_watch":
		b.handleBlockedWatch(ctx, conn, req)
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
	b.preparedCAs[req.ThreadID] = preparedCAEntry{generation: req.generation(), ca: ca}
	b.mu.Unlock()
	return ControlResponse{OK: true, CAPem: string(ca.CertPEM)}
}

func taintFromBridgeErrorCode(code string) (bool, string) {
	switch code {
	case "port_squat":
		return true, "port_squat"
	case "version_mismatch":
		return true, "version_mismatch"
	case "port_mismatch":
		return true, "bridge_error"
	default:
		return false, ""
	}
}

func (b *Broker) handleAttach(parentCtx context.Context, req ControlRequest) ControlResponse {
	if req.ThreadID == "" || req.ContainerID == "" {
		return ControlResponse{OK: false, Error: "thread_id and container_id are required"}
	}

	bridgeUser := req.BridgeUser
	if bridgeUser == "" {
		bridgeUser = defaultBridgeUser
	}
	bridgeUID, _, err := parseNumericUser(bridgeUser)
	if err != nil {
		return ControlResponse{OK: false, ErrorCode: "invalid_bridge_user", Error: err.Error()}
	}

	// Amendment #6: harness_user is REQUIRED on attach and strictly validated numeric uid:gid != bridgeUID.
	if req.HarnessUser == "" {
		return ControlResponse{OK: false, ErrorCode: "invalid_harness_user", Error: "harness_user is required"}
	}
	if err := validateHarnessUser(req.HarnessUser, bridgeUID); err != nil {
		return ControlResponse{OK: false, ErrorCode: "invalid_harness_user", Error: err.Error()}
	}

	fsRoots, err := normalizeFSRoots(req.FSRoots)
	if err != nil {
		return ControlResponse{OK: false, ErrorCode: "invalid_fs_roots", Error: err.Error()}
	}
	if err := validateRestrictedGitEnv(req.RestrictedEnv); err != nil {
		return ControlResponse{OK: false, ErrorCode: "invalid_restricted_env", Error: err.Error()}
	}

	// Reuse a healthy existing attachment for the same container, generation, harness_user, and fs_roots
	// so repeated turns never tear down active MCP/egress/exec streams, rotate the CA, or race on rebind.
	b.mu.RLock()
	existing := b.containers[req.ThreadID]
	b.mu.RUnlock()
	if existing != nil &&
		existing.containerID == req.ContainerID &&
		existing.generation == req.generation() &&
		existing.harnessUser == req.HarnessUser &&
		existing.bridgeUser == bridgeUser &&
		maps.Equal(existing.fsRoots, fsRoots) &&
		existing.controlSession != nil && !existing.controlSession.IsClosed() {
		if _, err := existing.controlSession.Ping(); err == nil {
			existing.policy.Update(req.AllowedHosts, req.GatewayHosts, req.GitHosts)
			existing.setRestrictedEnv(req.RestrictedEnv)
			bulkSess := existing.getBulkSession()
			if bulkSess == nil || bulkSess.IsClosed() {
				// Bulk lane degraded earlier while control stayed healthy: single-flight recover bulk
				// in-place WITHOUT tearing down healthy control/MCP/active execs.
				if b.Docker == nil {
					return ControlResponse{
						OK:        false,
						ErrorCode: "bulk_lane_degraded",
						Error:     "bulk lane unavailable while control lane remains healthy",
					}
				}
				errCode, recErr := b.recoverBulkLaneSync(parentCtx, existing)
				if recErr != nil {
					if errCode == "port_squat" || errCode == "version_mismatch" || errCode == "port_mismatch" {
						b.detachActive(req.ThreadID)
						tainted, reason := taintFromBridgeErrorCode(errCode)
						return ControlResponse{
							OK:          false,
							Error:       recErr.Error(),
							ErrorCode:   errCode,
							Tainted:     tainted,
							TaintReason: reason,
						}
					}
					return ControlResponse{
						OK:        false,
						ErrorCode: "bulk_lane_degraded",
						Error:     recErr.Error(),
					}
				}
			}
			return ControlResponse{
				OK:                true,
				ControlAPIVersion: containerbridge.ControlAPIVersion,
				ProtocolVersion:   containerbridge.BridgeProtocolVersion,
				CAPem:             string(existing.ca.CertPEM),
				BridgeVersion:     existing.bridgeVersion,
				Capabilities:      b.capabilities(existing.capabilities),
			}
		}
	}

	// Otherwise detach any stale attachment (preserving any CA just prepared for this generation)
	// and wait briefly for old bridge execs to release ports.
	b.detachActive(req.ThreadID)

	b.mu.Lock()
	var ca *containerbridge.EphemeralCA
	if entry, ok := b.preparedCAs[req.ThreadID]; ok && entry.generation == req.generation() {
		ca = entry.ca
	}
	delete(b.preparedCAs, req.ThreadID)
	b.mu.Unlock()
	if ca == nil {
		ca, err = containerbridge.NewEphemeralCA(req.ThreadID)
		if err != nil {
			return ControlResponse{OK: false, Error: err.Error()}
		}
	}

	// Open dual-lane hijacked exec sessions: control lane (MCP + pings) and bulk lane (egress/TLS + gateway + dial_local).
	controlExecID, controlSess, controlHello, err := b.openLane(
		parentCtx, req.ContainerID, bridgeUser, req.generation(),
		containerbridge.LaneControl, containerbridge.DefaultMcpPort, 0,
	)
	if err != nil {
		code := controlHello.ErrorCode
		tainted, reason := taintFromBridgeErrorCode(code)
		return ControlResponse{
			OK:          false,
			Error:       err.Error(),
			ErrorCode:   code,
			Tainted:     tainted,
			TaintReason: reason,
		}
	}
	bulkExecID, bulkSess, bulkHello, err := b.openLane(
		parentCtx, req.ContainerID, bridgeUser, req.generation(),
		containerbridge.LaneBulk, containerbridge.DefaultEgressPort, containerbridge.DefaultGatewayPort,
	)
	if err != nil {
		_ = controlSess.Close()
		b.waitExecExit(controlExecID)
		code := bulkHello.ErrorCode
		tainted, reason := taintFromBridgeErrorCode(code)
		return ControlResponse{
			OK:          false,
			Error:       err.Error(),
			ErrorCode:   code,
			Tainted:     tainted,
			TaintReason: reason,
		}
	}

	ctx, cancel := context.WithCancel(parentCtx)
	bulkCtx, bulkCancel := context.WithCancel(ctx)
	policy := NewEgressPolicy(req.AllowedHosts, req.GatewayHosts, req.GitHosts)
	blocked := newBlockedHostTracker(req.generation())
	proxy := &EgressProxy{
		ThreadID:      req.ThreadID,
		Generation:    req.generation(),
		CA:            ca,
		Policy:        policy,
		Dialer:        b.Dialer,
		Authorize:     b.Authorize,
		OnBlockedHost: blocked.Record,
	}
	gw := &GatewayProxy{
		ThreadID:            req.ThreadID,
		Generation:          req.generation(),
		Policy:              policy,
		PublicDialer:        b.Dialer,
		PrivateDialer:       b.PrivateDialer,
		AuthorizeGit:        b.AuthorizeGit,
		ReportGitPushResult: b.ReportGitPushResult,
		AuthorizeModel:      b.AuthorizeModel,
		OnBlockedHost:       blocked.Record,
	}
	caps := bulkHello.Capabilities
	if len(caps) == 0 {
		caps = controlHello.Capabilities
	}
	ac := &attachedContainer{
		threadID:          req.ThreadID,
		containerID:       req.ContainerID,
		generation:        req.generation(),
		bridgeVersion:     controlHello.BridgeVersion,
		bridgeUser:        bridgeUser,
		bridgeUID:         bridgeUID,
		harnessUser:       req.HarnessUser,
		fsRoots:           fsRoots,
		capabilities:      append([]string{}, caps...),
		ca:                ca,
		policy:            policy,
		proxy:             proxy,
		gateway:           gw,
		blocked:           blocked,
		controlExecID:     controlExecID,
		controlSession:    controlSess,
		bulkExecID:        bulkExecID,
		bulkSession:       bulkSess,
		bulkCancel:        bulkCancel,
		bulkLastRecovered: time.Now(),
		ctx:               ctx,
		cancel:            cancel,
		activeWake:        make(chan struct{}, 1),
		previews:          make(map[int]*previewBinding),
	}
	ac.setRestrictedEnv(req.RestrictedEnv)
	ac.bulkEpoch.Store(b.bulkEpoch.Add(1))

	b.mu.Lock()
	b.containers[req.ThreadID] = ac
	b.mu.Unlock()

	go b.serveLane(ctx, ac, controlSess, containerbridge.LaneControl)
	go b.serveLane(bulkCtx, ac, bulkSess, containerbridge.LaneBulk)
	go b.heartbeatWhenActive(ctx, ac)

	return ControlResponse{
		OK:                true,
		ControlAPIVersion: containerbridge.ControlAPIVersion,
		ProtocolVersion:   containerbridge.BridgeProtocolVersion,
		CAPem:             string(ca.CertPEM),
		BridgeVersion:     ac.bridgeVersion,
		Capabilities:      b.capabilities(ac.capabilities),
	}
}

func (b *Broker) openLane(
	ctx context.Context,
	containerID, bridgeUser string,
	generation int64,
	lane containerbridge.Lane,
	port int,
	gatewayPort int,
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
		ProtocolVersion: containerbridge.BridgeProtocolVersion,
		Lane:            lane,
		Generation:      generation,
		BrokerVersion:   b.Version,
		GatewayPort:     gatewayPort,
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
	if hello.ProtocolVersion != containerbridge.BridgeProtocolVersion {
		_ = demux.Close()
		hello.ErrorCode = "version_mismatch"
		return execID, nil, hello, fmt.Errorf("bridge protocol version %d != required %d", hello.ProtocolVersion, containerbridge.BridgeProtocolVersion)
	}
	// Strictly assert expected bound ports on both control and bulk lanes.
	if lane == containerbridge.LaneControl {
		if hello.BoundPort != port || hello.BoundGatewayPort != 0 {
			_ = demux.Close()
			hello.ErrorCode = "port_mismatch"
			return execID, nil, hello, fmt.Errorf("control lane bound port mismatch: got (%d,%d), want (%d,0)", hello.BoundPort, hello.BoundGatewayPort, port)
		}
	} else if lane == containerbridge.LaneBulk {
		if hello.BoundPort != port || hello.BoundGatewayPort != gatewayPort {
			_ = demux.Close()
			hello.ErrorCode = "port_mismatch"
			return execID, nil, hello, fmt.Errorf("bulk lane bound port mismatch: got (%d,%d), want (%d,%d)", hello.BoundPort, hello.BoundGatewayPort, port, gatewayPort)
		}
	}

	rwc := &bufferedRWC{r: helloReader, w: demux, c: demux}
	sess, err := yamux.Client(rwc, containerbridge.YamuxConfig())
	if err != nil {
		_ = demux.Close()
		return execID, nil, hello, fmt.Errorf("start yamux client (%s): %w", lane, err)
	}
	return execID, sess, hello, nil
}

func (b *Broker) bulkBackoffDuration(streak int) time.Duration {
	if streak <= 0 {
		return 0
	}
	base := b.bulkRecoveryBackoffBase
	if base <= 0 {
		base = defaultBulkBackoffBase
	}
	shift := streak - 1
	if shift > 6 {
		shift = 6
	}
	d := base << shift
	if d > maxBulkBackoff {
		return maxBulkBackoff
	}
	return d
}

// recoverBulkLaneSync performs single-flight recovery of LaneBulk so concurrent handleAttach calls
// await the in-flight recovery instead of detaching healthy control/MCP/active execs.
// Serializes against retiring bulk-session cleanup (bulkRetiringCh) so stale cleanup never closes
// newly published preview bindings or policy connections.
func (b *Broker) recoverBulkLaneSync(parentCtx context.Context, ac *attachedContainer) (string, error) {
	if ac.ctx == nil || ac.ctx.Err() != nil || b.Docker == nil {
		return "", errors.New("container closed or docker unavailable")
	}

	var oldExecID string
	var streak int
	var recoverCh chan struct{}
	for {
		ac.bulkMu.Lock()
		if ac.bulkRetiringCh != nil {
			retireCh := ac.bulkRetiringCh
			ac.bulkMu.Unlock()
			select {
			case <-retireCh:
				continue
			case <-parentCtx.Done():
				return "", parentCtx.Err()
			case <-ac.ctx.Done():
				return "", ac.ctx.Err()
			}
		}
		if ac.bulkSession != nil && !ac.bulkSession.IsClosed() {
			ac.bulkMu.Unlock()
			return "", nil
		}
		if ac.bulkRecoverCh != nil {
			waitCh := ac.bulkRecoverCh
			ac.bulkMu.Unlock()
			select {
			case <-waitCh:
			case <-parentCtx.Done():
				return "", parentCtx.Err()
			case <-ac.ctx.Done():
				return "", ac.ctx.Err()
			}
			ac.bulkMu.Lock()
			if ac.bulkSession != nil && !ac.bulkSession.IsClosed() {
				ac.bulkMu.Unlock()
				return "", nil
			}
			code, err := ac.bulkRecoverCode, ac.bulkRecoverErr
			ac.bulkMu.Unlock()
			if err == nil {
				err = errors.New("bulk lane recovery did not produce a live session")
			}
			return code, err
		}

		oldExecID = ac.bulkExecID
		streak = ac.bulkFailStreak
		recoverCh = make(chan struct{})
		ac.bulkRecoverCh = recoverCh
		ac.bulkRecoverErr = nil
		ac.bulkRecoverCode = ""
		ac.bulkMu.Unlock()
		break
	}

	finishErr := func(code string, err error) (string, error) {
		ac.bulkMu.Lock()
		ac.bulkFailStreak++
		ac.bulkRecoverCode = code
		ac.bulkRecoverErr = err
		ac.bulkRecoverCh = nil
		close(recoverCh)
		ac.bulkMu.Unlock()
		return code, err
	}

	if backoff := b.bulkBackoffDuration(streak); backoff > 0 {
		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-parentCtx.Done():
			timer.Stop()
			return finishErr("", parentCtx.Err())
		case <-ac.ctx.Done():
			timer.Stop()
			return finishErr("", ac.ctx.Err())
		}
	}

	if oldExecID != "" {
		b.waitExecExit(oldExecID)
	}
	if ac.ctx.Err() != nil {
		return finishErr("", ac.ctx.Err())
	}

	dialCtx, cancelDial := context.WithTimeout(parentCtx, 10*time.Second)
	newExecID, newSess, bulkHello, err := b.openLane(
		dialCtx, ac.containerID, ac.bridgeUser, ac.generation,
		containerbridge.LaneBulk, containerbridge.DefaultEgressPort, containerbridge.DefaultGatewayPort,
	)
	cancelDial()
	if err != nil {
		return finishErr(bulkHello.ErrorCode, err)
	}
	if ac.ctx.Err() != nil {
		_ = newSess.Close()
		b.waitExecExit(newExecID)
		return finishErr("", ac.ctx.Err())
	}

	bulkCtx, bulkCancel := context.WithCancel(ac.ctx)
	var prevBulkCancel context.CancelFunc
	for {
		ac.bulkMu.Lock()
		if ac.bulkRetiringCh != nil {
			retireCh := ac.bulkRetiringCh
			ac.bulkMu.Unlock()
			select {
			case <-retireCh:
				continue
			case <-ac.ctx.Done():
				bulkCancel()
				_ = newSess.Close()
				b.waitExecExit(newExecID)
				return finishErr("", ac.ctx.Err())
			}
		}
		if ac.ctx.Err() != nil {
			ac.bulkRecoverErr = ac.ctx.Err()
			ac.bulkRecoverCh = nil
			close(recoverCh)
			ac.bulkMu.Unlock()
			bulkCancel()
			_ = newSess.Close()
			b.waitExecExit(newExecID)
			return "", ac.ctx.Err()
		}
		prevBulkCancel = ac.bulkCancel
		ac.bulkExecID = newExecID
		ac.bulkSession = newSess
		ac.bulkCancel = bulkCancel
		ac.bulkEpoch.Store(b.bulkEpoch.Add(1))
		ac.bulkLastRecovered = time.Now()
		ac.bulkRecoverErr = nil
		ac.bulkRecoverCode = ""
		ac.bulkRecoverCh = nil
		close(recoverCh)
		ac.bulkMu.Unlock()
		break
	}
	if prevBulkCancel != nil {
		prevBulkCancel()
	}
	ac.c2cChanges.notify()

	go b.serveLane(bulkCtx, ac, newSess, containerbridge.LaneBulk)
	return "", nil
}

func (b *Broker) serveLane(laneCtx context.Context, ac *attachedContainer, sess *yamux.Session, lane containerbridge.Lane) {
	defer func() {
		if lane == containerbridge.LaneControl {
			// Control lane death is fatal to the attachment.
			b.mu.Lock()
			if b.containers[ac.threadID] == ac {
				delete(b.containers, ac.threadID)
			}
			b.mu.Unlock()
			ac.close()
			return
		}

		// Amendment #4 (True Bulk-Lane Failure Isolation):
		// Dropping LaneBulk MUST NOT call ac.close(), remove the attachment, or kill LaneControl/MCP/active execs!
		// Check ac.bulkSession == sess under ac.bulkMu FIRST and serialize retiring cleanup via
		// ac.bulkRetiringCh so stale teardown can never close a newly recovered session's bindings/conns.
		_ = sess.Close()
		var prevCancel context.CancelFunc
		var retireCh chan struct{}
		isCurrent := false
		shouldRecover := false
		ac.bulkMu.Lock()
		if ac.bulkSession == sess {
			isCurrent = true
			ac.bulkSession = nil
			prevCancel = ac.bulkCancel
			ac.bulkCancel = nil
			retireCh = make(chan struct{})
			ac.bulkRetiringCh = retireCh
			if !ac.bulkLastRecovered.IsZero() && time.Since(ac.bulkLastRecovered) > 30*time.Second {
				ac.bulkFailStreak = 0
			} else {
				ac.bulkFailStreak++
			}
			if ac.ctx != nil && ac.ctx.Err() == nil && ac.controlSession != nil && !ac.controlSession.IsClosed() && b.Docker != nil && ac.bulkRecoverCh == nil {
				shouldRecover = true
			}
		}
		ac.bulkMu.Unlock()

		if isCurrent {
			if prevCancel != nil {
				prevCancel()
			}
			ac.closePreviewBindings()
			b.closeC2CFromSource(ac)
			if ac.policy != nil {
				ac.policy.CloseAll()
			}
			ac.bulkMu.Lock()
			if ac.bulkRetiringCh == retireCh {
				ac.bulkRetiringCh = nil
			}
			close(retireCh)
			ac.bulkMu.Unlock()
		}
		if shouldRecover {
			go func() {
				_, _ = b.recoverBulkLaneSync(ac.ctx, ac)
			}()
		}
	}()

	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return
		}
		if lane == containerbridge.LaneControl {
			n := ac.controlActive.Add(1)
			if n > containerbridge.MaxControlStreams {
				ac.controlActive.Add(-1)
				_ = stream.Close()
				continue
			}
			if n == 1 {
				ac.notifyActive()
			}
			go func(st *yamux.Stream) {
				defer ac.controlActive.Add(-1)
				defer st.Close()
				_ = st.SetReadDeadline(time.Now().Add(streamHeaderTimeout))
				hdr, err := containerbridge.ReadStreamHeader(st)
				if err != nil {
					return
				}
				_ = st.SetReadDeadline(time.Time{})
				switch hdr.Kind {
				case containerbridge.StreamKindMCP:
					b.forwardMCPStream(laneCtx, ac, st)
				case containerbridge.StreamKindPing:
					_, _ = st.Write([]byte("pong"))
				}
			}(stream)
			continue
		}

		// LaneBulk inbound admission counter checked BEFORE ReadStreamHeader.
		bulkCount := ac.bulkInboundActive.Add(1)
		if bulkCount > containerbridge.MaxBulkInboundStreams {
			ac.bulkInboundActive.Add(-1)
			_ = stream.Close()
			continue
		}
		if bulkCount == 1 {
			ac.notifyActive()
		}
		go func(st *yamux.Stream) {
			defer ac.bulkInboundActive.Add(-1)
			defer st.Close()
			_ = st.SetReadDeadline(time.Now().Add(streamHeaderTimeout))
			hdr, err := containerbridge.ReadStreamHeader(st)
			if err != nil {
				return
			}
			_ = st.SetReadDeadline(time.Time{})
			switch hdr.Kind {
			case containerbridge.StreamKindEgress:
				if ac.egressActive.Add(1) > containerbridge.MaxEgressStreams {
					ac.egressActive.Add(-1)
					return
				}
				defer ac.egressActive.Add(-1)
				if ac.proxy != nil {
					ac.proxy.HandleConn(laneCtx, st)
				}
			case containerbridge.StreamKindGateway:
				if ac.gatewayActive.Add(1) > containerbridge.MaxGatewayStreams {
					ac.gatewayActive.Add(-1)
					return
				}
				defer ac.gatewayActive.Add(-1)
				if ac.gateway != nil {
					ac.gateway.HandleConn(laneCtx, st)
				}
			case containerbridge.StreamKindC2C:
				if ac.c2cInboundActive.Add(1) > containerbridge.MaxC2CStreams {
					ac.c2cInboundActive.Add(-1)
					containerbridge.AbortConn(st)
					return
				}
				defer ac.c2cInboundActive.Add(-1)
				b.handleC2CStream(laneCtx, ac, st, hdr.ListenerID)
			case containerbridge.StreamKindPing:
				_, _ = st.Write([]byte("pong"))
			case containerbridge.StreamKindDialLocal:
				// Container -> Broker dial_local is strictly forbidden (direction violation).
				return
			}
		}(stream)
	}
}

// heartbeatWhenActive stays completely asleep (zero timers, zero wakeups) while anyActive() == false
// (Noli Rule #6), and pings ONLY ac.controlSession (bounded 10s) so bulk saturation can never cause
// false-positive fatal container teardown.
func (b *Broker) heartbeatWhenActive(ctx context.Context, ac *attachedContainer) {
	for {
		if !ac.anyActive() {
			select {
			case <-ctx.Done():
				return
			case <-ac.activeWake:
				continue
			}
		}
		timer := time.NewTimer(heartbeatInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			if !ac.anyActive() {
				continue
			}
			pingErr := make(chan error, 1)
			go func() {
				_, err := ac.controlSession.Ping()
				pingErr <- err
			}()
			pTimer := time.NewTimer(heartbeatPingLimit)
			select {
			case <-ctx.Done():
				pTimer.Stop()
				return
			case err := <-pingErr:
				pTimer.Stop()
				if err != nil {
					ac.close()
					return
				}
			case <-pTimer.C:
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
		Version:     containerbridge.IngressProtocolVersion,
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
		if (err == nil && !info.Running) || isDockerNotFound(err) {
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
		bulkExecID := existing.getBulkExecID()
		fsExecID := existing.getFSExecID()
		b.closeC2CForContainer(existing)
		existing.close()
		b.waitExecExit(existing.controlExecID)
		b.waitExecExit(bulkExecID)
		b.waitExecExit(fsExecID)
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
	if err := validateRestrictedGitEnv(req.RestrictedEnv); err != nil {
		return ControlResponse{OK: false, ErrorCode: "invalid_restricted_env", Error: err.Error()}
	}
	ac.setRestrictedEnv(req.RestrictedEnv)
	ac.policy.Update(req.AllowedHosts, req.GatewayHosts, req.GitHosts)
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
			BulkEpoch:   ac.bulkEpoch.Load(),
			C2CBindings: b.c2c.bindingsOf(ac),
		})
	}
	return out
}

// handleExecStdio runs a harness or interactive PTY command inside the thread's attached container via
// `/noli/bin/noli-bridge run [--tty --cols C --rows R] -- <cmd...>` over Docker Tty:false and relays
// binary-framed stdin/stdout/stderr/signals/resize/exit-code directly to the control socket client.
func (b *Broker) handleExecStdio(ctx context.Context, conn net.Conn, br *bufio.Reader, req ControlRequest) {
	b.mu.RLock()
	ac := b.containers[req.ThreadID]
	b.mu.RUnlock()
	if ac == nil {
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: false, ErrorCode: "not_attached", Error: "container not attached for thread"})
		return
	}
	if len(req.Cmd) == 0 {
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: false, ErrorCode: "invalid_request", Error: "cmd is required"})
		return
	}

	// Amendment #6: enforce strict numeric harness_user equality on every exec_stdio (non-TTY and TTY).
	if ac.harnessUser == "" || validateHarnessUser(ac.harnessUser, ac.bridgeUID) != nil {
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: false, ErrorCode: "invalid_harness_user", Error: "container has no valid harness_user"})
		return
	}
	execUser := req.User
	if execUser == "" {
		execUser = ac.harnessUser
	} else if validateHarnessUser(execUser, ac.bridgeUID) != nil || execUser != ac.harnessUser {
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: false, ErrorCode: "invalid_harness_user", Error: fmt.Sprintf("exec user %q rejected (must equal harness_user %q)", execUser, ac.harnessUser)})
		return
	}

	if req.TTY {
		if req.Cols == 0 {
			req.Cols = 80
		}
		if req.Rows == 0 {
			req.Rows = 24
		}
		if _, _, err := containerbridge.ValidatePTYSize(req.Cols, req.Rows); err != nil {
			_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: false, ErrorCode: "invalid_pty_size", Error: err.Error()})
			return
		}
	}

	execCtx := ctx
	if ac.ctx != nil {
		execCtx = ac.ctx
	}
	spec := execSpec{user: execUser, workingDir: req.WorkingDir, env: req.Env, cmd: req.Cmd, tty: req.TTY, cols: req.Cols, rows: req.Rows}
	execID, rawExec, execBR, err := b.startExec(execCtx, ac, spec)
	if err != nil {
		_ = containerbridge.WriteJSONLine(conn, ControlResponse{OK: false, Error: err.Error()})
		return
	}
	b.relayExec(execCtx, conn, br, execID, rawExec, execBR, spec)
}

// execSpec is a validated in-container command.
type execSpec struct {
	user       string
	workingDir string
	env        []string
	cmd        []string
	tty        bool
	cols, rows int
	// flowControl holds back client stdin until the command consumes it, and lets the client pause
	// reading output. Without it, stdin past 16 MiB unread and output stalled for 15s abort the exec.
	flowControl bool
}

func (b *Broker) startExec(ctx context.Context, ac *attachedContainer, spec execSpec) (string, net.Conn, *bufio.Reader, error) {
	cmd := []string{"/noli/bin/noli-bridge", "run"}
	if spec.tty {
		cmd = append(cmd, "--tty", "--cols", strconv.Itoa(spec.cols), "--rows", strconv.Itoa(spec.rows))
	}
	if spec.flowControl {
		cmd = append(cmd, "--flow-control")
	}
	cmd = append(append(cmd, "--"), spec.cmd...)
	execID, err := b.Docker.ExecCreate(ctx, ac.containerID, ExecCreateConfig{
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
		Tty:          false,
		User:         spec.user,
		WorkingDir:   spec.workingDir,
		Env:          spec.env,
		Cmd:          cmd,
	})
	if err != nil {
		return "", nil, nil, err
	}
	rawExec, execBR, err := b.Docker.ExecStartHijack(ctx, execID)
	return execID, rawExec, execBR, err
}

// relayExec confirms a started exec to the client and relays binary frames until it exits, the
// client disconnects, or execCtx ends. It owns rawExec.
func (b *Broker) relayExec(
	execCtx context.Context,
	conn net.Conn,
	br *bufio.Reader,
	execID string,
	rawExec net.Conn,
	execBR *bufio.Reader,
	spec execSpec,
) {
	defer rawExec.Close()

	if err := containerbridge.WriteJSONLine(conn, ControlResponse{OK: true}); err != nil {
		return
	}

	type execOutboundFrame struct {
		kind    byte
		payload []byte
	}

	var stubWriteMu sync.Mutex
	var clientTeardownBounded atomic.Bool
	boundClientTeardown := func() {
		if clientTeardownBounded.CompareAndSwap(false, true) {
			_ = conn.SetWriteDeadline(time.Now().Add(1 * time.Second))
		}
	}
	output := newExecOutputQueue()

	var execWriteMu sync.Mutex
	execDone := make(chan struct{})
	var execDoneOnce sync.Once
	stopExec := func() {
		execDoneOnce.Do(func() {
			close(execDone)
		})
	}
	defer stopExec()

	// 16 MiB byte-bounded non-blocking outbound queue (matching noli-bridge) so client disconnect
	// and ExecFrameSignal are always observed promptly even when noli-bridge run is SIGSTOP'd and
	// >64 frames are buffered.
	var (
		queueMu     sync.Mutex
		queueCond   = sync.NewCond(&queueMu)
		queueFrames []execOutboundFrame
		queueBytes  int
		queueClosed bool
		unacked     int // stdin bytes sent to the bridge that the command has not consumed yet
	)
	closeQueue := func() {
		queueMu.Lock()
		if !queueClosed {
			queueClosed = true
			queueFrames = nil
			queueBytes = 0
			queueCond.Broadcast()
		}
		queueMu.Unlock()
	}
	defer closeQueue()

	enqueueFrame := func(kind byte, payload []byte) (enqueued bool, overflowed bool) {
		queueMu.Lock()
		defer queueMu.Unlock()
		if queueClosed {
			return false, false
		}
		frameCost := len(payload) + 5
		if queueBytes+frameCost > maxBrokerExecStdinQueueBytes {
			queueClosed = true
			queueFrames = nil
			queueBytes = 0
			queueCond.Broadcast()
			return false, true
		}
		f := execOutboundFrame{kind: kind, payload: payload}
		isControl := func(kind byte) bool {
			return kind != containerbridge.ExecFrameStdin && kind != containerbridge.ExecFrameEOF
		}
		if isControl(kind) && len(queueFrames) > 0 {
			// Signals, resizes and output acknowledgements overtake backpressured stdin while staying
			// in order among themselves (e.g., INT then TERM delivers INT then TERM).
			insertAt := 0
			for insertAt < len(queueFrames) && isControl(queueFrames[insertAt].kind) {
				insertAt++
			}
			queueFrames = append(queueFrames, execOutboundFrame{})
			copy(queueFrames[insertAt+1:], queueFrames[insertAt:len(queueFrames)-1])
			queueFrames[insertAt] = f
		} else {
			queueFrames = append(queueFrames, f)
		}
		queueBytes += frameCost
		queueCond.Signal()
		return true, false
	}

	writeTimeout := b.execFrameWriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = defaultExecFrameWriteTimeout
	}

	// Single-owner teardown for detach, client disconnect, or queue overflow before exit.
	// Interrupts any blocked Docker write FIRST via SetWriteDeadline(time.Now()) BEFORE acquiring
	// execWriteMu so a SIGSTOP'd noli-bridge run can never deadlock detach or teardown.
	var terminateOnce sync.Once
	var aborted atomic.Bool
	var gotExit atomic.Bool
	terminateSig := "TERM"
	if spec.tty {
		terminateSig = "HUP"
	}
	terminateExec := func(closeClient bool) {
		// Outside the Once: a detach must free a client writer even if the exec is already ending.
		if closeClient {
			_ = conn.Close()
		}
		terminateOnce.Do(func() {
			aborted.Store(true)
			closeQueue()
			_ = rawExec.SetWriteDeadline(time.Now())
			execWriteMu.Lock()
			_ = rawExec.SetWriteDeadline(time.Now().Add(1 * time.Second))
			_ = containerbridge.WriteExecFrame(rawExec, containerbridge.ExecFrameSignal, []byte(terminateSig))
			_ = rawExec.SetWriteDeadline(time.Time{})
			execWriteMu.Unlock()
			_ = rawExec.Close()
		})
	}

	go func() {
		select {
		case <-execCtx.Done():
			terminateExec(true)
		case <-execDone:
		}
	}()

	// Dedicated Docker writer goroutine decoupled from client stdin reads with bounded write deadlines.
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for {
			queueMu.Lock()
			// Control frames are always queued ahead of stdin, so they still go out while it is held back.
			sendable := func() bool {
				if len(queueFrames) == 0 {
					return false
				}
				f := queueFrames[0]
				return !spec.flowControl || f.kind != containerbridge.ExecFrameStdin ||
					unacked == 0 || unacked+len(f.payload) <= execStdinWindowBytes
			}
			for !sendable() && !queueClosed {
				queueCond.Wait()
			}
			if len(queueFrames) == 0 {
				queueMu.Unlock()
				return
			}
			f := queueFrames[0]
			if f.kind == containerbridge.ExecFrameStdin {
				unacked += len(f.payload)
			}
			queueFrames[0] = execOutboundFrame{}
			queueFrames = queueFrames[1:]
			queueBytes -= len(f.payload) + 5
			if spec.flowControl {
				queueCond.Broadcast()
			}
			queueMu.Unlock()

			execWriteMu.Lock()
			if aborted.Load() {
				execWriteMu.Unlock()
				return
			}
			_ = rawExec.SetWriteDeadline(time.Now().Add(writeTimeout))
			if aborted.Load() {
				_ = rawExec.SetWriteDeadline(time.Now())
				execWriteMu.Unlock()
				return
			}
			err := containerbridge.WriteExecFrame(rawExec, f.kind, f.payload)
			if !aborted.Load() {
				_ = rawExec.SetWriteDeadline(time.Time{})
			}
			execWriteMu.Unlock()
			if err != nil {
				if !gotExit.Load() {
					terminateExec(false)
				}
				return
			}
		}
	}()

	// clientGone reports whether the client vanished while nobody is reading conn. An empty stderr
	// frame, which clients ignore, is the probe. A write already in flight notices on its own.
	clientGone := func() bool {
		if !stubWriteMu.TryLock() {
			return false
		}
		defer stubWriteMu.Unlock()
		if gotExit.Load() || clientTeardownBounded.Load() {
			return false
		}
		probe := []byte{containerbridge.ExecFrameStderr, 0, 0, 0, 0}
		_ = conn.SetWriteDeadline(time.Now().Add(execClientProbeTimeout))
		n, err := conn.Write(probe)
		_ = conn.SetWriteDeadline(time.Time{})
		if clientTeardownBounded.Load() {
			_ = conn.SetWriteDeadline(time.Now().Add(1 * time.Second))
		}
		if isTimeoutErr(err) {
			// A full buffer means a paused client, not a lost one. Never leave half a frame behind.
			if n == 0 {
				return false
			}
			_, err = conn.Write(probe[n:])
		}
		return err != nil
	}

	// waitForStdinRoom is flow-control backpressure on the client connection.
	waitForStdinRoom := func() {
		queueMu.Lock()
		defer queueMu.Unlock()
		if queueClosed || queueBytes < execStdinHighWaterBytes {
			return
		}
		waiting := true
		var probe *time.Timer
		probe = time.AfterFunc(execClientProbeInterval, func() {
			if clientGone() {
				terminateExec(false)
				return
			}
			queueMu.Lock()
			if waiting {
				probe.Reset(execClientProbeInterval)
			}
			queueMu.Unlock()
		})
		for !queueClosed && queueBytes >= execStdinHighWaterBytes {
			queueCond.Wait()
		}
		waiting = false
		probe.Stop()
	}

	// Relay stdin / EOF / signal / resize frames from host client non-blockingly into the 16 MiB queue.
	go func() {
		for {
			kind, payload, err := containerbridge.ReadExecFrame(br)
			if err != nil {
				if !gotExit.Load() {
					terminateExec(false)
				}
				return
			}
			switch kind {
			case containerbridge.ExecFrameStdin, containerbridge.ExecFrameEOF, containerbridge.ExecFrameSignal:
				if spec.flowControl && kind == containerbridge.ExecFrameStdin {
					waitForStdinRoom()
				}
				ok, overflowed := enqueueFrame(kind, payload)
				if !ok {
					if overflowed {
						terminateExec(false)
						boundClientTeardown()
						output.push(execOutputFrame{kind: containerbridge.ExecFrameStderr, payload: []byte("noli-container-broker: exec stdin queue exceeded 16 MiB; aborting exec\n")})
					}
					return
				}
			case containerbridge.ExecFrameResize:
				if spec.tty {
					if _, _, perr := containerbridge.ParseExecResizePayload(payload); perr == nil {
						ok, overflowed := enqueueFrame(kind, payload)
						if !ok {
							if overflowed {
								terminateExec(false)
								boundClientTeardown()
							}
							return
						}
					}
				}
			}
		}
	}()

	// Dedicated client writer: the only goroutine that waits for a client to read.
	outputDone := make(chan struct{})
	go func() {
		defer close(outputDone)
		unacked := 0
		for {
			f, drained, ok := output.pop()
			if !ok {
				return
			}
			stubWriteMu.Lock()
			err := containerbridge.WriteExecFrame(conn, f.kind, f.payload)
			stubWriteMu.Unlock()
			if err != nil {
				output.fail()
				terminateExec(false)
				return
			}
			if spec.flowControl {
				if f.credit {
					unacked += len(f.payload)
				}
				if unacked >= execOutputAckBytes || drained && unacked > 0 {
					var ack [4]byte
					binary.BigEndian.PutUint32(ack[:], uint32(unacked))
					_, _ = enqueueFrame(containerbridge.ExecFrameOutputAck, ack[:])
					unacked = 0
				}
			}
		}
	}()

	// Demux Docker exec frames: stdout carries `noli-bridge run` binary frames, stderr carries
	// any bridge startup error (forwarded as ExecFrameStderr).
	demux := containerbridge.NewDockerDemuxConn(rawExec, execBR, func(stderr []byte) {
		output.push(execOutputFrame{kind: containerbridge.ExecFrameStderr, payload: stderr})
	})
	exit := execOutputFrame{kind: containerbridge.ExecFrameExit}
	for {
		kind, payload, err := containerbridge.ReadExecFrame(demux)
		if err != nil {
			break
		}
		if kind == containerbridge.ExecFrameStdinAck {
			if len(payload) == 4 {
				queueMu.Lock()
				unacked = max(0, unacked-int(binary.BigEndian.Uint32(payload)))
				queueCond.Broadcast()
				queueMu.Unlock()
			}
			continue
		}
		if kind == containerbridge.ExecFrameExit {
			exit.payload = payload
			break
		}
		if !output.push(execOutputFrame{kind: kind, payload: payload, credit: true}) {
			break
		}
	}

	// Mark gotExit BEFORE returning on unexpected bridge EOF so stdin-relay never races
	// terminateExec(false) against defer rawExec.Close().
	gotExit.Store(true)
	if exit.payload == nil {
		boundClientTeardown()
		exit.payload = []byte{0, 0, 0, 1}
	}
	output.push(exit)
	output.close()
	<-outputDone

	// Unblock writer goroutine cleanly before returning.
	stopExec()
	closeQueue()
	_ = rawExec.SetWriteDeadline(time.Now())
	_ = rawExec.Close()
	<-writerDone

	// Amendment #7: only pay ExecInspect latency on abort/disconnect teardown, not fast normal exits.
	if aborted.Load() {
		b.waitExecExit(execID)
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
