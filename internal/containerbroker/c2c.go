package containerbroker

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

const (
	maxC2CBindingsPerContainer = 32
	maxC2CStreamsPerBinding    = 32
	maxRestrictedDials         = 48 // of MaxDialLocalStreams, so Node's own dials always have room
	c2cListenerRPCTimeout      = 4 * time.Second
	c2cDrainTimeout            = 2 * time.Second
	// Mesh answers c2c_dial only after the remote dial, which its own ladder bounds at 15s.
	meshC2CDialTimeout  = 20 * time.Second
	maxMeshReplyBytes   = 4096
	maxGrantIDBytes     = 128
	maxThreadIDBytes    = 512
	maxSafeJSGeneration = int64(1)<<53 - 1
)

// c2cSpec is the immutable binding a grant authorizes.
type c2cSpec struct {
	grantID          string
	mode             string
	sourceThreadID   string
	sourceGeneration int64
	targetThreadID   string
	targetGeneration int64
	targetPort       int
	meshEndpoint     string
}

// c2cBinding is one installed grant: a listener inside the source container plus every connection
// it has accepted. Ending ctx ends all of them.
type c2cBinding struct {
	spec       c2cSpec
	listenerID string
	source     *attachedContainer
	target     *attachedContainer // nil in mesh mode
	ctx        context.Context
	cancel     context.CancelFunc

	// ready closes once installation finished; port, code and err are fixed from then on.
	ready chan struct{}
	port  int
	code  string
	err   error

	// Guarded by c2cRegistry.mu.
	unhook    []func() bool // releases the source and target lifetime hooks
	installed bool
	streams   int
	wg        sync.WaitGroup
}

type c2cRegistry struct {
	mu         sync.Mutex
	byGrant    map[string]*c2cBinding
	byListener map[string]*c2cBinding
}

func validThreadID(id string) bool {
	if id == "" || len(id) > maxThreadIDBytes || !utf8.ValidString(id) {
		return false
	}
	return !hasControlByte(id)
}

func hasControlByte(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	return strings.Trim(s, "0123456789abcdef") == ""
}

func c2cError(code, message string) ControlResponse {
	return ControlResponse{ErrorCode: code, Error: message}
}

func parseC2CSpec(req ControlRequest) (c2cSpec, string, error) {
	if req.GrantID == "" || len(req.GrantID) > maxGrantIDBytes || hasControlByte(req.GrantID) {
		return c2cSpec{}, "invalid_request", errors.New("invalid grant_id")
	}
	if !validThreadID(req.SourceThreadID) || !validGeneration(req.SourceGeneration) {
		return c2cSpec{}, "invalid_request", errors.New("source_thread_id and source_generation are required")
	}
	spec := c2cSpec{
		grantID:          req.GrantID,
		mode:             req.Mode,
		sourceThreadID:   req.SourceThreadID,
		sourceGeneration: *req.SourceGeneration,
	}
	switch req.Mode {
	case "local":
		if req.MeshC2CEndpoint != "" {
			return c2cSpec{}, "invalid_request", errors.New("mesh_c2c_endpoint is not valid in local mode")
		}
		if !validThreadID(req.TargetThreadID) || !validGeneration(req.TargetGeneration) {
			return c2cSpec{}, "invalid_request", errors.New("target_thread_id and target_generation are required")
		}
		if req.TargetThreadID == req.SourceThreadID {
			return c2cSpec{}, "invalid_request", errors.New("source and target containers must differ")
		}
		if req.TargetPort < 1 || req.TargetPort > 65535 {
			return c2cSpec{}, "invalid_port", fmt.Errorf("invalid port %d", req.TargetPort)
		}
		if isRestrictedReservedPort(req.TargetPort) {
			return c2cSpec{}, "reserved_port", fmt.Errorf("port %d is reserved", req.TargetPort)
		}
		spec.targetThreadID = req.TargetThreadID
		spec.targetGeneration = *req.TargetGeneration
		spec.targetPort = req.TargetPort
	case "mesh":
		if req.TargetThreadID != "" || req.TargetGeneration != nil || req.TargetPort != 0 {
			return c2cSpec{}, "invalid_request", errors.New("mesh mode takes its target from the grant")
		}
		// Mesh accepts only 32-byte lowercase hex grant IDs, so refuse others before binding.
		if !isLowerHex(req.GrantID, 64) {
			return c2cSpec{}, "invalid_request", errors.New("mesh grant_id must be 64 lowercase hex characters")
		}
		if !filepath.IsAbs(req.MeshC2CEndpoint) && !strings.HasPrefix(req.MeshC2CEndpoint, `\\.\pipe\`) {
			return c2cSpec{}, "invalid_request", errors.New("mesh_c2c_endpoint must be an absolute path")
		}
		spec.meshEndpoint = req.MeshC2CEndpoint
	default:
		return c2cSpec{}, "invalid_request", errors.New(`mode must be "local" or "mesh"`)
	}
	return spec, "", nil
}

func validGeneration(generation *int64) bool {
	return generation != nil && *generation >= 0 && *generation <= maxSafeJSGeneration
}

// attachedGeneration returns the attached container only when its generation is exactly the one
// that was authorized.
func (b *Broker) attachedGeneration(threadID string, generation int64) (*attachedContainer, string, error) {
	b.mu.RLock()
	ac := b.containers[threadID]
	b.mu.RUnlock()
	if ac == nil || ac.context().Err() != nil {
		return nil, "not_attached", errors.New("container not attached")
	}
	if ac.generation != generation {
		return nil, "generation_mismatch", errors.New("container generation changed")
	}
	return ac, "", nil
}

// handleC2CBind installs a source listener for a grant. Repeating an identical bind returns the
// live listener's port; the same grant with any other binding is refused.
func (b *Broker) handleC2CBind(ctx context.Context, req ControlRequest) ControlResponse {
	spec, code, err := parseC2CSpec(req)
	if err != nil {
		return c2cError(code, err.Error())
	}
	source, code, err := b.attachedGeneration(spec.sourceThreadID, spec.sourceGeneration)
	if err != nil {
		return c2cError(code, "source "+err.Error())
	}
	if !source.hasBridgeCapability(containerbridge.CapC2C) {
		return c2cError("bridge_unsupported", "source container bridge does not support C2C")
	}
	var target *attachedContainer
	if spec.mode == "local" {
		target, code, err = b.attachedGeneration(spec.targetThreadID, spec.targetGeneration)
		if err != nil {
			return c2cError(code, "target "+err.Error())
		}
		if !target.hasBridgeCapability(containerbridge.CapDialLocalFramed) {
			return c2cError("bridge_unsupported", "target container bridge does not support C2C")
		}
	}

	binding, created, code, err := b.c2c.reserve(spec, source, target, b.revokeC2C)
	if err != nil {
		return c2cError(code, err.Error())
	}
	if !created {
		select {
		case <-binding.ready:
		case <-ctx.Done():
			return c2cError("bind_failed", "broker is stopping")
		}
	} else {
		b.installC2C(binding)
	}
	if binding.err != nil {
		return c2cError(binding.code, binding.err.Error())
	}
	if binding.ctx.Err() != nil {
		return c2cError("revoked", "grant was revoked")
	}
	return ControlResponse{OK: true, ListenPort: binding.port}
}

// reserve returns the grant's live binding or creates one that revoke ends as soon as either
// container does.
func (r *c2cRegistry) reserve(spec c2cSpec, source, target *attachedContainer, revoke func(*c2cBinding)) (*c2cBinding, bool, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing := r.byGrant[spec.grantID]; existing != nil {
		if existing.spec != spec || existing.source != source || existing.target != target {
			return nil, false, "grant_conflict", errors.New("grant is already bound differently")
		}
		return existing, false, "", nil
	}
	count := 0
	for _, existing := range r.byGrant {
		if existing.source == source {
			count++
		}
	}
	if count >= maxC2CBindingsPerContainer {
		return nil, false, "c2c_limit_exceeded", errors.New("too many C2C listeners in the source container")
	}
	if r.byGrant == nil {
		r.byGrant = make(map[string]*c2cBinding)
		r.byListener = make(map[string]*c2cBinding)
	}
	ctx, cancel := context.WithCancel(source.context())
	binding := &c2cBinding{
		spec:       spec,
		listenerID: rand.Text(),
		source:     source,
		target:     target,
		ctx:        ctx,
		cancel:     cancel,
		ready:      make(chan struct{}),
	}
	r.byGrant[spec.grantID] = binding
	r.byListener[binding.listenerID] = binding
	for _, ac := range []*attachedContainer{source, target} {
		if ac != nil {
			binding.unhook = append(binding.unhook, context.AfterFunc(ac.context(), func() { revoke(binding) }))
		}
	}
	return binding, true, "", nil
}

// remove withdraws binding so no new connection is admitted, and ends every running one. It reports
// whether the bridge may still hold a listener.
func (r *c2cRegistry) remove(binding *c2cBinding) bool {
	r.mu.Lock()
	if r.byListener[binding.listenerID] != binding {
		r.mu.Unlock()
		return false
	}
	delete(r.byListener, binding.listenerID)
	delete(r.byGrant, binding.spec.grantID)
	installed := binding.installed
	unhook := binding.unhook
	r.mu.Unlock()
	binding.cancel()
	for _, stop := range unhook {
		stop()
	}
	return installed
}

// installC2C asks the source bridge for a listener. A revocation that arrives meanwhile wins: the
// late listener is closed again and the bind fails.
func (b *Broker) installC2C(binding *c2cBinding) {
	defer close(binding.ready)
	res, err := c2cListenerRPC(binding.ctx, binding.source, containerbridge.StreamKindC2CListen, binding.listenerID)
	if err == nil && !res.OK {
		binding.code, err = res.ErrorCode, errors.New(res.Error)
	}
	if err != nil {
		if binding.code == "" {
			binding.code = "bind_failed"
		}
		binding.err = err
		b.c2c.remove(binding)
		// The bridge may have bound the listener even though its reply never arrived.
		closeC2CListener(binding)
		return
	}

	b.c2c.mu.Lock()
	live := b.c2c.byListener[binding.listenerID] == binding && binding.ctx.Err() == nil
	binding.installed = live
	b.c2c.mu.Unlock()
	if !live {
		binding.code, binding.err = "revoked", errors.New("grant was revoked")
		b.c2c.remove(binding)
		closeC2CListener(binding)
		return
	}
	binding.port = res.ListenPort
}

// revokeC2C removes binding and closes its listener. Authority ends before the listener RPC, so an
// unresponsive source container cannot prolong it.
func (b *Broker) revokeC2C(binding *c2cBinding) {
	if b.c2c.remove(binding) {
		closeC2CListener(binding)
	}
}

func closeC2CListener(binding *c2cBinding) {
	ctx, cancel := context.WithTimeout(binding.source.context(), c2cDrainTimeout)
	defer cancel()
	_, _ = c2cListenerRPC(ctx, binding.source, containerbridge.StreamKindC2CClose, binding.listenerID)
}

func c2cListenerRPC(ctx context.Context, ac *attachedContainer, kind containerbridge.StreamKind, listenerID string) (containerbridge.C2CListenResult, error) {
	var res containerbridge.C2CListenResult
	session := ac.getBulkSession()
	if session == nil || session.IsClosed() {
		return res, errors.New("bulk lane is unavailable")
	}
	stream, err := session.OpenStream()
	if err != nil {
		return res, errors.New("bulk lane is unavailable")
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(c2cListenerRPCTimeout))
	stop := context.AfterFunc(ctx, func() { _ = stream.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if err := containerbridge.WriteStreamHeader(stream, containerbridge.StreamHeader{Kind: kind, ListenerID: listenerID}); err != nil {
		return res, fmt.Errorf("send %s: %w", kind, err)
	}
	if err := containerbridge.ReadJSONLine(bufio.NewReader(stream), 4096, &res); err != nil {
		return res, fmt.Errorf("read %s result: %w", kind, err)
	}
	return res, nil
}

// handleC2CUnbind revokes a grant: when it replies, the listener is gone and every connection made
// through it is closed. An unknown grant succeeds, so a retried revocation is harmless.
func (b *Broker) handleC2CUnbind(req ControlRequest) ControlResponse {
	if req.GrantID == "" {
		return c2cError("invalid_request", "grant_id is required")
	}
	b.c2c.mu.Lock()
	binding := b.c2c.byGrant[req.GrantID]
	b.c2c.mu.Unlock()
	if binding == nil {
		return ControlResponse{OK: true}
	}
	if req.SourceThreadID != "" && req.SourceThreadID != binding.spec.sourceThreadID ||
		req.SourceGeneration != nil && *req.SourceGeneration != binding.spec.sourceGeneration {
		return c2cError("grant_conflict", "grant is bound to another source")
	}
	b.revokeC2C(binding)
	drained := make(chan struct{})
	go func() {
		<-binding.ready
		binding.wg.Wait()
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(c2cDrainTimeout):
	}
	return ControlResponse{OK: true}
}

// closeC2CForContainer revokes every grant that uses ac as its source or target. Listener RPCs to
// surviving source containers run in the background so a slow one cannot delay a detach.
func (b *Broker) closeC2CForContainer(ac *attachedContainer) {
	b.closeC2CWhere(func(binding *c2cBinding) bool { return binding.source == ac || binding.target == ac })
}

// closeC2CFromSource drops ac's bindings after its bulk lane died and took the listeners with it.
func (b *Broker) closeC2CFromSource(ac *attachedContainer) {
	b.closeC2CWhere(func(binding *c2cBinding) bool { return binding.source == ac })
}

func (b *Broker) closeC2CWhere(match func(*c2cBinding) bool) {
	b.c2c.mu.Lock()
	var matched []*c2cBinding
	for _, binding := range b.c2c.byGrant {
		if match(binding) {
			matched = append(matched, binding)
		}
	}
	b.c2c.mu.Unlock()
	for _, binding := range matched {
		if b.c2c.remove(binding) {
			go closeC2CListener(binding)
		}
	}
}

// admit counts a connection against the listener's live binding. The returned release must be
// called exactly once.
func (r *c2cRegistry) admit(ac *attachedContainer, listenerID string) (*c2cBinding, func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	binding := r.byListener[listenerID]
	if binding == nil || binding.source != ac || binding.ctx.Err() != nil || binding.streams >= maxC2CStreamsPerBinding {
		return nil, nil
	}
	binding.streams++
	binding.wg.Add(1)
	return binding, func() {
		r.mu.Lock()
		binding.streams--
		r.mu.Unlock()
		binding.wg.Done()
	}
}

// handleC2CStream serves one connection a source listener accepted.
func (b *Broker) handleC2CStream(laneCtx context.Context, ac *attachedContainer, stream net.Conn, listenerID string) {
	binding, release := b.c2c.admit(ac, listenerID)
	if binding == nil {
		containerbridge.AbortConn(stream)
		return
	}
	defer release()
	ctx, cancel := context.WithCancel(binding.ctx)
	defer cancel()
	defer context.AfterFunc(laneCtx, cancel)()

	var upstream net.Conn
	var err error
	if binding.spec.mode == "local" {
		var releaseDial func()
		upstream, releaseDial, _, err = b.dialRestricted(ctx, binding.spec.targetThreadID, binding.spec.targetGeneration, binding.spec.targetPort)
		if err == nil {
			defer releaseDial()
		}
	} else {
		upstream, err = dialMeshC2C(ctx, binding.spec)
	}
	if err != nil {
		containerbridge.AbortConn(stream)
		return
	}
	containerbridge.RelayFramed(ctx, stream, upstream, containerbridge.DefaultHalfCloseTimeout)
}

// dialRestricted opens a framed connection to an application port for a Mesh peer or another
// container. The attachment is looked up on every dial, never cached.
func (b *Broker) dialRestricted(ctx context.Context, threadID string, generation int64, port int) (net.Conn, func(), string, error) {
	if isRestrictedReservedPort(port) {
		return nil, nil, "reserved_port", errors.New("port is reserved")
	}
	ac, code, err := b.attachedGeneration(threadID, generation)
	if err != nil {
		return nil, nil, code, err
	}
	if !ac.hasBridgeCapability(containerbridge.CapDialLocalFramed) {
		return nil, nil, "bridge_unsupported", errors.New("container bridge does not support framed dials")
	}
	if ac.restrictedDialActive.Add(1) > maxRestrictedDials {
		ac.restrictedDialActive.Add(-1)
		return nil, nil, "stream_limit_exceeded", errors.New("too many connections to this container")
	}
	stream, reader, _, release, code, err := b.openDialLocalStream(ctx, ac, port, true)
	if err != nil {
		ac.restrictedDialActive.Add(-1)
		return nil, nil, code, errors.New("container dial failed")
	}
	return &bufferedConn{Conn: stream, r: reader}, func() {
		release()
		ac.restrictedDialActive.Add(-1)
	}, "", nil
}

// dialMeshC2C opens an outbound cross-machine connection through the Mesh helper's C2C endpoint.
func dialMeshC2C(ctx context.Context, spec c2cSpec) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, meshC2CDialTimeout)
	defer cancel()
	conn, err := dialUnixSocket(dialCtx, spec.meshEndpoint)
	if err != nil {
		return nil, errors.New("mesh C2C endpoint is unavailable")
	}
	stop := context.AfterFunc(dialCtx, func() { _ = conn.Close() })
	if err := containerbridge.WriteJSONLine(conn, struct {
		Version          int    `json:"version"`
		Op               string `json:"op"`
		GrantID          string `json:"grant_id"`
		SourceThreadID   string `json:"source_thread_id"`
		SourceGeneration int64  `json:"source_generation"`
	}{1, "c2c_dial", spec.grantID, spec.sourceThreadID, spec.sourceGeneration}); err != nil {
		stop()
		_ = conn.Close()
		return nil, errors.New("mesh C2C dial failed")
	}
	// The helper wraps its payload in "value"; the flat form is what the protocol notes describe.
	var reply struct {
		OK     bool `json:"ok"`
		C2CAPI int  `json:"c2c_api"`
		Value  struct {
			C2CAPI int `json:"c2c_api"`
		} `json:"value"`
	}
	reader := bufio.NewReaderSize(conn, 4096)
	err = containerbridge.ReadJSONLine(reader, maxMeshReplyBytes, &reply)
	if !stop() || err != nil || !reply.OK || max(reply.C2CAPI, reply.Value.C2CAPI) != 1 {
		_ = conn.Close()
		return nil, errors.New("mesh C2C dial refused")
	}
	return &bufferedConn{Conn: conn, r: reader}, nil
}
