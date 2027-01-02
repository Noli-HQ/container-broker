package containerbroker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

func bindLocal(grantID, source string, sourceGen int64, target string, targetGen int64, port int) ControlRequest {
	return ControlRequest{
		Op: "c2c_bind", GrantID: grantID, Mode: "local",
		SourceThreadID: source, SourceGeneration: &sourceGen,
		TargetThreadID: target, TargetGeneration: &targetGen, TargetPort: port,
	}
}

// control sends one request through the real Node control-socket dispatcher.
func control(t *testing.T, b *Broker, req ControlRequest) ControlResponse {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	go b.handleControlConn(context.Background(), server)
	_ = client.SetDeadline(time.Now().Add(15 * time.Second))
	if err := containerbridge.WriteJSONLine(client, req); err != nil {
		t.Fatal(err)
	}
	var resp ControlResponse
	if err := containerbridge.ReadJSONLine(bufio.NewReader(client), 64*1024, &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func expectRefused(t *testing.T, port int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", itoa(port)), time.Second)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("listener on %d is still accepting", port)
	}
}

func itoa(n int) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}

func TestC2CLocalRelaysHalfCloseAndUnbindEndsLiveConnections(t *testing.T) {
	b := newTestBroker()
	attachBridge(t, b, "src%3Aalpha", 3)
	attachBridge(t, b, "dst", 7)

	// The target replies only after it has seen the client's half-close.
	echo := serveTCP(t, func(conn net.Conn) {
		defer conn.Close()
		body, err := io.ReadAll(conn)
		if err == nil {
			_, _ = conn.Write(append([]byte("echo:"), body...))
		}
	})
	bound := control(t, b, bindLocal("grant-1", "src%3Aalpha", 3, "dst", 7, echo))
	if !bound.OK || bound.ListenPort == 0 {
		t.Fatalf("c2c_bind: %+v", bound)
	}
	payload := bytes.Repeat([]byte("0123456789abcdef"), 64*1024) // 1 MiB, past every window
	conn := dialPort(t, bound.ListenPort)
	go func() {
		_, _ = conn.Write(payload)
		_ = conn.CloseWrite()
	}()
	got, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(got, append([]byte("echo:"), payload...)) {
		t.Fatalf("relayed %d bytes, err=%v", len(got), err)
	}

	// An identical bind is idempotent; the same grant cannot be pointed elsewhere.
	if again := control(t, b, bindLocal("grant-1", "src%3Aalpha", 3, "dst", 7, echo)); again.ListenPort != bound.ListenPort {
		t.Fatalf("repeated bind: %+v", again)
	}
	if other := control(t, b, bindLocal("grant-1", "src%3Aalpha", 3, "dst", 7, echo+1)); other.OK || other.ErrorCode != "grant_conflict" {
		t.Fatalf("rebinding a live grant: %+v", other)
	}

	// Unbind ends an established, idle connection at both ends before it replies.
	accepted, ended := make(chan struct{}), make(chan struct{})
	hold := serveTCP(t, func(conn net.Conn) {
		defer conn.Close()
		_, _ = conn.Write([]byte("hi"))
		close(accepted)
		_, _ = io.Copy(io.Discard, conn)
		close(ended)
	})
	held := control(t, b, bindLocal("grant-2", "src%3Aalpha", 3, "dst", 7, hold))
	live := dialPort(t, held.ListenPort)
	if _, err := io.ReadFull(live, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	within(t, "target accept", accepted)
	gen := int64(4)
	if resp := control(t, b, ControlRequest{Op: "c2c_unbind", GrantID: "grant-2", SourceThreadID: "src%3Aalpha", SourceGeneration: &gen}); resp.ErrorCode != "grant_conflict" {
		t.Fatalf("unbind for another generation: %+v", resp)
	}
	if resp := control(t, b, ControlRequest{Op: "c2c_unbind", GrantID: "grant-2"}); !resp.OK {
		t.Fatalf("c2c_unbind: %+v", resp)
	}
	if _, err := live.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a revoked connection must fail, not end cleanly: %v", err)
	}
	within(t, "target teardown", ended)
	expectRefused(t, held.ListenPort)
	if resp := control(t, b, ControlRequest{Op: "c2c_unbind", GrantID: "grant-2"}); !resp.OK {
		t.Fatalf("repeated unbind: %+v", resp)
	}

	// The sibling grant is untouched.
	sibling := dialPort(t, bound.ListenPort)
	_, _ = sibling.Write([]byte("x"))
	_ = sibling.CloseWrite()
	if got, err := io.ReadAll(sibling); err != nil || string(got) != "echo:x" {
		t.Fatalf("sibling grant: %q %v", got, err)
	}
}

func TestC2CTargetFailureResetsTheSourceConnection(t *testing.T) {
	b := newTestBroker()
	attachBridge(t, b, "src", 1)
	attachBridge(t, b, "dst", 1)
	bound := control(t, b, bindLocal("g", "src", 1, "dst", 1, unusedPort(t)))
	if !bound.OK {
		t.Fatalf("bind: %+v", bound)
	}
	conn := dialPort(t, bound.ListenPort)
	if _, err := io.ReadAll(conn); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a refused target must reset the connection, got %v", err)
	}
}

func TestC2CEndsWithEitherContainer(t *testing.T) {
	for _, ending := range []string{"source detached", "target detached", "target replaced", "broker closed"} {
		t.Run(ending, func(t *testing.T) {
			b := newTestBroker()
			attachBridge(t, b, "src", 1)
			attachBridge(t, b, "dst", 1)
			hold := serveTCP(t, func(conn net.Conn) {
				_, _ = conn.Write([]byte("hi"))
				_, _ = io.Copy(io.Discard, conn)
				_ = conn.Close()
			})
			bound := control(t, b, bindLocal("g", "src", 1, "dst", 1, hold))
			if !bound.OK {
				t.Fatalf("bind: %+v", bound)
			}
			conn := dialPort(t, bound.ListenPort)
			if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil {
				t.Fatal(err)
			}
			switch ending {
			case "source detached":
				b.detach("src")
			case "target detached":
				b.detach("dst")
			case "target replaced":
				b.detachActive("dst")
				attachBridge(t, b, "dst", 2)
			case "broker closed":
				b.CloseAll()
			}
			if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("connection outlived its container: %v", err)
			}
			b.c2c.mu.Lock()
			left := len(b.c2c.byGrant) + len(b.c2c.byListener)
			b.c2c.mu.Unlock()
			if left != 0 {
				t.Fatalf("%d bindings left", left)
			}
			// The old generation can never be bound again.
			if ending == "target replaced" {
				if resp := control(t, b, bindLocal("g", "src", 1, "dst", 1, hold)); resp.ErrorCode != "generation_mismatch" {
					t.Fatalf("bind to an old generation: %+v", resp)
				}
			}
		})
	}
}

func TestC2CBindValidation(t *testing.T) {
	b := newTestBroker()
	attachBridge(t, b, "src", 1)
	attachBridge(t, b, "dst", 1)
	old := attachBridge(t, b, "old", 1)
	old.capabilities = []string{"dial_local"}

	for _, port := range []int{4096, 18080, 18081, 18082} {
		if resp := control(t, b, bindLocal("g", "src", 1, "dst", 1, port)); resp.ErrorCode != "reserved_port" {
			t.Errorf("port %d: %+v", port, resp)
		}
	}
	mutate := func(change func(*ControlRequest)) ControlRequest {
		req := bindLocal("g", "src", 1, "dst", 1, 3000)
		change(&req)
		return req
	}
	mesh := func(change func(*ControlRequest)) ControlRequest {
		gen := int64(1)
		req := ControlRequest{Op: "c2c_bind", GrantID: strings.Repeat("a", 64), Mode: "mesh", SourceThreadID: "src", SourceGeneration: &gen, MeshC2CEndpoint: "/x/control.sock.c2c"}
		change(&req)
		return req
	}
	for name, tc := range map[string]struct {
		req  ControlRequest
		code string
	}{
		"no grant":             {mutate(func(r *ControlRequest) { r.GrantID = "" }), "invalid_request"},
		"no source generation": {mutate(func(r *ControlRequest) { r.SourceGeneration = nil }), "invalid_request"},
		"no target generation": {mutate(func(r *ControlRequest) { r.TargetGeneration = nil }), "invalid_request"},
		"port 0":               {mutate(func(r *ControlRequest) { r.TargetPort = 0 }), "invalid_port"},
		"self":                 {mutate(func(r *ControlRequest) { r.TargetThreadID = "src" }), "invalid_request"},
		"unknown mode":         {mutate(func(r *ControlRequest) { r.Mode = "lan" }), "invalid_request"},
		"mixed modes":          {mutate(func(r *ControlRequest) { r.MeshC2CEndpoint = "/x.c2c" }), "invalid_request"},
		"stale source":         {mutate(func(r *ControlRequest) { g := int64(0); r.SourceGeneration = &g }), "generation_mismatch"},
		"unknown target":       {mutate(func(r *ControlRequest) { r.TargetThreadID = "nope" }), "not_attached"},
		"old source bridge":    {mutate(func(r *ControlRequest) { r.SourceThreadID = "old" }), "bridge_unsupported"},
		"old target bridge":    {mutate(func(r *ControlRequest) { r.TargetThreadID = "old" }), "bridge_unsupported"},
		"mesh short grant":     {mesh(func(r *ControlRequest) { r.GrantID = "abc" }), "invalid_request"},
		"mesh pipe on unix":    {mesh(func(r *ControlRequest) { r.MeshC2CEndpoint = `\\.\pipe\x` }), map[bool]string{true: "", false: "invalid_request"}[runtime.GOOS == "windows"]},
		"mesh relative path":   {mesh(func(r *ControlRequest) { r.MeshC2CEndpoint = "control.sock.c2c" }), "invalid_request"},
		"mesh with target":     {mesh(func(r *ControlRequest) { r.TargetPort = 3000 }), "invalid_request"},
	} {
		if resp := control(t, b, tc.req); resp.OK != (tc.code == "") || resp.ErrorCode != tc.code {
			t.Errorf("%s: got %+v, want %s", name, resp, tc.code)
		}
	}
}

func TestC2CMeshHandshakeMatchesServeContainerC2C(t *testing.T) {
	// The helper answers {"ok":true,"value":{"c2c_api":1}} and then relays Data(1)/EOF(6) records.
	for name, tc := range map[string]struct {
		reply string
		works bool
	}{
		"live helper":     {`{"ok":true,"value":{"c2c_api":1}}`, true},
		"flat form":       {`{"ok":true,"c2c_api":1}`, true},
		"refused":         {`{"ok":false,"error":"container grant revoked"}`, false},
		"missing version": {`{"ok":true,"value":null}`, false},
		"newer version":   {`{"ok":true,"value":{"c2c_api":2}}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			b := newTestBroker()
			attachBridge(t, b, "src%2F9", 4)
			endpoint := filepath.Join(shortSocketTempDir(t, "noli-c2c-*"), "control.sock.c2c")
			ln, err := listenOwnerOnlySocket(endpoint)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			grant := strings.Repeat("7", 64)
			request := make(chan map[string]any, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				reader := bufio.NewReader(conn)
				line, _ := reader.ReadBytes('\n')
				var req map[string]any
				_ = json.Unmarshal(line, &req)
				request <- req
				// The first data record arrives in the same write as the reply.
				_, _ = io.WriteString(conn, tc.reply+"\n"+"\x01\x00\x00\x00\x03abc")
				for {
					kind, payload, err := containerbridge.ReadExecFrame(reader)
					if err != nil {
						return
					}
					_ = containerbridge.WriteExecFrame(conn, kind, payload)
				}
			}()
			gen := int64(4)
			bound := control(t, b, ControlRequest{Op: "c2c_bind", GrantID: grant, Mode: "mesh", SourceThreadID: "src%2F9", SourceGeneration: &gen, MeshC2CEndpoint: endpoint})
			if !bound.OK {
				t.Fatalf("bind: %+v", bound)
			}
			conn := dialPort(t, bound.ListenPort)
			_, _ = conn.Write([]byte("ping"))
			_ = conn.CloseWrite()
			got, err := io.ReadAll(conn)
			want := map[string]any{"version": 1.0, "op": "c2c_dial", "grant_id": grant, "source_thread_id": "src%2F9", "source_generation": 4.0}
			if req := <-request; !reflect.DeepEqual(req, want) {
				t.Fatalf("c2c_dial request: %v", req)
			}
			if tc.works && (err != nil || string(got) != "abcping") {
				t.Fatalf("relay: %q %v", got, err)
			}
			if !tc.works && err == nil {
				t.Fatalf("a refused grant must reset the connection, got %q", got)
			}
		})
	}
}

func TestC2CRevocationWinsOverInstallation(t *testing.T) {
	// A bridge that never answers c2c_listen.
	b := newTestBroker()
	left, right := net.Pipe()
	defer right.Close()
	ac := attachBridge(t, b, "src", 1)
	attachBridge(t, b, "dst", 1)
	stuck := newStuckSession(t, left, right)
	ac.bulkMu.Lock()
	real := ac.bulkSession
	ac.bulkSession = stuck
	ac.bulkMu.Unlock()
	t.Cleanup(func() { _ = real.Close() })

	result := make(chan ControlResponse, 1)
	go func() {
		result <- b.handleC2CBind(context.Background(), bindLocal("g", "src", 1, "dst", 1, 3000))
	}()
	for {
		b.c2c.mu.Lock()
		reserved := b.c2c.byGrant["g"] != nil
		b.c2c.mu.Unlock()
		if reserved {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if resp := b.handleC2CUnbind(ControlRequest{GrantID: "g"}); !resp.OK {
		t.Fatalf("unbind: %+v", resp)
	}
	if resp := <-result; resp.OK {
		t.Fatalf("a bind that was revoked while installing must fail: %+v", resp)
	}
}

func TestCapabilitiesReflectTheAttachedBridge(t *testing.T) {
	if caps := brokerCapabilitiesMap(nil); !caps["c2c"] || !caps["restricted_mesh"] || !caps["gateway_model"] {
		t.Fatalf("broker: %v", caps)
	}
	for _, old := range [][]string{{}, {"fs_serve", "dial_local"}} {
		if caps := brokerCapabilitiesMap(old); caps["c2c"] || caps["restricted_mesh"] || !caps["dial_local"] {
			t.Fatalf("bridge %v: %v", old, caps)
		}
	}
	current := []string{containerbridge.CapC2C, containerbridge.CapDialLocalFramed, containerbridge.CapExecFlowControl}
	if caps := brokerCapabilitiesMap(current); !caps["c2c"] || !caps["restricted_mesh"] {
		t.Fatalf("current bridge: %v", caps)
	}
}

func TestControlDialLocalChecksTheGeneration(t *testing.T) {
	b := newTestBroker()
	attachBridge(t, b, "t", 0)
	port := serveTCP(t, func(conn net.Conn) { _ = conn.Close() })
	for _, tc := range []struct {
		generation *int64
		code       string
	}{{nil, ""}, {new(int64(0)), ""}, {new(int64(1)), "generation_mismatch"}, {new(int64(-1)), "generation_mismatch"}} {
		resp := control(t, b, ControlRequest{Op: "dial_local", ThreadID: "t", Port: port, Generation: tc.generation})
		if resp.OK != (tc.code == "") || resp.ErrorCode != tc.code {
			t.Errorf("%v: %+v", tc.generation, resp)
		}
	}
}

func TestC2CWatchReportsListenersLostWithTheBulkLane(t *testing.T) {
	b := newTestBroker()
	source := attachBridge(t, b, "src", 1)
	attachBridge(t, b, "dst", 1)
	source.bulkEpoch.Store(b.bulkEpoch.Add(1))
	client, server := net.Pipe()
	defer client.Close()
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		b.handleControlConn(context.Background(), server)
	}()
	_ = client.SetDeadline(time.Now().Add(15 * time.Second))
	_ = containerbridge.WriteJSONLine(client, ControlRequest{Op: "c2c_watch", ThreadID: "src", Generation: new(int64(1))})
	reader := bufio.NewReader(client)
	next := func() C2CWatchFrame {
		t.Helper()
		var f C2CWatchFrame
		if err := containerbridge.ReadJSONLine(reader, 64*1024, &f); err != nil {
			t.Fatal(err)
		}
		return f
	}
	if f := next(); !f.OK || f.Type != "snapshot" || f.BulkEpoch != 1 || f.Bindings == nil || len(f.Bindings) != 0 {
		t.Fatalf("snapshot: %+v", f)
	}
	bound := control(t, b, bindLocal("g", "src", 1, "dst", 1, 3000))
	want := []C2CBindingInfo{{GrantID: "g", ListenPort: bound.ListenPort}}
	if f := next(); f.Type != "update" || !reflect.DeepEqual(f.Bindings, want) {
		t.Fatalf("after bind: %+v", f)
	}
	if list := control(t, b, ControlRequest{Op: "c2c_list", ThreadID: "src", Generation: new(int64(1))}); !list.OK || list.BulkEpoch != 1 || !reflect.DeepEqual(list.C2CBindings, want) {
		t.Fatalf("c2c_list: %+v", list)
	}
	for _, state := range control(t, b, ControlRequest{Op: "status"}).Containers {
		if state.ThreadID == "src" && (state.BulkEpoch != 1 || !reflect.DeepEqual(state.C2CBindings, want)) {
			t.Fatalf("status: %+v", state)
		}
	}

	_ = source.getBulkSession().Close()
	if f := next(); f.Type != "update" || len(f.Bindings) != 0 {
		t.Fatalf("after the lane dropped: %+v", f)
	}
	expectRefused(t, bound.ListenPort)

	b.detach("src")
	within(t, "the watch to end with its container", watchDone)
	for _, op := range []string{"c2c_list", "c2c_watch"} {
		if resp := control(t, b, ControlRequest{Op: op, ThreadID: "dst"}); resp.ErrorCode != "invalid_request" {
			t.Errorf("%s without a generation: %+v", op, resp)
		}
		if resp := control(t, b, ControlRequest{Op: op, ThreadID: "dst", Generation: new(int64(9))}); resp.ErrorCode != "generation_mismatch" {
			t.Errorf("%s for another generation: %+v", op, resp)
		}
	}
}

func TestC2CUnbindReportsAStalledDrain(t *testing.T) {
	b := newTestBroker()
	source := attachBridge(t, b, "src", 1)
	attachBridge(t, b, "dst", 1)
	if bound := control(t, b, bindLocal("g", "src", 1, "dst", 1, 3000)); !bound.OK {
		t.Fatalf("bind: %+v", bound)
	}
	left, right := net.Pipe()
	stuck := newStuckSession(t, left, right)
	source.bulkMu.Lock()
	real := source.bulkSession
	source.bulkSession = stuck
	source.bulkMu.Unlock()
	t.Cleanup(func() { _ = real.Close() })
	started := time.Now()
	if resp := control(t, b, ControlRequest{Op: "c2c_unbind", GrantID: "g"}); resp.OK || resp.ErrorCode != "drain_timeout" {
		t.Fatalf("stalled unbind: %+v", resp)
	}
	if waited := time.Since(started); waited > 2*c2cDrainTimeout {
		t.Fatalf("unbind waited %v", waited)
	}
	// The grant is powerless regardless, so retrying succeeds.
	if len(b.c2c.bindingsOf(source)) != 0 {
		t.Fatal("a stalled lane kept the grant alive")
	}
	if resp := control(t, b, ControlRequest{Op: "c2c_unbind", GrantID: "g"}); !resp.OK {
		t.Fatalf("retry: %+v", resp)
	}
}

func TestC2CReserveRefusesAContainerThatJustDetached(t *testing.T) {
	for _, ended := range []string{"source", "target"} {
		b := newTestBroker()
		containers := map[string]*attachedContainer{}
		for _, role := range []string{"source", "target"} {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			containers[role] = &attachedContainer{ctx: ctx, cancel: cancel}
		}
		binding, _, _, err := b.c2c.reserve(c2cSpec{grantID: "live"}, containers["source"], containers["target"], func(*c2cBinding) {})
		if err != nil || !binding.live() {
			t.Fatalf("live containers: %v", err)
		}
		// After the lookup succeeded, and before any revocation hook has run.
		containers[ended].cancel()
		if binding.live() {
			t.Errorf("binding outlived its %s", ended)
		}
		if _, _, code, err := b.c2c.reserve(c2cSpec{grantID: "late"}, containers["source"], containers["target"], func(*c2cBinding) {}); err == nil || code != "not_attached" {
			t.Errorf("reserve after the %s detached: %q %v", ended, code, err)
		}
	}
}

func frame(kind byte, payload string) []byte {
	out := make([]byte, 5, 5+len(payload))
	out[0] = kind
	binary.BigEndian.PutUint32(out[1:], uint32(len(payload)))
	return append(out, payload...)
}
