package containerbroker

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
	"github.com/hashicorp/yamux"
)

// The C2C, restricted and model gateway tests run the real noli-bridge binary, so they cover the broker <-> bridge contract itself.
var builtBridge struct {
	once sync.Once
	dir  string
	path string
	err  error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if builtBridge.dir != "" {
		_ = os.RemoveAll(builtBridge.dir)
	}
	os.Exit(code)
}

func bridgeBinary(t *testing.T) string {
	t.Helper()
	builtBridge.once.Do(func() {
		builtBridge.dir, builtBridge.err = os.MkdirTemp("", "noli-bridge-*")
		if builtBridge.err != nil {
			return
		}
		builtBridge.path = filepath.Join(builtBridge.dir, "noli-bridge")
		if runtime.GOOS == "windows" {
			builtBridge.path += ".exe"
		}
		out, err := exec.Command("go", "build", "-o", builtBridge.path, "../../cmd/noli-bridge").CombinedOutput()
		if err != nil {
			builtBridge.err = fmt.Errorf("build noli-bridge: %w: %s", err, out)
		}
	})
	if builtBridge.err != nil {
		t.Fatal(builtBridge.err)
	}
	return builtBridge.path
}

type pipeConn struct {
	io.Reader
	io.WriteCloser
}

func unusedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// attachBridge runs a bulk-lane bridge process and attaches it to broker as threadID. Host loopback
// stands in for the container's.
func attachBridge(t *testing.T, broker *Broker, threadID string, generation int64) *attachedContainer {
	t.Helper()
	ac, _ := attachBridgePorts(t, broker, threadID, generation)
	return ac
}

// attachBridgePorts also returns the gateway port the bridge listens on.
func attachBridgePorts(t *testing.T, broker *Broker, threadID string, generation int64) (*attachedContainer, int) {
	t.Helper()
	egress, gateway := unusedPort(t), unusedPort(t)
	for gateway == egress {
		gateway = unusedPort(t)
	}
	cmd := exec.Command(bridgeBinary(t), "agent", "--lane", "bulk", "--port", fmt.Sprint(egress))
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = in.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	if err := containerbridge.WriteJSONLine(in, containerbridge.BrokerHello{
		ProtocolVersion: containerbridge.BridgeProtocolVersion,
		Lane:            containerbridge.LaneBulk,
		Generation:      generation,
		GatewayPort:     gateway,
	}); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(out)
	var hello containerbridge.BridgeHello
	if err := containerbridge.ReadJSONLine(reader, containerbridge.MaxHelloLineBytes, &hello); err != nil || hello.Error != "" {
		t.Fatalf("bridge hello: %+v %v", hello, err)
	}
	session, err := yamux.Client(pipeConn{reader, in}, containerbridge.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ac := &attachedContainer{
		threadID:     threadID,
		containerID:  "cid-" + threadID,
		generation:   generation,
		bridgeUID:    reservedBridgeUID,
		harnessUser:  "1000:1000",
		capabilities: slices.Clone(hello.Capabilities),
		policy:       NewEgressPolicy(nil, nil, nil),
		gateway: &GatewayProxy{
			ThreadID: threadID, Generation: generation, AuthorizeModel: broker.AuthorizeModel,
		},
		bulkSession: session,
		ctx:         ctx,
		cancel:      cancel,
		activeWake:  make(chan struct{}, 1),
		previews:    make(map[int]*previewBinding),
	}
	broker.mu.Lock()
	broker.containers[threadID] = ac
	broker.mu.Unlock()
	go broker.serveLane(ctx, ac, session, containerbridge.LaneBulk)
	t.Cleanup(func() { broker.detach(threadID) })
	return ac, gateway
}

func newTestBroker() *Broker {
	broker := NewBroker("test", "", "", "")
	broker.Docker = nil
	return broker
}

func serveTCP(t *testing.T, handle func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func dialPort(t *testing.T, port int) *net.TCPConn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	return conn.(*net.TCPConn)
}

func within(t *testing.T, what string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// newStuckSession returns a broker-side session whose bridge accepts streams but never answers.
func newStuckSession(t *testing.T, broker, bridge net.Conn) *yamux.Session {
	t.Helper()
	server, err := yamux.Server(bridge, containerbridge.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	client, err := yamux.Client(broker, containerbridge.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client
}
