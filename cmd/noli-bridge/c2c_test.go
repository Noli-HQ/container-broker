package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
	"github.com/hashicorp/yamux"
)

// startBulkAgent runs a bulk-lane agent in process and returns the broker side of its session.
func startBulkAgent(t *testing.T) *yamux.Session {
	t.Helper()
	egress, gateway := freeTCP4Port(t), freeTCP4Port(t)
	for gateway == egress {
		gateway = freeTCP4Port(t)
	}
	fromAgent, agentOut := io.Pipe()
	agentIn, toAgent := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runAgentIO(containerbridge.LaneBulk, egress, agentIn, agentOut)
		_ = agentOut.Close()
	}()
	if err := containerbridge.WriteJSONLine(toAgent, containerbridge.BrokerHello{
		ProtocolVersion: containerbridge.BridgeProtocolVersion, Lane: containerbridge.LaneBulk, Generation: 1, GatewayPort: gateway,
	}); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(fromAgent)
	var hello containerbridge.BridgeHello
	if err := containerbridge.ReadJSONLine(reader, containerbridge.MaxHelloLineBytes, &hello); err != nil || hello.Error != "" {
		t.Fatalf("hello: %+v %v", hello, err)
	}
	session, err := yamux.Client(&stdioRWC{r: reader, w: toAgent, closeFn: func() error {
		_ = toAgent.Close()
		return fromAgent.Close()
	}}, containerbridge.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = session.Close()
		<-done
	})
	return session
}

func c2cRPC(t *testing.T, session *yamux.Session, kind containerbridge.StreamKind, id string) containerbridge.C2CListenResult {
	t.Helper()
	stream, err := session.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	if err := containerbridge.WriteStreamHeader(stream, containerbridge.StreamHeader{Kind: kind, ListenerID: id}); err != nil {
		t.Fatal(err)
	}
	var res containerbridge.C2CListenResult
	if err := containerbridge.ReadJSONLine(bufio.NewReader(stream), 4096, &res); err != nil {
		t.Fatal(err)
	}
	return res
}

func TestC2CListenAcceptsFramesAndCloseResetsConnections(t *testing.T) {
	session := startBulkAgent(t)
	a := c2cRPC(t, session, containerbridge.StreamKindC2CListen, "a")
	b := c2cRPC(t, session, containerbridge.StreamKindC2CListen, "b")
	if !a.OK || !b.OK || a.ListenPort == 0 || a.ListenPort == b.ListenPort {
		t.Fatalf("listen: %+v %+v", a, b)
	}
	if again := c2cRPC(t, session, containerbridge.StreamKindC2CListen, "a"); again.ErrorCode != "listener_exists" {
		t.Fatalf("duplicate listener: %+v", again)
	}
	if empty := c2cRPC(t, session, containerbridge.StreamKindC2CListen, ""); empty.ErrorCode != "invalid_request" {
		t.Fatalf("empty listener id: %+v", empty)
	}

	conn, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", a.ListenPort))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	stream, err := session.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	hdr, err := containerbridge.ReadStreamHeader(stream)
	if err != nil || hdr.Kind != containerbridge.StreamKindC2C || hdr.ListenerID != "a" {
		t.Fatalf("header: %+v %v", hdr, err)
	}
	// Half-close from the application arrives as EOF(6) and the reverse direction stays open.
	_, _ = conn.Write([]byte("hello"))
	_ = conn.(*net.TCPConn).CloseWrite()
	if kind, payload, err := containerbridge.ReadExecFrame(stream); err != nil || kind != 1 || string(payload) != "hello" {
		t.Fatalf("data: %d %q %v", kind, payload, err)
	}
	if kind, _, err := containerbridge.ReadExecFrame(stream); err != nil || kind != 6 {
		t.Fatalf("eof: %d %v", kind, err)
	}
	_ = containerbridge.WriteExecFrame(stream, 1, []byte("reply"))
	if _, err := io.ReadFull(conn, make([]byte, 5)); err != nil {
		t.Fatalf("reply after half-close: %v", err)
	}

	if res := c2cRPC(t, session, containerbridge.StreamKindC2CClose, "a"); !res.OK {
		t.Fatalf("close: %+v", res)
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("closing a listener must reset its connections: %v", err)
	}
	if extra, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", a.ListenPort), time.Second); err == nil {
		_ = extra.Close()
		t.Fatal("closed listener still accepts")
	}
	if res := c2cRPC(t, session, containerbridge.StreamKindC2CClose, "a"); !res.OK {
		t.Fatalf("repeated close: %+v", res)
	}

	// Losing the broker closes the remaining listener.
	_ = session.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		probe, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", b.ListenPort), time.Second)
		if err != nil {
			break
		}
		_ = probe.Close()
		if time.Now().After(deadline) {
			t.Fatal("listener outlived its broker")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestC2CListenerLimit(t *testing.T) {
	session := startBulkAgent(t)
	for i := range maxC2CListeners {
		if res := c2cRPC(t, session, containerbridge.StreamKindC2CListen, fmt.Sprint(i)); !res.OK {
			t.Fatalf("listener %d: %+v", i, res)
		}
	}
	if res := c2cRPC(t, session, containerbridge.StreamKindC2CListen, "extra"); res.ErrorCode != "c2c_limit_exceeded" {
		t.Fatalf("over the limit: %+v", res)
	}
	c2cRPC(t, session, containerbridge.StreamKindC2CClose, "0")
	if res := c2cRPC(t, session, containerbridge.StreamKindC2CListen, "extra"); !res.OK {
		t.Fatalf("after closing one: %+v", res)
	}
}

func TestRunFramedExecFlowControl(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("runs /bin/sh")
	}
	run := func(script string, in io.Reader, out io.Writer) <-chan int {
		done := make(chan int, 1)
		go func() {
			done <- runFramedExecIOOpts([]string{"/bin/sh", "-c", script}, false, 0, 0, true, in, out,
				defaultMaxQueuedStdinBytes, 50*time.Millisecond, 200*time.Millisecond, defaultMaxPostExitDrainBytes)
		}()
		return done
	}

	t.Run("acknowledges stdin the command consumed or can no longer read", func(t *testing.T) {
		// The command closes stdin after one byte but keeps running.
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		done := run("head -c 1 >/dev/null; exec <&-; sleep 0.3; echo end", inR, outW)
		const total = 1 << 20
		go func() {
			chunk := []byte(strings.Repeat("x", 32<<10))
			for range total / len(chunk) {
				_ = containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameStdin, chunk)
			}
		}()
		acked, stdout := 0, ""
		for {
			kind, payload, err := containerbridge.ReadExecFrame(outR)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case containerbridge.ExecFrameStdinAck:
				acked += int(binary.BigEndian.Uint32(payload))
			case containerbridge.ExecFrameStdout:
				stdout += string(payload)
			}
			if kind == containerbridge.ExecFrameExit {
				break
			}
		}
		if acked != total || stdout != "end\n" {
			t.Fatalf("acked %d of %d, stdout %q", acked, total, stdout)
		}
		<-done
	})

	t.Run("a paused client neither kills the command nor delays stdin acknowledgements", func(t *testing.T) {
		const total = containerbridge.ExecOutputWindowBytes + 300000
		inR, inW := io.Pipe()
		defer inW.Close()
		outR, outW := io.Pipe()
		done := run(fmt.Sprintf("(head -c %d /dev/zero; echo done >&2) & cat >/dev/null; wait", total), inR, outW)
		var stdout, stderr bytes.Buffer
		// Take output without acknowledging it until the window is full, for five wedge timeouts.
		resume := time.After(time.Second)
		frames := make(chan [2]any)
		go func() {
			for {
				kind, payload, err := containerbridge.ReadExecFrame(outR)
				if err != nil {
					close(frames)
					return
				}
				frames <- [2]any{kind, payload}
			}
		}()
		acked, sent := 0, false
	paused:
		for {
			select {
			case f := <-frames:
				switch f[0].(byte) {
				case containerbridge.ExecFrameStdout:
					stdout.Write(f[1].([]byte))
				case containerbridge.ExecFrameStdinAck:
					acked += int(binary.BigEndian.Uint32(f[1].([]byte)))
				default:
					t.Fatalf("frame %v while paused", f[0])
				}
				// Output stops within one read of the window: a read that would exceed it waits.
				if stdout.Len() > containerbridge.ExecOutputWindowBytes-32<<10 && !sent {
					sent = true
					go func() {
						_ = containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameStdin, []byte("input"))
						_ = containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameEOF, nil)
					}()
				}
			case <-resume:
				break paused
			}
		}
		if !sent || stdout.Len() > containerbridge.ExecOutputWindowBytes || acked != 5 {
			t.Fatalf("paused with %d output bytes and %d stdin bytes acknowledged", stdout.Len(), acked)
		}
		var ack [4]byte
		binary.BigEndian.PutUint32(ack[:], uint32(stdout.Len()))
		_ = containerbridge.WriteExecFrame(inW, containerbridge.ExecFrameOutputAck, ack[:])
		for f := range frames {
			kind, payload := f[0].(byte), f[1].([]byte)
			if kind == containerbridge.ExecFrameStdout {
				stdout.Write(payload)
			} else if kind == containerbridge.ExecFrameStderr {
				stderr.Write(payload)
			} else if kind == containerbridge.ExecFrameExit {
				if code := binary.BigEndian.Uint32(payload); code != 0 {
					t.Fatalf("exit %d", code)
				}
				break
			}
		}
		if stdout.Len() != total || stderr.String() != "done\n" {
			t.Fatalf("stdout %d bytes, stderr %q", stdout.Len(), stderr.String())
		}
		<-done
	})

	t.Run("a lost broker still ends it", func(t *testing.T) {
		inR, inW := io.Pipe()
		_, outW := io.Pipe() // never read
		done := run("cat /dev/zero", inR, outW)
		time.Sleep(100 * time.Millisecond)
		_ = inW.Close()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("bridge outlived its broker")
		}
	})
}
