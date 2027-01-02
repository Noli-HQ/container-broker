package containerbridge

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/hashicorp/yamux"
)

const (
	// BridgeProtocolVersion is the broker <-> in-container noli-bridge wire protocol version.
	BridgeProtocolVersion = 2
	// ProtocolVersion mirrors BridgeProtocolVersion as a literal for scripts/release/build.py:383.
	// A unit test asserts ProtocolVersion == BridgeProtocolVersion.
	ProtocolVersion    = 2
	MinProtocolVersion = 2
	MaxProtocolVersion = 2

	// IngressProtocolVersion is the broker <-> Node ContainerIngress preface and /authorize-* version.
	// Held at 1 in M2 to preserve ContainerIngress.ts Schema.Literal(1) compatibility.
	IngressProtocolVersion = 1

	// ControlAPIVersion is reported in broker ping/status/attach responses for broker <-> Node diagnostics.
	ControlAPIVersion = 2

	DefaultEgressPort  = 18080
	DefaultMcpPort     = 18081
	DefaultGatewayPort = 18082

	MaxHelloLineBytes    = 8 * 1024
	MaxStreamHeaderBytes = 16 * 1024
	MaxConcurrentStreams = 256
	StreamWindowBytes    = 256 * 1024

	// OpenCodeLocalPort is the harness API inside a container. Node's own control socket may dial
	// it, but restricted Mesh and container-to-container (C2C) targets never may.
	OpenCodeLocalPort = 4096

	// Independent per-lane / per-kind admission caps (true lane isolation).
	MaxControlStreams     = 64
	MaxBulkInboundStreams = MaxEgressStreams + MaxGatewayStreams + MaxC2CStreams
	MaxEgressStreams      = 128
	MaxGatewayStreams     = 64
	MaxC2CStreams         = 64
	MaxDialLocalStreams   = 64
	MaxFSStreams          = 32
	MaxFSTailStreams      = 8

	MinPTYCols = 1
	MaxPTYCols = 1000
	MinPTYRows = 1
	MaxPTYRows = 500
)

type Lane string

const (
	LaneControl Lane = "control"
	LaneBulk    Lane = "bulk"
	LaneFS      Lane = "fs"
)

type StreamKind string

const (
	StreamKindEgress    StreamKind = "egress"
	StreamKindMCP       StreamKind = "mcp"
	StreamKindPing      StreamKind = "ping"
	StreamKindGateway   StreamKind = "gateway"
	StreamKindDialLocal StreamKind = "dial_local"
	// C2C source side: c2c_listen / c2c_close are broker -> bridge RPCs, and every connection the
	// ephemeral listener accepts comes back as a framed bridge -> broker "c2c" stream.
	StreamKindC2CListen StreamKind = "c2c_listen"
	StreamKindC2CClose  StreamKind = "c2c_close"
	StreamKindC2C       StreamKind = "c2c"
	StreamKindFSStat    StreamKind = "fs_stat"
	StreamKindFSReaddir StreamKind = "fs_readdir"
	StreamKindFSRead    StreamKind = "fs_read"
	StreamKindFSTail    StreamKind = "fs_tail"

	// Binary frame types shared between `noli-container-broker exec-stdio`, Node's `openControlStream`
	// PTY adapter, broker `handleExecStdio`, and in-container `noli-bridge run [--tty]`.
	// Avoids relying on Docker/Windows half-close or host-vs-container PIDs.
	//
	// Host Node streaming handoff contract (`openControlStream` for `exec_stdio`, `fs_read`, `fs_tail`,
	// `dial_local`): Node MUST call `socket.pause()` BEFORE removing handshake listeners and calling
	// `socket.unshift(rest)`, handing off the paused socket so flowing-mode reads never drop binary
	// payload bytes that arrived in the same TCP/Unix read as the JSON response header line.
	ExecFrameStdin  byte = 1
	ExecFrameStdout byte = 2
	ExecFrameStderr byte = 3
	ExecFrameSignal byte = 4
	ExecFrameExit   byte = 5
	ExecFrameEOF    byte = 6
	ExecFrameResize byte = 7
	// Flow-control credit (uint32 BE bytes), exchanged only between the broker and
	// `run --flow-control`, never with a client. StdinAck is bridge -> broker for input the command
	// consumed; OutputAck is broker -> bridge for stdout/stderr the client accepted.
	ExecFrameStdinAck  byte = 8
	ExecFrameOutputAck byte = 9

	// ExecOutputWindowBytes is how much unacknowledged output the bridge may have in flight. The
	// broker can always buffer that much, so a client that stops reading never delays StdinAck.
	ExecOutputWindowBytes = 1024 * 1024

	MaxExecFrameBytes = 8 * 1024 * 1024
)

// BrokerHello is sent as a single JSON line from host broker to container bridge before yamux starts.
type BrokerHello struct {
	ProtocolVersion int    `json:"protocol_version"`
	Lane            Lane   `json:"lane"`
	Generation      int64  `json:"generation"`
	BrokerVersion   string `json:"broker_version"`
	GatewayPort     int    `json:"gateway_port,omitempty"`
}

// BridgeHello is returned as a single JSON line from container bridge before yamux starts.
// If Error is non-empty (e.g. "port_squat" on EADDRINUSE or "version_mismatch"), the broker closes
// and taints the container.
type BridgeHello struct {
	ProtocolVersion  int      `json:"protocol_version"`
	MinVersion       int      `json:"min_version"`
	MaxVersion       int      `json:"max_version"`
	BridgeVersion    string   `json:"bridge_version"`
	Lane             Lane     `json:"lane"`
	PID              int      `json:"pid,omitempty"`
	BoundPort        int      `json:"bound_port,omitempty"`
	BoundGatewayPort int      `json:"bound_gateway_port,omitempty"`
	Capabilities     []string `json:"capabilities,omitempty"`
	Error            string   `json:"error,omitempty"`
	ErrorCode        string   `json:"error_code,omitempty"`
}

// StreamHeader prefixes every yamux stream (2-byte BE length + JSON).
type StreamHeader struct {
	Kind       StreamKind `json:"kind"`
	TargetPort int        `json:"target_port,omitempty"`
	// Framed selects Data(1)/EOF(6) records after the DialLocalResult line (dial_local only).
	Framed bool `json:"framed,omitempty"`
	// ListenerID names a broker-issued C2C listener (c2c_listen, c2c_close, c2c).
	ListenerID string `json:"listener_id,omitempty"`
}

// C2CListenResult answers c2c_listen and c2c_close as a single JSON line.
type C2CListenResult struct {
	OK         bool   `json:"ok"`
	ListenPort int    `json:"listen_port,omitempty"`
	Error      string `json:"error,omitempty"`
	ErrorCode  string `json:"error_code,omitempty"`
}

// Bridge capabilities the broker requires before using an addition that an older bridge would
// silently ignore.
const (
	CapDialLocalFramed = "dial_local_framed"
	CapC2C             = "c2c"
	CapExecFlowControl = "exec_flow_control"
)

// DialLocalResult is written as a single JSON line by noli-bridge on a StreamKindDialLocal stream
// before switching to raw TCP forwarding.
type DialLocalResult struct {
	OK           bool   `json:"ok"`
	ResolvedAddr string `json:"resolved_addr,omitempty"`
	Error        string `json:"error,omitempty"`
	ErrorCode    string `json:"error_code,omitempty"`
}

// IngressPreface is the host-stamped JSON line written to Node's ContainerIngress Unix socket.
// Nothing inside the container can forge or overwrite this line because only the host broker speaks to ContainerIngress.
type IngressPreface struct {
	Version     int    `json:"version"`
	ThreadID    string `json:"thread_id"`
	Generation  int64  `json:"generation"`
	Confinement string `json:"confinement"`
	Channel     string `json:"channel"`
}

// YamuxConfig builds a flow-controlled yamux config that stays idle at rest (keepalive disabled;
// active-stream heartbeats are driven explicitly by the broker only while streams are open).
func YamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.AcceptBacklog = 64
	cfg.EnableKeepAlive = false
	cfg.MaxStreamWindowSize = StreamWindowBytes
	cfg.ConnectionWriteTimeout = 10 * time.Second
	cfg.StreamCloseTimeout = 30 * time.Second
	cfg.LogOutput = io.Discard
	return cfg
}

// WriteJSONLine encodes v as a single newline-terminated JSON line with HTML escaping disabled
// so valid payloads rich in `<`, `>`, `&` (such as 256 KiB --spec-stdin requests) never bloat 6x.
func WriteJSONLine(w io.Writer, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

func ReadJSONLine(r *bufio.Reader, limit int, dst any) error {
	line, err := readBoundedLine(r, limit)
	if err != nil {
		return err
	}
	return json.Unmarshal(line, dst)
}

func readBoundedLine(r *bufio.Reader, limit int) ([]byte, error) {
	var out []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		out = append(out, frag...)
		if len(out) > limit {
			return nil, fmt.Errorf("line exceeds limit of %d bytes", limit)
		}
		if !isPrefix {
			return out, nil
		}
	}
}

func WriteStreamHeader(w io.Writer, hdr StreamHeader) error {
	payload, err := json.Marshal(hdr)
	if err != nil {
		return err
	}
	if len(payload) > MaxStreamHeaderBytes {
		return fmt.Errorf("stream header too large (%d bytes)", len(payload))
	}
	var prefix [2]byte
	binary.BigEndian.PutUint16(prefix[:], uint16(len(payload)))
	if _, err := w.Write(prefix[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

func ReadStreamHeader(r io.Reader) (StreamHeader, error) {
	var prefix [2]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return StreamHeader{}, err
	}
	n := int(binary.BigEndian.Uint16(prefix[:]))
	if n == 0 || n > MaxStreamHeaderBytes {
		return StreamHeader{}, errors.New("invalid stream header length")
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return StreamHeader{}, err
	}
	var hdr StreamHeader
	if err := json.Unmarshal(payload, &hdr); err != nil {
		return StreamHeader{}, err
	}
	return hdr, nil
}

func WriteExecFrame(w io.Writer, kind byte, payload []byte) error {
	if len(payload) > MaxExecFrameBytes {
		return fmt.Errorf("exec frame too large (%d bytes)", len(payload))
	}
	var hdr [5]byte
	hdr[0] = kind
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func ReadExecFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[1:5]))
	if n < 0 || n > MaxExecFrameBytes {
		return 0, nil, errors.New("exec frame too large")
	}
	if n == 0 {
		return hdr[0], nil, nil
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return hdr[0], payload, nil
}

// ValidatePTYSize checks that PTY dimensions fall within safe bounds.
func ValidatePTYSize(cols, rows int) (uint16, uint16, error) {
	if cols < MinPTYCols || cols > MaxPTYCols {
		return 0, 0, fmt.Errorf("pty cols %d out of range [%d, %d]", cols, MinPTYCols, MaxPTYCols)
	}
	if rows < MinPTYRows || rows > MaxPTYRows {
		return 0, 0, fmt.Errorf("pty rows %d out of range [%d, %d]", rows, MinPTYRows, MaxPTYRows)
	}
	return uint16(cols), uint16(rows), nil
}

// WriteExecResizeFrame writes an in-band ExecFrameResize frame (4-byte BE cols||rows).
func WriteExecResizeFrame(w io.Writer, cols, rows uint16) error {
	if _, _, err := ValidatePTYSize(int(cols), int(rows)); err != nil {
		return err
	}
	var payload [4]byte
	binary.BigEndian.PutUint16(payload[0:2], cols)
	binary.BigEndian.PutUint16(payload[2:4], rows)
	return WriteExecFrame(w, ExecFrameResize, payload[:])
}

// ParseExecResizePayload validates and decodes a 4-byte ExecFrameResize payload.
func ParseExecResizePayload(payload []byte) (uint16, uint16, error) {
	if len(payload) != 4 {
		return 0, 0, fmt.Errorf("invalid resize frame length %d", len(payload))
	}
	cols := int(binary.BigEndian.Uint16(payload[0:2]))
	rows := int(binary.BigEndian.Uint16(payload[2:4]))
	return ValidatePTYSize(cols, rows)
}
