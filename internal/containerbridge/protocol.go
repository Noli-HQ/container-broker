package containerbridge

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/hashicorp/yamux"
)

const (
	ProtocolVersion      = 1
	MinProtocolVersion   = 1
	MaxProtocolVersion   = 1
	DefaultEgressPort    = 18080
	DefaultMcpPort       = 18081
	MaxHelloLineBytes    = 8 * 1024
	MaxStreamHeaderBytes = 16 * 1024
	MaxConcurrentStreams = 256
	StreamWindowBytes    = 256 * 1024
)

type Lane string

const (
	LaneControl Lane = "control"
	LaneBulk    Lane = "bulk"
)

type StreamKind string

const (
	StreamKindEgress StreamKind = "egress"
	StreamKindMCP    StreamKind = "mcp"
	StreamKindPing   StreamKind = "ping"

	// Binary frame types shared between `noli-container-broker exec-stdio`, broker `handleExecStdio`,
	// and in-container `noli-bridge run`. Avoids relying on Docker/Windows half-close or host-vs-container PIDs.
	ExecFrameStdin  byte = 1
	ExecFrameStdout byte = 2
	ExecFrameStderr byte = 3
	ExecFrameSignal byte = 4
	ExecFrameExit   byte = 5
	ExecFrameEOF    byte = 6

	MaxExecFrameBytes = 8 * 1024 * 1024
)

// BrokerHello is sent as a single JSON line from host broker to container bridge before yamux starts.
type BrokerHello struct {
	ProtocolVersion int    `json:"protocol_version"`
	Lane            Lane   `json:"lane"`
	Generation      int64  `json:"generation"`
	BrokerVersion   string `json:"broker_version"`
}

// BridgeHello is returned as a single JSON line from container bridge before yamux starts.
// If Error is non-empty (e.g. "port_squat" on EADDRINUSE), the broker closes and taints the container.
type BridgeHello struct {
	ProtocolVersion int    `json:"protocol_version"`
	MinVersion      int    `json:"min_version"`
	MaxVersion      int    `json:"max_version"`
	BridgeVersion   string `json:"bridge_version"`
	Lane            Lane   `json:"lane"`
	BoundPort       int    `json:"bound_port,omitempty"`
	Error           string `json:"error,omitempty"`
	ErrorCode       string `json:"error_code,omitempty"`
}

// StreamHeader prefixes every yamux stream (2-byte BE length + JSON).
type StreamHeader struct {
	Kind       StreamKind `json:"kind"`
	TargetPort int        `json:"target_port,omitempty"`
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

func WriteJSONLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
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
