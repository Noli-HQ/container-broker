package containerbridge

import (
	"encoding/binary"
	"fmt"
	"io"
	"sync"
)

const (
	DockerStreamStdin  byte = 0
	DockerStreamStdout byte = 1
	DockerStreamStderr byte = 2
	maxDockerFrameSize      = 8 * 1024 * 1024
)

// DockerDemuxConn wraps a non-TTY Docker hijacked exec stream as an io.ReadWriteCloser
// whose Read yields container stdout bytes (stripping Docker's 8-byte multiplexed header)
// while routing container stderr frames to onStderr.
type DockerDemuxConn struct {
	raw      io.ReadWriteCloser
	reader   io.Reader
	onStderr func([]byte)

	readMu   sync.Mutex
	remType  byte
	remBytes int
}

func NewDockerDemuxConn(raw io.ReadWriteCloser, buffered io.Reader, onStderr func([]byte)) *DockerDemuxConn {
	if buffered == nil {
		buffered = raw
	}
	return &DockerDemuxConn{
		raw:      raw,
		reader:   buffered,
		onStderr: onStderr,
	}
}

func (c *DockerDemuxConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for {
		if c.remBytes > 0 {
			toRead := len(p)
			if toRead > c.remBytes {
				toRead = c.remBytes
			}
			n, err := c.reader.Read(p[:toRead])
			c.remBytes -= n
			if c.remType == DockerStreamStdout {
				if n > 0 {
					return n, nil
				}
				if err != nil {
					return 0, err
				}
				continue
			}
			if c.remType == DockerStreamStderr && n > 0 && c.onStderr != nil {
				cp := make([]byte, n)
				copy(cp, p[:n])
				c.onStderr(cp)
			}
			if err != nil {
				return 0, err
			}
			continue
		}

		var hdr [8]byte
		if _, err := io.ReadFull(c.reader, hdr[:]); err != nil {
			return 0, err
		}
		size := int(binary.BigEndian.Uint32(hdr[4:8]))
		if size < 0 || size > maxDockerFrameSize {
			return 0, fmt.Errorf("docker multiplexed frame size out of range: %d", size)
		}
		c.remType = hdr[0]
		c.remBytes = size
	}
}

func (c *DockerDemuxConn) Write(p []byte) (int, error) {
	return c.raw.Write(p)
}

func (c *DockerDemuxConn) Close() error {
	return c.raw.Close()
}
