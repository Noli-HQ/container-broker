package main

import (
	"bufio"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
	"github.com/hashicorp/yamux"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "--version", "-version", "version":
		fmt.Println(version)
	case "init":
		fs := flag.NewFlagSet("init", flag.ExitOnError)
		grace := fs.Duration("grace", 4500*time.Millisecond, "graceful stop wait duration before SIGKILL")
		_ = fs.Parse(os.Args[2:])
		os.Exit(runInit(*grace))
	case "agent":
		fs := flag.NewFlagSet("agent", flag.ExitOnError)
		laneStr := fs.String("lane", string(containerbridge.LaneControl), "lane: control or bulk")
		port := fs.Int("port", containerbridge.DefaultMcpPort, "loopback port to bind")
		_ = fs.Parse(os.Args[2:])
		os.Exit(runAgent(containerbridge.Lane(*laneStr), *port))
	case "run":
		args := os.Args[2:]
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		os.Exit(runFramedExec(args))
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: noli-bridge <init|agent|run|--version>")
}

func runAgent(lane containerbridge.Lane, port int) int {
	_ = containerbridge.SetNonDumpable()

	// Ignore SIGTERM while our mux session is open so PID 1's kill(-1, SIGTERM) during `docker stop`
	// lets harnesses flush over the bridge before the broker closes the lane (Council 1 A5).
	signal.Ignore(syscall.SIGTERM)

	br := bufio.NewReaderSize(os.Stdin, 64*1024)
	var bHello containerbridge.BrokerHello
	if err := containerbridge.ReadJSONLine(br, containerbridge.MaxHelloLineBytes, &bHello); err != nil {
		_ = containerbridge.WriteJSONLine(os.Stdout, containerbridge.BridgeHello{
			ProtocolVersion: containerbridge.ProtocolVersion,
			MinVersion:      containerbridge.MinProtocolVersion,
			MaxVersion:      containerbridge.MaxProtocolVersion,
			BridgeVersion:   version,
			Lane:            lane,
			Error:           "failed to read broker hello: " + err.Error(),
			ErrorCode:       "hello_failed",
		})
		return 1
	}

	if bHello.ProtocolVersion < containerbridge.MinProtocolVersion || bHello.ProtocolVersion > containerbridge.MaxProtocolVersion {
		_ = containerbridge.WriteJSONLine(os.Stdout, containerbridge.BridgeHello{
			ProtocolVersion: containerbridge.ProtocolVersion,
			MinVersion:      containerbridge.MinProtocolVersion,
			MaxVersion:      containerbridge.MaxProtocolVersion,
			BridgeVersion:   version,
			Lane:            lane,
			Error:           fmt.Sprintf("unsupported protocol version %d", bHello.ProtocolVersion),
			ErrorCode:       "version_mismatch",
		})
		return 1
	}

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ln, err := listenLoopbackNoReusePort(addr)
	if err != nil {
		code := "bind_failed"
		if isAddrInUse(err) {
			code = "port_squat"
		}
		_ = containerbridge.WriteJSONLine(os.Stdout, containerbridge.BridgeHello{
			ProtocolVersion: containerbridge.ProtocolVersion,
			MinVersion:      containerbridge.MinProtocolVersion,
			MaxVersion:      containerbridge.MaxProtocolVersion,
			BridgeVersion:   version,
			Lane:            lane,
			Error:           fmt.Sprintf("bind %s: %v", addr, err),
			ErrorCode:       code,
		})
		return 1
	}
	defer ln.Close()

	if err := containerbridge.WriteJSONLine(os.Stdout, containerbridge.BridgeHello{
		ProtocolVersion: containerbridge.ProtocolVersion,
		MinVersion:      containerbridge.MinProtocolVersion,
		MaxVersion:      containerbridge.MaxProtocolVersion,
		BridgeVersion:   version,
		Lane:            lane,
		BoundPort:       port,
	}); err != nil {
		return 1
	}

	sess, err := yamux.Server(&stdioRWC{r: br, w: os.Stdout}, containerbridge.YamuxConfig())
	if err != nil {
		return 1
	}
	defer sess.Close()

	streamKind := containerbridge.StreamKindMCP
	if lane == containerbridge.LaneBulk {
		streamKind = containerbridge.StreamKindEgress
	}

	// Close listener as soon as the broker disconnects so Accept returns cleanly.
	go func() {
		<-sess.CloseChan()
		_ = ln.Close()
	}()

	var active atomic.Int64
	for {
		conn, err := ln.Accept()
		if err != nil {
			return 0
		}
		if active.Add(1) > containerbridge.MaxConcurrentStreams {
			active.Add(-1)
			_ = conn.Close()
			continue
		}
		go func(c net.Conn) {
			defer active.Add(-1)
			defer c.Close()
			st, err := sess.OpenStream()
			if err != nil {
				return
			}
			defer st.Close()
			if err := containerbridge.WriteStreamHeader(st, containerbridge.StreamHeader{
				Kind:       streamKind,
				TargetPort: port,
			}); err != nil {
				return
			}
			splicePair(c, st)
		}(conn)
	}
}

const (
	defaultMaxQueuedStdinBytes = 16 * 1024 * 1024
	defaultDrainIdleTimeout    = 250 * time.Millisecond
	defaultWriteWedgeTimeout   = 15 * time.Second
	// OS pipes are FIFO (64 KiB on Linux/macOS); draining up to 256 KiB per stream after cmd.Wait()
	// captures every byte the direct child could have buffered while bounding noisy surviving grandchildren.
	defaultMaxPostExitDrainBytes = 256 * 1024
)

// runFramedExec wraps a container harness command inside its own process group (-pgid) and speaks
// the 5-byte binary frame protocol over stdin/stdout so signals, stderr, EOF, and exit codes never
// depend on Docker half-close or host-vs-container PID namespaces.
func runFramedExec(args []string) int {
	return runFramedExecIO(
		args,
		os.Stdin,
		os.Stdout,
		defaultMaxQueuedStdinBytes,
		defaultDrainIdleTimeout,
		defaultWriteWedgeTimeout,
		defaultMaxPostExitDrainBytes,
	)
}

func runFramedExecIO(
	args []string,
	frameIn io.Reader,
	frameOut io.Writer,
	maxQueuedStdinBytes int,
	drainIdleTimeout time.Duration,
	writeWedgeTimeout time.Duration,
	maxPostExitDrainBytes int,
) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "noli-bridge run requires a command")
		return 2
	}
	if maxQueuedStdinBytes <= 0 {
		maxQueuedStdinBytes = defaultMaxQueuedStdinBytes
	}
	if drainIdleTimeout <= 0 {
		drainIdleTimeout = defaultDrainIdleTimeout
	}
	if writeWedgeTimeout <= 0 {
		writeWedgeTimeout = defaultWriteWedgeTimeout
	}
	if maxPostExitDrainBytes <= 0 {
		maxPostExitDrainBytes = defaultMaxPostExitDrainBytes
	}

	cmd := exec.Command(args[0], args[1:]...)
	setProcessGroup(cmd)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "stdin pipe: %v\n", err)
		return 126
	}
	// Use independently owned os.Pipe() pairs rather than cmd.StdoutPipe()/StderrPipe():
	// Go's cmd.Wait() closes StdoutPipe/StderrPipe as soon as the direct child exits, which
	// races readers and truncates buffered final output.
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdinPipe.Close()
		fmt.Fprintf(os.Stderr, "stdout pipe: %v\n", err)
		return 126
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdinPipe.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		fmt.Fprintf(os.Stderr, "stderr pipe: %v\n", err)
		return 126
	}
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW

	var outMu sync.Mutex
	var inWriteCount atomic.Int32
	var writeStartNano atomic.Int64
	epoch := time.Now()
	nowMono := func() int64 { return time.Since(epoch).Nanoseconds() }

	writeFrame := func(kind byte, payload []byte) error {
		outMu.Lock()
		defer outMu.Unlock()
		writeStartNano.Store(nowMono())
		inWriteCount.Store(1)
		err := containerbridge.WriteExecFrame(frameOut, kind, payload)
		inWriteCount.Store(0)
		return err
	}

	writeFrameBounded := func(kind byte, payload []byte, timeout time.Duration) bool {
		done := make(chan error, 1)
		go func() {
			done <- writeFrame(kind, payload)
		}()
		select {
		case err := <-done:
			return err == nil
		case <-time.After(timeout):
			return false
		}
	}

	if err := cmd.Start(); err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		if !writeFrameBounded(containerbridge.ExecFrameStderr, []byte(err.Error()+"\n"), writeWedgeTimeout) {
			return 1
		}
		var codeBuf [4]byte
		binary.BigEndian.PutUint32(codeBuf[:], 127)
		if !writeFrameBounded(containerbridge.ExecFrameExit, codeBuf[:], writeWedgeTimeout) {
			return 1
		}
		return 0
	}
	// Close parent's write ends immediately so EOF reaches our readers as soon as the child closes them.
	_ = stdoutW.Close()
	_ = stderrW.Close()

	childPID := cmd.Process.Pid
	doneCh := make(chan struct{})
	drainDone := make(chan struct{})
	defer close(drainDone)
	var childExited atomic.Bool
	var transportWedged atomic.Bool

	// Pre-exit & post-exit write-wedge watchdog: if frameOut.Write stalls past writeWedgeTimeout
	// even while a high-output child is still running and blocked on a full kernel pipe, kill
	// the child process group and close the pipes so cmd.Wait() never hangs indefinitely.
	checkInterval := drainIdleTimeout / 4
	if checkInterval < 5*time.Millisecond {
		checkInterval = 5 * time.Millisecond
	}
	if checkInterval > writeWedgeTimeout/4 && writeWedgeTimeout/4 >= 5*time.Millisecond {
		checkInterval = writeWedgeTimeout / 4
	}
	go func() {
		wt := time.NewTicker(checkInterval)
		defer wt.Stop()
		for {
			select {
			case <-drainDone:
				return
			case <-wt.C:
				if inWriteCount.Load() > 0 {
					if ws := writeStartNano.Load(); ws > 0 && time.Duration(nowMono()-ws) >= writeWedgeTimeout {
						transportWedged.Store(true)
						_ = stdoutR.Close()
						_ = stderrR.Close()
						if !childExited.Load() {
							killProcessGroup(childPID, "TERM")
							select {
							case <-doneCh:
							case <-time.After(500 * time.Millisecond):
								killProcessGroup(childPID, "KILL")
							}
						}
						return
					}
				}
			}
		}
	}()

	// Forward container-level SIGTERM/SIGINT (e.g., from PID 1 on `docker stop`) to the child process group.
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		defer signal.Stop(sigCh)
		for {
			select {
			case <-doneCh:
				return
			case sig := <-sigCh:
				name := "TERM"
				if sig == syscall.SIGINT {
					name = "INT"
				}
				killProcessGroup(childPID, name)
			}
		}
	}()

	// Decouple blocking stdinPipe writes from control/signal reading via a bounded mutex/cond queue
	// so backpressured stdin never delays ExecFrameSignal or broker disconnect. Overflow is an
	// explicit terminal failure (never silently dropping chunks and corrupting the stream).
	var stdinMu sync.Mutex
	stdinCond := sync.NewCond(&stdinMu)
	var stdinQueue [][]byte
	var stdinQueuedBytes int
	var stdinClosed bool
	var stdinOverflow atomic.Bool

	closeStdinQueue := func() {
		stdinMu.Lock()
		if !stdinClosed {
			stdinClosed = true
			stdinCond.Broadcast()
		}
		stdinMu.Unlock()
	}

	go func() {
		defer stdinPipe.Close()
		for {
			stdinMu.Lock()
			for len(stdinQueue) == 0 && !stdinClosed {
				stdinCond.Wait()
			}
			if len(stdinQueue) == 0 && stdinClosed {
				stdinMu.Unlock()
				return
			}
			chunk := stdinQueue[0]
			stdinQueue[0] = nil
			stdinQueue = stdinQueue[1:]
			stdinQueuedBytes -= len(chunk)
			stdinMu.Unlock()

			if _, err := stdinPipe.Write(chunk); err != nil {
				return
			}
		}
	}()

	// Read framed stdin / EOF / signal from host broker without ever blocking on child stdin.
	go func() {
		br := bufio.NewReaderSize(frameIn, 64*1024)
		for {
			kind, payload, err := containerbridge.ReadExecFrame(br)
			if err != nil {
				closeStdinQueue()
				select {
				case <-doneCh:
					return
				default:
				}
				// Host broker disconnected before exit: terminate child process group cleanly.
				killProcessGroup(childPID, "TERM")
				select {
				case <-doneCh:
				case <-time.After(2 * time.Second):
					killProcessGroup(childPID, "KILL")
				}
				return
			}
			switch kind {
			case containerbridge.ExecFrameStdin:
				if len(payload) > 0 {
					overflowed := false
					stdinMu.Lock()
					if !stdinClosed {
						if stdinQueuedBytes+len(payload) > maxQueuedStdinBytes {
							stdinClosed = true
							stdinQueue = nil
							stdinQueuedBytes = 0
							stdinCond.Broadcast()
							overflowed = true
						} else {
							stdinQueue = append(stdinQueue, payload)
							stdinQueuedBytes += len(payload)
							stdinCond.Signal()
						}
					}
					stdinMu.Unlock()
					if overflowed {
						// Kill the process group immediately without touching frameOut so a wedged
						// output sink can never delay terminating the child. The stderr diagnostic
						// is emitted synchronously before ExecFrameExit once drain completes.
						stdinOverflow.Store(true)
						_ = stdinPipe.Close()
						killProcessGroup(childPID, "TERM")
						go func() {
							select {
							case <-doneCh:
							case <-time.After(500 * time.Millisecond):
								killProcessGroup(childPID, "KILL")
							}
						}()
					}
				}
			case containerbridge.ExecFrameEOF:
				closeStdinQueue()
			case containerbridge.ExecFrameSignal:
				killProcessGroup(childPID, string(payload))
			}
		}
	}()

	// Bound post-exit bytes per stream so a high-throughput noisy grandchild cannot flood the
	// transport during the post-exit drain window.
	var pumpWG sync.WaitGroup
	pumpWG.Add(2)
	pump := func(r *os.File, kind byte) {
		defer pumpWG.Done()
		defer r.Close()
		buf := make([]byte, 32*1024)
		postExitBytes := 0
		for {
			n, rerr := r.Read(buf)
			if n > 0 {
				exited := childExited.Load()
				if exited {
					postExitBytes += n
				}
				if werr := writeFrame(kind, buf[:n]); werr != nil {
					return
				}
				if exited && postExitBytes >= maxPostExitDrainBytes {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}
	go pump(stdoutR, containerbridge.ExecFrameStdout)
	go pump(stderrR, containerbridge.ExecFrameStderr)

	// Reap the direct child first (leaving owned stdoutR/stderrR open so every buffered byte drains).
	waitErr := cmd.Wait()
	childExited.Store(true)
	close(doneCh)
	closeStdinQueue()

	pumpsDone := make(chan struct{})
	go func() {
		pumpWG.Wait()
		close(pumpsDone)
	}()

	// Separate pipe read-wait (`drainIdleTimeout`) from outbound write time (`writeWedgeTimeout`):
	// - Time spent inside `frameOut.Write` (`inWriteCount > 0`) NEVER counts against `readWaitTotal`,
	//   so a single slow write exceeding `drainIdleTimeout` never prematurely closes the pipes.
	// - Cumulative non-write time (`readWaitTotal`) IS bounded by `drainIdleTimeout` (without reset)
	//   so a noisy surviving grandchild writing small bursts every 10ms cannot keep drain open
	//   past ~250ms even at the default 256 KiB post-exit byte cap.
	if !transportWedged.Load() {
		ticker := time.NewTicker(checkInterval)
		defer ticker.Stop()

		lastTick := time.Now()
		var readWaitTotal time.Duration
	drainLoop:
		for {
			select {
			case <-pumpsDone:
				break drainLoop
			case <-ticker.C:
				now := time.Now()
				delta := now.Sub(lastTick)
				lastTick = now
				if transportWedged.Load() {
					break drainLoop
				}
				if inWriteCount.Load() > 0 {
					continue
				}
				readWaitTotal += delta
				if readWaitTotal >= drainIdleTimeout {
					_ = stdoutR.Close()
					_ = stderrR.Close()
					select {
					case <-pumpsDone:
					case <-time.After(writeWedgeTimeout):
						transportWedged.Store(true)
					}
					break drainLoop
				}
			}
		}
	}

	if transportWedged.Load() {
		return 1
	}
	exitCode := exitCodeFromWaitErr(waitErr)
	if stdinOverflow.Load() {
		if !writeFrameBounded(
			containerbridge.ExecFrameStderr,
			[]byte(fmt.Sprintf("noli-bridge: exec stdin buffer exceeded %d bytes; aborting process\n", maxQueuedStdinBytes)),
			writeWedgeTimeout,
		) {
			return 1
		}
		if exitCode == 0 {
			exitCode = 121
		}
	}
	var codeBuf [4]byte
	binary.BigEndian.PutUint32(codeBuf[:], uint32(exitCode))
	if !writeFrameBounded(containerbridge.ExecFrameExit, codeBuf[:], writeWedgeTimeout) {
		return 1
	}
	return 0
}

// splicePair bridges a container loopback TCP connection (`tcpConn`) with a yamux stream (`stream`).
// Client-side TCP half-close before any response (e.g. `nc`) waits for the host response, while a
// client error or post-response keep-alive close promptly closes `stream` so streams never leak.
func splicePair(tcpConn net.Conn, stream *yamux.Stream) {
	var hostReplied atomic.Bool
	c2sDone := make(chan struct{})
	s2cDone := make(chan struct{})

	go func() {
		defer close(c2sDone)
		_, err := io.Copy(stream, tcpConn)
		if err != nil {
			_ = stream.Close()
			return
		}
		// If the host already replied (keep-alive HTTP/1.1 connection now closed by client),
		// close the yamux stream after a short grace so the host stops waiting for another request.
		if hostReplied.Load() {
			select {
			case <-s2cDone:
			case <-time.After(250 * time.Millisecond):
				_ = stream.Close()
			}
		}
	}()

	buf := make([]byte, 32*1024)
	for {
		n, rerr := stream.Read(buf)
		if n > 0 {
			hostReplied.Store(true)
			if _, werr := tcpConn.Write(buf[:n]); werr != nil {
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	close(s2cDone)
	if cw, ok := tcpConn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = stream.Close()
	_ = tcpConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	<-c2sDone
}

type stdioRWC struct {
	r io.Reader
	w io.Writer
}

func (s *stdioRWC) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *stdioRWC) Write(p []byte) (int, error) { return s.w.Write(p) }
func (s *stdioRWC) Close() error                { return nil }
