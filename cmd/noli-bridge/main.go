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

func bridgeCapabilities() []string {
	return []string{
		"fs_serve", "pty_inband", "gateway_git", "dial_local", "wss_upgrade",
		containerbridge.CapDialLocalFramed, containerbridge.CapC2C, containerbridge.CapExecFlowControl,
	}
}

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
	case "fs-serve":
		os.Exit(runFSServe(os.Args[2:]))
	case "kill-fs":
		os.Exit(runKillFS(os.Args[2:]))
	case "run":
		fs := flag.NewFlagSet("run", flag.ContinueOnError)
		tty := fs.Bool("tty", false, "allocate an in-process Linux /dev/ptmx PTY for interactive terminal sessions")
		cols := fs.Int("cols", 80, "initial PTY columns")
		rows := fs.Int("rows", 24, "initial PTY rows")
		flow := fs.Bool("flow-control", false, "acknowledge consumed stdin and tolerate a client that pauses reading output")
		if err := fs.Parse(os.Args[2:]); err != nil {
			os.Exit(2)
		}
		cmdArgs := fs.Args()
		if *tty {
			c, r, err := containerbridge.ValidatePTYSize(*cols, *rows)
			if err != nil {
				fmt.Fprintf(os.Stderr, "noli-bridge run: %v\n", err)
				os.Exit(2)
			}
			os.Exit(runFramedExec(cmdArgs, true, c, r, *flow))
		}
		os.Exit(runFramedExec(cmdArgs, false, 0, 0, *flow))
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: noli-bridge <init|agent|fs-serve|run|--version>")
}

func runAgent(lane containerbridge.Lane, port int) int {
	if err := containerbridge.SetNonDumpable(); err != nil {
		fmt.Fprintf(os.Stderr, "noli-bridge agent: SetNonDumpable failed: %v\n", err)
		return 126
	}

	// Ignore SIGTERM while our mux session is open so PID 1's kill(-1, SIGTERM) during `docker stop`
	// lets harnesses flush over the bridge before the broker closes the lane (Council 1 A5).
	signal.Ignore(syscall.SIGTERM)

	return runAgentIO(lane, port, os.Stdin, os.Stdout)
}

func runAgentIO(lane containerbridge.Lane, port int, in io.Reader, out io.Writer) int {
	br := bufio.NewReaderSize(in, 64*1024)
	var bHello containerbridge.BrokerHello
	if err := containerbridge.ReadJSONLine(br, containerbridge.MaxHelloLineBytes, &bHello); err != nil {
		_ = containerbridge.WriteJSONLine(out, containerbridge.BridgeHello{
			ProtocolVersion: containerbridge.BridgeProtocolVersion,
			MinVersion:      containerbridge.MinProtocolVersion,
			MaxVersion:      containerbridge.MaxProtocolVersion,
			BridgeVersion:   version,
			Lane:            lane,
			Error:           "failed to read broker hello: " + err.Error(),
			ErrorCode:       "hello_failed",
		})
		return 1
	}

	if bHello.ProtocolVersion != containerbridge.BridgeProtocolVersion {
		_ = containerbridge.WriteJSONLine(out, containerbridge.BridgeHello{
			ProtocolVersion: containerbridge.BridgeProtocolVersion,
			MinVersion:      containerbridge.MinProtocolVersion,
			MaxVersion:      containerbridge.MaxProtocolVersion,
			BridgeVersion:   version,
			Lane:            lane,
			Error:           fmt.Sprintf("unsupported protocol version %d (expected %d)", bHello.ProtocolVersion, containerbridge.BridgeProtocolVersion),
			ErrorCode:       "version_mismatch",
		})
		return 1
	}

	if lane == containerbridge.LaneBulk {
		if bHello.GatewayPort <= 0 || bHello.GatewayPort > 65535 || bHello.GatewayPort == port {
			_ = containerbridge.WriteJSONLine(out, containerbridge.BridgeHello{
				ProtocolVersion: containerbridge.BridgeProtocolVersion,
				MinVersion:      containerbridge.MinProtocolVersion,
				MaxVersion:      containerbridge.MaxProtocolVersion,
				BridgeVersion:   version,
				Lane:            lane,
				Error:           fmt.Sprintf("invalid gateway_port %d for bulk lane", bHello.GatewayPort),
				ErrorCode:       "invalid_gateway_port",
			})
			return 1
		}
	}

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ln, err := listenLoopbackNoReusePort(addr)
	if err != nil {
		code := "bind_failed"
		if isAddrInUse(err) {
			code = "port_squat"
		}
		_ = containerbridge.WriteJSONLine(out, containerbridge.BridgeHello{
			ProtocolVersion: containerbridge.BridgeProtocolVersion,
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

	var gwLn net.Listener
	boundGatewayPort := 0
	if lane == containerbridge.LaneBulk {
		gwAddr := fmt.Sprintf("127.0.0.1:%d", bHello.GatewayPort)
		gwLn, err = listenLoopbackNoReusePort(gwAddr)
		if err != nil {
			code := "bind_failed"
			if isAddrInUse(err) {
				code = "port_squat"
			}
			_ = containerbridge.WriteJSONLine(out, containerbridge.BridgeHello{
				ProtocolVersion: containerbridge.BridgeProtocolVersion,
				MinVersion:      containerbridge.MinProtocolVersion,
				MaxVersion:      containerbridge.MaxProtocolVersion,
				BridgeVersion:   version,
				Lane:            lane,
				Error:           fmt.Sprintf("bind %s: %v", gwAddr, err),
				ErrorCode:       code,
			})
			return 1
		}
		defer gwLn.Close()
		boundGatewayPort = bHello.GatewayPort
	}

	if err := containerbridge.WriteJSONLine(out, containerbridge.BridgeHello{
		ProtocolVersion:  containerbridge.BridgeProtocolVersion,
		MinVersion:       containerbridge.MinProtocolVersion,
		MaxVersion:       containerbridge.MaxProtocolVersion,
		BridgeVersion:    version,
		Lane:             lane,
		BoundPort:        port,
		BoundGatewayPort: boundGatewayPort,
		Capabilities:     bridgeCapabilities(),
	}); err != nil {
		return 1
	}

	sess, err := yamux.Server(&stdioRWC{r: br, w: out}, containerbridge.YamuxConfig())
	if err != nil {
		return 1
	}
	defer sess.Close()

	// Close listeners as soon as the broker disconnects so Accept loops return cleanly.
	go func() {
		<-sess.CloseChan()
		_ = ln.Close()
		if gwLn != nil {
			_ = gwLn.Close()
		}
	}()

	acceptLoop := func(listener net.Listener, kind containerbridge.StreamKind, targetPort int, maxStreams int64) {
		var active atomic.Int64
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if active.Add(1) > maxStreams {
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
					Kind:       kind,
					TargetPort: targetPort,
				}); err != nil {
					return
				}
				splicePair(c, st, kind == containerbridge.StreamKindGateway)
			}(conn)
		}
	}

	if lane == containerbridge.LaneControl {
		acceptLoop(ln, containerbridge.StreamKindMCP, port, containerbridge.MaxControlStreams)
		return 0
	}

	// LaneBulk: serve 18080 (egress), 18082 (gateway), and Broker->Container dial_local / c2c_listen /
	// c2c_close streams concurrently.
	listeners := newC2CListeners(func() (net.Conn, error) { return sess.OpenStream() })
	defer listeners.closeAll()
	reservedPorts := map[int]struct{}{
		containerbridge.DefaultEgressPort:  {},
		containerbridge.DefaultMcpPort:     {},
		containerbridge.DefaultGatewayPort: {},
		port:                               {},
		boundGatewayPort:                   {},
	}

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		acceptLoop(ln, containerbridge.StreamKindEgress, port, containerbridge.MaxEgressStreams)
	}()
	go func() {
		defer wg.Done()
		acceptLoop(gwLn, containerbridge.StreamKindGateway, boundGatewayPort, containerbridge.MaxGatewayStreams)
	}()
	go func() {
		defer wg.Done()
		var inbound, dialActive atomic.Int64
		for {
			st, err := sess.AcceptStream()
			if err != nil {
				return
			}
			// Room beyond the dial_local cap keeps c2c_close working while every dial slot is busy.
			if inbound.Add(1) > 2*containerbridge.MaxDialLocalStreams {
				inbound.Add(-1)
				_ = st.Close()
				continue
			}
			go func(stream *yamux.Stream) {
				defer inbound.Add(-1)
				defer stream.Close()
				_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
				hdr, err := containerbridge.ReadStreamHeader(stream)
				if err != nil {
					return
				}
				_ = stream.SetReadDeadline(time.Time{})
				switch hdr.Kind {
				case containerbridge.StreamKindDialLocal:
					defer dialActive.Add(-1)
					if dialActive.Add(1) > containerbridge.MaxDialLocalStreams {
						return
					}
					handleDialLocalStream(sess, stream, hdr.TargetPort, hdr.Framed, reservedPorts)
				case containerbridge.StreamKindC2CListen:
					result := listeners.listen(hdr.ListenerID)
					if containerbridge.WriteJSONLine(stream, result) != nil && result.OK {
						listeners.close(hdr.ListenerID)
					}
				case containerbridge.StreamKindC2CClose:
					_ = containerbridge.WriteJSONLine(stream, listeners.close(hdr.ListenerID))
				}
			}(st)
		}
	}()

	<-sess.CloseChan()
	_ = ln.Close()
	_ = gwLn.Close()
	wg.Wait()
	return 0
}

const (
	defaultMaxQueuedStdinBytes = 16 * 1024 * 1024
	defaultDrainIdleTimeout    = 250 * time.Millisecond
	defaultWriteWedgeTimeout   = 15 * time.Second
	// OS pipes are FIFO (64 KiB on Linux/macOS); draining up to 256 KiB per stream after cmd.Wait()
	// captures every byte the direct child could have buffered while bounding noisy surviving grandchildren.
	defaultMaxPostExitDrainBytes = 256 * 1024
	stdinAckBatchBytes           = 256 * 1024
)

// runFramedExec wraps a container harness command (non-TTY process group or --tty Linux /dev/ptmx session)
// and speaks the 5-byte binary frame protocol over stdin/stdout so signals, resize, stderr, EOF, and exit codes
// never depend on Docker half-close, Docker TTY mode, or host-vs-container PID namespaces.
//
// With flow set, the bridge acknowledges consumed stdin so the broker can hold back a slow command's
// input instead of overflowing, and a client may pause reading output indefinitely.
func runFramedExec(args []string, tty bool, cols, rows uint16, flow bool) int {
	if err := containerbridge.SetNonDumpable(); err != nil {
		fmt.Fprintf(os.Stderr, "noli-bridge run: SetNonDumpable failed: %v\n", err)
		return 126
	}
	return runFramedExecIOOpts(
		args,
		tty,
		cols,
		rows,
		flow,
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
	return runFramedExecIOOpts(
		args,
		false,
		0,
		0,
		false,
		frameIn,
		frameOut,
		maxQueuedStdinBytes,
		drainIdleTimeout,
		writeWedgeTimeout,
		maxPostExitDrainBytes,
	)
}

func runFramedExecIOOpts(
	args []string,
	tty bool,
	cols, rows uint16,
	flow bool,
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

	var stdinWriter io.WriteCloser
	var stdoutR, stdoutW *os.File
	var stderrR, stderrW *os.File
	var masterFile, slaveFile *os.File
	var masterCloseOnce sync.Once
	closeMaster := func() {
		if masterFile != nil {
			masterCloseOnce.Do(func() {
				_ = masterFile.Close()
			})
		}
	}

	if tty {
		var err error
		masterFile, slaveFile, err = openLinuxPTY(cols, rows)
		if err != nil {
			fmt.Fprintf(os.Stderr, "open pty: %v\n", err)
			return 2
		}
		configurePTYCmd(cmd, slaveFile)
		stdinWriter = masterFile
		stdoutR = masterFile
	} else {
		setProcessGroup(cmd)
		var err error
		stdinWriter, err = cmd.StdinPipe()
		if err != nil {
			fmt.Fprintf(os.Stderr, "stdin pipe: %v\n", err)
			return 126
		}
		// Use independently owned os.Pipe() pairs rather than cmd.StdoutPipe()/StderrPipe():
		// Go's cmd.Wait() closes StdoutPipe/StderrPipe as soon as the direct child exits, which
		// races readers and truncates buffered final output.
		stdoutR, stdoutW, err = os.Pipe()
		if err != nil {
			_ = stdinWriter.Close()
			fmt.Fprintf(os.Stderr, "stdout pipe: %v\n", err)
			return 126
		}
		stderrR, stderrW, err = os.Pipe()
		if err != nil {
			_ = stdinWriter.Close()
			_ = stdoutR.Close()
			_ = stdoutW.Close()
			fmt.Fprintf(os.Stderr, "stderr pipe: %v\n", err)
			return 126
		}
		cmd.Stdout = stdoutW
		cmd.Stderr = stderrW
	}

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

	// Under flow control a stalled output write means the client paused, so the wedge limits apply
	// only once the broker itself is gone. wedged is closed by the watchdog when they trip.
	wedged := make(chan struct{})
	var brokerGone atomic.Bool
	wedgeExpired := func() <-chan time.Time {
		if flow {
			return nil
		}
		return time.After(writeWedgeTimeout)
	}

	writeFrameBounded := func(kind byte, payload []byte) bool {
		done := make(chan error, 1)
		go func() {
			done <- writeFrame(kind, payload)
		}()
		select {
		case err := <-done:
			return err == nil
		case <-wedgeExpired():
			return false
		case <-wedged:
			return false
		}
	}

	if err := cmd.Start(); err != nil {
		if tty {
			closeMaster()
			_ = slaveFile.Close()
		} else {
			_ = stdinWriter.Close()
			_ = stdoutR.Close()
			_ = stdoutW.Close()
			_ = stderrR.Close()
			_ = stderrW.Close()
		}
		if !writeFrameBounded(containerbridge.ExecFrameStderr, []byte(err.Error()+"\n")) {
			return 1
		}
		var codeBuf [4]byte
		binary.BigEndian.PutUint32(codeBuf[:], 127)
		if !writeFrameBounded(containerbridge.ExecFrameExit, codeBuf[:]) {
			return 1
		}
		return 0
	}
	if tty {
		// Close parent's copy of the slave FD immediately so master reads EIO when child exits.
		_ = slaveFile.Close()
	} else {
		// Close parent's write ends immediately so EOF reaches our readers as soon as the child closes them.
		_ = stdoutW.Close()
		_ = stderrW.Close()
	}

	childPID := cmd.Process.Pid
	doneCh := make(chan struct{})
	drainDone := make(chan struct{})
	defer close(drainDone)
	var childExited atomic.Bool
	var transportWedged atomic.Bool

	sendSignal := func(sigName string) {
		if tty {
			signalPtySession(masterFile, childPID, sigName)
		} else {
			killProcessGroup(childPID, sigName)
		}
	}

	closeReaders := func() {
		if tty {
			closeMaster()
		} else {
			_ = stdoutR.Close()
			_ = stderrR.Close()
		}
	}

	// Pre-exit & post-exit write-wedge watchdog: if frameOut.Write stalls past writeWedgeTimeout
	// even while a high-output child is still running and blocked on a full kernel pipe, kill
	// the child process group/session and close the pipes so cmd.Wait() never hangs indefinitely.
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
				if inWriteCount.Load() > 0 && (!flow || brokerGone.Load()) {
					if ws := writeStartNano.Load(); ws > 0 && time.Duration(nowMono()-ws) >= writeWedgeTimeout {
						transportWedged.Store(true)
						close(wedged)
						closeReaders()
						if !childExited.Load() {
							if tty {
								cleanupPtySession(closeMaster, childPID, doneCh, false)
							} else {
								killProcessGroup(childPID, "TERM")
								select {
								case <-doneCh:
								case <-time.After(500 * time.Millisecond):
									killProcessGroup(childPID, "KILL")
								}
							}
						}
						return
					}
				}
			}
		}
	}()

	// Forward container-level SIGTERM/SIGINT (e.g., from PID 1 on `docker stop`) to the child process group/session.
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
				sendSignal(name)
			}
		}
	}()

	// Decouple blocking stdin writes from control/signal/resize reading via a bounded mutex/cond queue
	// (default 16 MiB >= MaxExecFrameBytes 8 MiB) so backpressured stdin never delays ExecFrameSignal,
	// ExecFrameResize, or broker disconnect. Overflow is an explicit terminal failure.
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
		if !tty {
			defer stdinWriter.Close()
		}
		unacked := 0
		discard := false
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
			drained := len(stdinQueue) == 0
			stdinMu.Unlock()

			if !discard {
				if _, err := stdinWriter.Write(chunk); err != nil {
					if !flow {
						return
					}
					// The command closed its stdin but may still run: keep acknowledging, so the
					// client's remaining input drains instead of stalling its connection.
					discard = true
				}
			}
			if unacked += len(chunk); flow && (drained || unacked >= stdinAckBatchBytes) {
				var ack [4]byte
				binary.BigEndian.PutUint32(ack[:], uint32(unacked))
				if writeFrame(containerbridge.ExecFrameStdinAck, ack[:]) != nil {
					return
				}
				unacked = 0
			}
		}
	}()

	// Read framed stdin / EOF / signal / resize from host broker without ever blocking on child stdin.
	go func() {
		br := bufio.NewReaderSize(frameIn, 64*1024)
		for {
			kind, payload, err := containerbridge.ReadExecFrame(br)
			if err != nil {
				brokerGone.Store(true)
				closeStdinQueue()
				select {
				case <-doneCh:
					return
				default:
				}
				// Host broker disconnected before exit: terminate child cleanly.
				if tty {
					cleanupPtySession(closeMaster, childPID, doneCh, false)
				} else {
					killProcessGroup(childPID, "TERM")
					select {
					case <-doneCh:
					case <-time.After(2 * time.Second):
						killProcessGroup(childPID, "KILL")
					}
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
						stdinOverflow.Store(true)
						if tty {
							go cleanupPtySession(closeMaster, childPID, doneCh, false)
						} else {
							_ = stdinWriter.Close()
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
				}
			case containerbridge.ExecFrameEOF:
				closeStdinQueue()
			case containerbridge.ExecFrameSignal:
				sendSignal(string(payload))
			case containerbridge.ExecFrameResize:
				if tty {
					if c, r, perr := containerbridge.ParseExecResizePayload(payload); perr == nil {
						_ = resizeLinuxPTY(masterFile, c, r)
					}
				}
			}
		}
	}()

	// Bound post-exit bytes per stream so a high-throughput noisy grandchild cannot flood the
	// transport during the post-exit drain window.
	var pumpWG sync.WaitGroup
	pump := func(r *os.File, kind byte, isMaster bool) {
		defer pumpWG.Done()
		if !isMaster {
			defer r.Close()
		}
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
				if isMaster && isPtyEOF(rerr) {
					return
				}
				return
			}
		}
	}
	if tty {
		pumpWG.Add(1)
		go pump(stdoutR, containerbridge.ExecFrameStdout, true)
	} else {
		pumpWG.Add(2)
		go pump(stdoutR, containerbridge.ExecFrameStdout, false)
		go pump(stderrR, containerbridge.ExecFrameStderr, false)
	}

	// Reap the direct child first (leaving owned pipes/PTY master open so every buffered byte drains).
	waitErr := cmd.Wait()
	childExited.Store(true)
	close(doneCh)
	closeStdinQueue()

	pumpsDone := make(chan struct{})
	go func() {
		pumpWG.Wait()
		close(pumpsDone)
	}()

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
					closeReaders()
					select {
					case <-pumpsDone:
					case <-wedgeExpired():
						transportWedged.Store(true)
					case <-wedged:
					}
					break drainLoop
				}
			}
		}
	}

	if tty {
		// Bounded session cleanup BEFORE emitting final ExecFrameExit ack (Amendment #1).
		cleanupPtySession(closeMaster, childPID, doneCh, true)
		if !transportWedged.Load() {
			select {
			case <-pumpsDone:
			case <-wedgeExpired():
				transportWedged.Store(true)
			case <-wedged:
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
		) {
			return 1
		}
		if exitCode == 0 {
			exitCode = 121
		}
	}
	var codeBuf [4]byte
	binary.BigEndian.PutUint32(codeBuf[:], uint32(exitCode))
	if !writeFrameBounded(containerbridge.ExecFrameExit, codeBuf[:]) {
		return 1
	}
	return 0
}

// splicePair bridges a container loopback TCP connection (`tcpConn`) with a yamux stream (`stream`).
// Client-side TCP half-close before any response (e.g. `nc`) waits for the host response, while a
// client error or post-response keep-alive close promptly closes `stream` so streams never leak.
//
// forwardEOF sends the client's EOF to the host straight away. The gateway needs it: an aborted
// inference request is otherwise invisible until the model produces its first byte.
func splicePair(tcpConn net.Conn, stream *yamux.Stream, forwardEOF bool) {
	var hostReplied atomic.Bool
	c2sDone := make(chan struct{})
	s2cDone := make(chan struct{})

	go func() {
		defer close(c2sDone)
		_, err := io.Copy(stream, tcpConn)
		if err != nil || forwardEOF {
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
	r       io.Reader
	w       io.Writer
	closeFn func() error
}

func (s *stdioRWC) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *stdioRWC) Write(p []byte) (int, error) { return s.w.Write(p) }
func (s *stdioRWC) Close() error {
	if s.closeFn != nil {
		return s.closeFn()
	}
	return nil
}
