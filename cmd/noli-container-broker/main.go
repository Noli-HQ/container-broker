package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
	"github.com/Noli-HQ/container-broker/internal/containerbroker"
)

var version = "dev"

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return fmt.Sprintf("%v", []string(*s)) }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "--version", "-version", "version":
		fmt.Println(version)
	case "serve":
		os.Exit(runServe(os.Args[2:]))
	case "exec-stdio":
		os.Exit(runExecStdio(os.Args[2:]))
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: noli-container-broker <serve|exec-stdio|--version>")
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	controlSock := fs.String("control", "", "owner-only Unix socket (or Windows named pipe) for broker control RPCs")
	ingressSock := fs.String("ingress", "", "owner-only Unix socket for Node ContainerIngress")
	dockerEndpoint := fs.String("docker", "/var/run/docker.sock", "local Docker Engine endpoint")
	_ = fs.Parse(args)

	if *controlSock == "" {
		fmt.Fprintln(os.Stderr, "--control is required")
		return 2
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// If launched by Node with stdin as a pipe/socket, exit automatically when Node dies (closes stdin).
	if info, err := os.Stdin.Stat(); err == nil {
		if info.Mode()&(os.ModeNamedPipe|os.ModeSocket) != 0 {
			go func() {
				_, _ = io.Copy(io.Discard, os.Stdin)
				cancel()
			}()
		}
	}

	broker := containerbroker.NewBroker(version, *controlSock, *ingressSock, *dockerEndpoint)
	if err := broker.Serve(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "noli-container-broker serve: %v\n", err)
		return 1
	}
	return 0
}

func runExecStdio(args []string) int {
	fs := flag.NewFlagSet("exec-stdio", flag.ExitOnError)
	controlSock := fs.String("control", "", "broker control socket path")
	threadID := fs.String("thread", "", "thread id")
	user := fs.String("user", "", "container uid:gid")
	workDir := fs.String("workdir", "/workspace", "working directory inside container")
	maxStdoutBytes := fs.Int64("max-stdout-bytes", 0, "optional hard cap on stdout bytes (0 = unlimited)")
	var envVars stringSliceFlag
	fs.Var(&envVars, "env", "KEY=VALUE environment variable (repeatable)")
	_ = fs.Parse(args)

	cmdArgs := fs.Args()
	if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}
	if *controlSock == "" || *threadID == "" || len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "usage: noli-container-broker exec-stdio --control <sock> --thread <id> [--user uid:gid] [--workdir /workspace] [--env K=V]... -- <cmd...>")
		return 2
	}

	conn, err := containerbroker.DialControlSocket(context.Background(), *controlSock)
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect broker: %v\n", err)
		return 125
	}
	defer conn.Close()

	if err := containerbridge.WriteJSONLine(conn, containerbroker.ControlRequest{
		Op:         "exec_stdio",
		ThreadID:   *threadID,
		User:       *user,
		WorkingDir: *workDir,
		Env:        envVars,
		Cmd:        cmdArgs,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "send exec_stdio request: %v\n", err)
		return 125
	}

	br := bufio.NewReaderSize(conn, 64*1024)
	var resp containerbroker.ControlResponse
	if err := containerbridge.ReadJSONLine(br, 64*1024, &resp); err != nil {
		fmt.Fprintf(os.Stderr, "read exec_stdio response: %v\n", err)
		return 125
	}
	if !resp.OK {
		fmt.Fprintf(os.Stderr, "exec_stdio rejected: %s\n", resp.Error)
		return 125
	}

	var writeMu sync.Mutex
	sendFrame := func(kind byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return containerbridge.WriteExecFrame(conn, kind, payload)
	}

	doneCh := make(chan struct{})

	// Forward host signals to the in-container process group via broker -> noli-bridge run.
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
				_ = sendFrame(containerbridge.ExecFrameSignal, []byte(name))
			}
		}
	}()

	// Pump stdin to broker as binary frames + explicit in-band EOF.
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, rerr := os.Stdin.Read(buf)
			if n > 0 {
				if err := sendFrame(containerbridge.ExecFrameStdin, buf[:n]); err != nil {
					return
				}
			}
			if rerr != nil {
				_ = sendFrame(containerbridge.ExecFrameEOF, nil)
				return
			}
		}
	}()

	exitCode := pumpExecFrames(br, os.Stdout, os.Stderr, *maxStdoutBytes, func() {
		_ = sendFrame(containerbridge.ExecFrameSignal, []byte("TERM"))
		_ = conn.Close()
	})
	close(doneCh)
	return exitCode
}

const exitCodeStdoutLimitExceeded = 122

func pumpExecFrames(
	br *bufio.Reader,
	stdout io.Writer,
	stderr io.Writer,
	maxStdoutBytes int64,
	onLimit func(),
) int {
	exitCode := 1
	var stdoutTotal int64
	for {
		kind, payload, err := containerbridge.ReadExecFrame(br)
		if err != nil {
			break
		}
		switch kind {
		case containerbridge.ExecFrameStdout:
			if maxStdoutBytes > 0 && stdoutTotal+int64(len(payload)) > maxStdoutBytes {
				_, _ = fmt.Fprintf(stderr, "exec-stdio: stdout exceeded limit of %d bytes\n", maxStdoutBytes)
				if onLimit != nil {
					onLimit()
				}
				return exitCodeStdoutLimitExceeded
			}
			stdoutTotal += int64(len(payload))
			_, _ = stdout.Write(payload)
		case containerbridge.ExecFrameStderr:
			_, _ = stderr.Write(payload)
		case containerbridge.ExecFrameExit:
			if len(payload) == 4 {
				exitCode = int(binary.BigEndian.Uint32(payload))
			}
			return exitCode
		}
	}
	return exitCode
}
