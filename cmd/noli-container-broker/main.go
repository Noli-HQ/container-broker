package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
	"github.com/Noli-HQ/container-broker/internal/containerbroker"
)

var version = "dev"

const maxSpecStdinBytes = 256 * 1024

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return fmt.Sprintf("%v", []string(*s)) }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type execStdinSpec struct {
	Env []string `json:"env"`
	Cmd []string `json:"cmd"`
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
	restrictedSock := fs.String("restricted-socket", "", "optional owner-only Unix socket (or Windows key file) for the restricted Mesh-facing endpoint")
	dockerEndpoint := fs.String("docker", "/var/run/docker.sock", "local Docker-compatible engine endpoint (Docker or rootless Podman)")
	_ = fs.Parse(args)

	if *controlSock == "" {
		fmt.Fprintln(os.Stderr, "--control is required")
		return 2
	}

	restrictUmask()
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
	broker.RestrictedSocket = *restrictedSock
	if err := broker.Serve(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "noli-container-broker serve: %v\n", err)
		return 1
	}
	return 0
}

// readExecSpecFromStdin reads a single newline-terminated JSON {env, cmd} spec line (<= 256 KiB)
// via bufio.Reader and returns the same bufio.Reader so every buffered byte after '\n' is preserved.
// Error messages NEVER echo raw spec bytes (they may contain MCP bearer tokens or secrets).
func readExecSpecFromStdin(r io.Reader) ([]string, []string, *bufio.Reader, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	var line []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(line)+len(frag) > maxSpecStdinBytes {
			return nil, nil, nil, fmt.Errorf("exec-stdio --spec-stdin: spec line exceeds %d byte limit", maxSpecStdinBytes)
		}
		line = append(line, frag...)
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return nil, nil, nil, errors.New("exec-stdio --spec-stdin: unexpected EOF before newline")
		}
		return nil, nil, nil, errors.New("exec-stdio --spec-stdin: failed to read spec line from stdin")
	}

	trimmed := bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
	var spec execStdinSpec
	if err := json.Unmarshal(trimmed, &spec); err != nil {
		return nil, nil, nil, errors.New("exec-stdio --spec-stdin: invalid JSON spec")
	}
	if len(spec.Cmd) == 0 || spec.Cmd[0] == "" {
		return nil, nil, nil, errors.New("exec-stdio --spec-stdin: cmd must be a non-empty string array")
	}
	for i, arg := range spec.Cmd {
		if strings.IndexByte(arg, 0) >= 0 {
			return nil, nil, nil, fmt.Errorf("exec-stdio --spec-stdin: cmd argument at index %d contains NUL byte", i)
		}
	}
	for i, entry := range spec.Env {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 || strings.IndexByte(entry, 0) >= 0 {
			return nil, nil, nil, fmt.Errorf("exec-stdio --spec-stdin: invalid env entry at index %d", i)
		}
	}
	return spec.Env, spec.Cmd, br, nil
}

func runExecStdio(args []string) int {
	return runExecStdioIO(args, os.Stdin, os.Stdout, os.Stderr)
}

func runExecStdioIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("exec-stdio", flag.ContinueOnError)
	fs.SetOutput(stderr)
	controlSock := fs.String("control", "", "broker control socket path")
	threadID := fs.String("thread", "", "thread id")
	user := fs.String("user", "", "container uid:gid")
	workDir := fs.String("workdir", "/workspace", "working directory inside container")
	maxStdoutBytes := fs.Int64("max-stdout-bytes", 0, "optional hard cap on stdout bytes (0 = unlimited)")
	specStdin := fs.Bool("spec-stdin", false, "read JSON {env,cmd} spec line from stdin before piping stdin")
	var envVars stringSliceFlag
	fs.Var(&envVars, "env", "KEY=VALUE environment variable (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cmdArgs := fs.Args()
	if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}

	stdinReader := stdin
	if *specStdin {
		if len(envVars) > 0 || len(cmdArgs) > 0 {
			fmt.Fprintln(stderr, "exec-stdio: --spec-stdin cannot be combined with --env flags or command arguments")
			return 2
		}
		if *controlSock == "" || *threadID == "" {
			fmt.Fprintln(stderr, "usage: noli-container-broker exec-stdio --control <sock> --thread <id> [--user uid:gid] [--workdir /workspace] --spec-stdin")
			return 2
		}
		specEnv, specCmd, restBR, err := readExecSpecFromStdin(stdin)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 2
		}
		envVars = specEnv
		cmdArgs = specCmd
		stdinReader = restBR
	} else {
		if *controlSock == "" || *threadID == "" || len(cmdArgs) == 0 {
			fmt.Fprintln(stderr, "usage: noli-container-broker exec-stdio --control <sock> --thread <id> [--user uid:gid] [--workdir /workspace] [--env K=V]... -- <cmd...>")
			return 2
		}
	}

	conn, err := containerbroker.DialControlSocket(context.Background(), *controlSock)
	if err != nil {
		fmt.Fprintf(stderr, "connect broker: %v\n", err)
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
		fmt.Fprintf(stderr, "send exec_stdio request: %v\n", err)
		return 125
	}

	br := bufio.NewReaderSize(conn, 64*1024)
	var resp containerbroker.ControlResponse
	if err := containerbridge.ReadJSONLine(br, 64*1024, &resp); err != nil {
		fmt.Fprintf(stderr, "read exec_stdio response: %v\n", err)
		return 125
	}
	if !resp.OK {
		if *specStdin {
			// Never echo raw broker error text in --spec-stdin mode (could reflect secret env/cmd).
			if resp.ErrorCode != "" {
				fmt.Fprintf(stderr, "exec_stdio rejected (%s)\n", resp.ErrorCode)
			} else {
				fmt.Fprintln(stderr, "exec_stdio rejected")
			}
		} else {
			fmt.Fprintf(stderr, "exec_stdio rejected: %s\n", resp.Error)
		}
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

	// Pump stdin (preserving any buffered bytes past the --spec-stdin line) to broker as binary frames + EOF.
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, rerr := stdinReader.Read(buf)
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

	exitCode := pumpExecFrames(br, stdout, stderr, *maxStdoutBytes, func() {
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
