package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
	"github.com/hashicorp/yamux"
)

type rootSpecFlag []string

func (f *rootSpecFlag) String() string { return fmt.Sprintf("%v", []string(*f)) }
func (f *rootSpecFlag) Set(v string) error {
	*f = append(*f, v)
	return nil
}

func runFSServe(args []string) int {
	if err := containerbridge.SetNonDumpable(); err != nil {
		fmt.Fprintf(os.Stderr, "noli-bridge fs-serve: SetNonDumpable failed: %v\n", err)
		return 126
	}

	fs := flag.NewFlagSet("fs-serve", flag.ContinueOnError)
	var rootSpecs rootSpecFlag
	fs.Var(&rootSpecs, "root", "root mapping name=/path (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(rootSpecs) == 0 {
		fmt.Fprintln(os.Stderr, "noli-bridge fs-serve requires at least one --root name=path")
		return 2
	}

	roots := make(map[string]*containerbridge.ConfinedRoot, len(rootSpecs))
	defer func() {
		for _, r := range roots {
			_ = r.Close()
		}
	}()
	for _, spec := range rootSpecs {
		name, dir, err := containerbridge.ParseRootSpec(spec)
		if err != nil {
			_ = containerbridge.WriteJSONLine(os.Stdout, containerbridge.BridgeHello{
				ProtocolVersion: containerbridge.BridgeProtocolVersion,
				MinVersion:      containerbridge.MinProtocolVersion,
				MaxVersion:      containerbridge.MaxProtocolVersion,
				BridgeVersion:   version,
				Lane:            containerbridge.LaneFS,
				Error:           err.Error(),
				ErrorCode:       "invalid_root",
			})
			return 1
		}
		cr, err := containerbridge.OpenConfinedRoot(dir)
		if err != nil {
			_ = containerbridge.WriteJSONLine(os.Stdout, containerbridge.BridgeHello{
				ProtocolVersion: containerbridge.BridgeProtocolVersion,
				MinVersion:      containerbridge.MinProtocolVersion,
				MaxVersion:      containerbridge.MaxProtocolVersion,
				BridgeVersion:   version,
				Lane:            containerbridge.LaneFS,
				Error:           fmt.Sprintf("open root %s (%s): %v", name, dir, err),
				ErrorCode:       "open_root_failed",
			})
			return 1
		}
		roots[name] = cr
	}

	// Obey SIGTERM/SIGINT so `docker stop` reaps fs-serve immediately with exit 0.
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)
	stopCh := make(chan struct{})
	exitSigDone := make(chan struct{})
	defer close(exitSigDone)
	go func() {
		select {
		case <-sigCh:
			close(stopCh)
		case <-exitSigDone:
		}
	}()

	return runFSServeIO(roots, os.Stdin, os.Stdout, stopCh)
}

func runFSServeIO(roots map[string]*containerbridge.ConfinedRoot, in io.Reader, out io.Writer, stopCh <-chan struct{}) int {
	br := bufio.NewReaderSize(in, 64*1024)
	var bHello containerbridge.BrokerHello
	if err := containerbridge.ReadJSONLine(br, containerbridge.MaxHelloLineBytes, &bHello); err != nil {
		_ = containerbridge.WriteJSONLine(out, containerbridge.BridgeHello{
			ProtocolVersion: containerbridge.BridgeProtocolVersion,
			MinVersion:      containerbridge.MinProtocolVersion,
			MaxVersion:      containerbridge.MaxProtocolVersion,
			BridgeVersion:   version,
			Lane:            containerbridge.LaneFS,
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
			Lane:            containerbridge.LaneFS,
			Error:           fmt.Sprintf("unsupported protocol version %d (expected %d)", bHello.ProtocolVersion, containerbridge.BridgeProtocolVersion),
			ErrorCode:       "version_mismatch",
		})
		return 1
	}

	if err := containerbridge.WriteJSONLine(out, containerbridge.BridgeHello{
		ProtocolVersion: containerbridge.BridgeProtocolVersion,
		MinVersion:      containerbridge.MinProtocolVersion,
		MaxVersion:      containerbridge.MaxProtocolVersion,
		BridgeVersion:   version,
		Lane:            containerbridge.LaneFS,
		PID:             os.Getpid(),
		Capabilities:    bridgeCapabilities(),
	}); err != nil {
		return 1
	}

	sess, err := yamux.Server(&stdioRWC{
		r: br,
		w: out,
		closeFn: func() error {
			if c, ok := in.(io.Closer); ok {
				return c.Close()
			}
			return nil
		},
	}, containerbridge.YamuxConfig())
	if err != nil {
		return 1
	}
	defer sess.Close()

	serveCtx, cancelServe := context.WithCancel(context.Background())
	defer cancelServe()

	if stopCh != nil {
		go func() {
			select {
			case <-stopCh:
				cancelServe()
				_ = sess.Close()
			case <-serveCtx.Done():
			}
		}()
	}

	var fsActive atomic.Int64
	var tailActive atomic.Int64

	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return 0
		}
		if fsActive.Add(1) > containerbridge.MaxFSStreams {
			fsActive.Add(-1)
			_ = stream.Close()
			continue
		}
		go func(st *yamux.Stream) {
			defer fsActive.Add(-1)
			defer st.Close()
			handleFSStream(serveCtx, roots, st, &tailActive)
		}(stream)
	}
}

func handleFSStream(
	serveCtx context.Context,
	roots map[string]*containerbridge.ConfinedRoot,
	st *yamux.Stream,
	tailActive *atomic.Int64,
) {
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	hdr, err := containerbridge.ReadStreamHeader(st)
	if err != nil {
		return
	}
	stBR := bufio.NewReaderSize(st, 32*1024)

	switch hdr.Kind {
	case containerbridge.StreamKindFSStat:
		var req containerbridge.FSStatRequest
		if err := containerbridge.ReadJSONLine(stBR, 64*1024, &req); err != nil {
			_ = containerbridge.WriteJSONLine(st, containerbridge.FSStatResponse{OK: false, ErrorCode: "invalid_request", Error: err.Error()})
			return
		}
		_ = st.SetReadDeadline(time.Time{})
		cr := roots[req.Root]
		if cr == nil {
			_ = containerbridge.WriteJSONLine(st, containerbridge.FSStatResponse{OK: false, ErrorCode: "unknown_root", Error: "unknown root: " + req.Root})
			return
		}
		_ = containerbridge.WriteJSONLine(st, cr.Stat(req.Path))

	case containerbridge.StreamKindFSReaddir:
		var req containerbridge.FSReaddirRequest
		if err := containerbridge.ReadJSONLine(stBR, 64*1024, &req); err != nil {
			_ = containerbridge.WriteJSONLine(st, containerbridge.FSReaddirResponse{OK: false, ErrorCode: "invalid_request", Error: err.Error(), Entries: []containerbridge.FSDirEntry{}})
			return
		}
		_ = st.SetReadDeadline(time.Time{})
		cr := roots[req.Root]
		if cr == nil {
			_ = containerbridge.WriteJSONLine(st, containerbridge.FSReaddirResponse{OK: false, ErrorCode: "unknown_root", Error: "unknown root: " + req.Root, Entries: []containerbridge.FSDirEntry{}})
			return
		}
		_ = containerbridge.WriteJSONLine(st, cr.Readdir(req))

	case containerbridge.StreamKindFSRead:
		var req containerbridge.FSReadRequest
		if err := containerbridge.ReadJSONLine(stBR, 64*1024, &req); err != nil {
			_ = containerbridge.WriteJSONLine(st, containerbridge.FSReadHeader{OK: false, ErrorCode: "invalid_request", Error: err.Error()})
			return
		}
		_ = st.SetReadDeadline(time.Time{})
		cr := roots[req.Root]
		if cr == nil {
			_ = containerbridge.WriteJSONLine(st, containerbridge.FSReadHeader{OK: false, ErrorCode: "unknown_root", Error: "unknown root: " + req.Root})
			return
		}
		_ = cr.Read(req, st)

	case containerbridge.StreamKindFSTail:
		var req containerbridge.FSTailRequest
		if err := containerbridge.ReadJSONLine(stBR, 64*1024, &req); err != nil {
			_ = containerbridge.WriteJSONLine(st, containerbridge.FSTailEvent{OK: false, ErrorCode: "invalid_request", Error: err.Error()})
			return
		}
		_ = st.SetReadDeadline(time.Time{})
		cr := roots[req.Root]
		if cr == nil {
			_ = containerbridge.WriteJSONLine(st, containerbridge.FSTailEvent{OK: false, ErrorCode: "unknown_root", Error: "unknown root: " + req.Root})
			return
		}
		if !req.Follow {
			_ = containerbridge.WriteJSONLine(st, cr.TailOneShot(req))
			return
		}

		if tailActive.Add(1) > containerbridge.MaxFSTailStreams {
			tailActive.Add(-1)
			_ = containerbridge.WriteJSONLine(st, containerbridge.FSTailEvent{OK: false, ErrorCode: "tail_limit_exceeded", Error: "too many concurrent fs_tail streams"})
			return
		}
		defer tailActive.Add(-1)

		maxDur := containerbridge.ClampFSTailDuration(req.MaxDurationMs)
		tailCtx, cancelTail := context.WithTimeout(serveCtx, maxDur)
		defer cancelTail()

		// Watch the yamux stream for broker disconnect/close so idle fs_tail cancels immediately.
		watchDone := make(chan struct{})
		go func() {
			defer close(watchDone)
			var one [1]byte
			_, _ = stBR.Read(one[:])
			cancelTail()
		}()

		readySent := false
		code, terr := cr.TailStream(tailCtx, req, func() error {
			readySent = true
			return containerbridge.WriteJSONLine(st, struct {
				OK bool `json:"ok"`
			}{OK: true})
		}, func(ev containerbridge.FSTailEvent) error {
			return containerbridge.WriteJSONLine(st, ev)
		})
		if terr != nil && !readySent {
			_ = containerbridge.WriteJSONLine(st, containerbridge.FSTailEvent{
				OK:        false,
				ErrorCode: code,
				Error:     terr.Error(),
			})
		}

		// Interrupt watcher Read() via SetReadDeadline (yamux Stream.Close only closes local write half).
		_ = st.SetReadDeadline(time.Now())
		_ = st.Close()
		<-watchDone
	}
}
