package containerbroker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

func pktLine(payload string) string {
	return fmt.Sprintf("%04x%s", len(payload)+4, payload)
}

func sideBandPkt(band byte, payload string) string {
	return fmt.Sprintf("%04x%c%s", len(payload)+5, band, payload)
}

func sendGatewayRawHTTP(t *testing.T, gp *GatewayProxy, rawReq string) (*http.Response, string) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		gp.HandleConn(context.Background(), c)
	}()
	cli, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if _, err := io.WriteString(cli, rawReq); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(cli)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("ReadResponse failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func TestGitGatewayRouteValidationAndSecurityAttacks(t *testing.T) {
	var upstreamHits atomic.Int64
	var ingressHits atomic.Int64
	var lastUpGitProtocol string
	var lastUpAuth string
	var lastUpRequestURI string
	var blockedHosts []string
	var mu sync.Mutex

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		mu.Lock()
		lastUpGitProtocol = r.Header.Get("Git-Protocol")
		lastUpAuth = r.Header.Get("Authorization")
		lastUpRequestURI = r.RequestURI
		mu.Unlock()
		if r.URL.Path == "/org/redir/info/refs" {
			http.Redirect(w, r, "/org/redir/other", http.StatusFound)
			return
		}
		if r.URL.Path == "/org/bigresp/git-upload-pack" {
			w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = w.Write(bytes.Repeat([]byte("R"), 4096))
			if fl != nil {
				fl.Flush()
			}
			return
		}
		w.Header().Set("Set-Cookie", "evil=1")
		w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
		_, _ = io.WriteString(w, "0000")
	}))
	defer upstream.Close()

	plainHTTPUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		_, _ = io.WriteString(w, "should-not-hit")
	}))
	defer plainHTTPUp.Close()

	pol := NewEgressPolicy(nil, nil, []string{"github.com"})
	gp := &GatewayProxy{
		ThreadID:          "t-git-sec",
		Generation:        2,
		Policy:            pol,
		UpstreamTransport: upstream.Client().Transport,
		OnBlockedHost: func(host string, _ int, _ string) {
			mu.Lock()
			blockedHosts = append(blockedHosts, host)
			mu.Unlock()
		},
		AuthorizeGit: func(_ context.Context, req GitAuthRequest) (GitAuthResponse, error) {
			ingressHits.Add(1)
			if req.RepoPath == "org/denied" {
				return GitAuthResponse{Allowed: false, DenyStatus: http.StatusForbidden, DenyReason: "repo denied"}, nil
			}
			if req.RepoPath == "org/plainhttp" {
				return GitAuthResponse{
					Allowed:         true,
					UpstreamBaseURL: plainHTTPUp.URL,
					InjectHeaders:   map[string]string{"Authorization": "Basic secret"},
				}, nil
			}
			if req.RepoPath == "org/bigreq" {
				return GitAuthResponse{
					Allowed:         true,
					UpstreamBaseURL: upstream.URL,
					MaxRequestBytes: 128,
				}, nil
			}
			if req.RepoPath == "org/bigresp" {
				return GitAuthResponse{
					Allowed:          true,
					UpstreamBaseURL:  upstream.URL,
					MaxResponseBytes: 512,
				}, nil
			}
			return GitAuthResponse{
				Allowed:         true,
				UpstreamBaseURL: upstream.URL,
				InjectHeaders:   map[string]string{"Authorization": "Basic host-token"},
			}, nil
		},
	}

	// 1. Blocked routes / attacks rejected BEFORE ContainerIngress and upstream.
	blockedRequests := []struct {
		name   string
		raw    string
		status int
	}{
		{"non-git path", "GET /model-server/foo HTTP/1.1\r\nHost: 127.0.0.1:18082\r\n\r\n", 403},
		{"CONNECT on 18082", "CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n", 403},
		{"absolute URL", "GET http://github.com/org/repo/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: github.com\r\n\r\n", 403},
		{"Upgrade on 18082", "GET /git/github.com/org/repo/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", 403},
		{"REST API path", "GET /git/github.com/api/v3/repos/org/repo HTTP/1.1\r\nHost: 127.0.0.1:18082\r\n\r\n", 403},
		{"dumb HTTP no service", "GET /git/github.com/org/repo/info/refs HTTP/1.1\r\nHost: 127.0.0.1:18082\r\n\r\n", 403},
		{"dumb HTTP HEAD", "GET /git/github.com/org/repo/HEAD HTTP/1.1\r\nHost: 127.0.0.1:18082\r\n\r\n", 403},
		{"HPP duplicate service", "GET /git/github.com/org/repo/info/refs?service=git-upload-pack&service=git-receive-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\n\r\n", 403},
		{"encoded %00", "GET /git/github.com/org/repo%00/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\n\r\n", 403},
		{"encoded %2e", "GET /git/github.com/org/%2e%2e/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\n\r\n", 403},
		{"encoded %2f", "GET /git/github.com/org%2frepo/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\n\r\n", 403},
		{"encoded %5c", "GET /git/github.com/org%5crepo/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\n\r\n", 403},
		{"encoded %3f", "GET /git/github.com/org/repo%3f/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\n\r\n", 403},
		{"encoded %23", "GET /git/github.com/org/repo%23/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\n\r\n", 403},
		{"disallowed host", "GET /git/gitlab.com/org/repo/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\n\r\n", 403},
		{"gzip receive-pack", "POST /git/github.com/org/repo/git-receive-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\n0000", 415},
		{"duplicate Content-Encoding", "POST /git/github.com/org/repo/git-receive-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Encoding: \r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\n0000", 415},
		{"bad Expect", "POST /git/github.com/org/repo/git-receive-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nContent-Type: application/x-git-receive-pack-request\r\nExpect: something-else\r\nContent-Length: 4\r\n\r\n0000", 417},
		{"duplicate Expect", "POST /git/github.com/org/repo/git-receive-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nContent-Type: application/x-git-receive-pack-request\r\nExpect: 100-continue\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n0000", 417},
	}
	for _, tc := range blockedRequests {
		resp, _ := sendGatewayRawHTTP(t, gp, tc.raw)
		if resp.StatusCode != tc.status {
			t.Errorf("%s: expected %d, got %d", tc.name, tc.status, resp.StatusCode)
		}
	}
	if ingressHits.Load() != 0 || upstreamHits.Load() != 0 {
		t.Fatalf("blocked route attacks hit ingress (%d) or upstream (%d)", ingressHits.Load(), upstreamHits.Load())
	}
	// Verify rejected Git routes pass parsed host (github.com) to OnBlockedHost!
	mu.Lock()
	sawGitHubBlocked := false
	for _, h := range blockedHosts {
		if h == "github.com" {
			sawGitHubBlocked = true
			break
		}
	}
	mu.Unlock()
	if !sawGitHubBlocked {
		t.Fatalf("expected rejected git route to report parsed host github.com to OnBlockedHost, got %v", blockedHosts)
	}

	// 2. push-cert rejected (403) and >200 refs / >64 KiB authz JSON rejected (413) BEFORE ContainerIngress.
	pushCertBody := pktLine("push-cert\x00report-status\n") + "0000"
	respPC, _ := sendGatewayRawHTTP(t, gp, fmt.Sprintf(
		"POST /git/github.com/org/repo/git-receive-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: %d\r\n\r\n%s",
		len(pushCertBody), pushCertBody,
	))
	if respPC.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on push-cert, got %d", respPC.StatusCode)
	}

	var manyRefs strings.Builder
	zeroOID := strings.Repeat("0", 40)
	newOID := strings.Repeat("a", 40)
	for i := 0; i < MaxGitRefUpdates+1; i++ {
		manyRefs.WriteString(pktLine(fmt.Sprintf("%s %s refs/heads/b%d\n", zeroOID, newOID, i)))
	}
	manyRefs.WriteString("0000PACK")
	respMany, _ := sendGatewayRawHTTP(t, gp, fmt.Sprintf(
		"POST /git/github.com/org/repo/git-receive-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: %d\r\n\r\n%s",
		manyRefs.Len(), manyRefs.String(),
	))
	if respMany.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on >200 refs, got %d", respMany.StatusCode)
	}

	// 150 refs with long refnames (> 64 KiB serialized GitAuthRequest JSON) -> 413 before ContainerIngress!
	var hugeJSONRefs strings.Builder
	longSeg := strings.Repeat("r", 350)
	for i := 0; i < 150; i++ {
		hugeJSONRefs.WriteString(pktLine(fmt.Sprintf("%s %s refs/heads/%s-%d\n", zeroOID, newOID, longSeg, i)))
	}
	hugeJSONRefs.WriteString("0000PACK")
	respHugeJSON, _ := sendGatewayRawHTTP(t, gp, fmt.Sprintf(
		"POST /git/github.com/org/repo/git-receive-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: %d\r\n\r\n%s",
		hugeJSONRefs.Len(), hugeJSONRefs.String(),
	))
	if respHugeJSON.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on >64KiB authz JSON, got %d", respHugeJSON.StatusCode)
	}
	if ingressHits.Load() != 0 {
		t.Fatalf("expected 0 ingress hits on push-cert/>200refs/>64KiB, got %d", ingressHits.Load())
	}

	// 3. shallow <oid> lines accepted before ref updates, rejected after ref updates.
	goodShallow := pktLine("shallow "+strings.Repeat("b", 40)+"\n") +
		pktLine(zeroOID+" "+newOID+" refs/heads/feat\x00report-status\n") +
		"0000PACK1234"
	if _, st, msg := parseReceivePackPreamble(strings.NewReader(goodShallow)); st != 0 {
		t.Fatalf("expected valid shallow preamble accepted, got status=%d msg=%q", st, msg)
	}
	badShallow := pktLine(zeroOID+" "+newOID+" refs/heads/feat\x00report-status\n") +
		pktLine("shallow "+strings.Repeat("b", 40)+"\n") +
		"0000PACK1234"
	if _, st, _ := parseReceivePackPreamble(strings.NewReader(badShallow)); st != http.StatusBadRequest {
		t.Fatalf("expected shallow after ref update rejected with 400, got %d", st)
	}

	// 3b. Reject invalid UTF-8 ref names, duplicate refName commands, control chars in capabilities,
	//     and newline inside cmdPart before NUL!
	badPreambles := []struct {
		name string
		body string
	}{
		{"invalid UTF-8 ref", pktLine(zeroOID+" "+newOID+" refs/heads/\xffbad\x00report-status\n") + "0000PACK1234"},
		{"duplicate refName", pktLine(zeroOID+" "+newOID+" refs/heads/dup\x00report-status\n") + pktLine(zeroOID+" "+newOID+" refs/heads/dup\n") + "0000PACK1234"},
		{"tab in capabilities", pktLine(zeroOID+" "+newOID+" refs/heads/feat\x00report-status\tside-band-64k\n") + "0000PACK1234"},
		{"newline before NUL", pktLine(zeroOID+" "+newOID+" refs/heads/feat\n\x00report-status\n") + "0000PACK1234"},
	}
	for _, tc := range badPreambles {
		if _, st, _ := parseReceivePackPreamble(strings.NewReader(tc.body)); st != http.StatusBadRequest {
			t.Errorf("%s: expected 400 Bad Request, got %d", tc.name, st)
		}
	}

	// 3c. Percent-encoded %20 in repo path must NOT be double-encoded to %2520 upstream!
	respPct, _ := sendGatewayRawHTTP(t, gp,
		"GET /git/github.com/org/my%20repo/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\n\r\n")
	if respPct.StatusCode != 200 {
		t.Fatalf("expected 200 on %%20 repo path, got %d", respPct.StatusCode)
	}
	mu.Lock()
	gotPctURI := lastUpRequestURI
	mu.Unlock()
	if gotPctURI != "/org/my%20repo/info/refs?service=git-upload-pack" {
		t.Fatalf("%%20 double-encoded or corrupted upstream: got %q", gotPctURI)
	}

	// 4. Git-Protocol: version=2 forwarded on upload-pack, stripped on receive-pack & Set-Cookie stripped on response.
	respV2, _ := sendGatewayRawHTTP(t, gp,
		"GET /git/github.com/org/repo/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nGit-Protocol: version=2\r\nAuthorization: Basic fake\r\n\r\n")
	if respV2.StatusCode != 200 {
		t.Fatalf("expected 200 on upload-pack info/refs, got %d", respV2.StatusCode)
	}
	if respV2.Header.Get("Set-Cookie") != "" {
		t.Fatal("Set-Cookie was not stripped from upstream Git response")
	}
	mu.Lock()
	if lastUpGitProtocol != "version=2" || lastUpAuth != "Basic host-token" {
		t.Fatalf("unexpected upstream headers: Git-Protocol=%q Auth=%q", lastUpGitProtocol, lastUpAuth)
	}
	mu.Unlock()

	respRP, _ := sendGatewayRawHTTP(t, gp,
		"GET /git/github.com/org/repo/info/refs?service=git-receive-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nGit-Protocol: version=2\r\n\r\n")
	if respRP.StatusCode != 200 {
		t.Fatalf("expected 200 on receive-pack info/refs, got %d", respRP.StatusCode)
	}
	mu.Lock()
	if lastUpGitProtocol != "" {
		t.Fatalf("Git-Protocol must NOT be forwarded on receive-pack, got %q", lastUpGitProtocol)
	}
	mu.Unlock()

	// 5. Same-origin 3xx redirect converted to 502 Bad Gateway.
	respRedir, _ := sendGatewayRawHTTP(t, gp,
		"GET /git/github.com/org/redir/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\n\r\n")
	if respRedir.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on 3xx redirect, got %d", respRedir.StatusCode)
	}

	// 6. Non-https upstream with injected credentials rejected with 502.
	respPlain, _ := sendGatewayRawHTTP(t, gp,
		"GET /git/github.com/org/plainhttp/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\n\r\n")
	if respPlain.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when injecting creds over http://, got %d", respPlain.StatusCode)
	}

	// 7. errCapReader: request overflow returns 413 (not silent EOF); response overflow aborts chunked framing (no 0\r\n\r\n).
	bigUploadBody := strings.Repeat("A", 512)
	respBigReq, _ := sendGatewayRawHTTP(t, gp, fmt.Sprintf(
		"POST /git/github.com/org/bigreq/git-upload-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nContent-Type: application/x-git-upload-pack-request\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n",
		len(bigUploadBody), bigUploadBody,
	))
	if respBigReq.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on errCapReader request overflow, got %d", respBigReq.StatusCode)
	}

	// Response overflow: read raw TCP bytes and verify chunked stream is NOT cleanly terminated with 0\r\n\r\n.
	lnResp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnResp.Close()
	go func() {
		c, err := lnResp.Accept()
		if err != nil {
			return
		}
		gp.HandleConn(context.Background(), c)
	}()
	cResp, err := net.Dial("tcp4", lnResp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cResp.Close()
	_, _ = io.WriteString(cResp, "POST /git/github.com/org/bigresp/git-upload-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nContent-Type: application/x-git-upload-pack-request\r\nContent-Length: 4\r\n\r\n0000")
	rawRespBytes, _ := io.ReadAll(cResp)
	if strings.HasSuffix(string(rawRespBytes), "0\r\n\r\n") {
		t.Fatalf("expected response errCapReader overflow to abort without closing chunked terminator 0\\r\\n\\r\\n")
	}
}

func TestGitPushResultObserverAndCallbackMatrix(t *testing.T) {
	zeroOID := strings.Repeat("0", 40)
	oidA := strings.Repeat("a", 40)
	oidB := strings.Repeat("b", 40)
	refA := GitRefUpdate{Ref: "refs/heads/feat-a", Kind: "create", OldOID: zeroOID, NewOID: oidA}
	refB := GitRefUpdate{Ref: "refs/heads/feat-b", Kind: "update", OldOID: oidA, NewOID: oidB}

	// 1. Mixed ok / ng in side-band-64k band 1 confirms ONLY refA.
	obs1 := newGitReceivePackObserver([]GitRefUpdate{refA, refB}, true, false)
	inner1 := pktLine("unpack ok\n") + pktLine("ok refs/heads/feat-a\n") + pktLine("ng refs/heads/feat-b hook rejected\n") + "0000"
	wire1 := sideBandPkt(2, "remote: running hooks...\n") + sideBandPkt(1, inner1) + "0000"
	obs1.Write([]byte(wire1))
	got1 := obs1.Finish()
	if len(got1) != 1 || got1[0].Ref != "refs/heads/feat-a" || got1[0].Kind != "create" {
		t.Fatalf("mixed ok/ng mismatch: got %+v", got1)
	}

	// 2. Fake ok injected in side-band channel 2 (remote hook output) MUST BE IGNORED!
	obs2 := newGitReceivePackObserver([]GitRefUpdate{refA}, true, false)
	spoofedInner := pktLine("unpack ok\n") + pktLine("ok refs/heads/feat-a\n") + "0000"
	realInner := pktLine("unpack ok\n") + pktLine("ng refs/heads/feat-a denied\n") + "0000"
	wire2 := sideBandPkt(2, spoofedInner) + sideBandPkt(1, realInner) + "0000"
	obs2.Write([]byte(wire2))
	if got2 := obs2.Finish(); len(got2) != 0 {
		t.Fatalf("band-2 spoofed ok was trusted! got %+v", got2)
	}

	// 3. report-status-v2: ref carrying `option refname` is excluded; normal v2 ref with other options is confirmed.
	obs3 := newGitReceivePackObserver([]GitRefUpdate{refA, refB}, true, true)
	inner3 := pktLine("unpack ok\n") +
		pktLine("ok refs/heads/feat-a\n") +
		pktLine("option refname refs/heads/rewritten\n") +
		pktLine("ok refs/heads/feat-b\n") +
		pktLine("option forced-update\n") +
		"0000"
	wire3 := sideBandPkt(1, inner3) + "0000"
	obs3.Write([]byte(wire3))
	got3 := obs3.Finish()
	if len(got3) != 1 || got3[0].Ref != "refs/heads/feat-b" {
		t.Fatalf("report-status-v2 option refname filtering mismatch: got %+v", got3)
	}

	// 4. Truncated response confirms 0 refs (fail-safe).
	obs4 := newGitReceivePackObserver([]GitRefUpdate{refA}, true, false)
	truncInner := pktLine("unpack ok\n") + pktLine("ok refs/heads/feat-a\n") // missing inner 0000!
	obs4.Write([]byte(sideBandPkt(1, truncInner)))                           // missing outer 0000!
	if got4 := obs4.Finish(); len(got4) != 0 {
		t.Fatalf("truncated report confirmed refs: %+v", got4)
	}

	// 5. End-to-end GatewayProxy tests:
	//    (a) bare 0000 probe -> 0 upstream dials, 0 /git-push-result callbacks
	//    (b) no report-status cap -> 0 /git-push-result callbacks, push succeeds
	//    (c) failing /git-push-result callback -> STILL forwards full response to Git (fail-safe)
	//    (d) replayed push_id -> ingress returns 409 on replay, push still completes cleanly
	var upCalls atomic.Int64
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upCalls.Add(1)
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
		_, _ = io.WriteString(w, sideBandPkt(1, pktLine("unpack ok\n")+pktLine("ok refs/heads/feat-a\n")+"0000")+"0000")
	}))
	defer up.Close()

	// Real Unix socket ingress server checking one-use push_id + channel binding!
	inDir := shortSocketTempDir(t, "noli-git-in-*")
	inSock := filepath.Join(inDir, "in.sock")
	inLn, err := listenOwnerOnlySocket(inSock)
	if err != nil {
		t.Fatal(err)
	}
	defer inLn.Close()

	var cbMu sync.Mutex
	seenPushIDs := make(map[string]int)
	var cbRequests []GitPushResultRequest
	failNextCB := false

	go func() {
		for {
			c, err := inLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				var pref containerbridge.IngressPreface
				if err := containerbridge.ReadJSONLine(br, 8192, &pref); err != nil {
					return
				}
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				defer req.Body.Close()
				if pref.Version != containerbridge.IngressProtocolVersion || pref.Channel != "git-push-result" || req.URL.Path != "/git-push-result" {
					_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
					return
				}
				var body GitPushResultRequest
				_ = json.NewDecoder(req.Body).Decode(&body)
				cbMu.Lock()
				cbRequests = append(cbRequests, body)
				if failNextCB {
					failNextCB = false
					cbMu.Unlock()
					_, _ = io.WriteString(conn, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail")
					return
				}
				seenPushIDs[body.PushID]++
				replay := seenPushIDs[body.PushID] > 1
				cbMu.Unlock()
				if replay {
					_, _ = io.WriteString(conn, "HTTP/1.1 409 Conflict\r\nContent-Length: 6\r\nConnection: close\r\n\r\nreplay")
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}")
			}(c)
		}
	}()

	var nextPushID string
	pol := NewEgressPolicy(nil, nil, []string{"github.com"})
	gp := &GatewayProxy{
		ThreadID:            "t-push-cb",
		Generation:          4,
		Policy:              pol,
		UpstreamTransport:   up.Client().Transport,
		ReportGitPushResult: ReportGitPushResultViaIngress(inSock),
		AuthorizeGit: func(_ context.Context, _ GitAuthRequest) (GitAuthResponse, error) {
			return GitAuthResponse{
				Allowed:         true,
				PushID:          nextPushID,
				UpstreamBaseURL: up.URL,
			}, nil
		},
	}

	// (a) Bare 0000 probe -> 200 OK empty, 0 upstream dials, 0 callbacks.
	nextPushID = "push-probe"
	respProbe, bodyProbe := sendGatewayRawHTTP(t, gp,
		"POST /git/github.com/org/repo/git-receive-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: 4\r\n\r\n0000")
	if respProbe.StatusCode != 200 || bodyProbe != "" || upCalls.Load() != 0 {
		t.Fatalf("probe mismatch: status=%d body=%q upCalls=%d", respProbe.StatusCode, bodyProbe, upCalls.Load())
	}

	// (b) Push WITHOUT report-status capability -> 0 callbacks, push succeeds.
	nextPushID = "push-nocap"
	noCapBody := pktLine(zeroOID+" "+oidA+" refs/heads/feat-a\x00side-band-64k\n") + "0000PACK1234"
	respNoCap, _ := sendGatewayRawHTTP(t, gp, fmt.Sprintf(
		"POST /git/github.com/org/repo/git-receive-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: %d\r\n\r\n%s",
		len(noCapBody), noCapBody,
	))
	if respNoCap.StatusCode != 200 {
		t.Fatalf("no-cap push failed: %d", respNoCap.StatusCode)
	}
	cbMu.Lock()
	if len(cbRequests) != 0 {
		t.Fatalf("expected 0 callbacks without report-status cap, got %d", len(cbRequests))
	}
	cbMu.Unlock()

	// (c) Failing Node callback STILL forwards complete upstream report to Git!
	cbMu.Lock()
	failNextCB = true
	cbMu.Unlock()
	nextPushID = "push-fail-safe"
	withCapBody := pktLine(zeroOID+" "+oidA+" refs/heads/feat-a\x00report-status side-band-64k\n") + "0000PACK1234"
	respFS, bodyFS := sendGatewayRawHTTP(t, gp, fmt.Sprintf(
		"POST /git/github.com/org/repo/git-receive-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: %d\r\n\r\n%s",
		len(withCapBody), withCapBody,
	))
	if respFS.StatusCode != 200 || !strings.Contains(bodyFS, "ok refs/heads/feat-a") {
		t.Fatalf("fail-safe push response corrupted when Node callback failed: status=%d body=%q", respFS.StatusCode, bodyFS)
	}

	// (d) Valid one-use push_id succeeds on first call, and replay returns 409 on ingress side.
	nextPushID = "push-once-1"
	respOK, _ := sendGatewayRawHTTP(t, gp, fmt.Sprintf(
		"POST /git/github.com/org/repo/git-receive-pack HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: %d\r\n\r\n%s",
		len(withCapBody), withCapBody,
	))
	if respOK.StatusCode != 200 {
		t.Fatalf("valid push failed: %d", respOK.StatusCode)
	}
	// Replay same push_id directly via ReportGitPushResultViaIngress -> 409 error returned!
	if err := ReportGitPushResultViaIngress(inSock)(context.Background(), GitPushResultRequest{
		ThreadID:      "t-push-cb",
		Generation:    4,
		PushID:        "push-once-1",
		ConfirmedRefs: []GitRefUpdate{refA},
	}); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("expected 409 on replayed push_id, got %v", err)
	}
}

func TestRealGitPushOver1MiBEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("git-http-backend CGI integration test requires POSIX git-core")
	}
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git binary not installed")
	}
	execPathOut, err := exec.Command(gitBin, "--exec-path").Output()
	if err != nil {
		t.Skip("cannot locate git --exec-path")
	}
	httpBackend := filepath.Join(strings.TrimSpace(string(execPathOut)), "git-http-backend")
	if _, err := os.Stat(httpBackend); err != nil {
		t.Skipf("git-http-backend not found at %s", httpBackend)
	}

	// 1. Create a bare remote repo with http.receivepack enabled.
	remoteRoot := t.TempDir()
	bareRepo := filepath.Join(remoteRoot, "org", "repo.git")
	if err := os.MkdirAll(filepath.Dir(bareRepo), 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command(gitBin, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Noli Test",
			"GIT_AUTHOR_EMAIL=test@noli.invalid",
			"GIT_COMMITTER_NAME=Noli Test",
			"GIT_COMMITTER_EMAIL=test@noli.invalid",
			"GIT_TERMINAL_PROMPT=0",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit(remoteRoot, "init", "--bare", bareRepo)
	runGit(bareRepo, "config", "http.receivepack", "true")

	// 2. Serve the bare repo over HTTPS via git-http-backend CGI.
	// Go's stdlib cgi.Handler requires a known ContentLength (CGI/1.1), so when the gateway
	// streams a chunked >1 MiB push, buffer only inside this test server before invoking CGI.
	var gotBasicAuth atomic.Bool
	tlsGitSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Basic aG9zdDp0b2tlbg==" {
			gotBasicAuth.Store(true)
		}
		if r.ContentLength < 0 {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			r.ContentLength = int64(len(raw))
			r.TransferEncoding = nil
		}
		h := &cgi.Handler{
			Path: httpBackend,
			Dir:  remoteRoot,
			Env: []string{
				"GIT_PROJECT_ROOT=" + remoteRoot,
				"GIT_HTTP_EXPORT_ALL=1",
				"REMOTE_USER=noli-bot",
			},
		}
		h.ServeHTTP(w, r)
	}))
	defer tlsGitSrv.Close()

	// 3. Start local loopback TCP listener serving GatewayProxy (simulating 127.0.0.1:18082).
	var sawProbe atomic.Bool
	var confirmedMu sync.Mutex
	var confirmedCalls []GitPushResultRequest

	pol := NewEgressPolicy(nil, nil, []string{"github.com"})
	gp := &GatewayProxy{
		ThreadID:          "t-real-git",
		Generation:        9,
		Policy:            pol,
		UpstreamTransport: tlsGitSrv.Client().Transport,
		AuthorizeGit: func(_ context.Context, req GitAuthRequest) (GitAuthResponse, error) {
			if req.IsProbe {
				sawProbe.Store(true)
			}
			return GitAuthResponse{
				Allowed:         true,
				PushID:          "real-push-id-1",
				UpstreamBaseURL: tlsGitSrv.URL,
				InjectHeaders:   map[string]string{"Authorization": "Basic aG9zdDp0b2tlbg=="},
			}, nil
		},
		ReportGitPushResult: func(_ context.Context, req GitPushResultRequest) error {
			confirmedMu.Lock()
			confirmedCalls = append(confirmedCalls, req)
			confirmedMu.Unlock()
			return nil
		},
	}

	gwLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer gwLn.Close()
	go func() {
		for {
			c, err := gwLn.Accept()
			if err != nil {
				return
			}
			go gp.HandleConn(context.Background(), c)
		}
	}()

	// 4. Create local work repo with a >1.2 MiB incompressible random file (exceeds Git's default
	//    1 MiB http.postBuffer so libcurl sends the bare 0000 probe + chunked PACK stream!).
	workRepo := t.TempDir()
	runGit(workRepo, "init", "-b", "main")
	bigData := make([]byte, 1300*1024)
	if _, err := rand.Read(bigData); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workRepo, "blob.bin"), bigData, 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(workRepo, "add", "blob.bin")
	runGit(workRepo, "commit", "-m", "add >1MiB incompressible blob")

	gatewayURL := fmt.Sprintf("http://%s/git/github.com/org/repo.git", gwLn.Addr().String())
	runGit(workRepo, "remote", "add", "origin", gatewayURL)
	runGit(workRepo, "push", "-u", "origin", "main")

	// 5. Verify remote received the exact commit, host auth was injected, and /git-push-result confirmed main!
	localHead, err := exec.Command(gitBin, "-C", workRepo, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	remoteHead, err := exec.Command(gitBin, "-C", bareRepo, "rev-parse", "refs/heads/main").Output()
	if err != nil {
		t.Fatal(err)
	}
	wantOID := strings.TrimSpace(string(localHead))
	if strings.TrimSpace(string(remoteHead)) != wantOID {
		t.Fatalf("remote HEAD mismatch: got %q want %q", strings.TrimSpace(string(remoteHead)), wantOID)
	}
	if !gotBasicAuth.Load() {
		t.Fatal("expected host Authorization header injected on upstream git-http-backend request")
	}

	confirmedMu.Lock()
	defer confirmedMu.Unlock()
	if len(confirmedCalls) != 1 || len(confirmedCalls[0].ConfirmedRefs) != 1 {
		t.Fatalf("expected exactly 1 confirmed push callback with 1 ref, got %+v", confirmedCalls)
	}
	ref := confirmedCalls[0].ConfirmedRefs[0]
	if confirmedCalls[0].PushID != "real-push-id-1" || ref.Ref != "refs/heads/main" || ref.Kind != "create" || ref.NewOID != wantOID {
		t.Fatalf("unexpected confirmed push result: %+v", confirmedCalls[0])
	}
	if !sawProbe.Load() {
		t.Fatal("expected >1 MiB git push with default http.postBuffer to trigger bare 0000 probe")
	}
}

func TestGitReceivePackMidStreamUpstreamErrorFlushesPendingAndSkipsCallback(t *testing.T) {
	// Verify that on a mid-stream upstream read error (e.g. ErrByteLimitExceeded or truncated upstream),
	// writeStreamedResponseWithEOFHook flushes already-received pending bytes to Git BEFORE aborting
	// without the closing chunk terminator 0\r\n\r\n, AND does NOT invoke ReportGitPushResult!
	var cbCalled atomic.Bool
	partialPrefix := sideBandPkt(2, "remote: partial hook message\n")
	errBody := &chunkThenErrReader{
		chunks: [][]byte{[]byte(partialPrefix)},
		err:    ErrByteLimitExceeded,
	}
	resp := &http.Response{
		StatusCode:    http.StatusOK,
		ContentLength: -1,
		Header:        http.Header{"Content-Type": []string{"application/x-git-receive-pack-result"}},
		Body:          io.NopCloser(errBody),
	}
	var wire bytes.Buffer
	err := writeStreamedResponseWithEOFHook(&wire, http.MethodPost, resp, true, nil, func() {
		cbCalled.Store(true)
	})
	if err == nil {
		t.Fatal("expected non-EOF error propagated from writeStreamedResponseWithEOFHook")
	}
	if cbCalled.Load() {
		t.Fatal("beforeFinalFlush / ReportGitPushResult MUST NOT run on non-EOF upstream error")
	}
	out := wire.String()
	if !strings.Contains(out, "remote: partial hook message") {
		t.Fatalf("expected buffered pending bytes flushed to client before abort, got %q", out)
	}
	if strings.HasSuffix(out, "0\r\n\r\n") {
		t.Fatalf("aborted chunked stream must NOT emit closing 0\\r\\n\\r\\n terminator: %q", out)
	}
}

type chunkThenErrReader struct {
	chunks [][]byte
	err    error
}

func (r *chunkThenErrReader) Read(p []byte) (int, error) {
	if len(r.chunks) > 0 {
		c := r.chunks[0]
		r.chunks = r.chunks[1:]
		n := copy(p, c)
		return n, nil
	}
	return 0, r.err
}

func TestAuthorizeGitViaIngressNon200DenyReason(t *testing.T) {
	ingress := filepath.Join(shortSocketTempDir(t, "noli-git-auth-*"), "ingress.sock")
	ln, err := listenOwnerOnlySocket(ingress)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	replies := make(chan string, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			br := bufio.NewReader(conn)
			var pref containerbridge.IngressPreface
			_ = containerbridge.ReadJSONLine(br, 8192, &pref)
			if req, rerr := http.ReadRequest(br); rerr == nil {
				_, _ = io.Copy(io.Discard, req.Body)
				_ = req.Body.Close()
			}
			_, _ = io.WriteString(conn, <-replies)
			_ = conn.Close()
		}
	}()

	reply := func(status int, body string) string {
		return fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			status, http.StatusText(status), len(body), body)
	}

	auth := AuthorizeGitViaIngress(ingress)
	req := GitAuthRequest{
		ThreadID:    "t-git-auth",
		Generation:  3,
		Confinement: "container",
		Host:        "github.com",
		RepoPath:    "org/repo",
		Service:     "git-receive-pack",
		IsPush:      true,
	}

	cases := []struct {
		name       string
		status     int
		body       string
		wantReason string
	}{
		{
			name:       "403 JSON deny_reason",
			status:     http.StatusForbidden,
			body:       `{"allowed":false,"deny_status":403,"deny_reason":"push to protected branch denied"}`,
			wantReason: "push to protected branch denied",
		},
		{
			name:       "400 JSON deny_reason",
			status:     http.StatusBadRequest,
			body:       `{"allowed":false,"deny_status":400,"deny_reason":"invalid repository path"}`,
			wantReason: "invalid repository path",
		},
		{
			name:       "502 JSON deny_reason",
			status:     http.StatusBadGateway,
			body:       `{"allowed":false,"deny_status":502,"deny_reason":"git token mint failed"}`,
			wantReason: "git token mint failed",
		},
		{
			name:       "403 contradictory allowed:true still refused",
			status:     http.StatusForbidden,
			body:       `{"allowed":true,"deny_status":403,"deny_reason":"stale generation","inject_headers":{"Authorization":"Basic leaked"}}`,
			wantReason: "stale generation",
		},
		{
			name:       "502 non-JSON plain text fallback",
			status:     http.StatusBadGateway,
			body:       "  git auth backend unavailable \n",
			wantReason: "git auth backend unavailable",
		},
		{
			name:       "403 JSON empty deny_reason falls back to trimmed body",
			status:     http.StatusForbidden,
			body:       `{"allowed":false,"deny_reason":""}`,
			wantReason: `{"allowed":false,"deny_reason":""}`,
		},
		{
			name:       "403 empty body",
			status:     http.StatusForbidden,
			body:       "",
			wantReason: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			replies <- reply(tc.status, tc.body)
			got, err := auth(context.Background(), req)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Allowed {
				t.Fatalf("non-200 reply must never allow: %+v", got)
			}
			if got.DenyStatus != tc.status || got.DenyReason != tc.wantReason {
				t.Fatalf("got status=%d reason=%q, want status=%d reason=%q", got.DenyStatus, got.DenyReason, tc.status, tc.wantReason)
			}
			if len(got.InjectHeaders) != 0 {
				t.Fatalf("non-200 reply must not populate InjectHeaders: %+v", got.InjectHeaders)
			}
		})
	}

	// 200 OK still unmarshals normally.
	replies <- reply(http.StatusOK, `{"allowed":true,"push_id":"push-42","upstream_base_url":"https://github.com"}`)
	gotOK, err := auth(context.Background(), req)
	if err != nil || !gotOK.Allowed || gotOK.PushID != "push-42" || gotOK.UpstreamBaseURL != "https://github.com" {
		t.Fatalf("unexpected 200 response: %+v err=%v", gotOK, err)
	}
}
