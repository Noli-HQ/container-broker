package containerbroker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Noli-HQ/container-broker/internal/containerbridge"
)

const (
	MaxGitRefUpdates          = 200
	maxGitShallowLines        = 1024
	maxGitPushOptions         = 32
	maxGitPushOptionBytes     = 1024
	maxGitPreambleBytes       = 256 * 1024
	gitPreambleTimeout        = 15 * time.Second
	defaultMaxGitRequestBytes = 256 * 1024 * 1024
	defaultMaxGitRespBytes    = 512 * 1024 * 1024
	maxGitStatusBand1Bytes    = 256 * 1024
	gitPushResultTimeout      = 2 * time.Second
)

var ErrByteLimitExceeded = errors.New("stream exceeded configured byte limit")

type GitRefUpdate struct {
	Ref    string `json:"ref"`
	Kind   string `json:"kind"` // "create" | "update" | "delete"
	OldOID string `json:"old_oid"`
	NewOID string `json:"new_oid"`
}

type GitAuthRequest struct {
	Version     int            `json:"version"`
	ThreadID    string         `json:"thread_id"`
	Generation  int64          `json:"generation"`
	Confinement string         `json:"confinement"`
	Host        string         `json:"host"`
	RepoPath    string         `json:"repo_path"`
	Service     string         `json:"service"` // "git-upload-pack" | "git-receive-pack"
	IsPush      bool           `json:"is_push"`
	IsProbe     bool           `json:"is_probe,omitempty"`
	RefUpdates  []GitRefUpdate `json:"ref_updates,omitempty"`
	PushOptions []string       `json:"push_options,omitempty"`
}

type GitAuthResponse struct {
	Allowed              bool              `json:"allowed"`
	DenyStatus           int               `json:"deny_status,omitempty"`
	DenyReason           string            `json:"deny_reason,omitempty"`
	PushID               string            `json:"push_id,omitempty"`
	InjectHeaders        map[string]string `json:"inject_headers,omitempty"`
	StripHeaders         []string          `json:"strip_headers,omitempty"`
	UpstreamBaseURL      string            `json:"upstream_base_url,omitempty"`
	AllowPrivateUpstream bool              `json:"allow_private_upstream,omitempty"`
	MaxRequestBytes      int64             `json:"max_request_bytes,omitempty"`
	MaxResponseBytes     int64             `json:"max_response_bytes,omitempty"`
}

type GitPushResultRequest struct {
	Version       int            `json:"version"`
	ThreadID      string         `json:"thread_id"`
	Generation    int64          `json:"generation"`
	PushID        string         `json:"push_id"`
	ConfirmedRefs []GitRefUpdate `json:"confirmed_refs"`
}

type GitPushResultResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// AuthorizeGitViaIngress sends a GitAuthRequest over Node's owner-only ContainerIngress Unix socket.
func AuthorizeGitViaIngress(ingressSocket string) func(context.Context, GitAuthRequest) (GitAuthResponse, error) {
	return func(ctx context.Context, reqBody GitAuthRequest) (GitAuthResponse, error) {
		reqBody.Version = containerbridge.IngressProtocolVersion
		out, status, rawErr, err := callIngressAuth[GitAuthRequest, GitAuthResponse](
			ctx,
			ingressSocket,
			reqBody.ThreadID,
			reqBody.Generation,
			"authorize-git",
			"/authorize-git",
			reqBody,
			maxIngressAuthReqBytes,
		)
		if err != nil {
			return GitAuthResponse{}, err
		}
		if status != http.StatusOK {
			return GitAuthResponse{
				Allowed:    false,
				DenyStatus: status,
				DenyReason: parseIngressDenyReason(rawErr),
			}, nil
		}
		return out, nil
	}
}

// ReportGitPushResultViaIngress sends confirmed pushed refs over a dedicated "git-push-result"
// ContainerIngress channel (Amendment #3).
func ReportGitPushResultViaIngress(ingressSocket string) func(context.Context, GitPushResultRequest) error {
	return func(ctx context.Context, reqBody GitPushResultRequest) error {
		reqBody.Version = containerbridge.IngressProtocolVersion
		_, status, rawErr, err := callIngressAuth[GitPushResultRequest, GitPushResultResponse](
			ctx,
			ingressSocket,
			reqBody.ThreadID,
			reqBody.Generation,
			"git-push-result",
			"/git-push-result",
			reqBody,
			maxIngressAuthReqBytes,
		)
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return fmt.Errorf("git-push-result status %d: %s", status, rawErr)
		}
		return nil
	}
}

// errCapReader returns ErrByteLimitExceeded (never silent io.EOF) as soon as the underlying reader
// yields byte limit+1.
type errCapReader struct {
	r     io.Reader
	limit int64
	read  int64
}

func newErrCapReader(r io.Reader, limit int64) *errCapReader {
	if limit < 0 {
		limit = 0
	}
	return &errCapReader{r: r, limit: limit}
}

func (c *errCapReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	rem := c.limit - c.read
	if rem <= 0 {
		// Probe 1 byte to distinguish exact-limit EOF from genuine overflow.
		var one [1]byte
		n, err := c.r.Read(one[:])
		if n > 0 {
			return 0, ErrByteLimitExceeded
		}
		if err != nil {
			return 0, err
		}
		return 0, nil
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := c.r.Read(p)
	c.read += int64(n)
	return n, err
}

type gitRoute struct {
	host            string
	repoPath        string // raw percent-encoded repo path as sent by client
	endpoint        string // "info/refs" | "git-upload-pack" | "git-receive-pack"
	service         string // "git-upload-pack" | "git-receive-pack"
	isPush          bool
	upstreamPath    string // unescaped path for url.URL.Path (prevents %20 -> %2520 double-encoding)
	upstreamRawPath string // raw path for url.URL.RawPath
	rawQuery        string
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func extractBestEffortGitHost(rawPath string) string {
	if !strings.HasPrefix(rawPath, "/git/") {
		return ""
	}
	rest := strings.TrimPrefix(rawPath, "/git/")
	if slash := strings.IndexByte(rest, '/'); slash > 0 {
		h := normalizeHost(rest[:slash])
		if h != "" && !strings.ContainsAny(h, ":@[]") && net.ParseIP(h) == nil {
			return h
		}
	}
	return ""
}

func parseGitGatewayRoute(inReq *http.Request) (gitRoute, int, string) {
	rawURI := inReq.RequestURI
	if inReq.URL == nil || inReq.URL.Opaque != "" || !strings.HasPrefix(rawURI, "/git/") {
		return gitRoute{}, http.StatusForbidden, "invalid git gateway path"
	}
	rawPath := rawURI
	rawQuery := ""
	if qIdx := strings.IndexByte(rawURI, '?'); qIdx >= 0 {
		rawPath = rawURI[:qIdx]
		rawQuery = rawURI[qIdx+1:]
	}
	bestHost := extractBestEffortGitHost(rawPath)
	fail := func(status int, msg string) (gitRoute, int, string) {
		return gitRoute{host: bestHost}, status, msg
	}

	if strings.ContainsRune(rawURI, '#') || hasControlChar(rawURI) {
		return fail(http.StatusForbidden, "forbidden character in git gateway URI")
	}

	// Reject parser-differential encodings (%00, %2e, %2f, %5c, %3f, %23), traversal, and smuggling chars.
	lowerPath := strings.ToLower(rawPath)
	for _, bad := range []string{"..", "%00", "%2e", "%2f", "%5c", "%3f", "%23", "//", ";", "\\", "\x00", "@"} {
		if strings.Contains(lowerPath, bad) {
			return fail(http.StatusForbidden, "forbidden sequence in git gateway path")
		}
	}

	rest := strings.TrimPrefix(rawPath, "/git/")
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 || slash == len(rest)-1 {
		return fail(http.StatusForbidden, "missing git host or repository path")
	}
	rawHost := rest[:slash]
	afterHost := rest[slash+1:]

	// Reject userinfo, :port, and IP literals in <host>.
	if strings.ContainsAny(rawHost, ":@[]") || net.ParseIP(rawHost) != nil {
		return fail(http.StatusForbidden, "invalid git host")
	}
	host := normalizeHost(rawHost)
	if host == "" || net.ParseIP(host) != nil {
		return fail(http.StatusForbidden, "invalid git host")
	}

	var route gitRoute
	route.host = host
	switch {
	case inReq.Method == http.MethodGet && strings.HasSuffix(afterHost, "/info/refs"):
		repo := strings.TrimSuffix(afterHost, "/info/refs")
		if rawQuery == "service=git-upload-pack" {
			route.service = "git-upload-pack"
			route.isPush = false
		} else if rawQuery == "service=git-receive-pack" {
			route.service = "git-receive-pack"
			route.isPush = true
		} else {
			return fail(http.StatusForbidden, "dumb HTTP or invalid info/refs query rejected")
		}
		route.repoPath = repo
		route.endpoint = "info/refs"
		route.rawQuery = rawQuery

	case inReq.Method == http.MethodPost && strings.HasSuffix(afterHost, "/git-upload-pack"):
		if rawQuery != "" {
			return fail(http.StatusForbidden, "unexpected query string on git-upload-pack")
		}
		ct, _, err := mime.ParseMediaType(inReq.Header.Get("Content-Type"))
		if err != nil || ct != "application/x-git-upload-pack-request" {
			return fail(http.StatusForbidden, "invalid Content-Type for git-upload-pack")
		}
		route.repoPath = strings.TrimSuffix(afterHost, "/git-upload-pack")
		route.endpoint = "git-upload-pack"
		route.service = "git-upload-pack"
		route.isPush = false

	case inReq.Method == http.MethodPost && strings.HasSuffix(afterHost, "/git-receive-pack"):
		if rawQuery != "" {
			return fail(http.StatusForbidden, "unexpected query string on git-receive-pack")
		}
		if len(inReq.Header.Values("Content-Encoding")) > 0 {
			return fail(http.StatusUnsupportedMediaType, "Content-Encoding is not allowed on git-receive-pack")
		}
		ct, _, err := mime.ParseMediaType(inReq.Header.Get("Content-Type"))
		if err != nil || ct != "application/x-git-receive-pack-request" {
			return fail(http.StatusForbidden, "invalid Content-Type for git-receive-pack")
		}
		route.repoPath = strings.TrimSuffix(afterHost, "/git-receive-pack")
		route.endpoint = "git-receive-pack"
		route.service = "git-receive-pack"
		route.isPush = true

	default:
		return fail(http.StatusForbidden, "unsupported Smart-HTTP git route")
	}

	unescapedRepo, ok := validateAndUnescapeGitRepoPath(route.repoPath)
	if !ok {
		return fail(http.StatusForbidden, "invalid git repository path")
	}
	route.upstreamRawPath = "/" + route.repoPath + "/" + route.endpoint
	route.upstreamPath = "/" + unescapedRepo + "/" + route.endpoint
	return route, 0, ""
}

func validateAndUnescapeGitRepoPath(repoPath string) (string, bool) {
	if repoPath == "" || strings.HasPrefix(repoPath, "/") || strings.HasSuffix(repoPath, "/") {
		return "", false
	}
	parts := strings.Split(repoPath, "/")
	unescapedParts := make([]string, len(parts))
	for i, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
		dec, err := url.PathUnescape(seg)
		if err != nil || dec == "" || dec == "." || dec == ".." || strings.Contains(dec, "..") {
			return "", false
		}
		if !utf8.ValidString(dec) || hasControlChar(dec) || strings.ContainsAny(dec, "/\\?#;@\x00") {
			return "", false
		}
		unescapedParts[i] = dec
	}
	return strings.Join(unescapedParts, "/"), true
}

func parseHexPktLen(hdr [4]byte) (int, bool) {
	val := 0
	for _, b := range hdr {
		val <<= 4
		switch {
		case b >= '0' && b <= '9':
			val |= int(b - '0')
		case b >= 'a' && b <= 'f':
			val |= int(b-'a') + 10
		default:
			return 0, false
		}
	}
	return val, true
}

func isLowerHexOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isAllZeroOID(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return len(s) > 0
}

// isValidGitRefName enforces Git check-ref-format rules with valid UTF-8 and mandatory "refs/" prefix.
func isValidGitRefName(ref string) bool {
	if len(ref) < 6 || len(ref) > 1024 || !strings.HasPrefix(ref, "refs/") || !utf8.ValidString(ref) {
		return false
	}
	if strings.HasSuffix(ref, "/") || strings.HasSuffix(ref, ".") {
		return false
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, "@{") || strings.Contains(ref, "//") {
		return false
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		if c <= 0x20 || c == 0x7f {
			return false
		}
		switch c {
		case '~', '^', ':', '?', '*', '[', '\\':
			return false
		}
	}
	for _, comp := range strings.Split(ref, "/") {
		if comp == "" || strings.HasPrefix(comp, ".") || strings.HasSuffix(comp, ".") || strings.HasSuffix(comp, ".lock") {
			return false
		}
	}
	return true
}

type receivePackPreamble struct {
	raw               []byte
	isProbe           bool
	refUpdates        []GitRefUpdate
	pushOptions       []string
	hasReportStatus   bool
	hasReportStatusV2 bool
	hasSideBand       bool
	hasSideBand64k    bool
	hasPushOptionsCap bool
}

func parseReceivePackPreamble(body io.Reader) (receivePackPreamble, int, string) {
	var out receivePackPreamble
	var buf bytes.Buffer

	readPktLine := func() (isFlush bool, payload []byte, status int, msg string) {
		var lenHdr [4]byte
		if _, err := io.ReadFull(body, lenHdr[:]); err != nil {
			return false, nil, http.StatusBadRequest, "truncated pkt-line header"
		}
		pktLen, ok := parseHexPktLen(lenHdr)
		if !ok {
			return false, nil, http.StatusBadRequest, "invalid lowercase hex pkt-line length"
		}
		if buf.Len()+4 > maxGitPreambleBytes {
			return false, nil, http.StatusRequestEntityTooLarge, "git command preamble exceeds 256 KiB"
		}
		buf.Write(lenHdr[:])
		if pktLen == 0 {
			return true, nil, 0, ""
		}
		if pktLen <= 4 || pktLen > 0xfff0 {
			return false, nil, http.StatusBadRequest, "invalid pkt-line length"
		}
		payloadLen := pktLen - 4
		if buf.Len()+payloadLen > maxGitPreambleBytes {
			return false, nil, http.StatusRequestEntityTooLarge, "git command preamble exceeds 256 KiB"
		}
		p := make([]byte, payloadLen)
		if _, err := io.ReadFull(body, p); err != nil {
			return false, nil, http.StatusBadRequest, "truncated pkt-line payload"
		}
		buf.Write(p)
		return false, p, 0, ""
	}

	oidLen := 0
	shallowCount := 0
	firstLine := true
	seenRefs := make(map[string]struct{})

	for {
		isFlush, payload, st, msg := readPktLine()
		if st != 0 {
			return receivePackPreamble{}, st, msg
		}
		if isFlush {
			if firstLine {
				// Case A: Bare 4-byte 0000 probe (git push > 1 MiB exceeding http.postBuffer).
				var extra [1]byte
				n, err := io.ReadFull(body, extra[:])
				if n > 0 || !errors.Is(err, io.EOF) {
					return receivePackPreamble{}, http.StatusBadRequest, "unexpected bytes after leading 0000 flush"
				}
				out.raw = buf.Bytes()
				out.isProbe = true
				return out, 0, ""
			}
			break
		}
		firstLine = false

		// Fail closed on signed push-cert envelopes.
		if bytes.HasPrefix(payload, []byte("push-cert")) &&
			(len(payload) == len("push-cert") || payload[len("push-cert")] == ' ' || payload[len("push-cert")] == '\x00' || payload[len("push-cert")] == '\n') {
			return receivePackPreamble{}, http.StatusForbidden, "push-cert envelopes are not allowed"
		}

		// Accept bounded shallow <oid>[\n] lines strictly before the first ref update.
		if bytes.HasPrefix(payload, []byte("shallow ")) {
			if len(out.refUpdates) > 0 {
				return receivePackPreamble{}, http.StatusBadRequest, "shallow line after ref update rejected"
			}
			shallowCount++
			if shallowCount > maxGitShallowLines {
				return receivePackPreamble{}, http.StatusBadRequest, "too many shallow lines"
			}
			if bytes.IndexByte(payload, 0) >= 0 {
				return receivePackPreamble{}, http.StatusBadRequest, "NUL byte in shallow line"
			}
			oid := string(bytes.TrimSuffix(payload[len("shallow "):], []byte("\n")))
			if !isLowerHexOID(oid) {
				return receivePackPreamble{}, http.StatusBadRequest, "invalid shallow OID"
			}
			if oidLen == 0 {
				oidLen = len(oid)
			} else if len(oid) != oidLen {
				return receivePackPreamble{}, http.StatusBadRequest, "mixed OID lengths in shallow line"
			}
			continue
		}

		// Ref update command line.
		if len(out.refUpdates) >= MaxGitRefUpdates {
			return receivePackPreamble{}, http.StatusRequestEntityTooLarge, "too many ref updates (max 200)"
		}

		var cmdPart []byte
		hasNul := false
		if len(out.refUpdates) == 0 {
			if nulIdx := bytes.IndexByte(payload, 0); nulIdx >= 0 {
				hasNul = true
				cmdPart = payload[:nulIdx]
				capsPart := payload[nulIdx+1:]
				if bytes.IndexByte(capsPart, 0) >= 0 {
					return receivePackPreamble{}, http.StatusBadRequest, "multiple NUL bytes in ref command"
				}
				capsTrimmed := string(bytes.TrimSuffix(capsPart, []byte("\n")))
				if hasControlChar(capsTrimmed) {
					return receivePackPreamble{}, http.StatusBadRequest, "control character in git capabilities"
				}
				// Split capabilities strictly on ASCII space ' ' (never tabs/vertical space).
				for _, tok := range strings.Split(capsTrimmed, " ") {
					switch tok {
					case "":
						continue
					case "push-options":
						out.hasPushOptionsCap = true
					case "report-status":
						out.hasReportStatus = true
					case "report-status-v2":
						out.hasReportStatusV2 = true
					case "side-band":
						out.hasSideBand = true
					case "side-band-64k":
						out.hasSideBand64k = true
					}
				}
			} else {
				cmdPart = payload
			}
		} else {
			if bytes.IndexByte(payload, 0) >= 0 {
				return receivePackPreamble{}, http.StatusBadRequest, "NUL byte not allowed in subsequent ref commands"
			}
			cmdPart = payload
		}

		// Strip trailing \n from cmdPart ONLY when no \x00 separator was present.
		if !hasNul {
			cmdPart = bytes.TrimSuffix(cmdPart, []byte("\n"))
		}
		cmdStr := string(cmdPart)
		parts := strings.Split(cmdStr, " ")
		if len(parts) != 3 {
			return receivePackPreamble{}, http.StatusBadRequest, "malformed git ref update command"
		}
		oldOID, newOID, refName := parts[0], parts[1], parts[2]
		if !isLowerHexOID(oldOID) || !isLowerHexOID(newOID) || len(oldOID) != len(newOID) {
			return receivePackPreamble{}, http.StatusBadRequest, "invalid OID in git ref update"
		}
		if oidLen == 0 {
			oidLen = len(oldOID)
		} else if len(oldOID) != oidLen {
			return receivePackPreamble{}, http.StatusBadRequest, "inconsistent OID length across ref updates"
		}
		if !isValidGitRefName(refName) {
			return receivePackPreamble{}, http.StatusBadRequest, "invalid git ref name"
		}
		if _, dup := seenRefs[refName]; dup {
			return receivePackPreamble{}, http.StatusBadRequest, "duplicate git ref update command"
		}
		seenRefs[refName] = struct{}{}
		oldZero := isAllZeroOID(oldOID)
		newZero := isAllZeroOID(newOID)
		if oldZero && newZero {
			return receivePackPreamble{}, http.StatusBadRequest, "all-zero old and new OID"
		}
		kind := "update"
		if oldZero {
			kind = "create"
		} else if newZero {
			kind = "delete"
		}
		out.refUpdates = append(out.refUpdates, GitRefUpdate{
			Ref:    refName,
			Kind:   kind,
			OldOID: oldOID,
			NewOID: newOID,
		})
	}

	if len(out.refUpdates) == 0 {
		return receivePackPreamble{}, http.StatusBadRequest, "missing ref updates before flush"
	}

	// Parse push-options section if negotiated in command #1 capabilities.
	if out.hasPushOptionsCap {
		for {
			isFlush, payload, st, msg := readPktLine()
			if st != 0 {
				return receivePackPreamble{}, st, msg
			}
			if isFlush {
				break
			}
			if len(out.pushOptions) >= maxGitPushOptions {
				return receivePackPreamble{}, http.StatusRequestEntityTooLarge, "too many push options"
			}
			if len(payload) > maxGitPushOptionBytes {
				return receivePackPreamble{}, http.StatusRequestEntityTooLarge, "push option exceeds 1 KiB"
			}
			if bytes.IndexByte(payload, 0) >= 0 {
				return receivePackPreamble{}, http.StatusBadRequest, "NUL byte in push option"
			}
			out.pushOptions = append(out.pushOptions, string(bytes.TrimSuffix(payload, []byte("\n"))))
		}
	}

	// Post-flush smuggling check: 0 bytes allowed ONLY when all ref updates are deletes;
	// otherwise the next 4 bytes MUST be "PACK".
	var sig [4]byte
	n, err := io.ReadFull(body, sig[:])
	if err != nil {
		if errors.Is(err, io.EOF) && n == 0 {
			for _, u := range out.refUpdates {
				if u.Kind != "delete" {
					return receivePackPreamble{}, http.StatusBadRequest, "missing PACK payload for non-delete push"
				}
			}
			out.raw = buf.Bytes()
			return out, 0, ""
		}
		return receivePackPreamble{}, http.StatusBadRequest, "truncated packfile signature after flush"
	}
	if !bytes.Equal(sig[:], []byte("PACK")) {
		return receivePackPreamble{}, http.StatusBadRequest, "expected PACK signature after flush"
	}
	buf.Write(sig[:])
	out.raw = buf.Bytes()
	return out, 0, ""
}

func (gp *GatewayProxy) handleGitRequest(ctx context.Context, client net.Conn, inReq *http.Request) {
	route, errStatus, errMsg := parseGitGatewayRoute(inReq)
	if errStatus != 0 {
		gp.notifyBlocked(route.host, containerbridge.DefaultGatewayPort, "git_route_rejected")
		_ = writeHTTPResponse(client, errStatus, errMsg)
		return
	}

	if gp.Policy == nil || !gp.Policy.IsGitHost(route.host) {
		gp.notifyBlocked(route.host, containerbridge.DefaultGatewayPort, "git_host_not_allowed")
		_ = writeHTTPResponse(client, http.StatusForbidden, "git host blocked by container egress policy")
		return
	}

	// Strict Expect validation across all header occurrences.
	expectVals := inReq.Header.Values("Expect")
	hasExpect100 := false
	if len(expectVals) > 0 {
		if len(expectVals) != 1 || !strings.EqualFold(strings.TrimSpace(expectVals[0]), "100-continue") {
			_ = writeHTTPResponse(client, http.StatusExpectationFailed, "unsupported Expect header")
			return
		}
		hasExpect100 = true
	}

	// For git-receive-pack, honor Expect: 100-continue after route + IsGitHost + Content-Encoding
	// checks so libcurl sends the command preamble immediately without a 1s delay.
	if hasExpect100 && route.endpoint == "git-receive-pack" {
		if _, err := io.WriteString(client, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return
		}
		hasExpect100 = false
	}

	var preamble receivePackPreamble
	if route.endpoint == "git-receive-pack" {
		_ = client.SetReadDeadline(time.Now().Add(gitPreambleTimeout))
		var pStatus int
		var pMsg string
		preamble, pStatus, pMsg = parseReceivePackPreamble(inReq.Body)
		_ = client.SetReadDeadline(time.Time{})
		if pStatus != 0 {
			_ = writeHTTPResponse(client, pStatus, pMsg)
			return
		}
	}

	if gp.AuthorizeGit == nil {
		_ = writeHTTPResponse(client, http.StatusForbidden, "git authorization unavailable")
		return
	}

	authReq := GitAuthRequest{
		Version:     containerbridge.IngressProtocolVersion,
		ThreadID:    gp.ThreadID,
		Generation:  gp.Generation,
		Confinement: "container",
		Host:        route.host,
		RepoPath:    route.repoPath,
		Service:     route.service,
		IsPush:      route.isPush,
		IsProbe:     preamble.isProbe,
		RefUpdates:  preamble.refUpdates,
		PushOptions: preamble.pushOptions,
	}

	// Enforce 64 KiB serialized authz JSON budget BEFORE dialing ContainerIngress.
	marshaled, err := json.Marshal(authReq)
	if err != nil {
		_ = writeHTTPResponse(client, http.StatusInternalServerError, "failed to marshal git auth request")
		return
	}
	if len(marshaled) > maxIngressAuthReqBytes {
		_ = writeHTTPResponse(client, http.StatusRequestEntityTooLarge, "git auth request exceeds 64 KiB limit")
		return
	}

	authResp, err := gp.AuthorizeGit(ctx, authReq)
	if err != nil {
		if errors.Is(err, ErrAuthBodyTooLarge) {
			_ = writeHTTPResponse(client, http.StatusRequestEntityTooLarge, "git auth request exceeds 64 KiB limit")
			return
		}
		_ = writeHTTPResponse(client, http.StatusBadGateway, "git authorization failed")
		return
	}
	if !authResp.Allowed {
		status := authResp.DenyStatus
		if status == 0 {
			status = http.StatusForbidden
		}
		reason := authResp.DenyReason
		if reason == "" {
			reason = "git request denied by policy"
		}
		_ = writeHTTPResponse(client, status, reason)
		return
	}

	// Case A: Authorized bare 4-byte 0000 probe replies empty 200 immediately (zero upstream dial, no /git-push-result).
	if preamble.isProbe {
		_, _ = io.WriteString(client,
			"HTTP/1.1 200 OK\r\nContent-Type: application/x-git-receive-pack-result\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	// For git-upload-pack, honor Expect: 100-continue ONLY after ContainerIngress authorization succeeded.
	if hasExpect100 {
		if _, err := io.WriteString(client, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return
		}
	}

	upstreamURL, err := buildGitUpstreamURL(route, authResp.UpstreamBaseURL)
	if err != nil {
		_ = writeHTTPResponse(client, http.StatusBadGateway, err.Error())
		return
	}
	// Require https whenever injecting credentials so tokens are never sent in plaintext.
	if len(authResp.InjectHeaders) > 0 && !strings.EqualFold(upstreamURL.Scheme, "https") {
		_ = writeHTTPResponse(client, http.StatusBadGateway, "git upstream with injected credentials requires https")
		return
	}

	maxReqBytes := authResp.MaxRequestBytes
	if maxReqBytes <= 0 {
		maxReqBytes = defaultMaxGitRequestBytes
	}
	maxRespBytes := authResp.MaxResponseBytes
	if maxRespBytes <= 0 {
		maxRespBytes = defaultMaxGitRespBytes
	}

	upCtx, cancelUp := context.WithCancel(ctx)
	defer cancelUp()
	untrack := gp.Policy.TrackCancelCategory(policyCategoryGitGateway, route.host, cancelUp)
	defer untrack()
	if !gp.Policy.IsGitHost(route.host) {
		_ = writeHTTPResponse(client, http.StatusForbidden, "git host revoked")
		return
	}

	var upBody io.Reader
	var db *detachableBody
	if inReq.Method == http.MethodPost {
		if inReq.Body != nil && inReq.Body != http.NoBody {
			db = newDetachableBody(inReq.Body, client, clientBodyIdleReadTimeout)
			defer db.Detach()
		}
		if route.endpoint == "git-receive-pack" {
			if int64(len(preamble.raw)) > maxReqBytes {
				_ = writeHTTPResponse(client, http.StatusRequestEntityTooLarge, "git request exceeds size limit")
				return
			}
			rem := maxReqBytes - int64(len(preamble.raw))
			if db != nil {
				upBody = &closeBodyWrapper{
					Reader: io.MultiReader(bytes.NewReader(preamble.raw), newErrCapReader(db, rem)),
					Closer: db,
				}
			} else {
				upBody = bytes.NewReader(preamble.raw)
			}
		} else if db != nil {
			upBody = &closeBodyWrapper{
				Reader: newErrCapReader(db, maxReqBytes),
				Closer: db,
			}
		}
	}

	upReq, err := http.NewRequestWithContext(upCtx, inReq.Method, upstreamURL.String(), upBody)
	if err != nil {
		_ = writeHTTPResponse(client, http.StatusBadRequest, "invalid upstream git request")
		return
	}
	if inReq.Method == http.MethodPost && inReq.ContentLength >= 0 {
		if inReq.ContentLength > maxReqBytes {
			_ = writeHTTPResponse(client, http.StatusRequestEntityTooLarge, "git request Content-Length exceeds limit")
			return
		}
		upReq.ContentLength = inReq.ContentLength
	}
	copyHeaders(upReq.Header, inReq.Header)

	// Strip container auth, cookies, proxy headers, forwarded headers, Expect, and untrusted Git-Protocol.
	upReq.Header.Del("Authorization")
	upReq.Header.Del("Cookie")
	upReq.Header.Del("Proxy-Authorization")
	upReq.Header.Del("Proxy-Connection")
	upReq.Header.Del("Expect")
	upReq.Header.Del("Git-Protocol")
	for k := range upReq.Header {
		if strings.HasPrefix(strings.ToLower(k), "x-forwarded-") {
			upReq.Header.Del(k)
		}
	}
	for _, h := range authResp.StripHeaders {
		upReq.Header.Del(h)
	}
	// Forward Git-Protocol ONLY when single exact value "version=2" AND service == "git-upload-pack".
	if route.service == "git-upload-pack" {
		gpVals := inReq.Header.Values("Git-Protocol")
		if len(gpVals) == 1 && gpVals[0] == "version=2" {
			upReq.Header.Set("Git-Protocol", "version=2")
		}
	}
	for k, v := range authResp.InjectHeaders {
		upReq.Header.Set(k, v)
	}

	upClient := gp.clientForUpstream(authResp.AllowPrivateUpstream)
	upReq, clearTrace := attachCloseNotifyTrace(upReq, db)
	resp, err := upClient.Do(upReq)
	clearTrace()
	if err != nil {
		if errors.Is(err, ErrByteLimitExceeded) {
			_ = writeHTTPResponse(client, http.StatusRequestEntityTooLarge, "git request body exceeded limit")
			return
		}
		_ = writeHTTPResponse(client, http.StatusBadGateway, "upstream git request failed")
		return
	}
	defer resp.Body.Close()

	// Reject EVERY 3xx redirect (same-origin OR cross-origin) with 502 Bad Gateway.
	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		_ = writeHTTPResponse(client, http.StatusBadGateway, "upstream git redirect rejected")
		return
	}

	// Strip Set-Cookie on upstream Git responses.
	resp.Header.Del("Set-Cookie")

	// Wrap response body with explicit errCapReader (never silent io.LimitReader EOF).
	cappedResp := *resp
	cappedResp.Body = io.NopCloser(newErrCapReader(resp.Body, maxRespBytes))

	shouldObservePush := route.endpoint == "git-receive-pack" &&
		!preamble.isProbe &&
		resp.StatusCode == http.StatusOK &&
		authResp.PushID != "" &&
		gp.ReportGitPushResult != nil &&
		(preamble.hasReportStatus || preamble.hasReportStatusV2)

	if !shouldObservePush {
		_ = writeStreamedResponse(client, inReq.Method, &cappedResp, true)
		return
	}

	// Amendment #3: Observe band-1-only push status report while streaming response; hold back the
	// final chunk so POST /git-push-result completes BEFORE Git observes final completion bytes.
	observer := newGitReceivePackObserver(
		preamble.refUpdates,
		preamble.hasSideBand || preamble.hasSideBand64k,
		preamble.hasReportStatusV2,
	)
	_ = writeStreamedResponseWithEOFHook(
		client,
		inReq.Method,
		&cappedResp,
		true,
		func(chunk []byte) {
			observer.Write(chunk)
		},
		func() {
			confirmed := observer.Finish()
			if len(confirmed) == 0 {
				return
			}
			cbCtx, cancelCB := context.WithTimeout(ctx, gitPushResultTimeout)
			defer cancelCB()
			_ = gp.ReportGitPushResult(cbCtx, GitPushResultRequest{
				Version:       containerbridge.IngressProtocolVersion,
				ThreadID:      gp.ThreadID,
				Generation:    gp.Generation,
				PushID:        authResp.PushID,
				ConfirmedRefs: confirmed,
			})
		},
	)
}

func buildGitUpstreamURL(route gitRoute, upstreamBaseURL string) (*url.URL, error) {
	base := &url.URL{Scheme: "https", Host: route.host}
	if upstreamBaseURL != "" {
		parsed, err := url.Parse(upstreamBaseURL)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
			return nil, errors.New("invalid upstream_base_url")
		}
		base = parsed
	}
	basePath := strings.TrimRight(base.Path, "/")
	baseRawPath := strings.TrimRight(base.EscapedPath(), "/")
	rawPath := baseRawPath + route.upstreamRawPath
	if route.upstreamRawPath == "" {
		rawPath = ""
	}
	return &url.URL{
		Scheme:   base.Scheme,
		Host:     base.Host,
		Path:     basePath + route.upstreamPath,
		RawPath:  rawPath,
		RawQuery: route.rawQuery,
	}, nil
}

// writeStreamedResponseWithEOFHook streams an HTTP response while feeding chunks to onChunk and
// holding back the final chunk until clean EOF so beforeFinalFlush runs BEFORE the client sees
// the final response bytes. On mid-stream read error (including ErrByteLimitExceeded), chunked
// responses abort WITHOUT emitting the closing 0\r\n\r\n terminator so Git fails loudly.
func writeStreamedResponseWithEOFHook(
	w io.Writer,
	reqMethod string,
	resp *http.Response,
	closeConn bool,
	onChunk func([]byte),
	beforeFinalFlush func(),
) error {
	var head bytes.Buffer
	fmt.Fprintf(&head, "HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
	bodyless := isBodylessResponse(reqMethod, resp.StatusCode)
	chunked := !bodyless && resp.ContentLength < 0
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if lk == "transfer-encoding" || lk == "connection" || lk == "keep-alive" {
			continue
		}
		if chunked && lk == "content-length" {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&head, "%s: %s\r\n", k, v)
		}
	}
	if chunked {
		head.WriteString("Transfer-Encoding: chunked\r\n")
	} else if !bodyless && resp.Header.Get("Content-Length") == "" {
		fmt.Fprintf(&head, "Content-Length: %d\r\n", resp.ContentLength)
	}
	if closeConn {
		head.WriteString("Connection: close\r\n")
	}
	head.WriteString("\r\n")
	if _, err := w.Write(head.Bytes()); err != nil {
		return err
	}
	if bodyless {
		if beforeFinalFlush != nil {
			beforeFinalFlush()
		}
		return nil
	}

	writePayload := func(p []byte) error {
		if len(p) == 0 {
			return nil
		}
		if !chunked {
			_, err := w.Write(p)
			return err
		}
		if _, err := fmt.Fprintf(w, "%x\r\n", len(p)); err != nil {
			return err
		}
		if _, err := w.Write(p); err != nil {
			return err
		}
		_, err := io.WriteString(w, "\r\n")
		return err
	}

	buf := make([]byte, 32*1024)
	var pending []byte
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if onChunk != nil {
				onChunk(buf[:n])
			}
			if len(pending) > 0 {
				if err := writePayload(pending); err != nil {
					return err
				}
			}
			pending = append(pending[:0], buf[:n]...)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				if beforeFinalFlush != nil {
					beforeFinalFlush()
				}
				if len(pending) > 0 {
					if err := writePayload(pending); err != nil {
						return err
					}
				}
				if chunked {
					_, err := io.WriteString(w, "0\r\n\r\n")
					return err
				}
				return nil
			}
			// On non-EOF upstream error (truncation/reset/ErrByteLimitExceeded), flush already-buffered
			// pending bytes to the client BEFORE aborting without emitting the closing chunk terminator
			// (and without calling beforeFinalFlush).
			if len(pending) > 0 {
				_ = writePayload(pending)
			}
			return rerr
		}
	}
}

// gitReceivePackObserver is a bounded streaming parser for git-receive-pack HTTP 200 responses
// supporting both report-status and report-status-v2. When side-band / side-band-64k is active,
// ONLY band 1 is parsed (band 2 remote hook output is completely ignored so hooks cannot spoof ok <ref>).
type gitReceivePackObserver struct {
	authorizedOrder []GitRefUpdate
	authorizedMap   map[string]GitRefUpdate
	sideBand        bool
	reportV2        bool

	// Outer pkt-line framing state (used when sideBand == true)
	outerState    pktStreamState
	outerDone     bool
	sawBand3Error bool

	// Inner report-status pkt-line state (band 1 payload, or direct body when !sideBand)
	innerState   pktStreamState
	innerDone    bool
	band1Total   int
	sawFirstLine bool
	unpackOK     bool
	lastOKRef    string
	okRefs       map[string]bool
	disqualified map[string]bool
	malformed    bool
}

type pktStreamState struct {
	hdr     [4]byte
	hdrPos  int
	needLen int // remaining payload bytes in current pkt-line (-1 = reading header)
	payload []byte
	discard bool // true for band-2/band-3 outer frames to stay O(1) memory on huge hook output
	band    byte
	gotBand bool
}

func newGitReceivePackObserver(authorized []GitRefUpdate, sideBand, reportV2 bool) *gitReceivePackObserver {
	m := make(map[string]GitRefUpdate, len(authorized))
	for _, u := range authorized {
		m[u.Ref] = u
	}
	return &gitReceivePackObserver{
		authorizedOrder: authorized,
		authorizedMap:   m,
		sideBand:        sideBand,
		reportV2:        reportV2,
		outerState:      pktStreamState{needLen: -1},
		innerState:      pktStreamState{needLen: -1},
		okRefs:          make(map[string]bool),
		disqualified:    make(map[string]bool),
	}
}

func (o *gitReceivePackObserver) Write(p []byte) {
	if o.malformed || len(p) == 0 {
		return
	}
	if !o.sideBand {
		o.feedInner(p)
		return
	}
	o.feedOuterSideBand(p)
}

func (o *gitReceivePackObserver) feedOuterSideBand(p []byte) {
	st := &o.outerState
	i := 0
	for i < len(p) && !o.malformed {
		if o.outerDone {
			// Ignore nothing unexpected; any trailing non-empty data after outer flush marks malformed.
			o.malformed = true
			return
		}
		if st.needLen < 0 {
			take := min(4-st.hdrPos, len(p)-i)
			copy(st.hdr[st.hdrPos:], p[i:i+take])
			st.hdrPos += take
			i += take
			if st.hdrPos < 4 {
				return
			}
			pktLen, ok := parseHexPktLen(st.hdr)
			st.hdrPos = 0
			if !ok {
				o.malformed = true
				return
			}
			if pktLen == 0 {
				o.outerDone = true
				continue
			}
			if pktLen < 5 || pktLen > 0xfff0 {
				o.malformed = true
				return
			}
			st.needLen = pktLen - 4
			st.gotBand = false
			st.discard = false
			continue
		}

		if !st.gotBand {
			st.band = p[i]
			i++
			st.needLen--
			st.gotBand = true
			switch st.band {
			case 1:
				st.discard = false
			case 2:
				// Band 2 is progress / remote hook stderr: MUST NEVER be parsed as report-status!
				st.discard = true
			case 3:
				st.discard = true
				o.sawBand3Error = true
			default:
				o.malformed = true
				return
			}
			if st.needLen == 0 {
				st.needLen = -1
			}
			continue
		}

		take := min(st.needLen, len(p)-i)
		if !st.discard {
			o.feedInner(p[i : i+take])
		}
		i += take
		st.needLen -= take
		if st.needLen == 0 {
			st.needLen = -1
		}
	}
}

func (o *gitReceivePackObserver) feedInner(p []byte) {
	st := &o.innerState
	i := 0
	for i < len(p) && !o.malformed {
		if o.innerDone {
			// Trailing bytes after inner report-status flush are unexpected.
			o.malformed = true
			return
		}
		o.band1Total += 1
		if o.band1Total > maxGitStatusBand1Bytes {
			o.malformed = true
			return
		}
		if st.needLen < 0 {
			st.hdr[st.hdrPos] = p[i]
			st.hdrPos++
			i++
			if st.hdrPos < 4 {
				continue
			}
			pktLen, ok := parseHexPktLen(st.hdr)
			st.hdrPos = 0
			if !ok {
				o.malformed = true
				return
			}
			if pktLen == 0 {
				o.innerDone = true
				continue
			}
			if pktLen <= 4 || pktLen > 0xfff0 {
				o.malformed = true
				return
			}
			st.needLen = pktLen - 4
			st.payload = st.payload[:0]
			continue
		}

		// Consume payload bytes (adjusting band1Total for bulk copy).
		take := min(st.needLen, len(p)-i)
		if o.band1Total+(take-1) > maxGitStatusBand1Bytes {
			o.malformed = true
			return
		}
		o.band1Total += take - 1
		st.payload = append(st.payload, p[i:i+take]...)
		i += take
		st.needLen -= take
		if st.needLen == 0 {
			st.needLen = -1
			o.handleStatusLine(string(bytes.TrimSuffix(st.payload, []byte("\n"))))
		}
	}
}

func (o *gitReceivePackObserver) handleStatusLine(line string) {
	if !o.sawFirstLine {
		o.sawFirstLine = true
		if line == "unpack ok" {
			o.unpackOK = true
		} else {
			o.unpackOK = false
		}
		return
	}
	if !o.unpackOK {
		return
	}
	switch {
	case strings.HasPrefix(line, "ok "):
		ref := strings.TrimPrefix(line, "ok ")
		o.lastOKRef = ref
		if _, allowed := o.authorizedMap[ref]; allowed {
			o.okRefs[ref] = true
		}
	case strings.HasPrefix(line, "ng "):
		o.lastOKRef = ""
		rest := strings.TrimPrefix(line, "ng ")
		ref := rest
		if sp := strings.IndexByte(rest, ' '); sp >= 0 {
			ref = rest[:sp]
		}
		o.disqualified[ref] = true
	case strings.HasPrefix(line, "option "):
		if !o.reportV2 {
			o.malformed = true
			return
		}
		// Amendment #3: exclude any ref carrying "option refname" (e.g. rewritten ref target).
		opt := strings.TrimPrefix(line, "option ")
		if opt == "refname" || strings.HasPrefix(opt, "refname ") {
			if o.lastOKRef != "" {
				o.disqualified[o.lastOKRef] = true
			}
		}
	default:
		o.malformed = true
	}
}

func (o *gitReceivePackObserver) Finish() []GitRefUpdate {
	if o.malformed || o.sawBand3Error || !o.unpackOK || !o.innerDone {
		return nil
	}
	if o.sideBand && (!o.outerDone || o.outerState.needLen >= 0 || o.outerState.hdrPos != 0) {
		return nil
	}
	if o.innerState.needLen >= 0 || o.innerState.hdrPos != 0 {
		return nil
	}
	var confirmed []GitRefUpdate
	seen := make(map[string]struct{}, len(o.authorizedOrder))
	for _, u := range o.authorizedOrder {
		if _, dup := seen[u.Ref]; dup {
			continue
		}
		if o.okRefs[u.Ref] && !o.disqualified[u.Ref] {
			seen[u.Ref] = struct{}{}
			confirmed = append(confirmed, u)
		}
	}
	return confirmed
}
