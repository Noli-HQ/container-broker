package containerbridge

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	MaxFSReadBytes            = 1 * 1024 * 1024
	DefaultFSReadBytes        = 1 * 1024 * 1024
	MaxFSReadHeaderBytes      = 16 * 1024
	MaxFSReaddirEntries       = 2000
	DefaultFSReaddirEntries   = 500
	MaxFSReaddirScanEntries   = 50_000
	MaxFSReaddirResponseBytes = 1 * 1024 * 1024
	MaxFSTailOneShotBytes     = 1 * 1024 * 1024
	MaxFSTailOneShotLineBytes = 1536 * 1024
	MaxFSTailStreamChunkBytes = 64 * 1024
	MaxFSTailStreamLineBytes  = 128 * 1024
	DefaultFSTailDuration     = 5 * time.Minute
	MaxFSTailDuration         = 30 * time.Minute
)

var defaultTailPollIntervals = []time.Duration{
	100 * time.Millisecond,
	250 * time.Millisecond,
	500 * time.Millisecond,
	1000 * time.Millisecond,
}

type FSStatRequest struct {
	Root string `json:"root"`
	Path string `json:"path"`
}

type FSStatResponse struct {
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
	Exists    bool   `json:"exists"`
	Kind      string `json:"kind,omitempty"` // "file" | "directory" | "symlink" | "other"
	Size      int64  `json:"size,omitempty"`
	MtimeMs   int64  `json:"mtime_ms,omitempty"`
	Mode      uint32 `json:"mode,omitempty"`
	Dev       uint64 `json:"dev,omitempty"`
	Ino       uint64 `json:"ino,omitempty"`
}

type FSReaddirRequest struct {
	Root        string `json:"root"`
	Path        string `json:"path"`
	Cursor      string `json:"cursor,omitempty"`
	MaxEntries  int    `json:"max_entries,omitempty"`
	StatEntries bool   `json:"stat_entries,omitempty"`
}

type FSDirEntry struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"` // "file" | "directory" | "symlink" | "other"
	Size    *int64 `json:"size,omitempty"`
	MtimeMs *int64 `json:"mtime_ms,omitempty"`
}

type FSReaddirResponse struct {
	OK         bool         `json:"ok"`
	Error      string       `json:"error,omitempty"`
	ErrorCode  string       `json:"error_code,omitempty"`
	Entries    []FSDirEntry `json:"entries"`
	NextCursor string       `json:"next_cursor,omitempty"`
	Truncated  bool         `json:"truncated"`
}

type FSReadRequest struct {
	Root     string `json:"root"`
	Path     string `json:"path"`
	Offset   int64  `json:"offset,omitempty"`
	MaxBytes int    `json:"max_bytes,omitempty"`
}

// FSReadHeader is the single JSON line preceding raw file bytes on StreamKindFSRead and control fs_read.
type FSReadHeader struct {
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
	ErrorCode  string `json:"error_code,omitempty"`
	BytesRead  int    `json:"bytes_read"`
	TotalSize  int64  `json:"total_size"`
	NextOffset int64  `json:"next_offset"`
	EOF        bool   `json:"eof"`
	MtimeMs    int64  `json:"mtime_ms,omitempty"`
	Dev        uint64 `json:"dev,omitempty"`
	Ino        uint64 `json:"ino,omitempty"`
}

type FSTailRequest struct {
	Root          string  `json:"root"`
	Path          string  `json:"path"`
	Offset        *int64  `json:"offset,omitempty"`
	FromEndBytes  *int64  `json:"from_end_bytes,omitempty"`
	ExpectedIno   *uint64 `json:"expected_ino,omitempty"`
	MaxBytes      int     `json:"max_bytes,omitempty"`
	Follow        bool    `json:"follow,omitempty"`
	MaxDurationMs int64   `json:"max_duration_ms,omitempty"`
}

type FSTailEvent struct {
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
	ErrorCode  string `json:"error_code,omitempty"`
	Event      string `json:"event,omitempty"`  // "chunk" | "reset"
	Reason     string `json:"reason,omitempty"` // "" | "truncated" | "replaced"
	DataBase64 string `json:"data_base64,omitempty"`
	BytesRead  int    `json:"bytes_read,omitempty"`
	Offset     int64  `json:"offset,omitempty"`
	NextOffset int64  `json:"next_offset,omitempty"`
	Size       int64  `json:"size,omitempty"`
	EOF        bool   `json:"eof,omitempty"`
	MtimeMs    int64  `json:"mtime_ms,omitempty"`
	Dev        uint64 `json:"dev,omitempty"`
	Ino        uint64 `json:"ino,omitempty"`
}

var allowedFSRootTargets = map[string]struct{}{
	"/workspace":             {},
	"/noli/home":             {},
	"/noli/antigravity-home": {},
}

// IsAllowedFSRootTarget reports whether target is an allowlisted container FS root directory.
func IsAllowedFSRootTarget(target string) bool {
	_, ok := allowedFSRootTargets[target]
	return ok
}

// ValidateFSRootName enforces ^[a-z0-9_-]{1,32}$.
func ValidateFSRootName(name string) bool {
	if len(name) == 0 || len(name) > 32 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// ValidateSingleSegment rejects empty names, oversized names, invalid UTF-8, dot segments,
// path separators, and NUL bytes.
func ValidateSingleSegment(name string) error {
	if name == "" || len(name) > 255 {
		return errors.New("invalid directory entry name length")
	}
	if !utf8.ValidString(name) {
		return errors.New("directory entry name is not valid UTF-8")
	}
	if name == "." || name == ".." {
		return errors.New("dot segment not allowed")
	}
	if strings.ContainsAny(name, "/\\\x00") {
		return errors.New("invalid character in directory entry name")
	}
	return nil
}

// ValidateRelativePath normalizes a root-relative path while rejecting leading slashes,
// backslashes, NUL bytes, invalid UTF-8, and any ".." segment. "" and "." map to ".".
func ValidateRelativePath(p string) (string, error) {
	if !utf8.ValidString(p) {
		return "", errors.New("path is not valid UTF-8")
	}
	if strings.ContainsAny(p, "\\\x00") {
		return "", errors.New("path contains forbidden character")
	}
	if strings.HasPrefix(p, "/") {
		return "", errors.New("absolute path not allowed")
	}
	if p == "" || p == "." {
		return ".", nil
	}
	rawParts := strings.Split(p, "/")
	parts := make([]string, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", errors.New("parent traversal segment not allowed")
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		return ".", nil
	}
	return strings.Join(parts, "/"), nil
}

// ConfinedRoot wraps Go 1.27 stdlib os.Root to serve read-only FS RPCs safely confined to a root.
type ConfinedRoot struct {
	root              *os.Root
	TailPollIntervals []time.Duration // optional test override; defaults to 100/250/500/1000ms
}

func OpenConfinedRoot(dir string) (*ConfinedRoot, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &ConfinedRoot{root: r}, nil
}

func (r *ConfinedRoot) Close() error {
	if r == nil || r.root == nil {
		return nil
	}
	return r.root.Close()
}

func fileKindFromMode(m os.FileMode) string {
	switch {
	case m&os.ModeSymlink != 0:
		return "symlink"
	case m.IsDir():
		return "directory"
	case m.IsRegular():
		return "file"
	default:
		return "other"
	}
}

func classifyFSError(err error) (string, string) {
	if err == nil {
		return "", ""
	}
	if errors.Is(err, os.ErrNotExist) {
		return "not_found", err.Error()
	}
	if errors.Is(err, os.ErrPermission) {
		return "permission_denied", err.Error()
	}
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EXDEV) {
		return "symlink_rejected", err.Error()
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "escapes") || strings.Contains(lower, "outside") ||
		strings.Contains(lower, "too many levels of symbolic links") ||
		strings.Contains(lower, "invalid cross-device link") {
		return "symlink_rejected", msg
	}
	return "fs_error", msg
}

func (r *ConfinedRoot) Stat(relPath string) FSStatResponse {
	clean, err := ValidateRelativePath(relPath)
	if err != nil {
		return FSStatResponse{OK: false, ErrorCode: "invalid_path", Error: err.Error()}
	}
	info, err := r.root.Lstat(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return FSStatResponse{OK: true, Exists: false}
		}
		code, msg := classifyFSError(err)
		return FSStatResponse{OK: false, ErrorCode: code, Error: msg}
	}
	dev, ino := fileDevIno(info)
	return FSStatResponse{
		OK:      true,
		Exists:  true,
		Kind:    fileKindFromMode(info.Mode()),
		Size:    info.Size(),
		MtimeMs: info.ModTime().UnixMilli(),
		Mode:    uint32(info.Mode().Perm()),
		Dev:     dev,
		Ino:     ino,
	}
}

func (r *ConfinedRoot) Readdir(req FSReaddirRequest) FSReaddirResponse {
	clean, err := ValidateRelativePath(req.Path)
	if err != nil {
		return FSReaddirResponse{OK: false, ErrorCode: "invalid_path", Error: err.Error(), Entries: []FSDirEntry{}}
	}
	maxEntries := req.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultFSReaddirEntries
	}
	if maxEntries > MaxFSReaddirEntries {
		maxEntries = MaxFSReaddirEntries
	}

	f, err := r.root.OpenFile(clean, os.O_RDONLY|openNonBlockFlag, 0)
	if err != nil {
		code, msg := classifyFSError(err)
		return FSReaddirResponse{OK: false, ErrorCode: code, Error: msg, Entries: []FSDirEntry{}}
	}
	defer f.Close()

	dirInfo, err := f.Stat()
	if err != nil {
		code, msg := classifyFSError(err)
		return FSReaddirResponse{OK: false, ErrorCode: code, Error: msg, Entries: []FSDirEntry{}}
	}
	if !dirInfo.IsDir() {
		return FSReaddirResponse{OK: false, ErrorCode: "not_a_directory", Error: "path is not a directory", Entries: []FSDirEntry{}}
	}

	type rawEntry struct {
		name string
		kind string
	}
	var collected []rawEntry
	examined := 0
	scanTruncated := false
	for {
		batch, rerr := f.ReadDir(1024)
		for _, de := range batch {
			// Count EVERY examined entry (including skipped invalid names) toward the scan budget.
			if examined >= MaxFSReaddirScanEntries {
				scanTruncated = true
				break
			}
			examined++
			name := de.Name()
			if ValidateSingleSegment(name) != nil {
				// Skip invalid / non-UTF8 / separator-containing names rather than aborting.
				continue
			}
			collected = append(collected, rawEntry{
				name: name,
				kind: fileKindFromMode(de.Type()),
			})
		}
		if scanTruncated {
			break
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			code, msg := classifyFSError(rerr)
			return FSReaddirResponse{OK: false, ErrorCode: code, Error: msg, Entries: []FSDirEntry{}}
		}
		if len(batch) == 0 {
			break
		}
	}

	sort.Slice(collected, func(i, j int) bool {
		return collected[i].name < collected[j].name
	})

	filtered := collected
	if req.Cursor != "" {
		idx := sort.Search(len(collected), func(i int) bool {
			return collected[i].name > req.Cursor
		})
		filtered = collected[idx:]
	}

	truncated := scanTruncated
	if len(filtered) > maxEntries {
		filtered = filtered[:maxEntries]
		truncated = true
	}

	entries := make([]FSDirEntry, 0, len(filtered))
	for _, item := range filtered {
		de := FSDirEntry{
			Name: item.name,
			Kind: item.kind,
		}
		if req.StatEntries {
			entryRel := item.name
			if clean != "." {
				entryRel = clean + "/" + item.name
			}
			if st, serr := r.root.Lstat(entryRel); serr == nil {
				de.Kind = fileKindFromMode(st.Mode())
				sz := st.Size()
				mt := st.ModTime().UnixMilli()
				de.Size = &sz
				de.MtimeMs = &mt
			}
		}
		entries = append(entries, de)
	}

	resp := FSReaddirResponse{
		OK:        true,
		Entries:   entries,
		Truncated: truncated,
	}
	if truncated && len(entries) > 0 {
		resp.NextCursor = entries[len(entries)-1].Name
	}

	// Enforce 1 MiB JSON response cap in O(log N) via binary search rather than O(N^2) 1-by-1 trimming.
	fits := func(n int) bool {
		cand := resp
		cand.Entries = entries[:n]
		if n < len(entries) {
			cand.Truncated = true
			if n > 0 {
				cand.NextCursor = cand.Entries[n-1].Name
			} else {
				cand.NextCursor = ""
			}
		}
		raw, merr := json.Marshal(cand)
		return merr == nil && len(raw)+1 <= MaxFSReaddirResponseBytes
	}
	if len(entries) > 0 && !fits(len(entries)) {
		lo, hi := 0, len(entries)-1
		best := 0
		for lo <= hi {
			mid := lo + (hi-lo)/2
			if fits(mid) {
				best = mid
				lo = mid + 1
			} else {
				hi = mid - 1
			}
		}
		resp.Entries = entries[:best]
		resp.Truncated = true
		if best > 0 {
			resp.NextCursor = resp.Entries[best-1].Name
		} else {
			resp.NextCursor = ""
		}
	}
	if resp.Entries == nil {
		resp.Entries = []FSDirEntry{}
	}
	return resp
}

// Read writes a single JSON FSReadHeader line followed immediately by exact raw file bytes to w.
// On error, it writes only the JSON error header line and 0 payload bytes.
func (r *ConfinedRoot) Read(req FSReadRequest, w io.Writer) error {
	clean, err := ValidateRelativePath(req.Path)
	if err != nil {
		return WriteJSONLine(w, FSReadHeader{OK: false, ErrorCode: "invalid_path", Error: err.Error()})
	}
	if req.Offset < 0 {
		return WriteJSONLine(w, FSReadHeader{OK: false, ErrorCode: "invalid_argument", Error: "offset must be >= 0"})
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultFSReadBytes
	}
	if maxBytes > MaxFSReadBytes {
		maxBytes = MaxFSReadBytes
	}

	f, err := r.root.OpenFile(clean, os.O_RDONLY|openNonBlockFlag, 0)
	if err != nil {
		code, msg := classifyFSError(err)
		return WriteJSONLine(w, FSReadHeader{OK: false, ErrorCode: code, Error: msg})
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		code, msg := classifyFSError(err)
		return WriteJSONLine(w, FSReadHeader{OK: false, ErrorCode: code, Error: msg})
	}
	if !info.Mode().IsRegular() {
		return WriteJSONLine(w, FSReadHeader{OK: false, ErrorCode: "not_regular_file", Error: "path is not a regular file"})
	}

	totalSize := info.Size()
	dev, ino := fileDevIno(info)
	mtimeMs := info.ModTime().UnixMilli()

	if req.Offset >= totalSize {
		return WriteJSONLine(w, FSReadHeader{
			OK:         true,
			BytesRead:  0,
			TotalSize:  totalSize,
			NextOffset: req.Offset,
			EOF:        true,
			MtimeMs:    mtimeMs,
			Dev:        dev,
			Ino:        ino,
		})
	}

	rem := totalSize - req.Offset
	alloc := int64(maxBytes)
	if rem < alloc {
		alloc = rem
	}
	buf := make([]byte, int(alloc))
	got := 0
	var readErr error
	for got < len(buf) {
		n, rerr := f.ReadAt(buf[got:], req.Offset+int64(got))
		got += n
		if rerr != nil {
			readErr = rerr
			break
		}
		if n == 0 {
			break
		}
	}
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		code, msg := classifyFSError(readErr)
		return WriteJSONLine(w, FSReadHeader{OK: false, ErrorCode: code, Error: msg})
	}

	nextOffset := req.Offset + int64(got)
	eof := nextOffset >= totalSize || errors.Is(readErr, io.EOF)
	if err := WriteJSONLine(w, FSReadHeader{
		OK:         true,
		BytesRead:  got,
		TotalSize:  totalSize,
		NextOffset: nextOffset,
		EOF:        eof,
		MtimeMs:    mtimeMs,
		Dev:        dev,
		Ino:        ino,
	}); err != nil {
		return err
	}
	if got > 0 {
		_, err = w.Write(buf[:got])
		return err
	}
	return nil
}

func (r *ConfinedRoot) openRegular(clean string) (*os.File, os.FileInfo, string, error) {
	f, err := r.root.OpenFile(clean, os.O_RDONLY|openNonBlockFlag, 0)
	if err != nil {
		code, _ := classifyFSError(err)
		return nil, nil, code, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		code, _ := classifyFSError(err)
		return nil, nil, code, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, "not_regular_file", errors.New("path is not a regular file")
	}
	return f, info, "", nil
}

// TailOneShot reads a single tail chunk (or detects truncation / inode replacement) and returns one FSTailEvent.
func (r *ConfinedRoot) TailOneShot(req FSTailRequest) FSTailEvent {
	clean, err := ValidateRelativePath(req.Path)
	if err != nil {
		return FSTailEvent{OK: false, ErrorCode: "invalid_path", Error: err.Error()}
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = MaxFSTailOneShotBytes
	}
	if maxBytes > MaxFSTailOneShotBytes {
		maxBytes = MaxFSTailOneShotBytes
	}

	f, info, code, err := r.openRegular(clean)
	if err != nil {
		return FSTailEvent{OK: false, ErrorCode: code, Error: err.Error()}
	}
	defer f.Close()

	dev, ino := fileDevIno(info)
	size := info.Size()
	mtimeMs := info.ModTime().UnixMilli()

	offset := int64(0)
	event := "chunk"
	reason := ""
	if req.ExpectedIno != nil && *req.ExpectedIno != 0 && ino != 0 && *req.ExpectedIno != ino {
		event = "reset"
		reason = "replaced"
		offset = 0
	} else if req.Offset != nil {
		if *req.Offset < 0 {
			return FSTailEvent{OK: false, ErrorCode: "invalid_argument", Error: "offset must be >= 0"}
		}
		if *req.Offset > size {
			event = "reset"
			reason = "truncated"
			offset = 0
		} else {
			offset = *req.Offset
		}
	} else if req.FromEndBytes != nil {
		if *req.FromEndBytes < 0 {
			return FSTailEvent{OK: false, ErrorCode: "invalid_argument", Error: "from_end_bytes must be >= 0"}
		}
		if *req.FromEndBytes < size {
			offset = size - *req.FromEndBytes
		}
	}

	var data []byte
	var eof bool
	if offset >= size {
		eof = true
	} else {
		rem := size - offset
		alloc := int64(maxBytes)
		if rem < alloc {
			alloc = rem
		}
		buf := make([]byte, int(alloc))
		got := 0
		var rerr error
		for got < len(buf) {
			n, err := f.ReadAt(buf[got:], offset+int64(got))
			got += n
			if err != nil {
				rerr = err
				break
			}
			if n == 0 {
				break
			}
		}
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			c, m := classifyFSError(rerr)
			return FSTailEvent{OK: false, ErrorCode: c, Error: m}
		}
		data = buf[:got]
		eof = offset+int64(got) >= size || errors.Is(rerr, io.EOF)
	}

	return FSTailEvent{
		OK:         true,
		Event:      event,
		Reason:     reason,
		DataBase64: base64.StdEncoding.EncodeToString(data),
		BytesRead:  len(data),
		Offset:     offset,
		NextOffset: offset + int64(len(data)),
		Size:       size,
		EOF:        eof,
		MtimeMs:    mtimeMs,
		Dev:        dev,
		Ino:        ino,
	}
}

// TailStream opens and validates the target file, invokes onReady() once opened, and then
// streams FSTailEvent updates (appends, truncations, atomic rename replacements) until ctx is cancelled
// or an error occurs. Returns (errCode, err) if initial open/validation failed before onReady.
func (r *ConfinedRoot) TailStream(
	ctx context.Context,
	req FSTailRequest,
	onReady func() error,
	emit func(FSTailEvent) error,
) (string, error) {
	clean, err := ValidateRelativePath(req.Path)
	if err != nil {
		return "invalid_path", err
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = MaxFSTailStreamChunkBytes
	}
	if maxBytes > MaxFSTailStreamChunkBytes {
		maxBytes = MaxFSTailStreamChunkBytes
	}

	f, info, code, err := r.openRegular(clean)
	if err != nil {
		return code, err
	}
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()

	dev, ino := fileDevIno(info)
	size := info.Size()
	offset := int64(0)
	initialResetReason := ""
	if req.ExpectedIno != nil && *req.ExpectedIno != 0 && ino != 0 && *req.ExpectedIno != ino {
		initialResetReason = "replaced"
		offset = 0
	} else if req.Offset != nil {
		if *req.Offset < 0 {
			return "invalid_argument", errors.New("offset must be >= 0")
		}
		if *req.Offset > size {
			initialResetReason = "truncated"
			offset = 0
		} else {
			offset = *req.Offset
		}
	} else if req.FromEndBytes != nil {
		if *req.FromEndBytes < 0 {
			return "invalid_argument", errors.New("from_end_bytes must be >= 0")
		}
		if *req.FromEndBytes < size {
			offset = size - *req.FromEndBytes
		}
	}

	if onReady != nil {
		if err := onReady(); err != nil {
			return "", err
		}
	}

	if initialResetReason != "" {
		if err := emit(FSTailEvent{
			OK:         true,
			Event:      "reset",
			Reason:     initialResetReason,
			Offset:     0,
			NextOffset: 0,
			Size:       size,
			EOF:        size == 0,
			MtimeMs:    info.ModTime().UnixMilli(),
			Dev:        dev,
			Ino:        ino,
		}); err != nil {
			return "", err
		}
	}

	intervals := r.TailPollIntervals
	if len(intervals) == 0 {
		intervals = defaultTailPollIntervals
	}
	backoffIdx := 0
	buf := make([]byte, maxBytes)

	for {
		if ctx.Err() != nil {
			return "", nil
		}

		curInfo, serr := f.Stat()
		if serr != nil {
			c, _ := classifyFSError(serr)
			_ = emit(FSTailEvent{OK: false, ErrorCode: c, Error: serr.Error()})
			return c, serr
		}
		curSize := curInfo.Size()
		curMtime := curInfo.ModTime().UnixMilli()
		didWork := false

		// 1. Detect truncation on the open file descriptor.
		if curSize < offset {
			offset = 0
			didWork = true
			if err := emit(FSTailEvent{
				OK:         true,
				Event:      "reset",
				Reason:     "truncated",
				Offset:     0,
				NextOffset: 0,
				Size:       curSize,
				EOF:        curSize == 0,
				MtimeMs:    curMtime,
				Dev:        dev,
				Ino:        ino,
			}); err != nil {
				return "", err
			}
		}

		// 2. Drain available appended bytes in bounded chunks.
		for offset < curSize {
			if ctx.Err() != nil {
				return "", nil
			}
			toRead := int64(len(buf))
			if curSize-offset < toRead {
				toRead = curSize - offset
			}
			n, rerr := f.ReadAt(buf[:int(toRead)], offset)
			if n > 0 {
				didWork = true
				chunkOffset := offset
				offset += int64(n)
				if err := emit(FSTailEvent{
					OK:         true,
					Event:      "chunk",
					DataBase64: base64.StdEncoding.EncodeToString(buf[:n]),
					BytesRead:  n,
					Offset:     chunkOffset,
					NextOffset: offset,
					Size:       curSize,
					EOF:        offset >= curSize,
					MtimeMs:    curMtime,
					Dev:        dev,
					Ino:        ino,
				}); err != nil {
					return "", err
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					break
				}
				c, _ := classifyFSError(rerr)
				_ = emit(FSTailEvent{OK: false, ErrorCode: c, Error: rerr.Error()})
				return c, rerr
			}
			if n == 0 {
				break
			}
		}

		// 3. Detect atomic rename replacement (or fail closed if swapped to non-regular/escaping symlink).
		pathInfo, perr := r.root.Stat(clean)
		if perr != nil {
			if !errors.Is(perr, os.ErrNotExist) {
				c, _ := classifyFSError(perr)
				if c == "symlink_rejected" {
					_ = emit(FSTailEvent{OK: false, ErrorCode: c, Error: perr.Error()})
					return c, perr
				}
			}
		} else if !os.SameFile(curInfo, pathInfo) {
			newF, newInfo, ncode, nerr := r.openRegular(clean)
			if nerr != nil {
				_ = emit(FSTailEvent{OK: false, ErrorCode: ncode, Error: nerr.Error()})
				return ncode, nerr
			}
			_ = f.Close()
			f = newF
			dev, ino = fileDevIno(newInfo)
			offset = 0
			backoffIdx = 0
			if err := emit(FSTailEvent{
				OK:         true,
				Event:      "reset",
				Reason:     "replaced",
				Offset:     0,
				NextOffset: 0,
				Size:       newInfo.Size(),
				EOF:        newInfo.Size() == 0,
				MtimeMs:    newInfo.ModTime().UnixMilli(),
				Dev:        dev,
				Ino:        ino,
			}); err != nil {
				return "", err
			}
			continue
		}

		if didWork {
			backoffIdx = 0
			continue
		}

		waitDur := intervals[backoffIdx]
		if backoffIdx+1 < len(intervals) {
			backoffIdx++
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", nil
		case <-timer.C:
		}
	}
}

func ClampFSTailDuration(ms int64) time.Duration {
	if ms <= 0 {
		return DefaultFSTailDuration
	}
	d := time.Duration(ms) * time.Millisecond
	if d > MaxFSTailDuration {
		return MaxFSTailDuration
	}
	return d
}

// ParseRootSpec parses a "name=/abs/path" spec for noli-bridge fs-serve.
func ParseRootSpec(spec string) (string, string, error) {
	idx := strings.IndexByte(spec, '=')
	if idx <= 0 || idx == len(spec)-1 {
		return "", "", fmt.Errorf("invalid --root spec %q (expected name=path)", spec)
	}
	name := spec[:idx]
	dir := spec[idx+1:]
	if !ValidateFSRootName(name) {
		return "", "", fmt.Errorf("invalid root name %q", name)
	}
	if !IsAllowedFSRootTarget(dir) {
		return "", "", fmt.Errorf("root target %q is not allowlisted", dir)
	}
	return name, dir, nil
}
