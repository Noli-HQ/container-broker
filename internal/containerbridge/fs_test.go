package containerbridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestConfinedRootPathAndSymlinkSecurity(t *testing.T) {
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("TOP-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	rootDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootDir, "AGENTS.md"), []byte("hello-agents"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(rootDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "sub", "nested.txt"), []byte("nested"), 0o644); err != nil {
		t.Fatal(err)
	}

	if runtime.GOOS != "windows" {
		// Safe in-root relative symlink: CLAUDE.md -> AGENTS.md
		if err := os.Symlink("AGENTS.md", filepath.Join(rootDir, "CLAUDE.md")); err != nil {
			t.Fatal(err)
		}
		// Escaping relative symlink
		relEscape, err := filepath.Rel(rootDir, outsideFile)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(relEscape, filepath.Join(rootDir, "escape-rel.txt")); err != nil {
			t.Fatal(err)
		}
		// Escaping absolute symlink
		if err := os.Symlink(outsideFile, filepath.Join(rootDir, "escape-abs.txt")); err != nil {
			t.Fatal(err)
		}
	}

	cr, err := OpenConfinedRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cr.Close()

	// 1. ValidateRelativePath rejections.
	for _, bad := range []string{"/etc/passwd", "../secret", "sub/../../secret", "a\\b", "a\x00b", "a/\xff/b"} {
		if _, err := ValidateRelativePath(bad); err == nil {
			t.Errorf("expected ValidateRelativePath(%q) to fail", bad)
		}
		st := cr.Stat(bad)
		if st.OK || st.ErrorCode != "invalid_path" {
			t.Errorf("Stat(%q) expected invalid_path, got %+v", bad, st)
		}
	}

	// 2. Stat("") and Stat(".") succeed as directory.
	for _, p := range []string{"", "."} {
		st := cr.Stat(p)
		if !st.OK || !st.Exists || st.Kind != "directory" {
			t.Fatalf("Stat(%q) unexpected: %+v", p, st)
		}
	}

	// 3. Missing file returns OK:true, Exists:false.
	stMissing := cr.Stat("does-not-exist.txt")
	if !stMissing.OK || stMissing.Exists {
		t.Fatalf("expected missing stat to return ok=true exists=false, got %+v", stMissing)
	}

	if runtime.GOOS != "windows" {
		// 4. Stat reports symlink without following target.
		stLink := cr.Stat("CLAUDE.md")
		if !stLink.OK || !stLink.Exists || stLink.Kind != "symlink" {
			t.Fatalf("expected CLAUDE.md stat kind=symlink, got %+v", stLink)
		}

		// 5. Safe in-root relative symlink succeeds on Read and TailOneShot.
		var readBuf bytes.Buffer
		if err := cr.Read(FSReadRequest{Path: "CLAUDE.md"}, &readBuf); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(&readBuf)
		var hdr FSReadHeader
		if err := ReadJSONLine(br, MaxFSReadHeaderBytes, &hdr); err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(br)
		if err != nil {
			t.Fatal(err)
		}
		if !hdr.OK || hdr.BytesRead != len("hello-agents") || string(raw) != "hello-agents" {
			t.Fatalf("safe symlink read mismatch: hdr=%+v raw=%q", hdr, string(raw))
		}
		tailEv := cr.TailOneShot(FSTailRequest{Path: "CLAUDE.md"})
		if !tailEv.OK || tailEv.Event != "chunk" {
			t.Fatalf("safe symlink tail failed: %+v", tailEv)
		}
		decoded, _ := base64.StdEncoding.DecodeString(tailEv.DataBase64)
		if string(decoded) != "hello-agents" {
			t.Fatalf("safe symlink tail data=%q", string(decoded))
		}

		// 6. Escaping relative and absolute symlinks are rejected with symlink_rejected.
		for _, esc := range []string{"escape-rel.txt", "escape-abs.txt"} {
			var buf bytes.Buffer
			if err := cr.Read(FSReadRequest{Path: esc}, &buf); err != nil {
				t.Fatal(err)
			}
			var h FSReadHeader
			if err := ReadJSONLine(bufio.NewReader(&buf), MaxFSReadHeaderBytes, &h); err != nil {
				t.Fatal(err)
			}
			if h.OK || h.ErrorCode != "symlink_rejected" {
				t.Fatalf("Read(%q) expected symlink_rejected, got %+v", esc, h)
			}
			te := cr.TailOneShot(FSTailRequest{Path: esc})
			if te.OK || te.ErrorCode != "symlink_rejected" {
				t.Fatalf("TailOneShot(%q) expected symlink_rejected, got %+v", esc, te)
			}
		}
	}
}

func TestConfinedRootReaddirLexicographicPaginationAndReadCap(t *testing.T) {
	rootDir := t.TempDir()
	for _, name := range []string{"delta.txt", "alpha.txt", "charlie.txt", "bravo.txt", "echo.txt"} {
		if err := os.WriteFile(filepath.Join(rootDir, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cr, err := OpenConfinedRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cr.Close()

	var all []string
	cursor := ""
	for {
		resp := cr.Readdir(FSReaddirRequest{
			Path:        ".",
			Cursor:      cursor,
			MaxEntries:  2,
			StatEntries: true,
		})
		if !resp.OK {
			t.Fatalf("Readdir failed: %+v", resp)
		}
		for _, e := range resp.Entries {
			if e.Size == nil || e.MtimeMs == nil {
				t.Fatalf("expected stat fields on entry %+v", e)
			}
			all = append(all, e.Name)
		}
		if !resp.Truncated {
			break
		}
		if resp.NextCursor == "" {
			t.Fatal("expected non-empty next_cursor when truncated")
		}
		cursor = resp.NextCursor
	}

	want := []string{"alpha.txt", "bravo.txt", "charlie.txt", "delta.txt", "echo.txt"}
	if len(all) != len(want) {
		t.Fatalf("paginated entries mismatch: got %v want %v", all, want)
	}
	for i := range want {
		if all[i] != want[i] {
			t.Fatalf("entry %d mismatch: got %v want %v", i, all, want)
		}
	}

	// Sparse 100 MiB file: Read must cap strictly at 1 MiB without OOM.
	sparsePath := filepath.Join(rootDir, "sparse.bin")
	sf, err := os.Create(sparsePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := sf.Truncate(100 * 1024 * 1024); err != nil {
		_ = sf.Close()
		t.Fatal(err)
	}
	if _, err := sf.WriteAt([]byte("MAGIC"), 0); err != nil {
		_ = sf.Close()
		t.Fatal(err)
	}
	_ = sf.Close()

	var buf bytes.Buffer
	if err := cr.Read(FSReadRequest{Path: "sparse.bin", Offset: 0, MaxBytes: 10 * 1024 * 1024}, &buf); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(&buf)
	var hdr FSReadHeader
	if err := ReadJSONLine(br, MaxFSReadHeaderBytes, &hdr); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	if !hdr.OK || hdr.BytesRead != MaxFSReadBytes || len(raw) != MaxFSReadBytes || hdr.EOF || hdr.TotalSize != 100*1024*1024 {
		t.Fatalf("unexpected sparse read result: hdr=%+v rawLen=%d", hdr, len(raw))
	}
	if string(raw[:5]) != "MAGIC" {
		t.Fatalf("unexpected sparse read prefix: %q", string(raw[:5]))
	}
}

func TestConfinedRootTailAppendAndTruncation(t *testing.T) {
	rootDir := t.TempDir()
	logPath := filepath.Join(rootDir, "app.log")
	if err := os.WriteFile(logPath, []byte("line1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cr, err := OpenConfinedRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cr.Close()
	cr.TailPollIntervals = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	events := make(chan FSTailEvent, 16)
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := cr.TailStream(ctx, FSTailRequest{Path: "app.log", Follow: true}, func() error {
			close(ready)
			return nil
		}, func(ev FSTailEvent) error {
			events <- ev
			return nil
		})
		done <- err
	}()

	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for tail ready")
	}

	readEv := func() FSTailEvent {
		t.Helper()
		select {
		case ev := <-events:
			return ev
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for tail event")
			return FSTailEvent{}
		}
	}

	// 1. Initial chunk
	ev1 := readEv()
	d1, _ := base64.StdEncoding.DecodeString(ev1.DataBase64)
	if ev1.Event != "chunk" || string(d1) != "line1\n" {
		t.Fatalf("unexpected initial tail event: %+v data=%q", ev1, string(d1))
	}

	// 2. Append
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("line2\n")
	_ = f.Close()

	ev2 := readEv()
	d2, _ := base64.StdEncoding.DecodeString(ev2.DataBase64)
	if ev2.Event != "chunk" || string(d2) != "line2\n" {
		t.Fatalf("unexpected append tail event: %+v data=%q", ev2, string(d2))
	}

	// 3. Truncate to shorter content
	if err := os.WriteFile(logPath, []byte("short"), 0o644); err != nil {
		t.Fatal(err)
	}
	ev3 := readEv()
	if ev3.Event != "reset" || ev3.Reason != "truncated" {
		t.Fatalf("expected reset(truncated), got %+v", ev3)
	}
	ev4 := readEv()
	d4, _ := base64.StdEncoding.DecodeString(ev4.DataBase64)
	if ev4.Event != "chunk" || string(d4) != "short" {
		t.Fatalf("expected post-truncate chunk 'short', got %+v data=%q", ev4, string(d4))
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("TailStream returned unexpected err: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("TailStream did not exit on ctx cancel")
	}
}

func TestConfinedRootRequiredZeroAndEmptyJSONFields(t *testing.T) {
	rootDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rootDir, "empty-dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "empty.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "two.txt"), []byte("ab"), 0o644); err != nil {
		t.Fatal(err)
	}

	cr, err := OpenConfinedRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cr.Close()

	// 1. Empty directory must explicitly serialize "entries":[] and "truncated":false.
	dirResp := cr.Readdir(FSReaddirRequest{Path: "empty-dir"})
	rawDir, err := json.Marshal(dirResp)
	if err != nil {
		t.Fatal(err)
	}
	dirJSON := string(rawDir)
	if !strings.Contains(dirJSON, `"entries":[]`) || !strings.Contains(dirJSON, `"truncated":false`) {
		t.Fatalf("empty readdir missing required zero/empty JSON fields: %s", dirJSON)
	}

	// 2. Empty file fs_read must explicitly serialize "bytes_read":0, "total_size":0, "next_offset":0, "eof":true.
	var emptyReadBuf bytes.Buffer
	if err := cr.Read(FSReadRequest{Path: "empty.txt"}, &emptyReadBuf); err != nil {
		t.Fatal(err)
	}
	emptyLine, err := bufio.NewReader(&emptyReadBuf).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	for _, wantField := range []string{`"bytes_read":0`, `"total_size":0`, `"next_offset":0`, `"eof":true`} {
		if !strings.Contains(emptyLine, wantField) {
			t.Fatalf("empty fs_read JSON header missing %s: %s", wantField, emptyLine)
		}
	}

	// 3. Partial read must explicitly serialize "eof":false.
	var partialBuf bytes.Buffer
	if err := cr.Read(FSReadRequest{Path: "two.txt", Offset: 0, MaxBytes: 1}, &partialBuf); err != nil {
		t.Fatal(err)
	}
	partialLine, err := bufio.NewReader(&partialBuf).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(partialLine, `"eof":false`) || !strings.Contains(partialLine, `"bytes_read":1`) || !strings.Contains(partialLine, `"total_size":2`) {
		t.Fatalf("partial fs_read JSON header missing required fields: %s", partialLine)
	}

	// 4. Error-path Readdir responses must serialize "entries":[] and NEVER "entries":null.
	for _, tc := range []FSReaddirRequest{
		{Path: "does-not-exist"},
		{Path: "empty.txt"},
		{Path: "../escape"},
	} {
		errResp := cr.Readdir(tc)
		if errResp.OK {
			t.Fatalf("expected error for Readdir(%+v)", tc)
		}
		rawErr, err := json.Marshal(errResp)
		if err != nil {
			t.Fatal(err)
		}
		s := string(rawErr)
		if strings.Contains(s, `"entries":null`) || !strings.Contains(s, `"entries":[]`) {
			t.Fatalf("error Readdir(%+v) emitted null entries instead of []: %s", tc, s)
		}
	}
}

func TestParseRootSpecAllowlist(t *testing.T) {
	valid := []struct {
		spec     string
		wantName string
		wantDir  string
	}{
		{"workspace=/workspace", "workspace", "/workspace"},
		{"home=/noli/home", "home", "/noli/home"},
		{"antigravity=/noli/antigravity-home", "antigravity", "/noli/antigravity-home"},
	}
	for _, tc := range valid {
		name, dir, err := ParseRootSpec(tc.spec)
		if err != nil {
			t.Fatalf("ParseRootSpec(%q) failed: %v", tc.spec, err)
		}
		if name != tc.wantName || dir != tc.wantDir {
			t.Fatalf("ParseRootSpec(%q) = (%q, %q), want (%q, %q)", tc.spec, name, dir, tc.wantName, tc.wantDir)
		}
	}

	invalid := []string{
		"root=/",
		"etc=/etc",
		"tmp=/tmp",
		"bad=/workspace/../etc",
		"bad=/noli/antigravity-home/",
		"bad=/noli/antigravity-home-other",
		"bad=workspace",
		"BAD=/workspace",
		"=/workspace",
		"workspace=",
		"missing-equals",
	}
	for _, spec := range invalid {
		if name, dir, err := ParseRootSpec(spec); err == nil {
			t.Errorf("ParseRootSpec(%q) unexpectedly accepted (%q, %q)", spec, name, dir)
		}
	}
}
