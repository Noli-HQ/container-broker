package containerbroker

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// The Windows endpoint contract shared with Mesh and Noli: a private key file at the endpoint path
// holds 32 lowercase hex digits, and the pipe is named by them and the path's SHA-256. It is pure, so
// every platform tests it.

const pipeKeyLength = 32

func meshPipeName(endpoint, key string) string {
	sum := sha256.Sum256([]byte(endpoint))
	return `\\.\pipe\noli-` + hex.EncodeToString(sum[:]) + "-" + key
}

// validateWindowsControlPath requires an absolute drive-letter path to a file, without UNC or device
// prefixes or parent traversal. The path itself is hashed unmodified.
func validateWindowsControlPath(path string) error {
	isSep := func(c byte) bool { return c == '\\' || c == '/' }
	if len(path) < 4 || path[1] != ':' || !isSep(path[2]) ||
		!('A' <= path[0] && path[0] <= 'Z' || 'a' <= path[0] && path[0] <= 'z') {
		return errors.New("endpoint path must be an absolute local path")
	}
	if isSep(path[len(path)-1]) {
		return errors.New("endpoint path must name a file")
	}
	for segment := range strings.FieldsFuncSeq(path[3:], func(r rune) bool { return r == '/' || r == '\\' }) {
		if segment == ".." {
			return errors.New("endpoint path must not contain parent traversal")
		}
	}
	return nil
}
