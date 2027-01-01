//go:build linux

package containerbridge

import "golang.org/x/sys/unix"

// SetNonDumpable clears PR_SET_DUMPABLE so same-UID processes inside a container cannot ptrace
// or read /proc/<pid>/fd or /proc/<pid>/environ of the bridge or init process.
func SetNonDumpable() error {
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
