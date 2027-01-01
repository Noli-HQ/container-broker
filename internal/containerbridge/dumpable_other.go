//go:build !linux

package containerbridge

// SetNonDumpable is a no-op outside Linux.
func SetNonDumpable() error {
	return nil
}
