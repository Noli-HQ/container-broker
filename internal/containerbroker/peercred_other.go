//go:build !windows && !linux && !darwin

package containerbroker

import "syscall"

func peerUID(uintptr) (uint32, error) { return 0, syscall.ENOTSUP }
