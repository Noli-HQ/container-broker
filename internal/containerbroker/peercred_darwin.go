package containerbroker

import (
	"syscall"
	"unsafe"
)

// From <sys/un.h> and <sys/ucred.h>. The standard library has no getsockopt for struct xucred, and
// this binary links nothing beyond it and yamux on macOS.
const (
	solLocal      = 0
	localPeerCred = 1
	xucredVersion = 0
)

type xucred struct {
	version uint32
	uid     uint32
	ngroups int16
	groups  [16]uint32
}

func peerUID(fd uintptr) (uint32, error) {
	var cred xucred
	size := uint32(unsafe.Sizeof(cred))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, solLocal, localPeerCred,
		uintptr(unsafe.Pointer(&cred)), uintptr(unsafe.Pointer(&size)), 0)
	if errno != 0 {
		return 0, errno
	}
	if size != uint32(unsafe.Sizeof(cred)) || cred.version != xucredVersion {
		return 0, syscall.EINVAL
	}
	return cred.uid, nil
}
