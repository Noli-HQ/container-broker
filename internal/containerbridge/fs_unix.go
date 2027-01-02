//go:build unix

package containerbridge

import (
	"os"
	"syscall"
)

const openNonBlockFlag = syscall.O_NONBLOCK

func fileDevIno(info os.FileInfo) (uint64, uint64) {
	if info == nil {
		return 0, 0
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, 0
	}
	return uint64(st.Dev), uint64(st.Ino)
}
