//go:build windows

package containerbridge

import "os"

const openNonBlockFlag = 0

func fileDevIno(_ os.FileInfo) (uint64, uint64) {
	return 0, 0
}
