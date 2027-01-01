//go:build !linux

package main

import (
	"fmt"
	"os"
	"time"
)

func runInit(_ time.Duration) int {
	fmt.Fprintln(os.Stderr, "noli-bridge init is only supported inside Linux containers")
	return 2
}
