//go:build !windows

package main

import "syscall"

// restrictUmask closes the window in which a new socket exists before its mode is set.
func restrictUmask() { syscall.Umask(0o077) }
