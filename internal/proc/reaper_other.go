//go:build !linux

// Non-Linux stub: the shipped image is Linux-only; these hooks keep the
// package compiling for local editor tooling on other platforms.
package proc

func startReaper() {}

func threadCount() int           { return -1 }
func nprocLimit() (int64, int64) { return -1, -1 }
func cgroupPidsMax() string      { return "unknown" }
