//go:build !windows

package quictransport

func acquireHighResTimer() {}

func releaseHighResTimer() {}
