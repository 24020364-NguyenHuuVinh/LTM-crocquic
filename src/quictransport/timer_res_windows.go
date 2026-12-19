//go:build windows

package quictransport

import (
	"sync/atomic"
	"syscall"
)

var (
	winmmDLL         = syscall.NewLazyDLL("winmm.dll")
	procTimeBeginPer = winmmDLL.NewProc("timeBeginPeriod")
	procTimeEndPer   = winmmDLL.NewProc("timeEndPeriod")
	timerPeriodRefs  atomic.Int32
)

func acquireHighResTimer() {
	if timerPeriodRefs.Add(1) == 1 {
		_, _, _ = procTimeBeginPer.Call(1)
	}
}

func releaseHighResTimer() {
	if timerPeriodRefs.Add(-1) == 0 {
		_, _, _ = procTimeEndPer.Call(1)
	}
}
