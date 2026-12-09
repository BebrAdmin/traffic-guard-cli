package service

import (
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

func monotonicRemaining(microseconds uint64) string {
	var monotonic unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &monotonic) != nil {
		return "Unavailable"
	}
	return formatRemaining(microseconds, uint64(monotonic.Sec)*1000000+uint64(monotonic.Nsec)/1000)
}
func formatRemaining(target, now uint64) string {
	if target == 0 || target == ^uint64(0) {
		return "Unavailable"
	}
	if target <= now {
		return "Due"
	}
	delta := target - now
	if delta > uint64((1<<63-1)/1000) {
		return "Unavailable"
	}
	return fmt.Sprintf("in %s", (time.Duration(delta) * time.Microsecond).Round(time.Second))
}
