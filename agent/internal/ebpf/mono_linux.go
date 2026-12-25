//go:build linux

package ebpf

import "golang.org/x/sys/unix"

// monoNs is CLOCK_MONOTONIC, the clock bpf_ktime_get_ns uses.
func monoNs() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Nano())
}
