// Package delta turns raw, monotonically increasing interface counters into per-interval deltas.
//
// Speed = (current bytes - previous bytes) x 8 / time difference. Edge cases handled here:
//   - first observation of an interface: baseline only, no sample (we cannot know what happened before);
//   - counter decreased: a 32-bit wrap when the previous value was in the upper half of the 32-bit
//     range, otherwise a reset (driver reload, interface re-created, reboot) where the delta is the
//     current value and the sample is flagged;
//   - implausible jump (faster than 2x link speed, or 400 Gbit/s when the speed is unknown): treated
//     as a reset and dropped, so a glitch never turns into a fake traffic spike;
//   - interface disappeared (Wi-Fi off, VPN down, USB NIC unplugged): forgotten, re-baselined when it
//     returns;
//   - long gaps (sleep/resume, agent stopped): a gap longer than MaxGap re-baselines instead of
//     booking hours of traffic into one interval.
package delta

import (
	"time"

	"nextrace/agent/internal/model"
)

const wrap32 = 1 << 32

// MaxGap is the longest interval that is still booked as one sample.
var MaxGap = 10 * time.Minute

type prev struct {
	c  model.Counters
	at time.Time
}

// Tracker keeps the previous counters per interface.
type Tracker struct {
	last map[string]prev
}

func New() *Tracker { return &Tracker{last: map[string]prev{}} }

// Result is the delta for one interface over Interval.
type Result struct {
	Name     string
	Delta    model.Counters
	Interval time.Duration
	Reset    bool
}

func diff(cur, old uint64) (uint64, bool) {
	if cur >= old {
		return cur - old, false
	}
	if old < wrap32 && old > wrap32/2 {
		return wrap32 - old + cur, false // 32-bit counter wrap
	}
	return cur, true // reset: count what accumulated since the reset
}

// Observe records counters taken at time now and returns deltas for interfaces with a usable baseline.
// speedMbps maps interface name to link speed (0 = unknown) for the plausibility check.
func (t *Tracker) Observe(now time.Time, cur map[string]model.Counters, speedMbps map[string]int64) []Result {
	out := make([]Result, 0, len(cur))
	for name, c := range cur {
		p, ok := t.last[name]
		t.last[name] = prev{c: c, at: now}
		if !ok {
			continue
		}
		iv := now.Sub(p.at)
		if iv <= 0 || iv > MaxGap {
			continue
		}
		var r Result
		var reset1, reset2, reset3, reset4 bool
		r.Delta.RxBytes, reset1 = diff(c.RxBytes, p.c.RxBytes)
		r.Delta.TxBytes, reset2 = diff(c.TxBytes, p.c.TxBytes)
		r.Delta.RxPackets, reset3 = diff(c.RxPackets, p.c.RxPackets)
		r.Delta.TxPackets, reset4 = diff(c.TxPackets, p.c.TxPackets)
		r.Name, r.Interval, r.Reset = name, iv, reset1 || reset2 || reset3 || reset4
		limit := 400e9 // bit/s
		if s := speedMbps[name]; s > 0 {
			limit = float64(s) * 1e6 * 2
		}
		secs := iv.Seconds()
		if float64(r.Delta.RxBytes)*8/secs > limit || float64(r.Delta.TxBytes)*8/secs > limit {
			continue // implausible: a counter glitch, not traffic
		}
		out = append(out, r)
	}
	for name := range t.last {
		if _, ok := cur[name]; !ok {
			delete(t.last, name)
		}
	}
	return out
}

// Snapshot returns the current baselines (persisted across agent restarts within one boot).
func (t *Tracker) Snapshot() map[string]SavedCounter {
	out := make(map[string]SavedCounter, len(t.last))
	for k, v := range t.last {
		out[k] = SavedCounter{Counters: v.c, At: v.at}
	}
	return out
}

// Restore loads baselines saved by Snapshot (caller checks the boot id).
func (t *Tracker) Restore(m map[string]SavedCounter) {
	for k, v := range m {
		t.last[k] = prev{c: v.Counters, at: v.At}
	}
}

// SavedCounter is a persisted baseline.
type SavedCounter struct {
	model.Counters
	At time.Time
}
