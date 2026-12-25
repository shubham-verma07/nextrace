package delta

import (
	"testing"
	"time"

	"nextrace/agent/internal/model"
)

func TestBaselineThenDelta(t *testing.T) {
	tr := New()
	t0 := time.Unix(1000, 0)
	if r := tr.Observe(t0, map[string]model.Counters{"eth0": {RxBytes: 100}}, nil); len(r) != 0 {
		t.Fatal("first observation must only baseline")
	}
	r := tr.Observe(t0.Add(5*time.Second), map[string]model.Counters{"eth0": {RxBytes: 6_250_100, TxBytes: 10}}, nil)
	if len(r) != 1 || r[0].Delta.RxBytes != 6_250_000 || r[0].Interval != 5*time.Second || r[0].Reset {
		t.Fatalf("unexpected %+v", r)
	}
	// 6_250_000 bytes in 5 s = 10 Mbit/s
	if bps := float64(r[0].Delta.RxBytes) * 8 / r[0].Interval.Seconds(); bps != 10e6 {
		t.Fatalf("speed %v", bps)
	}
}

func TestResetAndWrap(t *testing.T) {
	tr := New()
	t0 := time.Unix(1000, 0)
	tr.Observe(t0, map[string]model.Counters{"eth0": {RxBytes: 5000}, "w32": {RxBytes: wrap32 - 100}}, nil)
	r := tr.Observe(t0.Add(5*time.Second), map[string]model.Counters{"eth0": {RxBytes: 300}, "w32": {RxBytes: 50}}, nil)
	got := map[string]Result{}
	for _, x := range r {
		got[x.Name] = x
	}
	if !got["eth0"].Reset || got["eth0"].Delta.RxBytes != 300 {
		t.Fatalf("reset not handled: %+v", got["eth0"])
	}
	if got["w32"].Reset || got["w32"].Delta.RxBytes != 150 {
		t.Fatalf("32-bit wrap not handled: %+v", got["w32"])
	}
}

func TestImplausibleSpikeDropped(t *testing.T) {
	tr := New()
	t0 := time.Unix(1000, 0)
	tr.Observe(t0, map[string]model.Counters{"eth0": {RxBytes: 0}}, map[string]int64{"eth0": 100})
	// 1 GB in 5 s on a 100 Mbit/s link is impossible
	if r := tr.Observe(t0.Add(5*time.Second), map[string]model.Counters{"eth0": {RxBytes: 1 << 30}}, map[string]int64{"eth0": 100}); len(r) != 0 {
		t.Fatalf("spike should be dropped: %+v", r)
	}
}

func TestInterfaceRemovalAndLongGap(t *testing.T) {
	tr := New()
	t0 := time.Unix(1000, 0)
	tr.Observe(t0, map[string]model.Counters{"wlan0": {RxBytes: 10}}, nil)
	tr.Observe(t0.Add(5*time.Second), map[string]model.Counters{}, nil) // Wi-Fi off
	if r := tr.Observe(t0.Add(10*time.Second), map[string]model.Counters{"wlan0": {RxBytes: 20}}, nil); len(r) != 0 {
		t.Fatal("a returning interface must re-baseline")
	}
	if r := tr.Observe(t0.Add(2*time.Hour), map[string]model.Counters{"wlan0": {RxBytes: 30}}, nil); len(r) != 0 {
		t.Fatal("a gap longer than MaxGap (sleep) must re-baseline")
	}
}
