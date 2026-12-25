//go:build linux

package netif

import "testing"

func TestParseProcNetDev(t *testing.T) {
	data := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000      10    0    0    0     0          0         0     1000      10    0    0    0     0       0          0
enp0s31f6: 123456789 1000 0 0 0 0 0 0 98765 500 0 0 0 0 0 0
`
	m := ParseProcNetDev(data)
	if m["enp0s31f6"].RxBytes != 123456789 || m["enp0s31f6"].TxBytes != 98765 || m["enp0s31f6"].RxPackets != 1000 || m["enp0s31f6"].TxPackets != 500 {
		t.Fatalf("bad parse %+v", m["enp0s31f6"])
	}
	if m["lo"].RxBytes != 1000 {
		t.Fatal("lo")
	}
}

func TestReadLiveSystem(t *testing.T) {
	s, err := Read()
	if err != nil {
		t.Fatal(err)
	}
	var lo bool
	for _, i := range s.Infos {
		if i.Name == "lo" {
			lo = true
			if i.Type != "loopback" || i.Counted {
				t.Fatalf("loopback misclassified: %+v", i)
			}
		}
	}
	if !lo {
		t.Fatal("no loopback found")
	}
}
