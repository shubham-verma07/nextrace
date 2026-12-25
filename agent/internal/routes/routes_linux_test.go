//go:build linux

package routes

import (
	"net"
	"net/netip"
	"testing"
)

func TestLookupLoopbackAndDefault(t *testing.T) {
	r := Lookup(netip.MustParseAddr("127.0.0.1"))
	if !r.OK {
		t.Fatal("route lookup for 127.0.0.1 failed")
	}
	if ifc, err := net.InterfaceByIndex(r.IfIndex); err != nil || ifc.Name != "lo" {
		t.Fatalf("127.0.0.1 should route via lo, got index %d (%v)", r.IfIndex, err)
	}
	r = Lookup(netip.MustParseAddr("1.1.1.1"))
	if r.OK && !r.Gateway.IsValid() {
		t.Log("no gateway for 1.1.1.1 (sandbox without default route?)")
	}
	if len(Table()) == 0 {
		t.Fatal("empty routing table")
	}
}
