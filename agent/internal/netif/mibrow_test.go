package netif

import (
	"testing"
	"unsafe"
)

func TestMibIfRow2Layout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("64-bit only")
	}
	if s := unsafe.Sizeof(mibIfRow2{}); s != 1352 {
		t.Fatalf("MIB_IF_ROW2 size %d, want 1352", s)
	}
	if o := unsafe.Offsetof(mibIfRow2{}.TransmitLinkSpeed); o != 1192 {
		t.Fatalf("TransmitLinkSpeed offset %d, want 1192", o)
	}
	if o := unsafe.Offsetof(mibIfRow2{}.InterfaceAndOperStatusFlags); o != 1152 {
		t.Fatalf("flags offset %d, want 1152", o)
	}
}

func TestWinType(t *testing.T) {
	cases := []struct {
		t       uint32
		f       uint8
		desc    string
		want    string
		counted bool
	}{
		{6, 1, "Intel(R) Ethernet Connection I219-LM", "ethernet", true},
		{71, 1, "Intel(R) Wi-Fi 6 AX201", "wifi", true},
		{6, 3, "Intel(R) Ethernet-WFP Native MAC Layer LightWeight Filter-0000", "virtual", false},
		{6, 0, "Hyper-V Virtual Ethernet Adapter", "virtual", false},
		{53, 0, "WireGuard Tunnel", "vpn", false},
		{6, 1, "TAP-Windows Adapter V9", "vpn", false},
		{131, 0, "Microsoft Teredo Tunneling Adapter", "vpn", false},
		{24, 0, "Software Loopback Interface 1", "loopback", false},
	}
	for _, c := range cases {
		typ, counted := winType(c.t, c.f, "", c.desc)
		if typ != c.want || counted != c.counted {
			t.Errorf("%s: got %s/%v want %s/%v", c.desc, typ, counted, c.want, c.counted)
		}
	}
}
