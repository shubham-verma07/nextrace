package classify

import (
	"net/netip"
	"testing"

	"nextrace/agent/internal/model"
)

func TestRouteAwareCategories(t *testing.T) {
	gw := netip.MustParseAddr("192.168.1.1")
	c := &Classifier{LAN: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}, Broadcasts: map[netip.Addr]bool{netip.MustParseAddr("192.168.1.255"): true}}
	eth := Route{OK: true, IfName: "eth0", IfType: model.IfEthernet, Gateway: gw}
	onlink := Route{OK: true, IfName: "eth0", IfType: model.IfEthernet}
	wg := Route{OK: true, IfName: "wg0", IfType: model.IfVPN}
	docker := Route{OK: true, IfName: "docker0", IfType: model.IfVirtual}
	cases := []struct {
		dst  string
		r    Route
		want string
	}{
		{"8.8.8.8", eth, model.CatInternet},
		{"2606:4700::1111", Route{OK: true, IfType: model.IfWifi, Gateway: netip.MustParseAddr("fe80::1")}, model.CatInternet},
		{"192.168.1.20", onlink, model.CatLAN},
		{"8.8.8.8", wg, model.CatVPN},         // full tunnel: a public address is NOT internet-direct
		{"10.20.5.5", eth, model.CatLAN},      // configured routed LAN
		{"172.16.9.9", eth, model.CatLAN},     // private via gateway
		{"203.0.113.9", onlink, model.CatLAN}, // public address but on-link: it is on the LAN
		{"127.0.0.1", eth, model.CatLocalhost},
		{"172.17.0.2", docker, model.CatLocalhost}, // container bridge never reaches the wire
		{"224.0.0.251", eth, model.CatMulticast},
		{"192.168.1.255", onlink, model.CatMulticast}, // directed broadcast
		{"ff02::1", eth, model.CatMulticast},
		{"8.8.8.8", Route{}, model.CatUnclassified}, // route lookup failed
		{"fd00::5", Route{OK: true, IfType: model.IfEthernet, Gateway: netip.MustParseAddr("fe80::1")}, model.CatLAN},
	}
	for _, tc := range cases {
		if got := c.Category(netip.MustParseAddr(tc.dst), tc.r); got != tc.want {
			t.Errorf("%s via %+v: got %s want %s", tc.dst, tc.r, got, tc.want)
		}
	}
}
