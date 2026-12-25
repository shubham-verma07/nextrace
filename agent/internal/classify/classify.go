// Package classify assigns a traffic category to a destination using the route the OS would
// actually use for it (egress interface and next hop), not just whether the address is public.
//
//	localhost     destination is a loopback address, or the route leaves through a loopback or
//	              host-internal virtual interface (Docker/Hyper-V/libvirt bridges): never on the wire
//	multicast     multicast, limited broadcast, or the directed broadcast of a connected subnet
//	vpn           the route's egress interface is a VPN tunnel (full or split tunnel, policy routing)
//	lan           on-link destination (no gateway) on a physical interface, a configured LAN subnet,
//	              or a private/ULA/link-local destination reached through a local gateway
//	internet      a globally routable destination reached through a gateway on a physical uplink
//	unclassified  anything else, including destinations whose route could not be determined
package classify

import (
	"net/netip"

	"nextrace/agent/internal/model"
)

// Route is the OS route lookup result for one destination.
type Route struct {
	OK      bool
	IfName  string
	IfType  string     // model.If* type of the egress interface
	Gateway netip.Addr // invalid = on-link
}

// Classifier holds the configured LAN prefixes and the connected subnets' broadcast addresses.
type Classifier struct {
	LAN        []netip.Prefix
	Broadcasts map[netip.Addr]bool
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func isPrivate(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

// Category returns the traffic category for traffic to dst routed as r.
func (c *Classifier) Category(dst netip.Addr, r Route) string {
	dst = dst.Unmap()
	switch {
	case !dst.IsValid() || dst.IsUnspecified():
		return model.CatUnclassified
	case dst.IsLoopback():
		return model.CatLocalhost
	case dst.IsMulticast() || dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || c.Broadcasts[dst]:
		return model.CatMulticast
	}
	if !r.OK {
		return model.CatUnclassified
	}
	switch r.IfType {
	case model.IfLoopback, model.IfVirtual:
		return model.CatLocalhost
	case model.IfVPN:
		return model.CatVPN
	}
	if !model.IsUplink(r.IfType) {
		return model.CatUnclassified
	}
	if !r.Gateway.IsValid() {
		return model.CatLAN // on-link: a neighbour on a connected subnet
	}
	for _, p := range c.LAN {
		if p.Contains(dst) {
			return model.CatLAN
		}
	}
	if isPrivate(dst) || (dst.Is6() && (dst.As16()[0]&0xfe) == 0xfc) { // RFC1918, CGNAT, link-local, ULA fc00::/7
		return model.CatLAN
	}
	if dst.IsGlobalUnicast() {
		return model.CatInternet
	}
	return model.CatUnclassified
}
