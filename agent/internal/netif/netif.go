// Package netif lists network interfaces and reads their counters (Linux: /proc + /sys;
// Windows: GetIfTable2), and decides which interfaces form the measurement boundary.
package netif

import (
	"net"
	"sort"
	"strings"

	"nextrace/agent/internal/model"
)

// Snapshot is the interface inventory plus counters, read at one moment.
type Snapshot struct {
	Infos    []model.IfInfo
	Counters map[string]model.Counters
}

// Speeds maps interface name to link speed in Mbit/s.
func (s Snapshot) Speeds() map[string]int64 {
	m := make(map[string]int64, len(s.Infos))
	for _, i := range s.Infos {
		m[i.Name] = i.SpeedMbps
	}
	return m
}

// ByName indexes the inventory.
func (s Snapshot) ByName() map[string]model.IfInfo {
	m := make(map[string]model.IfInfo, len(s.Infos))
	for _, i := range s.Infos {
		m[i.Name] = i
	}
	return m
}

var vpnHints = []string{"wireguard", "wintun", "tap-windows", "openvpn", "anyconnect", "cisco", "fortinet", "forticlient", "juniper",
	"pulse secure", "palo alto", "pangp", "globalprotect", "zscaler", "tailscale", "zerotier", "nordlynx", "protonvpn", "expressvpn",
	"sonicwall", "checkpoint", "check point", "openconnect", "l2tp", "pptp", "sstp", "ikev2", "ipsec"}

// LooksLikeVPN reports whether a name/description belongs to a VPN tunnel adapter.
func LooksLikeVPN(s string) bool {
	s = strings.ToLower(s)
	for _, h := range vpnHints {
		if strings.Contains(s, h) {
			return true
		}
	}
	return false
}

// addrsByName fills addresses from the Go runtime view (works on both platforms).
func addrsByName() map[string][]string {
	out := map[string][]string{}
	ifs, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			out[i.Name] = append(out[i.Name], a.String())
		}
		sort.Strings(out[i.Name])
	}
	return out
}
