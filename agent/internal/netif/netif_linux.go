//go:build linux

package netif

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"nextrace/agent/internal/model"
)

// ProcRoot and SysRoot can point at a host mount (container use) or test fixtures.
var (
	ProcRoot = envOr("NEXTRACE_AGENT_PROC", "/proc")
	SysRoot  = envOr("NEXTRACE_AGENT_SYS", "/sys")
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// ParseProcNetDev parses /proc/net/dev.
func ParseProcNetDev(data string) map[string]model.Counters {
	out := map[string]model.Counters{}
	sc := bufio.NewScanner(strings.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		i := strings.IndexByte(line, ':')
		if i < 0 {
			continue
		}
		name := strings.TrimSpace(line[:i])
		f := strings.Fields(line[i+1:])
		if len(f) < 16 {
			continue
		}
		u := func(s string) uint64 { v, _ := strconv.ParseUint(s, 10, 64); return v }
		out[name] = model.Counters{RxBytes: u(f[0]), RxPackets: u(f[1]), TxBytes: u(f[8]), TxPackets: u(f[9])}
	}
	return out
}

// classify decides the interface type from sysfs facts. Physical = has a backing device.
func classify(name string) (typ string, physical bool) {
	base := filepath.Join(SysRoot, "class", "net", name)
	arphrd := readTrim(filepath.Join(base, "type"))
	uevent := readTrim(filepath.Join(base, "uevent"))
	devtype := ""
	for _, l := range strings.Split(uevent, "\n") {
		if strings.HasPrefix(l, "DEVTYPE=") {
			devtype = strings.TrimPrefix(l, "DEVTYPE=")
		}
	}
	_, errDev := os.Stat(filepath.Join(base, "device"))
	physical = errDev == nil
	_, errWifi := os.Stat(filepath.Join(base, "wireless"))
	_, errPhy := os.Stat(filepath.Join(base, "phy80211"))
	_, errTun := os.Stat(filepath.Join(base, "tun_flags"))
	switch {
	case arphrd == "772" || name == "lo":
		return model.IfLoopback, false
	case devtype == "wireguard" || arphrd == "65534" && (strings.HasPrefix(name, "wg") || strings.HasPrefix(name, "tun")) ||
		strings.HasPrefix(name, "ppp") || strings.HasPrefix(name, "tailscale") || strings.HasPrefix(name, "zt") ||
		strings.HasPrefix(name, "ipsec") || strings.HasPrefix(name, "vti") || strings.HasPrefix(name, "nordlynx") ||
		errTun == nil && !strings.HasPrefix(name, "vnet") && !strings.HasPrefix(name, "tap"):
		return model.IfVPN, false
	case devtype == "bridge" || devtype == "vlan" || devtype == "bond" || devtype == "macvlan" || devtype == "ipvlan" ||
		strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "br-") ||
		strings.HasPrefix(name, "virbr") || strings.HasPrefix(name, "vnet") || strings.HasPrefix(name, "vmnet") ||
		strings.HasPrefix(name, "vboxnet") || strings.HasPrefix(name, "cni") || strings.HasPrefix(name, "flannel") ||
		strings.HasPrefix(name, "tap") || strings.HasPrefix(name, "lxc") || strings.HasPrefix(name, "kube"):
		return model.IfVirtual, false
	case physical && (errWifi == nil || errPhy == nil || devtype == "wlan"):
		return model.IfWifi, true
	case physical && devtype == "wwan" || strings.HasPrefix(name, "wwan"):
		return model.IfCellular, physical
	case physical && arphrd == "1":
		return model.IfEthernet, true
	case !physical:
		return model.IfVirtual, false
	}
	return model.IfOther, physical
}

// Read returns the interface inventory and counters.
func Read() (Snapshot, error) {
	data, err := os.ReadFile(filepath.Join(ProcRoot, "net", "dev"))
	if err != nil {
		return Snapshot{}, err
	}
	counters := ParseProcNetDev(string(data))
	addrs := addrsByName()
	snap := Snapshot{Counters: counters}
	for name := range counters {
		base := filepath.Join(SysRoot, "class", "net", name)
		typ, physical := classify(name)
		state := readTrim(filepath.Join(base, "operstate"))
		if state == "unknown" && (typ == model.IfLoopback || typ == model.IfVPN) {
			state = "up" // tunnels and loopback report "unknown" while working
		}
		speed, _ := strconv.ParseInt(readTrim(filepath.Join(base, "speed")), 10, 64)
		if speed < 0 {
			speed = 0
		}
		mtu, _ := strconv.Atoi(readTrim(filepath.Join(base, "mtu")))
		idx, _ := strconv.Atoi(readTrim(filepath.Join(base, "ifindex")))
		mac := readTrim(filepath.Join(base, "address"))
		if mac == "00:00:00:00:00:00" {
			mac = ""
		}
		snap.Infos = append(snap.Infos, model.IfInfo{
			Name: name, Index: idx, MAC: mac, Type: typ, Counted: physical && model.IsUplink(typ), State: state,
			SpeedMbps: speed, MTU: mtu, Addresses: addrs[name],
		})
	}
	return snap, nil
}
