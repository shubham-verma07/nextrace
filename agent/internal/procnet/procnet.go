// Package procnet attributes network bytes to processes.
//
// Collectors, best first:
//
//	ebpf       Linux, kernel BTF + CAP_BPF/CAP_PERFMON: kprobes on tcp_sendmsg / tcp_cleanup_rbuf /
//	           udp_sendmsg / udp_recvmsg count payload bytes per process and socket, including short-lived
//	           sockets and UDP (QUIC, DNS). Confidence: high.
//	sock_diag  Linux fallback: per-TCP-socket byte counters from the kernel (tcp_info bytes_acked /
//	           bytes_received) mapped to processes through /proc/<pid>/fd. Exact for TCP sockets alive at a
//	           poll; sockets that open and close between two polls, and all UDP, stay unattributed.
//	estats     Windows: per-TCP-connection extended statistics (GetPerTcpConnectionEStats DataBytesIn/Out)
//	           with the owning PID from GetExtendedTcpTable. TCP only; UDP stays unattributed.
//
// Bytes are payload bytes at the socket layer, which is why application totals are always somewhat
// lower than interface totals (headers, retransmissions, ARP/DHCP/ICMP). The difference is reported as
// "(unattributed)", never spread over applications, and application bytes are never added to totals.
package procnet

import (
	"net/netip"
	"sort"

	"nextrace/agent/internal/model"
)

// Flow is the bytes one socket moved during the interval.
type Flow struct {
	PID    int // 0 = unknown owner
	Proto  string
	Local  netip.AddrPort
	Remote netip.AddrPort
	Rx, Tx uint64
}

// Collector reports per-socket deltas since its previous call.
type Collector interface {
	Name() string
	Confidence() string
	Collect() ([]Flow, error)
	Close()
}

// Proc identifies a process; PID plus start time survives PID reuse.
type Proc struct {
	Name    string
	Exe     string
	StartMs int64
}

// ProcLookup resolves a PID (implemented per platform).
type ProcLookup func(pid int) (Proc, bool)

// Categorize returns the traffic category for a flow (route-aware; supplied by the agent).
type Categorize func(f Flow) string

type key struct {
	pid      int
	start    int64
	proto    string
	category string
}

type acc struct {
	name, exe string
	rx, tx    uint64
	conns     int
	remotes   map[string]uint64
}

// Aggregate groups flows into per-process application samples and per-category byte totals.
func Aggregate(flows []Flow, lookup ProcLookup, cat Categorize, source, confidence string) ([]model.AppSample, map[string][2]uint64) {
	groups := map[key]*acc{}
	cats := map[string][2]uint64{}
	for _, f := range flows {
		if f.Rx == 0 && f.Tx == 0 {
			continue
		}
		c := cat(f)
		ct := cats[c]
		ct[0] += f.Rx
		ct[1] += f.Tx
		cats[c] = ct
		p, ok := Proc{Name: "(unknown process)"}, false
		if f.PID > 0 {
			p, ok = lookup(f.PID)
			if !ok {
				p = Proc{Name: "(exited process)"}
			}
		}
		k := key{pid: f.PID, start: p.StartMs, proto: f.Proto, category: c}
		a := groups[k]
		if a == nil {
			a = &acc{name: p.Name, exe: p.Exe, remotes: map[string]uint64{}}
			groups[k] = a
		}
		a.rx += f.Rx
		a.tx += f.Tx
		a.conns++
		if f.Remote.IsValid() {
			a.remotes[f.Remote.String()] += f.Rx + f.Tx
		}
	}
	out := make([]model.AppSample, 0, len(groups))
	for k, a := range groups {
		top, best := "", uint64(0)
		for r, b := range a.remotes {
			if b > best || (b == best && r < top) {
				top, best = r, b
			}
		}
		conf := confidence
		if k.pid == 0 {
			conf = "low"
		}
		out = append(out, model.AppSample{AppName: a.name, ExePath: a.exe, PID: k.pid, ProcStart: k.start, Protocol: k.proto, Category: k.category,
			RxBytes: a.rx, TxBytes: a.tx, Connections: a.conns, TopRemote: top, Source: source, Confidence: conf})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RxBytes+out[i].TxBytes > out[j].RxBytes+out[j].TxBytes })
	return out, cats
}
