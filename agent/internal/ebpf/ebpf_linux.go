//go:build linux

// Package ebpf loads the CO-RE per-process network accounting programs (bpf/netacct.c).
package ebpf

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"nextrace/agent/internal/procnet"
)

//go:generate sh -c "cd bpf && clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c netacct.c -o netacct_amd64.o && clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 -c netacct.c -o netacct_arm64.o && llvm-strip -g netacct_*.o"

//go:embed bpf/netacct_amd64.o
var objAMD64 []byte

//go:embed bpf/netacct_arm64.o
var objARM64 []byte

type flowKey struct {
	Tgid   uint32
	Family uint8
	Proto  uint8
	Lport  uint16
	Rport  uint16
	Pad    uint16
	Laddr  [16]byte
	Raddr  [16]byte
}

type flowVal struct {
	Rx, Tx, LastNs uint64
}

// Collector reads the eBPF flow map and turns cumulative counters into per-poll deltas.
type Collector struct {
	coll  *ebpf.Collection
	links []link.Link
	flows *ebpf.Map
	prev  map[flowKey]flowVal
	first bool
}

// Check reports why eBPF cannot be used on this host (nil = looks usable).
func Check() error {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return errors.New("kernel BTF (/sys/kernel/btf/vmlinux) not available: CO-RE needs CONFIG_DEBUG_INFO_BTF")
	}
	return nil
}

// Mode is the attach mechanism that worked ("fentry" or "kprobe").
var Mode string

func recvNargs() int {
	ks, err := btf.LoadKernelSpec()
	if err != nil {
		return 5
	}
	var fn *btf.Func
	if err := ks.TypeByName("udp_recvmsg", &fn); err != nil {
		return 5
	}
	if fp, ok := fn.Type.(*btf.FuncProto); ok {
		return len(fp.Params)
	}
	return 5
}

func loadSpec() (*ebpf.CollectionSpec, error) {
	obj := objAMD64
	if runtime.GOARCH == "arm64" {
		obj = objARM64
	} else if runtime.GOARCH != "amd64" {
		return nil, fmt.Errorf("no eBPF object for %s", runtime.GOARCH)
	}
	return ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
}

// Load verifies, loads and attaches the programs: BPF trampolines (fentry/fexit) first, kprobes as
// a fallback. Any failure leaves nothing attached.
func Load() (*Collector, error) {
	if err := Check(); err != nil {
		return nil, err
	}
	_ = rlimit.RemoveMemlock() // only needed on kernels < 5.11 (memcg accounting); harmless otherwise
	c, errF := loadFentry()
	if errF == nil {
		Mode = "fentry"
		return c, nil
	}
	c, errK := loadKprobe()
	if errK == nil {
		Mode = "kprobe"
		return c, nil
	}
	return nil, fmt.Errorf("fentry: %v; kprobe: %v", errF, errK)
}

func keep(spec *ebpf.CollectionSpec, want func(name string, p *ebpf.ProgramSpec) bool) {
	for name, p := range spec.Programs {
		if !want(name, p) {
			delete(spec.Programs, name)
		}
	}
}

func loadFentry() (*Collector, error) {
	spec, err := loadSpec()
	if err != nil {
		return nil, err
	}
	n := recvNargs()
	keep(spec, func(name string, p *ebpf.ProgramSpec) bool {
		if p.Type != ebpf.Tracing {
			return false
		}
		if strings.Contains(name, "recvmsg") {
			return strings.HasSuffix(name, strconv.Itoa(n))
		}
		return true
	})
	var optional []string
	if _, err := btf.LoadKernelSpec(); err == nil {
		// udpv6 functions live in the ipv6 module on some kernels: drop them if the kernel lacks them
		ks, _ := btf.LoadKernelSpec()
		for name, p := range spec.Programs {
			var fn *btf.Func
			if ks.TypeByName(p.AttachTo, &fn) != nil {
				delete(spec.Programs, name)
				optional = append(optional, p.AttachTo)
			}
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load (needs CAP_BPF + CAP_PERFMON): %w", err)
	}
	c := &Collector{coll: coll, flows: coll.Maps["flows"], prev: map[flowKey]flowVal{}, first: true}
	for name, prog := range coll.Programs {
		l, err := link.AttachTracing(link.TracingOptions{Program: prog})
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("attach %s: %w", name, err)
		}
		c.links = append(c.links, l)
	}
	return c, nil
}

func loadKprobe() (*Collector, error) {
	spec, err := loadSpec()
	if err != nil {
		return nil, err
	}
	keep(spec, func(_ string, p *ebpf.ProgramSpec) bool { return p.Type == ebpf.Kprobe })
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load (needs CAP_BPF + CAP_PERFMON, or root on kernels < 5.8): %w", err)
	}
	c := &Collector{coll: coll, flows: coll.Maps["flows"], prev: map[flowKey]flowVal{}, first: true}
	attach := []struct {
		prog, fn string
		ret      bool
	}{
		{"tcp_sendmsg_entry", "tcp_sendmsg", false}, {"tcp_sendmsg_exit", "tcp_sendmsg", true},
		{"tcp_cleanup_rbuf_entry", "tcp_cleanup_rbuf", false},
		{"udp_sendmsg_entry", "udp_sendmsg", false}, {"udp_sendmsg_exit", "udp_sendmsg", true},
		{"udp_recvmsg_entry", "udp_recvmsg", false}, {"udp_recvmsg_exit", "udp_recvmsg", true},
		{"udpv6_sendmsg_entry", "udpv6_sendmsg", false}, {"udpv6_sendmsg_exit", "udpv6_sendmsg", true},
		{"udpv6_recvmsg_entry", "udpv6_recvmsg", false}, {"udpv6_recvmsg_exit", "udpv6_recvmsg", true},
	}
	for _, a := range attach {
		var l link.Link
		var err error
		if a.ret {
			l, err = link.Kretprobe(a.fn, coll.Programs[a.prog], &link.KprobeOptions{})
		} else {
			l, err = link.Kprobe(a.fn, coll.Programs[a.prog], nil)
		}
		if err != nil {
			if strings.HasPrefix(a.fn, "udpv6") {
				continue // IPv6 disabled or built as a module that is not loaded
			}
			c.Close()
			return nil, fmt.Errorf("attach %s to %s: %w", a.prog, a.fn, err)
		}
		c.links = append(c.links, l)
	}
	return c, nil
}

func (c *Collector) Name() string       { return "ebpf" }
func (c *Collector) Confidence() string { return "high" }

// Close detaches all probes and frees the maps.
func (c *Collector) Close() {
	for _, l := range c.links {
		l.Close()
	}
	c.links = nil
	if c.coll != nil {
		c.coll.Close()
		c.coll = nil
	}
}

func addr(fam uint8, b [16]byte) netip.Addr {
	if fam == 4 {
		return netip.AddrFrom4([4]byte(b[:4]))
	}
	return netip.AddrFrom16(b).Unmap()
}

// Collect returns per-socket deltas since the previous call (first call = baseline) and evicts
// entries idle for more than a minute so the map stays small.
func (c *Collector) Collect() ([]procnet.Flow, error) {
	var (
		k     flowKey
		v     flowVal
		flows []procnet.Flow
		stale []flowKey
	)
	next := make(map[flowKey]flowVal, len(c.prev))
	now := monoNs()
	it := c.flows.Iterate()
	for it.Next(&k, &v) {
		next[k] = v
		if !c.first {
			p := c.prev[k]
			var rx, tx uint64
			if v.Rx >= p.Rx {
				rx = v.Rx - p.Rx
			}
			if v.Tx >= p.Tx {
				tx = v.Tx - p.Tx
			}
			if rx > 0 || tx > 0 {
				proto := "tcp"
				if k.Proto == 17 {
					proto = "udp"
				}
				flows = append(flows, procnet.Flow{PID: int(k.Tgid), Proto: proto,
					Local:  netip.AddrPortFrom(addr(k.Family, k.Laddr), k.Lport),
					Remote: netip.AddrPortFrom(addr(k.Family, k.Raddr), k.Rport), Rx: rx, Tx: tx})
			}
		}
		if now > v.LastNs && now-v.LastNs > uint64(time.Minute) {
			stale = append(stale, k)
		}
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	for _, s := range stale {
		_ = c.flows.Delete(s)
		delete(next, s)
	}
	c.prev, c.first = next, false
	return flows, nil
}
