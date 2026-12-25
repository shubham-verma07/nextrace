//go:build windows

package procnet

import (
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi                       = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable        = iphlpapi.NewProc("GetExtendedTcpTable")
	procSetPerTcpConnectionEStats  = iphlpapi.NewProc("SetPerTcpConnectionEStats")
	procGetPerTcpConnectionEStats  = iphlpapi.NewProc("GetPerTcpConnectionEStats")
	procSetPerTcp6ConnectionEStats = iphlpapi.NewProc("SetPerTcp6ConnectionEStats")
	procGetPerTcp6ConnectionEStats = iphlpapi.NewProc("GetPerTcp6ConnectionEStats")
)

const (
	tcpTableOwnerPIDAll     = 5
	tcpConnectionEstatsData = 1
	stateEstablished        = 5
)

// MIB_TCPROW_OWNER_PID / MIB_TCP6ROW_OWNER_PID
type tcpRowOwnerPID struct {
	State, LocalAddr, LocalPort, RemoteAddr, RemotePort, OwningPID uint32
}
type tcp6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

// MIB_TCPROW (for the EStats calls) and MIB_TCP6ROW
type tcpRow struct{ State, LocalAddr, LocalPort, RemoteAddr, RemotePort uint32 }
type tcp6Row struct {
	State         uint32
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
}

// TCP_ESTATS_DATA_RW_v0 / TCP_ESTATS_DATA_ROD_v0
type estatsDataRW struct{ EnableCollection uint8 }
type estatsDataROD struct {
	DataBytesOut, DataSegsOut, DataBytesIn, DataSegsIn, SegsOut, SegsIn uint64
	SoftErrors, SoftErrorReason, SndUna, SndNxt, SndMax                 uint32
	ThruBytesAcked                                                      uint64
	RcvNxt                                                              uint32
	ThruBytesReceived                                                   uint64
}

func port(p uint32) uint16 { return uint16(p>>8&0xff | p<<8&0xff00) }

type connKey struct {
	local, remote netip.AddrPort
	pid           uint32
}

// EStats is the Windows collector: TCP extended statistics per connection (needs Administrator /
// LocalSystem). Collection is enabled per connection when first seen, so bytes exchanged before that
// moment are not attributed (they remain in "(unattributed)").
type EStats struct {
	prev  map[connKey][2]uint64
	first bool
}

func NewEStats() *EStats { return &EStats{prev: map[connKey][2]uint64{}, first: true} }

func (e *EStats) Name() string       { return "estats" }
func (e *EStats) Confidence() string { return "high" }
func (e *EStats) Close()             {}

func table(family uint32) []byte {
	var size uint32
	procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(family), tcpTableOwnerPIDAll, 0)
	for i := 0; i < 3 && size > 0; i++ {
		buf := make([]byte, size+4096)
		size = uint32(len(buf))
		r, _, _ := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), tcpTableOwnerPIDAll, 0)
		if r == 0 {
			return buf[:size]
		}
	}
	return nil
}

// Collect returns per-connection deltas since the previous call.
func (e *EStats) Collect() ([]Flow, error) {
	next := map[connKey][2]uint64{}
	var flows []Flow
	add := func(k connKey, in, out uint64) {
		next[k] = [2]uint64{in, out}
		if e.first {
			return
		}
		p := e.prev[k]
		var rx, tx uint64
		if in >= p[0] {
			rx = in - p[0]
		}
		if out >= p[1] {
			tx = out - p[1]
		}
		if rx > 0 || tx > 0 {
			flows = append(flows, Flow{PID: int(k.pid), Proto: "tcp", Local: k.local, Remote: k.remote, Rx: rx, Tx: tx})
		}
	}
	if b := table(windows.AF_INET); len(b) >= 4 {
		n := binary.LittleEndian.Uint32(b)
		rows := unsafe.Slice((*tcpRowOwnerPID)(unsafe.Pointer(&b[4])), n)
		for _, r := range rows {
			if r.State != stateEstablished {
				continue
			}
			row := tcpRow{r.State, r.LocalAddr, r.LocalPort, r.RemoteAddr, r.RemotePort}
			rw := estatsDataRW{EnableCollection: 1}
			procSetPerTcpConnectionEStats.Call(uintptr(unsafe.Pointer(&row)), tcpConnectionEstatsData, uintptr(unsafe.Pointer(&rw)), 0, unsafe.Sizeof(rw), 0)
			var rod estatsDataROD
			ret, _, _ := procGetPerTcpConnectionEStats.Call(uintptr(unsafe.Pointer(&row)), tcpConnectionEstatsData, 0, 0, 0, 0, 0, 0,
				uintptr(unsafe.Pointer(&rod)), 0, unsafe.Sizeof(rod))
			if ret != 0 {
				continue
			}
			la := netip.AddrFrom4(*(*[4]byte)(unsafe.Pointer(&r.LocalAddr)))
			ra := netip.AddrFrom4(*(*[4]byte)(unsafe.Pointer(&r.RemoteAddr)))
			add(connKey{netip.AddrPortFrom(la, port(r.LocalPort)), netip.AddrPortFrom(ra, port(r.RemotePort)), r.OwningPID}, rod.DataBytesIn, rod.DataBytesOut)
		}
	}
	if b := table(windows.AF_INET6); len(b) >= 4 {
		n := binary.LittleEndian.Uint32(b)
		rows := unsafe.Slice((*tcp6RowOwnerPID)(unsafe.Pointer(&b[4])), n)
		for _, r := range rows {
			if r.State != stateEstablished {
				continue
			}
			row := tcp6Row{r.State, r.LocalAddr, r.LocalScopeID, r.LocalPort, r.RemoteAddr, r.RemoteScopeID, r.RemotePort}
			rw := estatsDataRW{EnableCollection: 1}
			procSetPerTcp6ConnectionEStats.Call(uintptr(unsafe.Pointer(&row)), tcpConnectionEstatsData, uintptr(unsafe.Pointer(&rw)), 0, unsafe.Sizeof(rw), 0)
			var rod estatsDataROD
			ret, _, _ := procGetPerTcp6ConnectionEStats.Call(uintptr(unsafe.Pointer(&row)), tcpConnectionEstatsData, 0, 0, 0, 0, 0, 0,
				uintptr(unsafe.Pointer(&rod)), 0, unsafe.Sizeof(rod))
			if ret != 0 {
				continue
			}
			la, ra := netip.AddrFrom16(r.LocalAddr).Unmap(), netip.AddrFrom16(r.RemoteAddr).Unmap()
			add(connKey{netip.AddrPortFrom(la, port(r.LocalPort)), netip.AddrPortFrom(ra, port(r.RemotePort)), r.OwningPID}, rod.DataBytesIn, rod.DataBytesOut)
		}
	}
	e.prev, e.first = next, false
	return flows, nil
}

// LookupProc returns image name, path and creation time for a PID.
func LookupProc(pid int) (Proc, bool) {
	if pid == 0 {
		return Proc{Name: "System Idle Process"}, true
	}
	if pid == 4 {
		return Proc{Name: "System"}, true
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return Proc{}, false
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	exe := ""
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &size) == nil {
		exe = windows.UTF16ToString(buf[:size])
	}
	var c, x, k, u windows.Filetime
	var start int64
	if windows.GetProcessTimes(h, &c, &x, &k, &u) == nil {
		start = c.Nanoseconds() / 1e6
	}
	name := strings.TrimSuffix(filepath.Base(exe), ".exe")
	if name == "" || name == "." {
		name = "pid " + itoa(pid)
	}
	return Proc{Name: name, Exe: exe, StartMs: start}, true
}

func itoa(i int) string {
	var b [20]byte
	n := len(b)
	for i > 0 || n == len(b) {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	return string(b[n:])
}
