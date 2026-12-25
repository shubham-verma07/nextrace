//go:build windows

package routes

import (
	"encoding/binary"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"

	"nextrace/agent/internal/model"
)

var (
	iphlpapi          = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetBestRoute2 = iphlpapi.NewProc("GetBestRoute2")
)

func toSockaddr(a netip.Addr) sockaddrInet {
	var s sockaddrInet
	if a.Is4() {
		binary.LittleEndian.PutUint16(s[0:], windows.AF_INET)
		b := a.As4()
		copy(s[4:8], b[:])
	} else {
		binary.LittleEndian.PutUint16(s[0:], windows.AF_INET6)
		b := a.As16()
		copy(s[8:24], b[:])
	}
	return s
}

func fromSockaddr(s sockaddrInet) netip.Addr {
	switch binary.LittleEndian.Uint16(s[0:]) {
	case windows.AF_INET:
		return netip.AddrFrom4([4]byte(s[4:8]))
	case windows.AF_INET6:
		return netip.AddrFrom16([16]byte(s[8:24]))
	}
	return netip.Addr{}
}

// Lookup asks GetBestRoute2 which interface and next hop Windows would use (honours split tunnels).
func Lookup(dst netip.Addr) Result {
	dst = dst.Unmap()
	d := toSockaddr(dst)
	var row mibIPForwardRow2
	var src sockaddrInet
	r, _, _ := procGetBestRoute2.Call(0, 0, 0, uintptr(unsafe.Pointer(&d)), 0, uintptr(unsafe.Pointer(&row)), uintptr(unsafe.Pointer(&src)))
	if r != 0 {
		return Result{}
	}
	res := Result{OK: true, IfIndex: int(row.InterfaceIndex)}
	if gw := fromSockaddr(row.NextHop); gw.IsValid() && !gw.IsUnspecified() {
		res.Gateway = gw
	}
	return res
}

// Table is not collected on Windows yet (classification uses Lookup per destination).
func Table() []model.Route { return nil }
