//go:build windows

package netif

import (
	"fmt"
	"net"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"nextrace/agent/internal/model"
)

var (
	iphlpapi        = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIfTable2 = iphlpapi.NewProc("GetIfTable2")
	procFreeMib     = iphlpapi.NewProc("FreeMibTable")
)

// Read returns the interface inventory and 64-bit counters from GetIfTable2.
func Read() (Snapshot, error) {
	var table unsafe.Pointer
	if r, _, _ := procGetIfTable2.Call(uintptr(unsafe.Pointer(&table))); r != 0 {
		return Snapshot{}, fmt.Errorf("GetIfTable2: error %d", r)
	}
	defer procFreeMib.Call(uintptr(table))
	n := *(*uint32)(table)
	rows := unsafe.Slice((*mibIfRow2)(unsafe.Add(table, 8)), n)
	byIndex := map[int]net.Interface{}
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			byIndex[i.Index] = i
		}
	}
	snap := Snapshot{Counters: map[string]model.Counters{}}
	for i := range rows {
		r := &rows[i]
		alias := windows.UTF16ToString(r.Alias[:])
		desc := windows.UTF16ToString(r.Description[:])
		typ, counted := winType(r.Type, r.InterfaceAndOperStatusFlags, alias, desc)
		if typ == "virtual" && r.InterfaceAndOperStatusFlags&flagFilter != 0 {
			continue // NDIS filter instances duplicate the real adapter's counters
		}
		name := alias
		if name == "" {
			name = desc
		}
		if _, dup := snap.Counters[name]; dup {
			name = fmt.Sprintf("%s#%d", name, r.InterfaceIndex)
		}
		mac := ""
		if l := int(r.PhysicalAddressLength); l == 6 {
			hw := net.HardwareAddr(r.PhysicalAddress[:l])
			mac = strings.ToLower(hw.String())
		}
		state := "down"
		if r.OperStatus == 1 {
			state = "up"
		}
		var addrs []string
		if ni, ok := byIndex[int(r.InterfaceIndex)]; ok {
			if as, err := ni.Addrs(); err == nil {
				for _, a := range as {
					addrs = append(addrs, a.String())
				}
			}
		}
		snap.Infos = append(snap.Infos, model.IfInfo{
			Name: name, Index: int(r.InterfaceIndex), Description: desc, MAC: mac, Type: typ, Counted: counted, State: state,
			SpeedMbps: int64(r.ReceiveLinkSpeed / 1_000_000), MTU: int(r.Mtu), Addresses: addrs,
		})
		snap.Counters[name] = model.Counters{RxBytes: r.InOctets, TxBytes: r.OutOctets, RxPackets: r.InUcastPkts + r.InNUcastPkts,
			TxPackets: r.OutUcastPkts + r.OutNUcastPkts}
	}
	return snap, nil
}
