package netif

// mibIfRow2 mirrors the Windows MIB_IF_ROW2 structure (netioapi.h). It lives in a file without a
// build tag so its size can be checked by tests on any platform (unsafe.Sizeof is the same on
// windows/amd64 and linux/amd64 because the layout only depends on the architecture).
type mibIfRow2 struct {
	InterfaceLuid               uint64
	InterfaceIndex              uint32
	InterfaceGUID               [16]byte
	Alias                       [257]uint16
	Description                 [257]uint16
	PhysicalAddressLength       uint32
	PhysicalAddress             [32]byte
	PermanentPhysicalAddress    [32]byte
	Mtu                         uint32
	Type                        uint32
	TunnelType                  uint32
	MediaType                   uint32
	PhysicalMediumType          uint32
	AccessType                  uint32
	DirectionType               uint32
	InterfaceAndOperStatusFlags uint8
	OperStatus                  uint32
	AdminStatus                 uint32
	MediaConnectState           uint32
	NetworkGUID                 [16]byte
	ConnectionType              uint32
	TransmitLinkSpeed           uint64
	ReceiveLinkSpeed            uint64
	InOctets                    uint64
	InUcastPkts                 uint64
	InNUcastPkts                uint64
	InDiscards                  uint64
	InErrors                    uint64
	InUnknownProtos             uint64
	InUcastOctets               uint64
	InMulticastOctets           uint64
	InBroadcastOctets           uint64
	OutOctets                   uint64
	OutUcastPkts                uint64
	OutNUcastPkts               uint64
	OutDiscards                 uint64
	OutErrors                   uint64
	OutUcastOctets              uint64
	OutMulticastOctets          uint64
	OutBroadcastOctets          uint64
	OutQLen                     uint64
}

const (
	ifTypeEthernet = 6
	ifTypePPP      = 23
	ifTypeLoopback = 24
	ifTypeVirtual  = 53
	ifTypeWifi     = 71
	ifTypeTunnel   = 131
	ifTypeWWAN     = 243
	ifTypeWWAN2    = 244

	flagHardware = 0x01
	flagFilter   = 0x02
)

// winType maps a MIB_IF_ROW2 to an interface type and whether it is a counted physical uplink.
func winType(ifType uint32, flags uint8, alias, desc string) (string, bool) {
	hw := flags&flagHardware != 0 && flags&flagFilter == 0
	switch {
	case ifType == ifTypeLoopback:
		return "loopback", false
	case ifType == ifTypeTunnel || ifType == ifTypePPP || LooksLikeVPN(desc) || LooksLikeVPN(alias):
		return "vpn", false
	case ifType == ifTypeWifi && hw:
		return "wifi", true
	case (ifType == ifTypeWWAN || ifType == ifTypeWWAN2) && hw:
		return "cellular", true
	case ifType == ifTypeEthernet && hw:
		return "ethernet", true
	}
	return "virtual", false
}
