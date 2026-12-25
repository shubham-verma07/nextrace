package routes

// Windows structures, kept free of build tags so their layout is checked by tests on any platform.

// sockaddrInet mirrors SOCKADDR_INET (28 bytes).
type sockaddrInet [28]byte

// mibIPForwardRow2 mirrors MIB_IPFORWARD_ROW2 (104 bytes).
type mibIPForwardRow2 struct {
	InterfaceLuid        uint64
	InterfaceIndex       uint32
	DestinationPrefix    [32]byte
	NextHop              sockaddrInet
	SitePrefixLength     uint8
	ValidLifetime        uint32
	PreferredLifetime    uint32
	Metric               uint32
	Protocol             uint32
	Loopback             uint8
	AutoconfigureAddress uint8
	Publish              uint8
	Immortal             uint8
	Age                  uint32
	Origin               uint32
}
