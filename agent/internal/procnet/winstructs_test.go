package procnet

import (
	"testing"
	"unsafe"
)

// Mirrors of the Windows structures used by estats_windows.go, checked for layout on any platform.
type estatsDataRODCheck struct {
	DataBytesOut, DataSegsOut, DataBytesIn, DataSegsIn, SegsOut, SegsIn uint64
	SoftErrors, SoftErrorReason, SndUna, SndNxt, SndMax                 uint32
	ThruBytesAcked                                                      uint64
	RcvNxt                                                              uint32
	ThruBytesReceived                                                   uint64
}

type tcp6RowOwnerPIDCheck struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

func TestWindowsStructLayouts(t *testing.T) {
	if s := unsafe.Sizeof(estatsDataRODCheck{}); s != 96 {
		t.Fatalf("TCP_ESTATS_DATA_ROD_v0 size %d, want 96", s)
	}
	if o := unsafe.Offsetof(estatsDataRODCheck{}.DataBytesIn); o != 16 {
		t.Fatalf("DataBytesIn offset %d", o)
	}
	if s := unsafe.Sizeof(tcp6RowOwnerPIDCheck{}); s != 56 {
		t.Fatalf("MIB_TCP6ROW_OWNER_PID size %d, want 56", s)
	}
}
