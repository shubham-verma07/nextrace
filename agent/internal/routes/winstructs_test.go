package routes

import (
	"testing"
	"unsafe"
)

func TestMibIPForwardRow2Layout(t *testing.T) {
	if s := unsafe.Sizeof(mibIPForwardRow2{}); s != 104 {
		t.Fatalf("MIB_IPFORWARD_ROW2 size %d, want 104", s)
	}
	if o := unsafe.Offsetof(mibIPForwardRow2{}.NextHop); o != 44 {
		t.Fatalf("NextHop offset %d, want 44", o)
	}
	if o := unsafe.Offsetof(mibIPForwardRow2{}.ValidLifetime); o != 76 {
		t.Fatalf("ValidLifetime offset %d, want 76", o)
	}
}
