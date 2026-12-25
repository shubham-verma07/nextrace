//go:build linux

package procnet

import (
	"io"
	"net"
	"os"
	"testing"
)

func TestSockDiagAttributesTCPBytesToThisProcess(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			io.Copy(io.Discard, c)
			c.Close()
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sd := NewSockDiag()
	if _, err := sd.Collect(); err != nil { // baseline
		t.Skipf("sock_diag unavailable: %v", err)
	}
	payload := make([]byte, 3_000_000)
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	// wait until the peer acked everything
	var flows []Flow
	for i := 0; i < 50; i++ {
		f, err := sd.Collect()
		if err != nil {
			t.Fatal(err)
		}
		flows = append(flows, f...)
		var tx uint64
		for _, x := range flows {
			if x.Local.String() == c.LocalAddr().String() {
				tx += x.Tx
			}
		}
		if tx >= uint64(len(payload)) {
			break
		}
	}
	var tx, rx uint64
	pid := 0
	for _, x := range flows {
		if x.Local.String() == c.LocalAddr().String() {
			tx += x.Tx
			pid = x.PID
		}
		if x.Remote.String() == c.LocalAddr().String() {
			rx += x.Rx
		}
	}
	if tx != uint64(len(payload)) || rx != uint64(len(payload)) {
		t.Fatalf("client tx=%d server rx=%d, want %d", tx, rx, len(payload))
	}
	if pid != os.Getpid() {
		t.Fatalf("attributed to pid %d, want %d", pid, os.Getpid())
	}
	p, ok := LookupProc(pid)
	if !ok || p.StartMs == 0 || p.Exe == "" {
		t.Fatalf("process lookup %+v", p)
	}
}
