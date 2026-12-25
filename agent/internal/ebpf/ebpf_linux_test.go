//go:build linux

package ebpf

import (
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

func TestEBPFCountsTCPAndUDPForThisProcess(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Skipf("eBPF not usable here: %v", err)
	}
	defer c.Close()
	c.Collect() // baseline
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		s, err := ln.Accept()
		if err == nil {
			io.Copy(io.Discard, s)
			s.Close()
		}
	}()
	conn, _ := net.Dial("tcp", ln.Addr().String())
	conn.Write(make([]byte, 1_000_000))
	conn.Close()
	// short-lived UDP exchange (sock_diag would miss this entirely)
	u, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer u.Close()
	cl, _ := net.Dial("udp", u.LocalAddr().String())
	cl.Write(make([]byte, 1200))
	buf := make([]byte, 2000)
	u.SetReadDeadline(time.Now().Add(time.Second))
	u.ReadFrom(buf)
	cl.Close()
	time.Sleep(200 * time.Millisecond)
	flows, err := c.Collect()
	if err != nil {
		t.Fatal(err)
	}
	var tcpTx, tcpRx, udpTx, udpRx uint64
	for _, f := range flows {
		if f.PID != os.Getpid() {
			continue
		}
		switch f.Proto {
		case "tcp":
			tcpTx += f.Tx
			tcpRx += f.Rx
		case "udp":
			udpTx += f.Tx
			udpRx += f.Rx
		}
	}
	t.Logf("tcp tx=%d rx=%d udp tx=%d rx=%d (%d flows)", tcpTx, tcpRx, udpTx, udpRx, len(flows))
	if tcpTx != 1_000_000 || tcpRx != 1_000_000 {
		t.Fatalf("TCP accounting: tx=%d rx=%d", tcpTx, tcpRx)
	}
	if udpTx != 1200 || udpRx != 1200 {
		t.Fatalf("UDP accounting: tx=%d rx=%d", udpTx, udpRx)
	}
}

// TestKprobeProgramsPassVerifier loads (but does not attach) the kprobe variant: this proves the CO-RE
// relocations resolve against the running kernel's BTF and the verifier accepts the programs.
func TestKprobeProgramsPassVerifier(t *testing.T) {
	if err := Check(); err != nil {
		t.Skip(err)
	}
	spec, err := loadSpec()
	if err != nil {
		t.Fatal(err)
	}
	keep(spec, func(_ string, p *ebpf.ProgramSpec) bool { return p.Type == ebpf.Kprobe })
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Skipf("cannot load BPF here: %v", err)
	}
	defer coll.Close()
	if len(coll.Programs) != 11 {
		t.Fatalf("loaded %d programs", len(coll.Programs))
	}
}
