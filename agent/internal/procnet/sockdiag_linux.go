//go:build linux

package procnet

import (
	"encoding/binary"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	sockDiagByFamily = 20
	inetDiagInfo     = 2
	tcpiBytesAcked   = 120 // offsetof(struct tcp_info, tcpi_bytes_acked)
	tcpiBytesRecv    = 128 // offsetof(struct tcp_info, tcpi_bytes_received)
)

type sockState struct {
	acked, recv uint64
}

// SockDiag is the Linux fallback collector (TCP only, see package doc).
type SockDiag struct {
	prev   map[uint64]sockState
	owners map[uint64]int
	first  bool
}

func NewSockDiag() *SockDiag {
	return &SockDiag{prev: map[uint64]sockState{}, owners: map[uint64]int{}, first: true}
}

func (s *SockDiag) Name() string       { return "sock_diag" }
func (s *SockDiag) Confidence() string { return "high" }
func (s *SockDiag) Close()             {}

type diagSock struct {
	cookie        uint64
	inode         uint64
	local, remote netip.AddrPort
	acked, recv   uint64
}

func dump(family uint8) ([]diagSock, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2})
	req := make([]byte, unix.NLMSG_HDRLEN+56)
	binary.LittleEndian.PutUint32(req[0:], uint32(len(req)))
	binary.LittleEndian.PutUint16(req[4:], sockDiagByFamily)
	binary.LittleEndian.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.LittleEndian.PutUint32(req[8:], 1)
	r := req[unix.NLMSG_HDRLEN:]
	r[0], r[1], r[2] = family, unix.IPPROTO_TCP, 1<<(inetDiagInfo-1)
	binary.LittleEndian.PutUint32(r[4:], 0xFFFFFFFF&^(1<<10)) // every state except LISTEN
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	var out []diagSock
	buf := make([]byte, 1<<16)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return out, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return out, err
		}
		for _, m := range msgs {
			switch m.Header.Type {
			case unix.NLMSG_DONE:
				return out, nil
			case unix.NLMSG_ERROR:
				return out, syscall.EINVAL
			}
			d := m.Data
			if len(d) < 72 {
				continue
			}
			ds := diagSock{
				cookie: uint64(binary.LittleEndian.Uint32(d[44:])) | uint64(binary.LittleEndian.Uint32(d[48:]))<<32,
				inode:  uint64(binary.LittleEndian.Uint32(d[68:])),
			}
			sport, dport := binary.BigEndian.Uint16(d[4:]), binary.BigEndian.Uint16(d[6:])
			var la, ra netip.Addr
			if d[0] == unix.AF_INET {
				la, ra = netip.AddrFrom4([4]byte(d[8:12])), netip.AddrFrom4([4]byte(d[24:28]))
			} else {
				la, ra = netip.AddrFrom16([16]byte(d[8:24])).Unmap(), netip.AddrFrom16([16]byte(d[24:40])).Unmap()
			}
			ds.local, ds.remote = netip.AddrPortFrom(la, sport), netip.AddrPortFrom(ra, dport)
			for off := 72; off+4 <= len(d); {
				alen := int(binary.LittleEndian.Uint16(d[off:]))
				atype := binary.LittleEndian.Uint16(d[off+2:])
				if alen < 4 || off+alen > len(d) {
					break
				}
				if atype == inetDiagInfo && alen-4 >= tcpiBytesRecv+8 {
					v := d[off+4 : off+alen]
					ds.acked = binary.LittleEndian.Uint64(v[tcpiBytesAcked:])
					ds.recv = binary.LittleEndian.Uint64(v[tcpiBytesRecv:])
				}
				off += (alen + 3) &^ 3
			}
			out = append(out, ds)
		}
	}
}

// Collect returns per-socket deltas since the previous call. The first call only sets baselines.
func (s *SockDiag) Collect() ([]Flow, error) {
	var all []diagSock
	for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
		socks, err := dump(fam)
		if err != nil && fam == unix.AF_INET {
			return nil, err
		}
		all = append(all, socks...)
	}
	next := make(map[uint64]sockState, len(all))
	var flows []Flow
	unknown := false
	for _, ds := range all {
		next[ds.cookie] = sockState{ds.acked, ds.recv}
		if s.first {
			continue
		}
		p, seen := s.prev[ds.cookie]
		var tx, rx uint64
		if seen {
			if ds.acked >= p.acked {
				tx = ds.acked - p.acked
			}
			if ds.recv >= p.recv {
				rx = ds.recv - p.recv
			}
		} else {
			tx, rx = ds.acked, ds.recv // a socket opened since the previous poll
		}
		if tx == 0 && rx == 0 {
			continue
		}
		pid, ok := s.owners[ds.inode]
		if !ok && ds.inode != 0 {
			unknown = true
		}
		flows = append(flows, Flow{PID: pid, Proto: "tcp", Local: ds.local, Remote: ds.remote, Rx: rx, Tx: tx})
	}
	if unknown {
		s.owners = inodeOwners() // refresh at most once per poll, only when needed
		for i := range flows {
			if flows[i].PID == 0 {
				for _, ds := range all {
					if ds.local == flows[i].Local && ds.remote == flows[i].Remote {
						flows[i].PID = s.owners[ds.inode]
						break
					}
				}
			}
		}
	}
	s.prev, s.first = next, false
	return flows, nil
}
