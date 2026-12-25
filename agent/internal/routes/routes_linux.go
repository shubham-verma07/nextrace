//go:build linux

package routes

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"nextrace/agent/internal/model"
)

// Lookup performs RTM_GETROUTE for dst (the kernel applies `ip rule` policy routing).
func Lookup(dst netip.Addr) Result {
	dst = dst.Unmap()
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return Result{}
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return Result{}
	}
	family, alen := byte(unix.AF_INET), 4
	if dst.Is6() {
		family, alen = unix.AF_INET6, 16
	}
	attrLen := 4 + alen
	total := unix.NLMSG_HDRLEN + unix.SizeofRtMsg + attrLen
	b := make([]byte, total)
	binary.LittleEndian.PutUint32(b[0:], uint32(total))
	binary.LittleEndian.PutUint16(b[4:], unix.RTM_GETROUTE)
	binary.LittleEndian.PutUint16(b[6:], unix.NLM_F_REQUEST)
	binary.LittleEndian.PutUint32(b[8:], 1)
	rt := b[unix.NLMSG_HDRLEN:]
	rt[0], rt[1] = family, byte(alen*8)
	a := rt[unix.SizeofRtMsg:]
	binary.LittleEndian.PutUint16(a[0:], uint16(attrLen))
	binary.LittleEndian.PutUint16(a[2:], unix.RTA_DST)
	copy(a[4:], dst.AsSlice())
	if err := unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return Result{}
	}
	buf := make([]byte, 8192)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return Result{}
	}
	msgs, err := syscall.ParseNetlinkMessage(buf[:n])
	if err != nil {
		return Result{}
	}
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			continue
		}
		res := Result{OK: true}
		for _, at := range attrs {
			switch at.Attr.Type {
			case unix.RTA_OIF:
				if len(at.Value) >= 4 {
					res.IfIndex = int(binary.LittleEndian.Uint32(at.Value))
				}
			case unix.RTA_GATEWAY:
				if g, ok := netip.AddrFromSlice(at.Value); ok {
					res.Gateway = g.Unmap()
				}
			}
		}
		return res
	}
	return Result{}
}

// Table returns the main IPv4/IPv6 routing tables for inventory (classification uses Lookup).
func Table() []model.Route {
	var out []model.Route
	if f, err := os.Open("/proc/net/route"); err == nil {
		sc := bufio.NewScanner(f)
		sc.Scan()
		for sc.Scan() {
			x := strings.Fields(sc.Text())
			if len(x) < 8 {
				continue
			}
			dst, gw, mask := hexIP4(x[1]), hexIP4(x[2]), hexIP4(x[7])
			ones, _ := net.IPMask(mask.AsSlice()).Size()
			metric, _ := strconv.Atoi(x[6])
			r := model.Route{Dst: fmt.Sprintf("%s/%d", dst, ones), Dev: x[0], Metric: metric}
			if !gw.IsUnspecified() {
				r.Gateway = gw.String()
			}
			out = append(out, r)
		}
		f.Close()
	}
	if f, err := os.Open("/proc/net/ipv6_route"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() && len(out) < 256 {
			x := strings.Fields(sc.Text())
			if len(x) < 10 || x[9] == "lo" {
				continue
			}
			dst, plen, gw := hexIP6(x[0]), x[1], hexIP6(x[4])
			p, _ := strconv.ParseInt(plen, 16, 32)
			metric, _ := strconv.ParseInt(x[5], 16, 64)
			r := model.Route{Dst: fmt.Sprintf("%s/%d", dst, p), Dev: x[9], Metric: int(metric)}
			if gw.IsValid() && !gw.IsUnspecified() {
				r.Gateway = gw.String()
			}
			out = append(out, r)
		}
		f.Close()
	}
	return out
}

func hexIP4(h string) netip.Addr {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 4 {
		return netip.IPv4Unspecified()
	}
	return netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]}) // little-endian in /proc
}

func hexIP6(h string) netip.Addr {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 16 {
		return netip.Addr{}
	}
	return netip.AddrFrom16([16]byte(b))
}
