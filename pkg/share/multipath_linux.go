package share

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Linux UAPI linux/mptcp.h and linux/mptcp_pm.h.
const (
	pmGetAddr       = 3
	addrFlags       = 6
	subflowFlag     = 2
	pmCreateSubflow = 10
	pmLocal         = 1
	pmRemote        = 6
	pmToken         = 4
	addrFamily      = 1
	addrID          = 2
	addrIPv4        = 3
	addrPort        = 5
)

// Read the fixed Linux UAPI prefixes. Control keeps the file descriptor
// alive only during getsockopt, never across DNS or netlink operations.
func mptcpOption(c *net.TCPConn, opt uintptr, data []byte) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	n := uint32(len(data))
	var errno unix.Errno
	err = raw.Control(func(fd uintptr) {
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, 284, opt, uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(&n)), 0)
	})
	if err != nil {
		return 0, err
	}
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

func tunnelInfo(c *net.TCPConn) (uint32, byte, error) {
	var info [16]byte
	n, err := mptcpOption(c, 1, info[:])
	if err != nil {
		return 0, 0, err
	}
	if n < 16 || binary.NativeEndian.Uint32(info[8:12])&3 != 2 {
		return 0, 0, unix.ENOTCONN
	}
	return binary.NativeEndian.Uint32(info[12:]), info[0], nil
}

// MPTCP_SUBFLOW_ADDRS returns pairs of sockaddr_storage. Request just
// enough bytes to read each local and remote IPv4 address.
func subflowIPs(c *net.TCPConn) ([]netip.Addr, []netip.Addr) {
	const header, size = 16, 136
	var data [header + 3*size]byte
	binary.NativeEndian.PutUint32(data[:], header)
	binary.NativeEndian.PutUint32(data[12:], size)
	n, err := mptcpOption(c, 3, data[:])
	if err != nil || n < header || n > len(data) {
		return nil, nil
	}
	var local, remote []netip.Addr
	for offset := header; offset+size <= n; offset += size {
		b := data[offset : offset+size]
		if binary.NativeEndian.Uint16(b) != unix.AF_INET || binary.NativeEndian.Uint16(b[128:]) != unix.AF_INET {
			return nil, nil
		}
		local = append(local, netip.AddrFrom4([4]byte(b[4:8])))
		remote = append(remote, netip.AddrFrom4([4]byte(b[132:136])))
	}
	return local, remote
}

func subflowAttrs(token uint32, local netip.Addr, id byte, dest netip.AddrPort) ([]byte, error) {
	a := netlink.NewAttributeEncoder()
	a.Uint32(pmToken, token)
	a.Nested(pmLocal, func(e *netlink.AttributeEncoder) error {
		e.Uint16(addrFamily, unix.AF_INET)
		e.Uint8(addrID, id)
		e.Bytes(addrIPv4, local.AsSlice())
		return nil
	})
	a.Nested(pmRemote, func(e *netlink.AttributeEncoder) error {
		e.Uint16(addrFamily, unix.AF_INET)
		e.Bytes(addrIPv4, dest.Addr().AsSlice())
		e.Uint16(addrPort, dest.Port())
		return nil
	})
	return a.Encode()
}
func addSubflow(token uint32, local netip.Addr, id byte, dest netip.AddrPort) error {
	msg, err := subflowAttrs(token, local, id, dest)
	if err != nil {
		return err
	}
	nc, err := genetlink.Dial(nil)
	if err != nil {
		return err
	}
	defer nc.Close()
	if err = nc.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	family, err := nc.GetFamily("mptcp_pm")
	if err != nil {
		return err
	}
	_, err = nc.Execute(genetlink.Message{Header: genetlink.Header{Command: pmCreateSubflow, Version: family.Version}, Data: msg}, family.ID, netlink.Request|netlink.Acknowledge)
	return err
}

// With the kernel path manager, an unrelated second default route is
// insufficient reason to open a grant. Only admit configured subflow
// endpoints while the original source is still available.
func eligibleSources(sources []netip.Addr) []netip.Addr {
	if userspacePM() {
		return sources
	}
	nc, err := genetlink.Dial(nil)
	if err != nil {
		return nil
	}
	defer nc.Close()
	if nc.SetDeadline(time.Now().Add(time.Second)) != nil {
		return nil
	}
	family, err := nc.GetFamily("mptcp_pm")
	if err != nil {
		return nil
	}
	messages, err := nc.Execute(genetlink.Message{Header: genetlink.Header{Command: pmGetAddr, Version: family.Version}}, family.ID, netlink.Request|netlink.Dump)
	if err != nil {
		return nil
	}
	var allowed []netip.Addr
	for _, m := range messages {
		d, err := netlink.NewAttributeDecoder(m.Data)
		if err != nil {
			continue
		}
		for d.Next() {
			if d.Type() != pmLocal {
				continue
			}
			var ip netip.Addr
			var flags uint32
			d.Nested(func(a *netlink.AttributeDecoder) error {
				for a.Next() {
					switch a.Type() {
					case addrIPv4:
						ip, _ = netip.AddrFromSlice(a.Bytes())
					case addrFlags:
						flags = a.Uint32()
					}
				}
				return a.Err()
			})
			if d.Err() == nil && flags&subflowFlag != 0 && slices.Contains(sources, ip) {
				allowed = append(allowed, ip)
			}
		}
	}
	return allowed
}

func userspacePM() bool {
	pm, _ := os.ReadFile("/proc/sys/net/mptcp/pm_type")
	return strings.TrimSpace(string(pm)) == "1"
}

// The path manager is a network namespace setting. Never change it on
// a shared host. The kernel can still manage its own endpoints there.
func ensurePaths(ctx context.Context, c *net.TCPConn, host string, allowed []netip.Addr, now time.Time) {
	local := c.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	remote := c.RemoteAddr().(*net.TCPAddr).AddrPort()
	if !local.Is4() || host == "" {
		return
	}
	if !userspacePM() {
		return
	}
	token, extra, err := tunnelInfo(c)
	if err != nil || extra >= 2 || (extra > 0 && len(allowed) == 0) {
		return
	}
	locals, remotes := subflowIPs(c)
	if len(locals) == 0 {
		return
	}
	src, id := local, byte(0)
	if len(allowed) > 0 {
		for _, a := range allowed {
			if slices.Contains(locals, a) {
				return
			}
		}
		src = allowed[0]
		id = 1
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return
	}
	var others []netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.Is4() && ip.IsGlobalUnicast() && !slices.Contains(remotes, ip) && !ip.IsPrivate() {
			others = append(others, ip)
		}
	}
	if len(others) == 0 {
		return
	}

	dest := others[(now.Unix()/15)%int64(len(others))]
	if current, n, err := tunnelInfo(c); err == nil && current == token && n == extra && ctx.Err() == nil {
		if err := addSubflow(token, src, id, netip.AddrPortFrom(dest, remote.Port())); err != nil {
			slog.Debug("MPTCP subflow request failed", "error", err)
		}
	}
}
