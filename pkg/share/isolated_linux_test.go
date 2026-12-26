package share

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestManagedTarget(t *testing.T) {
	for _, target := range []string{productionTunnel + ":7000", sandboxTunnel + ":7002"} {
		if !managedTarget(target) {
			t.Fatal(target)
		}
	}
	for _, target := range []string{productionTunnel + ":443", productionTunnel + ":07000", "local:7001", "169.254.169.254:7000", productionTunnel + ".example.com:7001", productionTunnel + ":7000\n", "../" + sandboxTunnel + ":7001"} {
		if managedTarget(target) {
			t.Fatal(target)
		}
	}
}
func TestAlternateAfterFrontendLoss(t *testing.T) {
	a, b, c := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
	ips := []netip.Addr{a, b, c}
	for i, want := range []netip.Addr{a, c, a} {
		got, ok := alternate(ips, []netip.Addr{b}, i)
		if !ok || got != want {
			t.Fatal(i, got)
		}
	}
	if _, ok := alternate(ips, ips, 0); ok {
		t.Fatal("reused live address")
	}
}

func TestReceiveTCP(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	sender := os.NewFile(uintptr(pair[0]), "sender")
	defer sender.Close()
	recv := os.NewFile(uintptr(pair[1]), "receiver")
	defer recv.Close()
	ctl, err := net.FileConn(recv)
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	if err = ctl.SetDeadline(time.Now().Add(time.Second * 3)); err != nil {
		t.Fatal(err)
	}
	send := func(fds ...int) *net.TCPConn {
		if err := unix.Sendmsg(pair[0], []byte{1}, unix.UnixRights(fds...), nil, 0); err != nil {
			t.Fatal(err)
		}
		return receiveTCP(ctl.(*net.UnixConn))
	}
	if send(pair[0]) != nil || send(pair[0], pair[1]) != nil {
		t.Fatal("accepted invalid handoff")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	f, err := c.(*net.TCPConn).File()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got := send(int(f.Fd()))
	if got == nil {
		t.Fatal("missing TCP connection")
	}
	defer got.Close()
	if got.RemoteAddr().String() != l.Addr().String() {
		t.Fatal("peer changed")
	}
}
