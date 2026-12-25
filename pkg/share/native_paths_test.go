package share

import (
	"net/netip"
	"testing"
	"time"
)

func TestNativePathChanges(t *testing.T) {
	p := pathSchedule{}
	now := time.Now()
	a, b := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
	calls := map[netip.Addr]int{}
	knock := func(ip netip.Addr) bool { calls[ip]++; return ip == a || calls[ip] > 1 }
	p.reconcile([]netip.Addr{a, a}, now, knock)
	p.reconcile([]netip.Addr{a, b}, now, knock)
	p.reconcile([]netip.Addr{b}, now.Add(2*time.Second), knock)
	if calls[a] != 1 || calls[b] != 1 {
		t.Fatal(calls)
	}
	p.reconcile([]netip.Addr{a, b}, now.Add(16*time.Second), knock)
	p.reconcile([]netip.Addr{a, b}, now.Add(time.Minute), knock)
	if calls[a] != 2 || calls[b] != 2 {
		t.Fatal(calls)
	}
}
