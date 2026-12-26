package share

import (
	"net/netip"
	"testing"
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
