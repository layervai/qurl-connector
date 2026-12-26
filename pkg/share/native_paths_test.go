package share

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/layervai/qurl-go/qurl"
)

func TestNativePathChanges(t *testing.T) {
	p := pathSchedule{}
	now := time.Now()
	a, b := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
	calls := map[netip.Addr]int{}
	knock := func(ip netip.Addr) error {
		calls[ip]++
		if ip == b && calls[ip] == 1 {
			return context.DeadlineExceeded
		}
		return nil
	}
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

func TestNativePathRetryBound(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{{&qurl.ServerDenyError{}, 1}, {qurl.ErrMalformedReply, 1}, {context.DeadlineExceeded, maxPathAttempts}} {
		p := pathSchedule{}
		calls := 0
		for i := range 6 {
			p.reconcile([]netip.Addr{netip.MustParseAddr("192.0.2.1")}, time.Now().Add(time.Duration(i)*time.Minute), func(netip.Addr) error { calls++; return tc.err })
		}
		if calls != tc.want {
			t.Fatalf("got %d calls, want %d", calls, tc.want)
		}
	}
}

func TestNativePathLifetime(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a := &NativeAdmitter{lifecycle: ctx, pathInterfaces: []string{"no-such-interface"}}
	ad := Admission{OpenTime: time.Minute, SessionReceipt: qurl.NativeSessionReceipt{SessionID: 1, SessionIssuedAtMillis: time.Now().UnixMilli()}}
	op := qurl.NativeSessionOperation{OperationID: "current", ResourceID: nativeTunnelResource, ExpiresAtMillis: time.Now().Add(time.Minute).UnixMilli()}
	k := admissionKey(ad.SessionReceipt)
	a.live = map[nativeAdmissionKey]nativeLiveAdmission{k: {operationID: op.OperationID, receipt: ad.SessionReceipt}}
	if !a.pathLive(ad, op) {
		t.Fatal("missing live receipt")
	}
	stale := op
	stale.OperationID = "previous"
	if a.pathLive(ad, stale) {
		t.Fatal("wrong operation")
	}
	a.pending = map[nativeAdmissionKey]bool{k: true}
	if a.pathLive(ad, op) {
		t.Fatal("retiring session")
	}
	delete(a.pending, k)
	a.watchNativePaths(ad, op)
	cancel()
	a.pathWG.Wait()
}

func TestDefaultInterfaces(t *testing.T) {
	routes := "Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 0 3 0 0 2 00000000\nbridge 00000000 0 3 0 0 2 0000FFFF\neth0 00000000 0 3 0 0 3 00000000\nwlan0 00000000 0 3 0 0 3 00000000\nshort"
	got := defaultInterfaces(routes)
	if len(got) != 2 || got[0] != "eth0" || got[1] != "wlan0" {
		t.Fatal(got)
	}
}

func TestNativePathDeniedNeverEligible(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.12")
	paths := make(pathSchedule)
	paths.reconcile([]netip.Addr{ip}, time.Now(), func(netip.Addr) error { return qurl.ErrMalformedReply })
	if paths[ip].authorized {
		t.Fatal("failed knock admitted")
	}
	paths.reconcile(nil, time.Now(), nil)
	paths.reconcile([]netip.Addr{ip}, time.Now(), func(netip.Addr) error { return nil })
	if !paths[ip].authorized {
		t.Fatal("accepted knock ignored")
	}
}
