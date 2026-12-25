package share

import (
	"context"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/layervai/qurl-go/qurl"
)

// Only inspect interfaces explicitly selected for MPTCP. Kernel endpoint
// configuration belongs to the host. Never change host-wide routing here.
func nativeSources(names []string) []netip.Addr {
	var sources []netip.Addr
	for _, name := range names {
		iface, err := net.InterfaceByName(strings.TrimSpace(name))
		if err != nil || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			p, err := netip.ParsePrefix(addr.String())
			if err == nil && p.Addr().Is4() && p.Addr().IsGlobalUnicast() {
				sources = append(sources, p.Addr())
				if len(sources) == 4 {
					return sources
				}
			}
		}
	}
	return sources
}

func (a *NativeAdmitter) watchNativePaths(ad Admission, op qurl.NativeSessionOperation) {
	names := os.Getenv("QURL_MPTCP_INTERFACES")
	if runtime.GOOS != "linux" || names == "" || a.lifecycle == nil || op.ResourceID != "qurl-tunnel-server" {
		return
	}
	go func() {
		until := time.UnixMilli(op.ExpiresAtMillis)
		if expires := time.UnixMilli(ad.SessionReceipt.SessionIssuedAtMillis).Add(ad.OpenTime); expires.Before(until) {
			until = expires
		}
		ctx, cancel := context.WithDeadline(a.lifecycle, until)
		defer cancel()
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		paths := make(pathSchedule)
		interfaces := strings.Split(names, ",")
		for ctx.Err() == nil {
			if !a.pathLive(ad, op) {
				return
			}
			paths.reconcile(nativeSources(interfaces), time.Now(), func(ip netip.Addr) bool { return a.authorizePath(ctx, ad, op, ip) })
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
}

type pathSchedule map[netip.Addr]time.Time

// A zero retry time means this source has already been acknowledged.
// Disappearance removes that result so a returning interface knocks again.
func (p pathSchedule) reconcile(sources []netip.Addr, now time.Time, authorize func(netip.Addr) bool) {
	for ip := range p {
		present := false
		for _, addr := range sources {
			if addr == ip {
				present = true
				break
			}
		}
		if !present {
			delete(p, ip)
		}
	}
	for _, ip := range sources {
		if retry, ok := p[ip]; ok && (retry.IsZero() || now.Before(retry)) {
			continue
		}
		if authorize(ip) {
			p[ip] = time.Time{}
		} else {
			p[ip] = now.Add(15 * time.Second)
		}
	}
}

func (a *NativeAdmitter) pathLive(ad Admission, op qurl.NativeSessionOperation) bool {
	k := admissionKey(ad.SessionReceipt)
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	live, ok := a.live[k]
	return ok && !a.pending[k] && live.operationID == op.OperationID && sameSessionReceipt(live.receipt, ad.SessionReceipt)
}

func (a *NativeAdmitter) authorizePath(ctx context.Context, ad Admission, op qurl.NativeSessionOperation, ip netip.Addr) bool {
	unlock := a.resources.lock(ad.ResourcePublicKey)
	defer unlock()
	a.runtimeMu.RLock()
	defer a.runtimeMu.RUnlock()
	if a.closed || ctx.Err() != nil || !a.pathLive(ad, op) {
		return false
	}
	a.knockMu.Lock()
	defer a.knockMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	return qurl.AuthorizeNativePath(ctx, a.binding, a.privateKey, op, ad.SessionReceipt, ad.ResourceHost, ip, a.udpOpts...) == nil
}
