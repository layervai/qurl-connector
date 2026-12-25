package share

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/layervai/qurl-go/qurl"
)

const (
	nativeTunnelResource = "qurl-tunnel-server"
	maxNativeSources     = 4
	maxPathAttempts      = 3
)

func configuredPathInterfaces() []string {
	names := strings.TrimSpace(os.Getenv("QURL_MPTCP_INTERFACES"))
	if runtime.GOOS != "linux" || names == "" {
		return nil
	}
	return strings.Split(names, ",")
}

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
				if len(sources) == maxNativeSources {
					return sources
				}
			}
		}
	}
	return sources
}

func (a *NativeAdmitter) watchNativePaths(ad Admission, op qurl.NativeSessionOperation) {
	if len(a.pathInterfaces) == 0 || a.lifecycle == nil || op.ResourceID != nativeTunnelResource || ad.OpenTime <= 0 || ad.SessionReceipt.SessionIssuedAtMillis <= 0 {
		return
	}
	a.pathWG.Add(1)
	go func() {
		defer a.pathWG.Done()
		until := time.UnixMilli(op.ExpiresAtMillis)
		if expires := time.UnixMilli(ad.SessionReceipt.SessionIssuedAtMillis).Add(ad.OpenTime); expires.Before(until) {
			until = expires
		}
		ctx, cancel := context.WithDeadline(a.lifecycle, until)
		defer cancel()
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		paths := make(pathSchedule)
		interfaces := a.pathInterfaces
		for ctx.Err() == nil {
			if !a.pathLive(ad, op) {
				return
			}
			paths.reconcile(nativeSources(interfaces), time.Now(), func(ip netip.Addr) error { return a.authorizePath(ctx, ad, op, ip) })
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
}

type pathAttempt struct {
	retry    time.Time
	attempts int
}
type pathSchedule map[netip.Addr]pathAttempt

// A zero retry time means this source needs no further attempts.
// Disappearance removes that result so a returning interface knocks again.
func (p pathSchedule) reconcile(sources []netip.Addr, now time.Time, authorize func(netip.Addr) error) {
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
		attempt, ok := p[ip]
		if ok && (attempt.retry.IsZero() || now.Before(attempt.retry)) {
			continue
		}
		err := authorize(ip)
		attempt.attempts++
		attempt.retry = time.Time{}
		var denial *qurl.ServerDenyError
		if err != nil && attempt.attempts < maxPathAttempts && !errors.As(err, &denial) && !errors.Is(err, qurl.ErrMalformedReply) && !errors.Is(err, qurl.ErrInvalidNativeSessionOperation) {
			attempt.retry = now.Add(time.Duration(attempt.attempts) * 15 * time.Second)
		}
		p[ip] = attempt
	}
}

func (a *NativeAdmitter) pathLive(ad Admission, op qurl.NativeSessionOperation) bool {
	k := admissionKey(ad.SessionReceipt)
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	live, ok := a.live[k]
	return ok && !a.pending[k] && live.operationID == op.OperationID && sameSessionReceipt(live.receipt, ad.SessionReceipt)
}

func (a *NativeAdmitter) authorizePath(ctx context.Context, ad Admission, op qurl.NativeSessionOperation, ip netip.Addr) error {
	unlock := a.resources.lock(ad.ResourcePublicKey)
	defer unlock()
	a.runtimeMu.RLock()
	defer a.runtimeMu.RUnlock()
	if a.closed || ctx.Err() != nil || !a.pathLive(ad, op) {
		return context.Canceled
	}
	// The SDK reads immutable identity fields and the receipt endpoint only.
	// The runtime read lock prevents key destruction. No shared knock lock is needed.
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	return qurl.AuthorizeNativePath(ctx, a.binding, a.privateKey, op, ad.SessionReceipt, ad.ResourceHost, ip, a.udpOpts...)
}
