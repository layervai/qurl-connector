package share

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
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
	if runtime.GOOS != "linux" || strings.EqualFold(names, "off") {
		return nil
	}
	if names == "" {
		return []string{"*"}
	}
	return strings.Split(names, ",")
}

func defaultInterfaces(routes string) []string {
	var names []string
	for line := range strings.Lines(routes) {
		fields := strings.Fields(line)
		if len(fields) >= 8 && fields[1] == "00000000" && fields[7] == "00000000" && !slices.Contains(names, fields[0]) {
			names = append(names, fields[0])
		}
	}
	return names
}

// Re-enumerate on every pass so a network added after login is visible.
// Ignore loopback and interfaces without a default route.
func nativeSources(names []string) []netip.Addr {
	if len(names) == 1 && names[0] == "*" {
		data, _ := os.ReadFile("/proc/net/route")
		names = defaultInterfaces(string(data))
	}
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
		host, _, _ := net.SplitHostPort(ad.ResourceHost)
		var last *net.TCPConn
		var next time.Time
		for ctx.Err() == nil {
			if !a.pathLive(ad, op) {
				return
			}
			if ad.socket != nil {
				c := ad.socket.current.Load()
				if c != nil {
					if c != last {
						last = c
						next = time.Time{}
					}
					local := c.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
					sources := nativeSources(interfaces)
					if len(interfaces) == 1 && interfaces[0] == "*" && len(sources) > 1 && slices.Contains(sources, local) {
						sources = eligibleSources(sources)
					}
					sources = slices.DeleteFunc(sources, func(addr netip.Addr) bool { return addr == local })
					now := time.Now()
					paths.reconcile(sources, now, func(ip netip.Addr) error { return a.authorizePath(ctx, ad, op, ip) })
					if !now.Before(next) && ctx.Err() == nil && a.pathLive(ad, op) {
						allowed := slices.DeleteFunc(sources, func(ip netip.Addr) bool { return !paths[ip].authorized })
						ensurePaths(ctx, c, host, allowed, now)
						next = now.Add(15 * time.Second)
					}
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
}

type pathAttempt struct {
	retry      time.Time
	attempts   int
	authorized bool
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
		attempt.authorized = err == nil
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
