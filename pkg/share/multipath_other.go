//go:build !linux

package share

import (
	"context"
	"net"
	"net/netip"
	"time"
)

func ensurePaths(context.Context, *net.TCPConn, string, []netip.Addr, time.Time) {}

func eligibleSources([]netip.Addr) []netip.Addr { return nil }

func isolatedDial(context.Context, string, time.Duration) net.Conn { return nil }
