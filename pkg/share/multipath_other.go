//go:build !linux

package share

import (
	"context"
	"net"
	"net/netip"
	"time"
)

func ensurePaths(context.Context, *net.TCPConn, string, []netip.Addr, time.Time) {}
