package share

import (
	"context"
	"net"
	"sync/atomic"
	"time"

	frpclient "github.com/fatedier/frp/client"
	v1 "github.com/fatedier/frp/pkg/config/v1"
)

// Each admission tracks only its own live FRP control socket. A new login
// replaces the pointer. No process-wide dial settings or address registry.
type tunnelSocket struct{ current atomic.Pointer[net.TCPConn] }

func (s *tunnelSocket) connector(ctx context.Context, cfg *v1.ClientCommonConfig) frpclient.Connector {
	if s == nil || cfg.Transport.TCPMux == nil || !*cfg.Transport.TCPMux {
		return frpclient.NewConnector(ctx, cfg)
	}
	d := &net.Dialer{Timeout: time.Duration(cfg.Transport.DialServerTimeout) * time.Second, KeepAlive: time.Duration(cfg.Transport.DialServerKeepAlive) * time.Second}
	d.SetMultipathTCP(true)
	return frpclient.NewConnectorWithTCPDialer(ctx, cfg, func(ctx context.Context, target string) (net.Conn, error) {
		s.current.Store(nil)
		if isolated := isolatedDial(ctx, target, d.KeepAlive); isolated != nil {
			return isolated, nil
		}
		c, err := d.DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, err
		}
		if tcp, ok := c.(*net.TCPConn); ok {
			if active, _ := tcp.MultipathTCP(); active {
				s.current.Store(tcp)
			}
		}
		return c, nil
	})
}
