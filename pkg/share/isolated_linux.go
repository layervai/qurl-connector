package share

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const pathSocket = "/run/qurl-paths.sock"

func managedTarget(target string) bool {
	host, p, err := net.SplitHostPort(target)
	return err == nil && (host == productionTunnel || host == sandboxTunnel) && (p == "7000" || p == "7001" || p == "7002")
}

// The service retains a duplicate for path maintenance only. Closing the
// control channel releases that duplicate even if the CLI exits abruptly.
type isolatedConn struct {
	net.Conn
	control net.Conn
}

func (c *isolatedConn) Close() error {
	_ = c.control.Close()
	return c.Conn.Close()
}

func isolatedDial(ctx context.Context, target string, keepAlive time.Duration) net.Conn {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil
	}
	target = net.JoinHostPort(tunnelName(host), port)
	if !managedTarget(target) || os.Getenv("QURL_MPTCP_INTERFACES") != "" {
		return nil
	}
	fi, err := os.Lstat(pathSocket)
	if err != nil || fi.Mode()&os.ModeSocket == 0 || userspacePM() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", pathSocket)
	if err != nil {
		slog.Debug("isolated service unavailable", "error", err)
		return nil
	}
	control := conn.(*net.UnixConn)
	success := false
	defer func() {
		if !success {
			slog.Debug("isolated TCP handoff failed, retrying direct dial")
			_ = control.Close()
		}
	}()
	deadline, _ := ctx.Deadline()
	if control.SetDeadline(deadline) != nil {
		return nil
	}
	if _, err = fmt.Fprintln(control, target); err != nil {
		return nil
	}
	tcp := receiveTCP(control)
	if tcp == nil {
		return nil
	}
	if keepAlive != 0 {
		if err = tcp.SetKeepAliveConfig(net.KeepAliveConfig{Enable: keepAlive > 0, Idle: keepAlive}); err != nil {
			_ = tcp.Close()
			return nil
		}
	}
	success = true
	return &isolatedConn{tcp, control}
}

func receiveTCP(control *net.UnixConn) *net.TCPConn {
	buf := make([]byte, unix.CmsgSpace(4))
	_, n, _, _, err := control.ReadMsgUnix(make([]byte, 1), buf)
	if err != nil {
		return nil
	}
	msgs, err := unix.ParseSocketControlMessage(buf[:n])
	if err != nil || len(msgs) != 1 {
		return nil
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
		return nil
	}
	f := os.NewFile(uintptr(fds[0]), "qurl-tunnel")
	defer f.Close()
	conn, err := net.FileConn(f)
	if err != nil {
		return nil
	}
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		_ = conn.Close()
		return nil
	}
	return tcp
}

// The system service gets the connected Unix stream from systemd.
// The caller can select a managed endpoint, never an arbitrary IP or port.
func ServeTunnelSocket(input *os.File) error {
	conn, err := net.FileConn(input)
	if err != nil {
		return err
	}
	defer conn.Close()
	control, ok := conn.(*net.UnixConn)
	if !ok || !userspacePM() {
		return errors.New("missing isolated path manager")
	}
	if err = control.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	line, err := bufio.NewReader(io.LimitReader(control, 64)).ReadString('\n')
	if err != nil {
		return err
	}
	target := strings.TrimSuffix(line, "\n")
	if !managedTarget(target) {
		return errors.New("unknown tunnel endpoint")
	}
	host, port, _ := net.SplitHostPort(target)
	data, err := os.ReadFile("/run/qurl-paths/" + host)
	if err != nil {
		return err
	}
	var ips []netip.Addr
	for _, line := range strings.Fields(string(data)) {
		ip, e := netip.ParseAddr(line)
		if e == nil && ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() {
			ips = append(ips, ip)
		}
	}
	if len(ips) < 2 {
		return errors.New("no alternate frontend")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1800*time.Millisecond)
	defer cancel()
	d := net.Dialer{Timeout: 800 * time.Millisecond}
	d.SetMultipathTCP(true)
	var c net.Conn
	for _, ip := range ips {
		c, err = d.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), port))
		if err == nil {
			break
		}
	}
	if err != nil {
		return err
	}
	defer c.Close()
	tcp := c.(*net.TCPConn)
	if ok, _ := tcp.MultipathTCP(); !ok {
		return errors.New("no MPTCP")
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return err
	}
	var sendErr error
	if err = raw.Control(func(fd uintptr) { _, _, sendErr = control.WriteMsgUnix([]byte{1}, unix.UnixRights(int(fd)), nil) }); err != nil {
		return err
	}
	if sendErr != nil {
		return sendErr
	}
	if err = control.SetDeadline(time.Time{}); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() { _, _ = control.Read(make([]byte, 1)); close(done) }()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	failures := 0
	for i := 0; ; i++ {
		token, _, e := tunnelInfo(tcp)
		if e == nil {
			locals, remotes := subflowIPs(tcp)
			if len(locals) > 1 {
				failures = 0
				tick.Reset(5 * time.Second)
			}
			if len(locals) == 1 {
				if next, ok := alternate(ips, remotes, i); ok {
					port := tcp.RemoteAddr().(*net.TCPAddr).AddrPort().Port()
					if err := addSubflow(token, locals[0], 0, netip.AddrPortFrom(next, port)); err != nil {
						slog.Debug("isolated subflow request failed", "error", err)
						// MP_JOIN may precede the first authenticated FRP bytes.
						// Retry early startup failures before backing off.
						failures++
						switch failures {
						case 1:
							tick.Reset(time.Second)
						case 2:
							tick.Reset(5 * time.Second)
						default:
							tick.Reset(time.Minute)
						}
					}
				}
			}
		}
		select {
		case <-done:
			return nil
		case <-tick.C:
		}
	}
}

// Skip addresses still on the socket, including a surviving secondary
// after the initial frontend goes away.
func alternate(ips, active []netip.Addr, attempt int) (netip.Addr, bool) {
	var candidates []netip.Addr
	for _, ip := range ips {
		if !slices.Contains(active, ip) {
			candidates = append(candidates, ip)
		}
	}
	if len(candidates) == 0 {
		return netip.Addr{}, false
	}
	return candidates[attempt%len(candidates)], true
}
