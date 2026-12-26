package share

import (
	_ "embed"
	"errors"
	"strings"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

// Only public CA certificates are embedded. Rotate these before the issuers
// change. Neither root is available to HTTP origins or the system trust pool.
var (
	//go:embed trust/connect-live.crt
	productionTunnelCA string
	//go:embed trust/connect-test.crt
	sandboxTunnelCA string
)

const (
	productionTunnel = "connect.layerv.ai"
	sandboxTunnel    = "connect.layerv.xyz"
)

func tunnelName(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// Bind the admitted target to the environment before sending the knock token.
// Keep self-hosted FRP deployments on their configured trust policy.
func requireManagedTunnel(c *v1.ClientCommonConfig, host string) error {
	name := tunnelName(host)
	configured := tunnelName(c.ServerAddr)
	if (configured == productionTunnel || configured == sandboxTunnel) && configured != name {
		return errors.New("managed Connector admission changed the tunnel host")
	}
	var root string
	switch name {
	case productionTunnel:
		root = productionTunnelCA
	case sandboxTunnel:
		root = sandboxTunnelCA
	default:
		return nil
	}
	cfg := &c.Transport.TLS
	if !tlsEnabled(c) || root == "" || cfg.TrustedCaFile != "" || (cfg.ServerName != "" && tunnelName(cfg.ServerName) != name) {
		return errors.New("managed Connector requires verified TLS with its assigned server name and CA")
	}
	cfg.ServerName = name
	cfg.VerifyServerCertificate = true
	cfg.VerifiedTunnelCAPEM = root
	return nil
}
