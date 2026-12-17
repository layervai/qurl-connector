package share

import (
	"crypto/tls"
	"testing"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/transport"
)

func TestManagedTunnelTrust(t *testing.T) {
	for _, protocol := range []string{"tcp", "quic"} {
		for _, host := range []string{"connect.layerv.ai", "connect.layerv.xyz", "custom.example.com"} {
			enabled := true
			cfg := &v1.ClientCommonConfig{}
			cfg.Transport.TLS.Enable = &enabled
			cfg.Transport.Protocol = protocol
			c, err := buildAdmittedCommon(cfg, Admission{ResourceHost: host + ":7000"}, "")
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Transport.TLS.VerifiedTunnelCAPEM != "" {
				t.Fatal("changed common config")
			}
			got := c.Transport.TLS
			if host == "custom.example.com" {
				if got.VerifiedTunnelCAPEM != "" {
					t.Fatal("unexpected private root")
				}
				continue
			}
			if !got.VerifyServerCertificate || got.ServerName != host || (host == "connect.layerv.ai") != (got.VerifiedTunnelCAPEM == productionTunnelCA) {
				t.Fatalf("incorrect environment for %s", host)
			}
			client := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: got.ServerName}
			if err := transport.RequireVerifiedTunnel(client, got.VerifiedTunnelCAPEM); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestRefuseManagedDowngrade(t *testing.T) {
	for _, test := range []struct {
		host    string
		enabled bool
	}{
		{"connect.layerv.ai", false}, {"connect.layerv.xyz", true}, {"example.com", true},
	} {
		cfg := &v1.ClientCommonConfig{ServerAddr: "connect.layerv.ai"}
		cfg.Transport.TLS.Enable = &test.enabled
		if _, err := buildAdmittedCommon(cfg, Admission{ResourceHost: test.host + ":7000"}, ""); err == nil {
			t.Fatal("accepted managed downgrade")
		}
	}
}
