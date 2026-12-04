package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/spf13/cobra"

	nhpconfig "github.com/layervai/qurl-connector/pkg/config"
)

var (
	addTarget   string
	addID       string
	addNoVerify bool
)

func init() {
	addCmd.Flags().StringVar(&addTarget, "target", "", "HTTP or HTTPS origin URL (e.g. https://app.example.com)")
	addCmd.Flags().StringVar(&addID, "id", "", "Connector route id / qURL slug (3-64 lowercase letters, digits, and hyphens)")
	addCmd.Flags().BoolVar(&addNoVerify, "no-verify", false, "skip the target probe during setup (HTTPS requests still verify certificates)")
}

var addCmd = &cobra.Command{
	Use:   "add",
	Short: "Add a new service route",
	Long: `Add a new service route to the qURL Connector configuration.

Examples:
  qurl-connector add --target http://localhost:8080 --id my-app`,
	RunE: runAdd,
}

func runAdd(cmd *cobra.Command, _ []string) error {
	if strings.TrimSpace(addTarget) == "" {
		return fmt.Errorf("--target is required")
	}
	if strings.TrimSpace(addID) == "" {
		return fmt.Errorf("--id is required")
	}
	if strings.TrimSpace(addID) != addID {
		return fmt.Errorf("invalid route id: %q has leading or trailing whitespace; pass the id exactly as it should be sent as the NHP connector_id", addID)
	}

	// Validate the complete local route before touching the config file. Remote
	// resource work is deliberately absent from add; the next registered run
	// provisions with the device credential.
	host, port, targetURL, err := nhpconfig.ParseTarget(addTarget)
	if err != nil {
		return err
	}
	if err := nhpconfig.ValidateSlug(addID); err != nil {
		return fmt.Errorf("invalid route id: %w", err)
	}
	routeType := nhpconfig.RouteTypeHTTP
	if strings.HasPrefix(strings.ToLower(targetURL), "https://") {
		routeType = nhpconfig.RouteTypeHTTPS
	}

	ctx := commandContext(cmd)

	// Verify target is reachable unless --no-verify is set
	if !addNoVerify {
		addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
		dialer := &net.Dialer{Timeout: 2 * time.Second}
		dial := dialer.DialContext
		if routeType == nhpconfig.RouteTypeHTTPS {
			dial = (&tls.Dialer{NetDialer: dialer}).DialContext
		}
		conn, err := dial(ctx, "tcp", addr)
		if err != nil {
			if routeType == nhpconfig.RouteTypeHTTPS {
				fmt.Printf("Warning: HTTPS origin check for %s failed: %v. For a private CA or certificate name override, configure trusted_ca_file or tls_server_name in YAML.\n", addr, err)
			} else {
				fmt.Printf("Warning: target %s is not reachable: %v\n", addr, err)
			}
		} else {
			conn.Close()
		}
	}

	// Resolve the config path before acquiring its canonical transaction. The
	// complete read/validate/append/save cycle must stay under one lock or two
	// concurrent adds can both read the same snapshot and last-writer-win.
	cfgPath, discoverErr := nhpconfig.Discover(cfgFile)
	if discoverErr != nil {
		// No YAML config found; create a new one in the current
		// directory, or at the explicit --config path when supplied.
		cfgPath = cfgFile
		if cfgPath == "" {
			cfgPath = "qurl-proxy.yaml"
		}
	}
	route := nhpconfig.Route{
		ID:        addID,
		Type:      routeType,
		LocalIP:   host,
		LocalPort: port,
		TargetURL: targetURL,
	}

	_, err = addRouteToConfig(ctx, cfgPath, route, routeIDEnvFallback())
	if err != nil {
		return err
	}

	// Print success.
	fmt.Printf("Added route %q (%s) -> %s:%d\n", route.ID, route.Type, route.LocalIP, route.LocalPort)
	fmt.Printf("Config saved to %s\n", cfgPath)
	fmt.Println("The Connector will provision this route with its device credential on the next run.")
	fmt.Println("Restart `qurl-connector run` to provision and activate it.")
	return nil
}

func addRouteToConfig(ctx context.Context, cfgPath string, route nhpconfig.Route, fallbackID string) (*nhpconfig.Config, error) {
	lockCtx, cancel := context.WithTimeout(ctx, connectorConfigLockWaitTimeout)
	defer cancel()

	var cfg *nhpconfig.Config
	err := nhpconfig.WithFileTransactionContext(lockCtx, cfgPath, func(tx *nhpconfig.FileTransaction) error {
		exists, err := tx.Exists()
		if err != nil {
			return fmt.Errorf("inspect config: %w", err)
		}
		if exists {
			cfg, err = tx.Load()
			if err != nil {
				return fmt.Errorf("loading config: %w", err)
			}
		} else {
			// NewDefaulted seeds the same defaults Load would apply
			// (protocol, keepalive, and dial timeout), keeping a newly
			// created file readable rather than merely valid.
			cfg = nhpconfig.NewDefaulted()
		}

		// A single legacy/headless route can resolve its id from
		// QURL_CONNECTOR_ID at runtime. Honor that fallback before adding a
		// second route so the resulting config is never ambiguous.
		for i, existing := range cfg.Routes {
			existingID := routeIDWithFallback(cfg, existing, fallbackID)
			if existingID == route.ID {
				return fmt.Errorf("a route with id %q already exists", route.ID)
			}
			if existing.ID == "" && existing.CRID == "" {
				if existingID != "" {
					return fmt.Errorf("routes[%d] uses %s=%q as its single-route fallback id; set route id: %q in YAML before adding another route", i, envConnectorID, existingID, existingID)
				}
				return fmt.Errorf("routes[%d] has no id; set route id in YAML before adding another route", i)
			}
		}

		// Resource resolution stays deferred until `run`, after native UDP
		// registration has established the registered-agent identity and assigned
		// cell used by the NHP resource exchange.
		cfg.Routes = append(cfg.Routes, route)
		if err := tx.Save(cfg); err != nil {
			return fmt.Errorf("saving config: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return cfg, nil
}
