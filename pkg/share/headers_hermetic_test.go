package share

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

type hermeticOriginTLS int

const (
	hermeticPlainOrigin hermeticOriginTLS = iota
	hermeticClassicalOrigin
	hermeticMLDSAOrigin
)

// Exercise the actual TLS connection, NewProxy registration and HTTP request
// path. Fake session tests alone cannot establish that the origin gets the token.
func TestHermeticRuntimeHeadersReachOnlyTheirOrigin(t *testing.T) {
	testHermeticRuntimeHeadersReachOnlyTheirOrigin(t, false, hermeticPlainOrigin)
}

func TestHermeticVerifiedHTTPSOrigin(t *testing.T) {
	testHermeticRuntimeHeadersReachOnlyTheirOrigin(t, false, hermeticClassicalOrigin)
}

func TestHermeticVerifiedMLDSAHTTPSOrigin(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=1")
	testHermeticRuntimeHeadersReachOnlyTheirOrigin(t, false, hermeticMLDSAOrigin)
}

func TestHermeticUnixOriginHeadersAndMissingOrigin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix file origin is not supported on Windows")
	}
	testHermeticRuntimeHeadersReachOnlyTheirOrigin(t, true, hermeticPlainOrigin)
}

func testHermeticRuntimeHeadersReachOnlyTheirOrigin(t *testing.T, privateOrigin bool, originTLS hermeticOriginTLS, pipeListeners ...net.Listener) {
	tlsOrigin := originTLS != hermeticPlainOrigin
	var pair tls.Certificate
	if originTLS == hermeticMLDSAOrigin {
		pair = newHermeticMLDSACertificate(t)
	} else {
		certificate := httptest.NewTLSServer(http.NotFoundHandler())
		pair = certificate.TLS.Certificates[0]
		certificate.Close()
	}
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for path, block := range map[string]*pem.Block{
		certPath: {Type: "CERTIFICATE", Bytes: pair.Certificate[0]},
		keyPath:  {Type: "PRIVATE KEY", Bytes: key},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var expected atomic.Value
	var originRequests atomic.Int64
	var originHost string
	expected.Store("first-token")
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originRequests.Add(1)
		if r.Header.Get(testProxyTokenHeader) != expected.Load().(string) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if tlsOrigin && (r.TLS == nil || r.TLS.CurveID != tls.X25519MLKEM768 || r.TLS.ServerName != "example.com" ||
			r.Host != originHost) {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, "protected-file")
	}))
	var socketPath string
	// Keep the former TCP preview port bound until the occupant takes it, so no
	// other process can claim it mid-test.
	var previewListener net.Listener
	if privateOrigin {
		previewListener = origin.Listener
		t.Cleanup(func() { _ = previewListener.Close() })
		if len(pipeListeners) > 0 {
			origin.Listener = pipeListeners[0]
			socketPath = origin.Listener.Addr().String()
		} else {
			socketDir, err := os.MkdirTemp("/tmp", "qo-") // macOS t.TempDir paths can exceed sun_path.
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
			socketPath = filepath.Join(socketDir, "f.sock")
			listener, err := net.Listen("unix", socketPath)
			if err != nil {
				t.Fatal(err)
			}
			origin.Listener = listener
		}
	}
	if tlsOrigin {
		originHost = net.JoinHostPort("example.com", strconv.Itoa(origin.Listener.Addr().(*net.TCPAddr).Port))
		origin.TLS = &tls.Config{
			Certificates:     []tls.Certificate{pair},
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		}
		origin.StartTLS()
	} else {
		origin.Start()
	}
	defer origin.Close()
	sibling := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(testProxyTokenHeader) != "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, "sibling")
	}))
	defer sibling.Close()
	originClient := &http.Client{Timeout: time.Second}
	originURL := origin.URL
	if tlsOrigin {
		originClient.Transport = origin.Client().Transport
	}
	if privateOrigin {
		originURL = "http://localhost/"
		originClient.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if len(pipeListeners) > 0 {
				return DialLocalPipe(ctx, socketPath)
			}
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
		}}
	}
	response, err := originClient.Get(originURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatal("origin accepted a request without its token")
	}
	port := reserveHermeticPort(t)
	plugin := newHermeticQRTSPlugin(t)
	serverConfig := hermeticFRPSConfig(port, port, "example.test", plugin.server.URL)
	serverConfig.Transport.TLS.CertFile = certPath
	serverConfig.Transport.TLS.KeyFile = keyPath
	server := startHermeticFRPSFromConfig(t, serverConfig)
	defer func() { _ = server.Close() }()
	common := &v1.ClientCommonConfig{}
	enabled := true
	common.Transport.TLS.Enable = &enabled
	common.Transport.TLS.TrustedCaFile = certPath
	common.Transport.TLS.ServerName = "example.com" // httptest's certificate name
	common.Log.Level = "error"
	if err := common.Complete(); err != nil {
		t.Fatal(err)
	}
	factory, err := NewFRPSessionGroupFactory(FRPGroupFactoryConfig{Common: common, ReadyPoll: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	admission := groupTestAdmission(101)
	admission.ResourceHost = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	admission.OpenTime = 5 * time.Minute
	admitter := &hermeticAdmitter{admissions: []Admission{admission}}
	routes := groupTestRoutes("alpha", "beta")
	if privateOrigin {
		if len(pipeListeners) > 0 {
			routes[0].LocalPipeName = socketPath
		} else {
			routes[0].LocalSocketPath = socketPath
		}
		routes[0].LocalIP, routes[0].LocalPort = "", 0
	} else {
		routes[0].LocalPort = origin.Listener.Addr().(*net.TCPAddr).Port
		if tlsOrigin {
			routes[0].OriginTLS, routes[0].OriginCAFile = true, certPath
			routes[0].OriginServerName = "example.com"
		}
	}
	routes[0].RequestHeaders = map[string]string{testProxyTokenHeader: "first-token"}
	routes[1].LocalPort = sibling.Listener.Addr().(*net.TCPAddr).Port
	// Unknown issuers and wrong names must fail before any route can serve.
	for _, unknownIssuer := range []bool{true, false} {
		wrongName := cloneCommon(common)
		if unknownIssuer {
			wrongName.Transport.TLS.TrustedCaFile = ""
		} else {
			wrongName.Transport.TLS.ServerName = "untrusted.example.test"
		}
		untrusted, err := NewFRPSessionGroupFactory(FRPGroupFactoryConfig{Common: wrongName})
		if err != nil {
			t.Fatal(err)
		}
		session, err := untrusted.Start(context.Background(), admission, groupRoutesOf(routes))
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-session.Done():
			if session.Err() == nil {
				t.Fatal("untrusted TLS session ended without an error")
			}
			for _, state := range session.RouteStates() {
				if state.Phase == RouteServing {
					t.Fatal("untrusted TLS session registered a route")
				}
			}
		case <-session.Ready():
			t.Fatal("untrusted TLS session served a route")
		case <-time.After(5 * time.Second):
			t.Fatal("untrusted TLS session did not fail")
		}
	}
	runner, err := NewSessionGroupRunner(SessionGroupConfig{
		KnockResourceID: admission.KnockResourceID, ResourcePublicKey: admission.ResourcePublicKey,
		Routes: routes, Admitter: admitter, Sessions: factory,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- runner.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case _ = <-result:
		case <-time.After(10 * time.Second):
			t.Error("header session did not stop")
		}
	}()
	assertProtectedRequest := func() {
		t.Helper()
		request, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Host = "routing-alpha.example.test"
		request.Header.Set(testProxyTokenHeader, "forged-client-token")
		client := &http.Client{Timeout: time.Second}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if readErr != nil || response.StatusCode != http.StatusOK || string(body) != "protected-file" {
			t.Fatalf("protected request did not use the configured token: status=%d read=%v", response.StatusCode, readErr)
		}
	}
	pollHermeticRoute(t, port, "routing-alpha.example.test", "protected-file", result)
	assertProtectedRequest()
	pollHermeticRoute(t, port, "routing-beta.example.test", "sibling", result)
	expected.Store("replacement-token")
	routes[0].RequestHeaders = map[string]string{testProxyTokenHeader: "replacement-token"}
	if err := runner.SetRoutes(ctx, routes); err != nil {
		t.Fatal(err)
	}
	pollHermeticRoute(t, port, "routing-alpha.example.test", "protected-file", result)
	pollHermeticRoute(t, port, "routing-beta.example.test", "sibling", result)
	// After registration converges, every request must use the replacement.
	// Do not retry through a stale proxy's unauthorized response here.
	for range 10 {
		assertProtectedRequest()
	}
	if tlsOrigin {
		routes[0].OriginCAFile = filepath.Base(certPath)
		if err := runner.SetRoutes(ctx, routes); err == nil {
			t.Fatal("accepted a relative CA file path")
		}
		if runtime.GOOS != "windows" {
			writableCA := filepath.Join(dir, "writable-ca.pem")
			if err := os.WriteFile(writableCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(writableCA, 0o662); err != nil {
				t.Fatal(err)
			}
			routes[0].OriginCAFile = writableCA
			if err := runner.SetRoutes(ctx, routes); err == nil {
				t.Fatal("accepted a CA file writable by other users")
			}
		}
		assertProtectedRequest()
		untrusted := newHermeticMLDSACertificate(t)
		untrustedCA := filepath.Join(dir, "untrusted-ca.pem")
		if err := os.WriteFile(untrustedCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: untrusted.Certificate[0]}), 0o600); err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Timeout: time.Second}
		request, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Host = "routing-alpha.example.test"
		for _, invalid := range []struct {
			name, caFile, serverName string
		}{
			{"wrong trust root", untrustedCA, "example.com"},
			{"wrong certificate name", certPath, "wrong.example"},
		} {
			// Start each rejection check from a working route.
			routes[0].OriginCAFile = certPath
			routes[0].OriginServerName = "example.com"
			if err := runner.SetRoutes(ctx, routes); err != nil {
				t.Fatal(err)
			}
			pollHermeticRoute(t, port, "routing-alpha.example.test", "protected-file", result)
			routes[0].OriginCAFile = invalid.caFile
			routes[0].OriginServerName = invalid.serverName
			if err := runner.SetRoutes(ctx, routes); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				before := originRequests.Load()
				response, err := client.Do(request)
				if err == nil {
					_ = response.Body.Close()
					if response.StatusCode == http.StatusBadGateway {
						if originRequests.Load() != before {
							t.Fatalf("request with %s reached the origin", invalid.name)
						}
						break
					}
				}
				if time.Now().After(deadline) {
					t.Fatalf("%s did not return Bad Gateway", invalid.name)
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
	}
	if privateOrigin {
		origin.Close()
		// Reuse the former TCP preview port while the real FRP client remains
		// alive. No request (including its private headers) may reach this app.
		var occupantRequests atomic.Int64
		occupant := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			occupantRequests.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, "unrelated-app")
		}))
		_ = occupant.Listener.Close()
		occupant.Listener = previewListener
		occupant.Start()
		defer occupant.Close()
		for range 10 {
			request, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/", nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Host = "routing-alpha.example.test"
			response, err := (&http.Client{Timeout: time.Second}).Do(request)
			if err == nil {
				_ = response.Body.Close()
				if response.StatusCode < 400 || response.StatusCode > 599 {
					t.Fatalf("missing private origin returned nonfailure status: %d", response.StatusCode)
				}
			}
		}
		if got := occupantRequests.Load(); got != 0 {
			t.Fatalf("missing private origin forwarded %d requests to the TCP occupant", got)
		}
		pollHermeticRoute(t, port, "routing-beta.example.test", "sibling", result)
	}
	if got := admitter.admissionCount(); got != 1 {
		t.Fatalf("token replacement used %d admissions, want one", got)
	}
}

func newHermeticMLDSACertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	profile := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"example.com"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, profile, profile, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.SignatureAlgorithm != x509.MLDSA65 {
		t.Fatal("expected ML-DSA-65")
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}
