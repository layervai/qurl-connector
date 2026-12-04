package share

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"runtime"
	"strings"
	"testing"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"gopkg.in/yaml.v3"
)

// Names and values below are chosen to be recognizable in any output they
// leak into; no test constant is a real credential.
const (
	testProxyTokenHeader = "X-QURL-Desktop-Proxy-Token"
	testProxyTokenValue  = "runtime-secret-do-not-disclose"
)

func headeredTestRoute() LocalHTTPRoute {
	return LocalHTTPRoute{
		RouteID: "local-app", LocalIP: "127.0.0.1", LocalPort: 3000,
		ResourcePublicKey: "public-resource", ConnectorRoutingID: "routing-resource",
		RequestHeaders: map[string]string{testProxyTokenHeader: testProxyTokenValue},
	}
}

func TestLocalHTTPRouteStringRedactsHeaders(t *testing.T) {
	route := headeredTestRoute()
	group := GroupRoute{LocalHTTPRoute: route, Generation: 7}
	state := RouteState{Route: group, ProxyName: "local-app-nhp2t-r7", Phase: RouteServing}
	for _, test := range []struct {
		name  string
		value any
	}{
		{name: "route", value: route},
		{name: "route pointer", value: &route},
		{name: "group route", value: group},
		{name: "group route pointer", value: &group},
		{name: "route state", value: state},
		{name: "session group config", value: SessionGroupConfig{KnockResourceID: "knock", Routes: []LocalHTTPRoute{route}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
				formatted := fmt.Sprintf(format, test.value)
				if !strings.Contains(formatted, "RequestHeaders:[REDACTED]") {
					t.Fatalf("%s omitted the redaction marker: %s", format, formatted)
				}
				if strings.Contains(formatted, "LocalSocketPath") {
					t.Fatalf("%s marked a TCP route with a socket path: %s", format, formatted)
				}
				for _, secret := range []string{testProxyTokenHeader, testProxyTokenValue} {
					if strings.Contains(formatted, secret) {
						t.Fatalf("%s disclosed runtime request headers: %s", format, formatted)
					}
				}
				if !strings.Contains(formatted, "local-app") {
					t.Fatalf("%s lost the route identity: %s", format, formatted)
				}
			}
		})
	}
	if formatted := fmt.Sprintf("%v", group); !strings.Contains(formatted, "Generation:7") {
		t.Fatalf("group route formatting lost its generation: %s", formatted)
	}
}

func TestLocalHTTPRouteSerializationOmitsRequestHeaders(t *testing.T) {
	route := headeredTestRoute()
	for _, valueTest := range []struct {
		name  string
		value any
	}{
		{name: "route", value: route},
		{name: "group route", value: GroupRoute{LocalHTTPRoute: route, Generation: 1}},
	} {
		t.Run(valueTest.name, func(t *testing.T) {
			for _, codec := range []struct {
				name    string
				marshal func(any) ([]byte, error)
			}{
				{name: "JSON", marshal: json.Marshal},
				{name: "YAML", marshal: yaml.Marshal},
			} {
				t.Run(codec.name, func(t *testing.T) {
					encoded, err := codec.marshal(valueTest.value)
					if err != nil {
						t.Fatal(err)
					}
					for _, forbidden := range []string{"RequestHeaders", "requestheaders", testProxyTokenHeader, testProxyTokenValue} {
						if strings.Contains(string(encoded), forbidden) {
							t.Fatalf("serialization disclosed runtime request headers: %s", encoded)
						}
					}
					if !strings.Contains(string(encoded), "local-app") {
						t.Fatalf("serialization lost the route identity: %s", encoded)
					}
				})
			}
		})
	}
}

func TestValidateRequestHeadersRejectsInvalidWithoutDisclosingThem(t *testing.T) {
	tests := []struct {
		name    string
		headers map[string]string
		wantErr string
		secrets []string
	}{
		{
			name:    "invalid name",
			headers: map[string]string{"X Invalid top-secret-name": "top-secret-value"},
			wantErr: "request header name is invalid",
			secrets: []string{"top-secret-name", "top-secret-value"},
		},
		{
			name:    "empty name",
			headers: map[string]string{"": "top-secret-value"},
			wantErr: "request header name is invalid",
			secrets: []string{"top-secret-value"},
		},
		{
			name:    "carriage return and line feed",
			headers: map[string]string{"X-QURL-Share-Token": "top-secret-value\r\nX-Injected: true"},
			wantErr: "request header value is invalid",
			secrets: []string{"top-secret-value", "X-Injected"},
		},
		{
			name:    "bare line feed",
			headers: map[string]string{"X-QURL-Share-Token": "top-secret-value\n"},
			wantErr: "request header value is invalid",
			secrets: []string{"top-secret-value"},
		},
		{
			name:    "delete control byte",
			headers: map[string]string{"X-QURL-Share-Token": "top-secret-value\x7f"},
			wantErr: "request header value is invalid",
			secrets: []string{"top-secret-value"},
		},
		{
			name:    "invalid UTF-8",
			headers: map[string]string{"X-QURL-Share-Token": "top-secret-value\xff"},
			wantErr: "request header value is invalid",
			secrets: []string{"top-secret-value"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateRequestHeaders(test.headers)
			if err == nil {
				t.Fatal("invalid request headers were accepted")
			}
			if got := err.Error(); got != test.wantErr {
				t.Fatalf("validation error = %q, want fixed error %q", got, test.wantErr)
			}
			assertNoDisclosure(t, err, test.secrets...)
		})
	}
}

func TestValidateRequestHeadersAcceptsTransportSafeValues(t *testing.T) {
	for _, test := range []struct {
		name    string
		headers map[string]string
	}{
		{name: "nil map"},
		{name: "empty map", headers: map[string]string{}},
		{name: "empty value", headers: map[string]string{"X-QURL-Marker": ""}},
		{name: "horizontal tab", headers: map[string]string{"X-QURL-Metadata": "left\tright"}},
		{name: "obs text", headers: map[string]string{"X-QURL-Metadata": "café"}},
		{name: "token name characters", headers: map[string]string{"x-qurl.token_1!#$%&'*+^`|~": "value"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidateRequestHeaders(test.headers); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestValidateRequestHeadersIsDeterministic(t *testing.T) {
	headers := map[string]string{
		"A-Bad-Value": "top-secret-value\n",
		"B Bad Name":  "top-secret-value",
		"Connection":  "top-secret-value",
		"X-Duplicate": "top-secret-value",
		"x-duplicate": "second-secret-value",
	}
	const wantErr = "request header value is invalid"
	for i := 0; i < 128; i++ {
		err := ValidateRequestHeaders(headers)
		if err == nil {
			t.Fatal("multiply-invalid request headers were accepted")
		}
		if got := err.Error(); got != wantErr {
			t.Fatalf("validation pass %d returned %q, want deterministic error %q", i, got, wantErr)
		}
	}
}

func TestValidateRequestHeadersBoundsCountAndBytes(t *testing.T) {
	const (
		wantMaxHeaderCount = 16
		wantMaxHeaderBytes = 1024
		wantLimitError     = "request headers exceed runtime limits"
	)
	if maxRuntimeRequestHeaderCount != wantMaxHeaderCount || maxRuntimeRequestHeaderBytes != wantMaxHeaderBytes {
		t.Fatalf("runtime limits = %d entries, %d bytes; want %d, %d", maxRuntimeRequestHeaderCount, maxRuntimeRequestHeaderBytes, wantMaxHeaderCount, wantMaxHeaderBytes)
	}
	countHeaders := func(count int) map[string]string {
		headers := make(map[string]string, count)
		for i := 0; i < count; i++ {
			headers["X-Empty-"+string(rune('A'+i))] = ""
		}
		return headers
	}
	const aggregateName = "X-Limit"
	tests := []struct {
		name    string
		headers map[string]string
		wantErr string
	}{
		{name: "exact header count with empty values", headers: countHeaders(wantMaxHeaderCount)},
		{name: "over header count", headers: countHeaders(wantMaxHeaderCount + 1), wantErr: wantLimitError},
		{
			name:    "exact aggregate bytes",
			headers: map[string]string{aggregateName: strings.Repeat("s", wantMaxHeaderBytes-len(aggregateName))},
		},
		{
			name:    "over aggregate bytes",
			headers: map[string]string{aggregateName: strings.Repeat("s", wantMaxHeaderBytes-len(aggregateName)+1)},
			wantErr: wantLimitError,
		},
		{
			name:    "over aggregate bytes by name alone",
			headers: map[string]string{strings.Repeat("X", wantMaxHeaderBytes+1): ""},
			wantErr: wantLimitError,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateRequestHeaders(test.headers)
			if test.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Fatal("request headers over the runtime limit were accepted")
			}
			if got := err.Error(); got != test.wantErr {
				t.Fatalf("limit error = %q, want fixed error %q", got, test.wantErr)
			}
			assertNoDisclosure(t, err, aggregateName, "ssss", "XXXX")
		})
	}
}

// assertNoDisclosure fails when an error message carries any header input.
func assertNoDisclosure(t *testing.T, err error, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error disclosed request-header input: %q", err)
		}
	}
}

func TestValidateRequestHeadersRejectsCaseInsensitiveDuplicateNames(t *testing.T) {
	err := ValidateRequestHeaders(map[string]string{
		"X-QURL-Share-Token": "runtime-secret-value",
		"x-qurl-share-token": "second-secret-value",
	})
	if err == nil {
		t.Fatal("case-insensitive duplicate request header names were accepted")
	}
	const wantErr = "request header names are duplicated"
	if got := err.Error(); got != wantErr {
		t.Fatalf("validation error = %q, want fixed error %q", got, wantErr)
	}
	assertNoDisclosure(t, err, "X-QURL-Share-Token", "runtime-secret-value", "second-secret-value")
}

func TestValidateRequestHeadersRejectsReservedNames(t *testing.T) {
	for _, headerName := range []string{
		"Host",
		"Content-Length",
		"Connection",
		"Proxy-Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"TE",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade",
		"Forwarded",
		"X-Forwarded-For",
		"X-Forwarded-Host",
		"X-Forwarded-Proto",
		"X-Real-IP",
		"X-Forwarded-Port",
	} {
		for _, spelled := range []string{headerName, strings.ToLower(headerName), strings.ToUpper(headerName)} {
			t.Run(spelled, func(t *testing.T) {
				err := ValidateRequestHeaders(map[string]string{spelled: "runtime-secret-value"})
				if err == nil {
					t.Fatalf("reserved request header %q was accepted", spelled)
				}
				const wantErr = "request header name is reserved"
				if got := err.Error(); got != wantErr {
					t.Fatalf("validation error = %q, want fixed error %q", got, wantErr)
				}
				assertNoDisclosure(t, err, spelled, "runtime-secret-value")
			})
		}
	}
}

func TestRequestHeadersDigest(t *testing.T) {
	if got := RequestHeadersDigest(nil); got != "" {
		t.Fatalf("digest of nil = %q, want empty", got)
	}
	if got := RequestHeadersDigest(map[string]string{}); got != "" {
		t.Fatalf("digest of empty map = %q, want empty", got)
	}
	// The format is pinned so another process can reproduce a digest: the
	// entries as sorted len(name):len(value):name=value lines, SHA-256,
	// lowercase hex.
	sum := sha256.Sum256([]byte("1:1:A=1\n1:1:B=2\n"))
	want := hex.EncodeToString(sum[:])
	if got := RequestHeadersDigest(map[string]string{"B": "2", "A": "1"}); got != want {
		t.Fatalf("digest = %q, want %q", got, want)
	}
	base := RequestHeadersDigest(map[string]string{"X-A": "1", "X-B": "2"})
	for name, headers := range map[string]map[string]string{
		"changed value":   {"X-A": "1", "X-B": "3"},
		"changed name":    {"X-A": "1", "X-C": "2"},
		"changed case":    {"x-a": "1", "X-B": "2"},
		"dropped entry":   {"X-A": "1"},
		"added entry":     {"X-A": "1", "X-B": "2", "X-C": ""},
		"moved separator": {"X-A": "1\nX-B", "X-B": "2"},
		// Without length prefixes this value would canonicalize to the same
		// bytes as the base set.
		"separator inside value": {"X-A": "1\nX-B=2"},
	} {
		if got := RequestHeadersDigest(headers); got == base || len(got) != 64 {
			t.Fatalf("%s: digest %q did not distinguish the header set from %q", name, got, base)
		}
	}
}

// LocalHTTPRoute is not comparable with == once it carries a map, so the
// runner's change detection is a method. This guards it against a field
// added later and forgotten there: a route that differs in any field is a
// different registration.
func TestLocalHTTPRouteEqualCoversEveryField(t *testing.T) {
	base := headeredTestRoute()
	if !base.Equal(base) {
		t.Fatal("a route is not equal to itself")
	}
	typ := reflect.TypeOf(base)
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		changed := base
		changed.RequestHeaders = maps.Clone(base.RequestHeaders)
		value := reflect.ValueOf(&changed).Elem().Field(i)
		switch value.Kind() {
		case reflect.String:
			value.SetString(value.String() + "-changed")
		case reflect.Int:
			value.SetInt(value.Int() + 1)
		case reflect.Bool:
			value.SetBool(!value.Bool())
		case reflect.Map:
			value.SetMapIndex(reflect.ValueOf(testProxyTokenHeader), reflect.ValueOf("changed"))
		default:
			t.Fatalf("field %s has kind %s; teach this test how to perturb it", field.Name, value.Kind())
		}
		if base.Equal(changed) {
			t.Fatalf("equal ignores field %s", field.Name)
		}
	}
	headerless := headeredTestRoute()
	headerless.RequestHeaders = nil
	empty := headeredTestRoute()
	empty.RequestHeaders = map[string]string{}
	if !headerless.Equal(empty) || !empty.Equal(headerless) {
		t.Fatal("nil and empty request headers are the same headerless registration")
	}
	if headerless.Equal(base) {
		t.Fatal("a headerless route equals a headered one")
	}
	generation := GroupRoute{LocalHTTPRoute: base, Generation: 1}
	if generation.Equal(GroupRoute{LocalHTTPRoute: base}) {
		t.Fatal("group route equality ignores the generation")
	}
	if !generation.Equal(GroupRoute{LocalHTTPRoute: headeredTestRoute(), Generation: 1}) {
		t.Fatal("group routes with the same registration are unequal")
	}
}

func TestBuildAdmittedCommonClonesTransportEncryptionSetting(t *testing.T) {
	enabled := true
	common := &v1.ClientCommonConfig{}
	common.Transport.TLS.Enable = &enabled
	rendered, err := buildAdmittedCommon(common, groupTestAdmission(101), "")
	if err != nil {
		t.Fatal(err)
	}
	if rendered.Transport.TLS.Enable == common.Transport.TLS.Enable {
		t.Fatal("rendered TLS enablement aliases the caller-owned pointer")
	}
	*common.Transport.TLS.Enable = false
	if rendered.Transport.TLS.Enable == nil || !*rendered.Transport.TLS.Enable {
		t.Fatal("caller mutation disabled transport encryption after config rendering")
	}
}

func TestUnixHTTPRouteIsExclusiveLocalAndPrivate(t *testing.T) {
	route := headeredTestRoute()
	route.LocalIP, route.LocalPort, route.LocalSocketPath = "", 0, "/private-origin/file.sock"
	if runtime.GOOS == "windows" {
		if validateLocalHTTPRoute(route) == nil {
			t.Fatal("Windows accepted Unix origin")
		}
		return
	}
	if err := validateLocalHTTPRoute(route); err != nil {
		t.Fatal(err)
	}
	proxy := buildRouteProxy(route, "private-origin")
	options, ok := proxy.Plugin.ClientPluginOptions.(*v1.UnixDomainSocketPluginOptions)
	if !ok || proxy.Plugin.Type != v1.PluginUnixDomainSocket || options.UnixPath != route.LocalSocketPath || proxy.LocalIP != "" || proxy.LocalPort != 0 {
		t.Fatal("Unix route did not select exclusive Unix plugin transport")
	}
	if proxy.RequestHeaders.Set[testProxyTokenHeader] != testProxyTokenValue {
		t.Fatal("Unix route lost request headers")
	}
	var message msg.NewProxy
	proxy.MarshalToMsg(&message)
	encoded, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), route.LocalSocketPath) || strings.Contains(fmt.Sprintf("%#v", route), route.LocalSocketPath) {
		t.Fatal("Unix origin path escaped the local transport")
	}
	if !strings.Contains(route.String(), "LocalSocketPath:[REDACTED]") {
		t.Fatalf("Unix origin omitted the redaction marker: %s", route)
	}
	for _, marshal := range []func(any) ([]byte, error){json.Marshal, yaml.Marshal} {
		serialized, err := marshal(route)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(serialized), route.LocalSocketPath) || strings.Contains(string(serialized), "LocalSocketPath") || strings.Contains(string(serialized), "localsocketpath") {
			t.Fatal("route serialization disclosed the runtime socket")
		}
	}
	boundary := route
	boundary.LocalSocketPath = "/" + strings.Repeat("x", maxLocalSocketPathBytes-1)
	if err := validateLocalHTTPRoute(boundary); err != nil {
		t.Fatal("maximum supported socket path rejected")
	}
	for _, change := range []func(*LocalHTTPRoute){
		func(r *LocalHTTPRoute) { r.LocalIP = "127.0.0.1" },
		func(r *LocalHTTPRoute) { r.LocalPort = 8080 },
		func(r *LocalHTTPRoute) { r.LocalSocketPath = "relative.sock" },
		func(r *LocalHTTPRoute) { r.LocalSocketPath = "/a/../b" },
		func(r *LocalHTTPRoute) { r.LocalSocketPath = "/" + strings.Repeat("x", maxLocalSocketPathBytes) },
		func(r *LocalHTTPRoute) { r.LocalSocketPath = "/private/\x00.sock" },
		func(r *LocalHTTPRoute) { r.LocalSocketPath = "/private/\r.sock" },
		func(r *LocalHTTPRoute) { r.LocalSocketPath = "/private/\n.sock" },
	} {
		invalid := route
		change(&invalid)
		if err := validateLocalHTTPRoute(invalid); err == nil {
			t.Fatal("invalid Unix target accepted")
		} else if strings.Contains(err.Error(), invalid.LocalSocketPath) {
			t.Fatal("invalid Unix target path leaked")
		}
	}
}

func TestBuildVerifiedHTTPSOriginProxy(t *testing.T) {
	route := headeredTestRoute()
	route.LocalIP, route.LocalPort, route.OriginTLS = "2001:db8::1", 443, true
	proxy := buildRouteProxy(route, "verified-origin")
	options, ok := proxy.Plugin.ClientPluginOptions.(*v1.HTTP2HTTPSPluginOptions)
	if !ok || proxy.LocalIP != "" || proxy.LocalPort != 0 || !options.VerifyServerCertificate ||
		options.LocalAddr != "[2001:db8::1]:443" || options.HostHeaderRewrite != "[2001:db8::1]" {
		t.Fatalf("unexpected HTTPS proxy: %+v, options %+v", proxy, options)
	}
}
