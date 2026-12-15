package agentvault

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/config"
)

func mcpGatewayBootstrapResponse() api.AgentVaultProxyBootstrapResponse {
	return api.AgentVaultProxyBootstrapResponse{
		ProxyID: "g1",
		Name:    "apps",
		Type:    api.AgentVaultProxyTypeMCPGateway,
		Config: api.AgentVaultProxyConfig{
			TrafficPolicy: TrafficPolicyBundleHosts,
			AllowedHosts:  "a.example.com",
			PollInterval:  30,
			MCP: &api.AgentVaultProxyMCPConfig{
				PublicURL:           "https://mcp.acme.com",
				AuthorizationServer: "https://app.infisical.com",
			},
		},
	}
}

func gatewayOptions(dataDir string) Options {
	return Options{DataDir: dataDir, MCP: &MCPEndpointOptions{ListenHost: "127.0.0.1"}}
}

func TestTokenTypeMismatchStopsTheStartWithTheRightCommand(t *testing.T) {
	certPEM, _, pkcs8 := caPairPEM(t)
	proxyRes := bootstrapResponse(&api.AgentVaultProxyRootCa{Certificate: certPEM, PrivateKey: pkcs8})

	for _, tc := range []struct {
		name    string
		res     api.AgentVaultProxyBootstrapResponse
		gateway bool
		want    error
	}{
		{"gateway token on the proxy", mcpGatewayBootstrapResponse(), false, errTokenIsMCPGateway},
		{"proxy token on the gateway", func() api.AgentVaultProxyBootstrapResponse {
			r := proxyRes
			r.Type = api.AgentVaultProxyTypeProxy
			return r
		}(), true, errTokenIsProxy},
		{"proxy token from a server without types on the gateway", proxyRes, true, errTokenIsProxy},
	} {
		fakeBootstrap(t, func(w http.ResponseWriter, _ int32, _ api.AgentVaultProxyBootstrapRequest) {
			_ = json.NewEncoder(w).Encode(tc.res)
		})
		if _, _, err := loadFromProxyToken("pxt", nil, tc.gateway); !errors.Is(err, tc.want) {
			t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
	if errTokenIsMCPGateway.Error() != "This token belongs to an MCP gateway. Run `infisical agent-vault mcp-gateway` with it." ||
		errTokenIsProxy.Error() != "This token belongs to a proxy. Run `infisical agent-vault proxy` with it." {
		t.Fatal("the mismatch messages changed")
	}

	fakeBootstrap(t, func(w http.ResponseWriter, _ int32, _ api.AgentVaultProxyBootstrapRequest) {
		_ = json.NewEncoder(w).Encode(proxyRes)
	})
	if _, _, err := loadFromProxyToken("pxt", nil, false); err != nil {
		t.Fatalf("a proxy token from a server without types must still start a proxy: %v", err)
	}
}

func TestBootstrapSendsTheTypeTheCommandExpects(t *testing.T) {
	certPEM, _, pkcs8 := caPairPEM(t)
	for _, tc := range []struct {
		gateway bool
		res     api.AgentVaultProxyBootstrapResponse
		want    string
	}{
		{false, bootstrapResponse(&api.AgentVaultProxyRootCa{Certificate: certPEM, PrivateKey: pkcs8}), api.AgentVaultProxyTypeProxy},
		{true, mcpGatewayBootstrapResponse(), api.AgentVaultProxyTypeMCPGateway},
	} {
		var sent string
		fakeBootstrap(t, func(w http.ResponseWriter, _ int32, req api.AgentVaultProxyBootstrapRequest) {
			sent = req.Type
			_ = json.NewEncoder(w).Encode(tc.res)
		})
		if _, _, err := loadFromProxyToken("pxt", nil, tc.gateway); err != nil {
			t.Fatalf("gateway %v: %v", tc.gateway, err)
		}
		if sent != tc.want {
			t.Fatalf("gateway %v: sent type %q, want %q", tc.gateway, sent, tc.want)
		}
	}
}

func TestBootstrapTypeMismatchStopsAtOnceAndKeepsTheSavedSettings(t *testing.T) {
	shortBootstrapRetries(t)
	certPEM, _, pkcs8 := caPairPEM(t)
	for _, tc := range []struct {
		name    string
		opts    func(dataDir string) Options
		res     api.AgentVaultProxyBootstrapResponse
		message string
		want    error
	}{
		{"gateway token on the proxy", func(dataDir string) Options { return Options{DataDir: dataDir} },
			bootstrapResponse(&api.AgentVaultProxyRootCa{Certificate: certPEM, PrivateKey: pkcs8}),
			"This token belongs to an MCP gateway. Run `infisical agent-vault mcp-gateway` with it.", errTokenIsMCPGateway},
		{"proxy token on the gateway", gatewayOptions, mcpGatewayBootstrapResponse(),
			"This token belongs to a proxy. Run `infisical agent-vault proxy` with it.", errTokenIsProxy},
	} {
		dataDir := t.TempDir()
		fakeBootstrap(t, func(w http.ResponseWriter, _ int32, _ api.AgentVaultProxyBootstrapRequest) {
			_ = json.NewEncoder(w).Encode(tc.res)
		})
		if _, err := prepareStart(tc.opts(dataDir), "pxt"); err != nil {
			t.Fatalf("%s: first start: %v", tc.name, err)
		}
		settings := filepath.Join(newTokenCache(dataDir, "pxt").dir, tokenCacheSettings)

		attempts := fakeBootstrap(t, func(w http.ResponseWriter, _ int32, _ api.AgentVaultProxyBootstrapRequest) {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"statusCode": 403, "error": proxyTypeMismatchName, "message": tc.message})
		})
		err := Start(tc.opts(dataDir), "pxt")
		if !errors.Is(err, tc.want) || err.Error() != tc.message {
			t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
		}
		if attempts.Load() != 1 {
			t.Fatalf("%s: a type mismatch was retried %d times", tc.name, attempts.Load())
		}
		if _, err := os.Stat(settings); err != nil {
			t.Fatalf("%s: a type mismatch removed the saved settings: %v", tc.name, err)
		}
	}
}

func TestMCPGatewayUnreachableSaysMCPGateway(t *testing.T) {
	shortBootstrapRetries(t)
	infisicalAnswers(t, http.StatusBadGateway)
	if err := Start(gatewayOptions(t.TempDir()), "pxt"); !errors.Is(err, errMCPGatewayBootstrapUnreachable) ||
		err.Error() != "can't reach Infisical to load this MCP gateway's settings; not serving" {
		t.Fatalf("got %v", err)
	}
}

func TestMCPGatewayStartNeedsAToken(t *testing.T) {
	if _, err := prepareStart(gatewayOptions(t.TempDir()), ""); !errors.Is(err, errMCPGatewayTokenRequired) {
		t.Fatalf("got %v", err)
	}
}

func TestMCPGatewayLoadsNoCaAndDropsTheTrafficPolicy(t *testing.T) {
	shortBootstrapRetries(t)
	fakeBootstrap(t, func(w http.ResponseWriter, _ int32, _ api.AgentVaultProxyBootstrapRequest) {
		_ = json.NewEncoder(w).Encode(mcpGatewayBootstrapResponse())
	})
	dataDir := t.TempDir()
	s, err := prepareStart(gatewayOptions(dataDir), "pxt")
	if err != nil {
		t.Fatal(err)
	}
	if s.ca != nil || s.saver == nil {
		t.Fatalf("got ca %v, saver %v", s.ca, s.saver)
	}
	if s.state.Config.TrafficPolicy != "" || s.state.Config.AllowedHosts != "" || s.state.Config.MCP.PublicURL != "https://mcp.acme.com" {
		t.Fatalf("unexpected settings: %+v", s.state.Config)
	}
	assertNoCaFiles(t, dataDir)

	infisicalAnswers(t, http.StatusBadGateway)
	cached, err := prepareStart(gatewayOptions(dataDir), "pxt")
	if err != nil {
		t.Fatalf("the saved settings were not used while Infisical was unreachable: %v", err)
	}
	if cached.ca != nil || cached.state.ProxyID != "g1" || cached.state.Config.MCP.PublicURL != "https://mcp.acme.com" {
		t.Fatalf("unexpected saved start: %+v", cached.state)
	}
	if _, err := prepareStart(Options{DataDir: dataDir}, "pxt"); err == nil {
		t.Fatal("a proxy must not start from an MCP gateway's saved settings")
	}
}

func TestMCPGatewayRefusesSettingsWithoutAPublicURL(t *testing.T) {
	res := mcpGatewayBootstrapResponse()
	res.Config.MCP = nil
	fakeBootstrap(t, func(w http.ResponseWriter, _ int32, _ api.AgentVaultProxyBootstrapRequest) {
		_ = json.NewEncoder(w).Encode(res)
	})
	_, _, err := loadFromProxyToken("pxt", nil, true)
	if err == nil || err.Error() != "Infisical sent no MCP gateway settings. Check that SITE_URL is set to an https:// address on the Infisical server, and that --domain points at that Infisical" {
		t.Fatalf("an MCP gateway without a public URL got %v", err)
	}
}

func TestMCPGatewayStartNamesWhatIsWrongWithItsSettings(t *testing.T) {
	res := mcpGatewayBootstrapResponse()
	res.Config.MCP.PublicURL = "http://mcp.acme.com"
	fakeBootstrap(t, func(w http.ResponseWriter, _ int32, _ api.AgentVaultProxyBootstrapRequest) {
		_ = json.NewEncoder(w).Encode(res)
	})
	_, _, err := loadFromProxyToken("pxt", nil, true)
	if err == nil || err.Error() != "the MCP gateway can't use its settings in Infisical because its public URL isn't an https origin without a path" {
		t.Fatalf("an MCP gateway with an http public URL got %v", err)
	}
}

func assertNoCaFiles(t *testing.T, dir string) {
	t.Helper()
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && (d.Name() == caKeyFile || d.Name() == caCertFile) {
			t.Fatalf("an MCP gateway wrote a certificate authority: %s", path)
		}
		return nil
	})
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestMCPGatewayServesOnlyTheMCPListener(t *testing.T) {
	var rejected atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/agent-vault/proxy/bootstrap":
			_ = json.NewEncoder(w).Encode(mcpGatewayBootstrapResponse())
		case "/v1/agent-vault/proxy/heartbeat":
			if rejected.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"no"}`))
				return
			}
			res := mcpGatewayBootstrapResponse()
			res.Config.PollInterval = 1
			_ = json.NewEncoder(w).Encode(api.AgentVaultHeartbeatResponse{Config: res.Config})
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(srv.Close)
	prev := config.INFISICAL_URL
	config.INFISICAL_URL = srv.URL
	t.Cleanup(func() { config.INFISICAL_URL = prev })

	dataDir := t.TempDir()
	forwardPort, mcpPort := freePort(t), freePort(t)
	opts := Options{
		Port:    forwardPort,
		DataDir: dataDir,
		MCP:     &MCPEndpointOptions{Port: mcpPort, ListenHost: "127.0.0.1"},
	}
	done := make(chan error, 1)
	go func() { done <- Start(opts, "pxt") }()

	prm := "http://127.0.0.1:" + strconv.Itoa(mcpPort) + prmPath
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get(prm)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("discovery answered %d", resp.StatusCode)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the MCP listener never answered: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	if conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(forwardPort)); err == nil {
		conn.Close()
		t.Fatal("an MCP gateway opened the forward proxy's port")
	}
	assertNoCaFiles(t, dataDir)
	if _, err := os.Stat(filepath.Join(newTokenCache(dataDir, "pxt").dir, tokenCacheSettings)); err != nil {
		t.Fatalf("the settings were not saved: %v", err)
	}

	rejected.Store(true)
	select {
	case err := <-done:
		if !errors.Is(err, errMCPGatewayTokenRejected) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the MCP gateway kept running after its token was rejected")
	}
}

func TestMCPGatewayHeartbeatWarnsOnceAboutUnusableSettings(t *testing.T) {
	var body atomic.Value
	body.Store(`{"config":{"pollInterval":30,"mcp":{"publicUrl":"http://mcp.acme.com","authorizationServer":"https://app.infisical.com"}}}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	t.Cleanup(srv.Close)
	prev := config.INFISICAL_URL
	config.INFISICAL_URL = srv.URL
	t.Cleanup(func() { config.INFISICAL_URL = prev })
	logs := captureLogs(t)

	current := ProxyConfig{PollInterval: 30, MCP: MCPConfig{PublicURL: "https://mcp.acme.com", AuthorizationServer: "https://app.infisical.com"}}
	ps := &proxyServer{opts: Options{ProxyToken: func() string { return "tok" }, MCP: &MCPEndpointOptions{}}, config: current}
	ps.cache = newSessionCache(&stubResolver{err: errSessionGone}, ps.pollInterval)

	ps.tick(nil)
	ps.tick(nil)
	const badURL = "the MCP gateway can't use its settings in Infisical because its public URL isn't an https origin without a path, so the MCP gateway keeps its current ones."
	if n := strings.Count(logs.String(), badURL); n != 1 {
		t.Fatalf("warned %d times about the public URL:\n%s", n, logs.String())
	}
	if got := ps.currentConfig(); got != current {
		t.Fatalf("unusable settings were applied: %+v", got)
	}

	body.Store(`{"config":{"pollInterval":30,"mcp":null}}`)
	ps.tick(nil)
	if !strings.Contains(logs.String(), "Infisical sent no MCP gateway settings, so the MCP gateway keeps its current ones. Check that SITE_URL is set to an https:// address on the Infisical server") {
		t.Fatalf("no warning about missing settings:\n%s", logs.String())
	}
}
