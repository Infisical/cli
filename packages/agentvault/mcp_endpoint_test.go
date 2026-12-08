package agentvault

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
)

const (
	mcpTestRealToken = "real-upstream-token"
	mcpTestSession   = "av-session-1"
)

// A fake MCP server. modern answers 2026-07-28 requests; otherwise it is a legacy server that wants initialize and
// a session id, and answers a modern request the way the TypeScript SDK does, with a plain 400.
type fakeMCPServer struct {
	server *httptest.Server
	modern bool
	tools  []map[string]any

	mu       sync.Mutex
	requests []fakeMCPRequest
	sessions int
	// Set to make the next tools/call stream progress first.
	streamProgress bool
	// Added to the streamed progress note, to make it as large as a test needs.
	progressPadding string
	callResult      map[string]any
	status          int
	// The legacy session the server still knows; empty accepts any.
	liveSession string
	// Set for a server that takes no credential.
	noAuth bool
	// Set for a 2026-07-28 server that refuses a call without the Mcp-Param headers its tool names.
	requireParamHeaders bool
	// How long a tools/call runs, silently, before it answers.
	callDelay time.Duration
	// Called on each DELETE before it is answered.
	onDelete func()
}

type fakeMCPRequest struct {
	method string
	header http.Header
	body   map[string]any
}

func newFakeMCPServer(t *testing.T, modern bool) *fakeMCPServer {
	t.Helper()
	f := &fakeMCPServer{modern: modern, tools: []map[string]any{
		{"name": "create_issue", "description": "Create an issue", "inputSchema": map[string]any{"type": "object"}},
		{"name": "search", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{
			"team": map[string]any{"type": "string", "x-mcp-header": "Team"},
		}}},
	}}
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeMCPServer) host() string { return strings.TrimPrefix(f.server.URL, "https://") }

func (f *fakeMCPServer) seen() []fakeMCPRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeMCPRequest(nil), f.requests...)
}

func (f *fakeMCPServer) methods() []string {
	var out []string
	for _, r := range f.seen() {
		out = append(out, r.method)
	}
	return out
}

func (f *fakeMCPServer) serve(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	raw, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(raw, &body)
	method, _ := body["method"].(string)
	if r.Method == http.MethodDelete {
		method = "DELETE"
	}
	f.mu.Lock()
	f.requests = append(f.requests, fakeMCPRequest{method: method, header: r.Header.Clone(), body: body})
	status, onDelete := f.status, f.onDelete
	f.mu.Unlock()
	if method == "DELETE" && onDelete != nil {
		onDelete()
	}
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	if !f.noAuth && r.Header.Get("Authorization") != "Bearer "+mcpTestRealToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	params, _ := body["params"].(map[string]any)
	meta, _ := params["_meta"].(map[string]any)
	_, modernRequest := meta[mcpMetaProtocolVersion]
	if f.modern {
		if !modernRequest {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(jsonrpcErrorBody(nil, mcpHeaderMismatch, "missing _meta", nil))
			return
		}
	} else {
		switch {
		case method == "initialize":
			f.mu.Lock()
			f.sessions++
			id := fmt.Sprintf("upstream-session-%d", f.sessions)
			f.mu.Unlock()
			w.Header().Set(mcpSessionIDHeader, id)
			f.mu.Lock()
			if f.liveSession != "" {
				f.liveSession = id
			}
			f.mu.Unlock()
			writeFakeReply(w, body["id"], map[string]any{"protocolVersion": mcpLatestLegacyVersion, "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "fake"}})
			return
		case modernRequest || r.Header.Get(mcpSessionIDHeader) == "":
			// What the TypeScript SDK answers.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","error":{"code":-32000,"message":"Bad Request: No valid session ID provided"},"id":null}`))
			return
		case f.liveSessionGone(r.Header.Get(mcpSessionIDHeader)):
			w.WriteHeader(http.StatusNotFound)
			return
		case method == "notifications/initialized" || method == "notifications/cancelled" || method == "DELETE":
			w.WriteHeader(http.StatusAccepted)
			return
		}
	}
	switch method {
	case "tools/list":
		writeFakeReply(w, body["id"], map[string]any{"tools": f.tools})
	case "tools/call":
		args, _ := params["arguments"].(map[string]any)
		if f.modern && f.requireParamHeaders && params["name"] == "search" && args["team"] != nil && r.Header.Get("Mcp-Param-Team") == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(jsonrpcErrorBody(json.RawMessage(strconv.Quote(body["id"].(string))), mcpHeaderMismatch, "Mcp-Param-Team is required", nil))
			return
		}
		if f.callDelay > 0 {
			select {
			case <-time.After(f.callDelay):
			case <-r.Context().Done():
				return
			}
		}
		result := f.callResult
		if result == nil {
			result = map[string]any{"content": []map[string]any{{"type": "text", "text": "done"}}}
		}
		if f.streamProgress {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			token := meta["progressToken"]
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", marshalJSONRPC(map[string]any{"jsonrpc": "2.0", "method": "notifications/progress", "params": map[string]any{"progressToken": token, "progress": 1, "message": f.progressPadding}}))
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", marshalJSONRPC(map[string]any{"jsonrpc": "2.0", "id": body["id"], "result": result}))
			return
		}
		writeFakeReply(w, body["id"], result)
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write(jsonrpcErrorBody(nil, jsonrpcMethodNotFound, "unknown", nil))
	}
}

func (f *fakeMCPServer) liveSessionGone(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.liveSession != "" && f.liveSession != id
}

func writeFakeReply(w http.ResponseWriter, id any, result any) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(marshalJSONRPC(map[string]any{"jsonrpc": "2.0", "id": id, "result": result}))
}

// Resolves every token to one oauth session, or to the one sessions names for it, or fails with err.
type mcpTestResolver struct {
	mu        sync.Mutex
	services  []*resolvedService
	err       error
	expiresAt *time.Time
	calls     int
	grant     *sessionLogGrant
	client    *api.AgentVaultSessionClient
	sessions  map[string]string
}

func (r *mcpTestResolver) resolve(token string, _ *sessionLogGrant) (*resolveResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if r.err != nil {
		return nil, r.err
	}
	client := r.client
	if client == nil {
		client = &api.AgentVaultSessionClient{ID: "https://claude.ai/oauth/mcp-oauth-client-metadata", Name: "Claude", Host: ptr("claude.ai"), Key: ptr("claude")}
	}
	sessionID := mcpTestSession
	if named, ok := r.sessions[token]; ok {
		sessionID = named
	}
	return &resolveResult{
		SessionID:  sessionID,
		ExpiresAt:  r.expiresAt,
		Services:   r.services,
		SessionLog: r.grant,
		Session: &api.AgentVaultResolvedSession{
			Actor:  api.AgentVaultSessionActor{Type: "user", ID: "u1", Name: "Ada"},
			Source: sessionSourceApp,
			Client: client,
		},
	}, nil
}

func (r *mcpTestResolver) set(services []*resolvedService, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.services, r.err = services, err
}

func (r *mcpTestResolver) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func mcpEndpointService(f *fakeMCPServer) *resolvedService {
	svc := &resolvedService{
		id:               "svc-linear",
		name:             "linear",
		kind:             serviceKindMCP,
		accessBundleName: "bundle",
		hostPatterns:     parseHostPatterns(f.host()),
		credential:       credential{kind: credentialBearer, headerPrefix: "Bearer", value: []byte(mcpTestRealToken)},
	}
	svc.mcp = toMCPServer(serviceKindMCP, &api.AgentVaultServiceMCP{ServerURL: f.server.URL + "/mcp", Transport: mcpTransportStreamableHTTP})
	return svc
}

type mcpTestEndpoint struct {
	ps       *proxyServer
	server   *httptest.Server
	resolver *mcpTestResolver
	cfg      MCPConfig
}

func newMCPTestEndpoint(t *testing.T, upstream *fakeMCPServer, services ...*resolvedService) *mcpTestEndpoint {
	t.Helper()
	transport := newUpstreamTransport()
	if upstream != nil {
		pool := x509.NewCertPool()
		pool.AddCert(upstream.server.Certificate())
		transport.TLSClientConfig = &tls.Config{RootCAs: pool}
	}
	resolver := &mcpTestResolver{services: services}
	ps := &proxyServer{transport: transport}
	ps.cache = newSessionCache(&stubResolver{err: errSessionGone}, ps.pollInterval)
	ps.mcpCache = newSessionCache(resolver, ps.pollInterval)
	ps.mcpCache.sessionGone = isMCPSessionGone
	ps.mcp = newMCPEndpoint(ps)
	server := httptest.NewServer(ps.mcp)
	t.Cleanup(server.Close)
	cfg := MCPConfig{Enabled: true, PublicURL: server.URL, AuthorizationServer: "https://app.infisical.com"}
	ps.setConfig(ProxyConfig{TrafficPolicy: TrafficPolicyAnyHost, PollInterval: 60, MCP: cfg})
	return &mcpTestEndpoint{ps: ps, server: server, resolver: resolver, cfg: cfg}
}

func testAccessToken(aud string, exp time.Time, signIn string) string {
	enc := base64.RawURLEncoding
	header := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload, _ := json.Marshal(map[string]any{"aud": aud, "exp": exp.Unix(), "authTokenType": "accessToken", "tokenVersionId": signIn})
	return header + "." + enc.EncodeToString(payload) + ".c2lnbmF0dXJl"
}

func (te *mcpTestEndpoint) token() string {
	return testAccessToken(te.cfg.PublicURL+"/mcp", time.Now().Add(time.Hour), "signin-1")
}

type mcpTestReply struct {
	status int
	header http.Header
	body   string
	json   map[string]any
}

func (te *mcpTestEndpoint) post(t *testing.T, token string, body string, header http.Header) mcpTestReply {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, te.server.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := mcpTestReply{status: resp.StatusCode, header: resp.Header, body: string(raw)}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		// The last event is the response.
		events := strings.Split(strings.TrimSpace(string(raw)), "\n\n")
		last := events[len(events)-1]
		raw = []byte(strings.TrimPrefix(last[strings.Index(last, "data: "):], "data: "))
	}
	_ = json.Unmarshal(raw, &out.json)
	return out
}

func legacyCall(id int, method string, params map[string]any) string {
	msg := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	return string(marshalJSONRPC(msg))
}

func modernCall(id int, method string, params map[string]any) (string, http.Header) {
	if params == nil {
		params = map[string]any{}
	}
	params["_meta"] = map[string]any{
		mcpMetaProtocolVersion:    mcpModernVersion,
		mcpMetaClientInfo:         map[string]any{"name": "test", "version": "1"},
		mcpMetaClientCapabilities: map[string]any{},
	}
	header := http.Header{}
	header.Set(mcpProtocolVersionHeader, mcpModernVersion)
	header.Set(mcpMethodHeader, method)
	if name, ok := params["name"].(string); ok {
		header.Set(mcpNameHeader, encodeMCPHeaderValue(name))
	}
	return legacyCall(id, method, params), header
}

func toolNames(t *testing.T, reply mcpTestReply) []string {
	t.Helper()
	result, _ := reply.json["result"].(map[string]any)
	tools, ok := result["tools"].([]any)
	if !ok {
		t.Fatalf("no tools in %s", reply.body)
	}
	var names []string
	for _, tool := range tools {
		names = append(names, tool.(map[string]any)["name"].(string))
	}
	return names
}

func TestMCPEndpointListsAndCallsAModernServer(t *testing.T) {
	up := newFakeMCPServer(t, true)
	up.requireParamHeaders = true
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))

	body, header := modernCall(1, "tools/list", nil)
	reply := te.post(t, te.token(), body, header)
	if reply.status != http.StatusOK {
		t.Fatalf("tools/list status %d: %s", reply.status, reply.body)
	}
	if got := strings.Join(toolNames(t, reply), ","); got != "linear__create_issue,linear__search" {
		t.Fatalf("tools = %s", got)
	}
	if strings.Contains(reply.body, "x-mcp-header") {
		t.Fatalf("the client was shown x-mcp-header: %s", reply.body)
	}
	result := reply.json["result"].(map[string]any)
	if result["cacheScope"] != "private" || result["resultType"] != "complete" {
		t.Fatalf("modern list result = %v", result)
	}

	body, header = modernCall(2, "tools/call", map[string]any{"name": "linear__search", "arguments": map[string]any{"team": "Platform Ω"}})
	reply = te.post(t, te.token(), body, header)
	if reply.status != http.StatusOK || reply.json["id"] != float64(2) {
		t.Fatalf("tools/call answered %d: %s", reply.status, reply.body)
	}
	if !strings.Contains(reply.body, `"done"`) {
		t.Fatalf("result not relayed: %s", reply.body)
	}
	calls := up.seen()
	// The call went without the headers the proxy keeps no schema for, was refused, and went again after a listing.
	if got := strings.Join(up.methods(), ","); got != "tools/list,tools/call,tools/list,tools/call" {
		t.Fatalf("upstream saw %s", got)
	}
	last := calls[len(calls)-1]
	if last.method != "tools/call" || last.body["params"].(map[string]any)["name"] != "search" {
		t.Fatalf("upstream call = %+v", last.body)
	}
	if got := last.header.Get("Mcp-Param-Team"); got != encodeMCPHeaderValue("Platform Ω") {
		t.Fatalf("Mcp-Param-Team = %q", got)
	}
	if got := last.header.Get(mcpNameHeader); got != "search" {
		t.Fatalf("Mcp-Name = %q", got)
	}
	if id, _ := last.body["id"].(string); !strings.HasPrefix(id, "av-") {
		t.Fatalf("upstream id %v is not the proxy's own", last.body["id"])
	}
	for _, r := range calls {
		if r.header.Get("Authorization") != "Bearer "+mcpTestRealToken {
			t.Fatalf("upstream saw Authorization %q", r.header.Get("Authorization"))
		}
	}
}
