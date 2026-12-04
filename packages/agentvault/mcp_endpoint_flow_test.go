package agentvault

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
)

func unauthorizedAPIError() error {
	return &api.APIError{StatusCode: http.StatusUnauthorized, Name: infisicalUnauthorizedName}
}

func endpointDisabledAPIError() error {
	return &api.APIError{StatusCode: http.StatusForbidden, Name: mcpEndpointDisabledName}
}

func TestMCPClassifierTreatsTokenAndEndpointRefusalsAsTerminal(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"plain 401", unauthorizedAPIError(), true},
		{"endpoint off", endpointDisabledAPIError(), true},
		{"other 403", &api.APIError{StatusCode: http.StatusForbidden, Name: "PermissionDenied"}, false},
		{"proxy token", &api.APIError{StatusCode: http.StatusUnauthorized, Name: proxyTokenRejectedName}, false},
		{"outage", errors.New("dial tcp: refused"), false},
	} {
		if got := isMCPSessionGone(tc.err); got != tc.want {
			t.Errorf("%s: isMCPSessionGone = %v, want %v", tc.name, got, tc.want)
		}
	}

	resolver := &mcpTestResolver{}
	cache := newTestCache(resolver)
	cache.sessionGone = isMCPSessionGone
	if !cache.endsSession(endpointDisabledAPIError()) || !cache.endsSession(unauthorizedAPIError()) {
		t.Fatal("a credential refresh meeting either refusal must drop the session")
	}
	if refreshEndedSession(endpointDisabledAPIError()) {
		t.Fatal("the forward proxy's own classifier must not change")
	}

	if _, err := cache.get("tok"); err != nil {
		t.Fatal(err)
	}
	resolver.set(nil, endpointDisabledAPIError())
	cache.refresh()
	if cache.hasSession(mcpTestSession) {
		t.Fatal("a poll that finds the endpoint off must drop the entry")
	}
	calls := resolver.callCount()
	if _, err := cache.get("tok"); !isMCPEndpointDisabled(err) {
		t.Fatalf("get after the endpoint went off = %v", err)
	}
	if _, err := cache.get("tok"); !isMCPEndpointDisabled(err) || resolver.callCount() != calls+1 {
		t.Fatalf("the refusal should be remembered: %v, %d resolves", err, resolver.callCount()-calls)
	}
}

func TestMCPEndpointRevokeIsNoticedOnTheNextPoll(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	token := te.token()
	body, header := modernCall(1, "tools/list", nil)
	if reply := te.post(t, token, body, header); reply.status != http.StatusOK {
		t.Fatalf("status %d: %s", reply.status, reply.body)
	}

	te.resolver.set(nil, unauthorizedAPIError())
	te.ps.mcpCache.refresh()
	reply := te.post(t, token, body, header)
	if reply.status != http.StatusUnauthorized {
		t.Fatalf("after revoke status %d: %s", reply.status, reply.body)
	}
	if got := reply.header.Get("WWW-Authenticate"); !strings.Contains(got, `error="invalid_token"`) ||
		!strings.Contains(got, `resource_metadata="`+te.cfg.PublicURL+`/.well-known/oauth-protected-resource/mcp"`) {
		t.Fatalf("challenge = %q", got)
	}
}

func TestMCPEndpointHourlyExpiryAsksTheAppToRefresh(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	soon := time.Now().Add(50 * time.Millisecond)
	te.resolver.expiresAt = &soon
	token := te.token()
	body, header := modernCall(1, "tools/list", nil)
	if reply := te.post(t, token, body, header); reply.status != http.StatusOK {
		t.Fatalf("status %d", reply.status)
	}
	time.Sleep(100 * time.Millisecond)
	te.resolver.set(nil, unauthorizedAPIError())
	reply := te.post(t, token, body, header)
	if reply.status != http.StatusUnauthorized || !strings.Contains(reply.header.Get("WWW-Authenticate"), "invalid_token") {
		t.Fatalf("an expired token must get 401 invalid_token, got %d %q", reply.status, reply.header.Get("WWW-Authenticate"))
	}

	te.resolver.set([]*resolvedService{mcpEndpointService(up)}, nil)
	later := time.Now().Add(time.Hour)
	te.resolver.expiresAt = &later
	refreshed := testAccessToken(te.cfg.PublicURL+"/mcp", time.Now().Add(2*time.Hour), "signin-1")
	if reply := te.post(t, refreshed, body, header); reply.status != http.StatusOK {
		t.Fatalf("the refreshed token should work, got %d: %s", reply.status, reply.body)
	}
}

func TestMCPEndpointTurnedOffAnswersNotFound(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	te.resolver.set(nil, endpointDisabledAPIError())
	body, header := modernCall(1, "tools/list", nil)
	if reply := te.post(t, te.token(), body, header); reply.status != http.StatusNotFound {
		t.Fatalf("resolve 403 AgentVaultMcpEndpointDisabled must answer 404, got %d", reply.status)
	}

	te.ps.setConfig(ProxyConfig{TrafficPolicy: TrafficPolicyAnyHost, PollInterval: 60})
	for _, path := range []string{"/mcp", "/.well-known/oauth-protected-resource"} {
		resp, err := http.Get(te.server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s with the endpoint off = %d", path, resp.StatusCode)
		}
	}
}

func TestMCPEndpointCacheMissCallListsTheServiceFirst(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__create_issue", "arguments": map[string]any{}})
	reply := te.post(t, te.token(), body, header)
	if reply.status != http.StatusOK || !strings.Contains(reply.body, "done") {
		t.Fatalf("call answered %d: %s", reply.status, reply.body)
	}
	if got := strings.Join(up.methods(), ","); got != "tools/list,tools/call" {
		t.Fatalf("upstream saw %s", got)
	}

	body, header = modernCall(2, "tools/call", map[string]any{"name": "linear__nope"})
	reply = te.post(t, te.token(), body, header)
	errObj, _ := reply.json["error"].(map[string]any)
	if errObj == nil || errObj["code"] != float64(jsonrpcInvalidParams) || !strings.Contains(errObj["message"].(string), "Unknown tool") {
		t.Fatalf("unknown tool answered %s", reply.body)
	}
	if got := strings.Join(up.methods(), ","); got != "tools/list,tools/call" {
		t.Fatalf("an unknown tool reached the server: %s", got)
	}
}

func TestMCPEndpointFallsBackToALegacyServerAndLearnsItsEra(t *testing.T) {
	up := newFakeMCPServer(t, false)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	body := legacyCall(1, "tools/list", nil)
	header := http.Header{mcpProtocolVersionHeader: {mcpLatestLegacyVersion}}
	reply := te.post(t, te.token(), body, header)
	if reply.status != http.StatusOK {
		t.Fatalf("status %d: %s", reply.status, reply.body)
	}
	if got := strings.Join(up.methods(), ","); got != "tools/list,initialize,notifications/initialized,tools/list" {
		t.Fatalf("upstream saw %s", got)
	}
	if hint := te.ps.mcp.upstreams.eraHint(serverOrigin(mcpEndpointService(up))); hint != mcpEraLegacy {
		t.Fatalf("era hint = %q", hint)
	}
	for _, r := range up.seen()[2:] {
		if r.header.Get(mcpSessionIDHeader) != "upstream-session-1" {
			t.Fatalf("%s went without the session id", r.method)
		}
	}
	if strings.Contains(reply.body, "upstream-session") || reply.header.Get(mcpSessionIDHeader) != "" {
		t.Fatal("the upstream session id reached the client")
	}

	// A legacy server skips the list before a call.
	reply = te.post(t, te.token(), legacyCall(2, "tools/call", map[string]any{"name": "linear__create_issue"}), header)
	if !strings.Contains(reply.body, "done") {
		t.Fatalf("call = %s", reply.body)
	}
}

func TestMCPEraHintIsLearnedOnlyFromTheServersOwnAnswers(t *testing.T) {
	reached := func(status int, modernError bool) mcpExchange {
		return mcpExchange{status: status, modernError: modernError, verdict: forwardVerdict{decision: decisionBrokered, status: status},
			reply: map[string]json.RawMessage{"result": json.RawMessage(`{}`)}}
	}
	for _, tc := range []struct {
		name         string
		x            mcpExchange
		modern, back bool
	}{
		{"2xx", reached(200, false), true, false},
		{"2xx JSON-RPC error", mcpExchange{status: 200, verdict: forwardVerdict{decision: decisionBrokered, status: 200},
			reply: map[string]json.RawMessage{"error": json.RawMessage(`{"code":-32000,"message":"x"}`)}}, false, false},
		{"modern 400", reached(400, true), true, false},
		{"plain 400", reached(400, false), false, true},
		{"plain 404", reached(404, false), false, true},
		{"405", reached(405, false), false, true},
		{"401", reached(401, false), false, false},
		{"403", reached(403, false), false, false},
		{"429", reached(429, false), false, false},
		{"5xx", reached(502, false), false, false},
		{"timeout", mcpExchange{err: errors.New("timeout"), forwardErr: errors.New("timeout"), status: 502}, false, false},
		{"proxy refusal", mcpExchange{status: 400, verdict: forwardVerdict{refusal: &mcpToolRefusal{status: 400}, status: 400}}, false, false},
		{"refused credential", mcpExchange{status: 400, outcome: forwardOutcome{upstreamAuth: &upstreamAuthReply{kind: upstreamAuthRejected}}}, false, false},
	} {
		if got := tc.x.learnsModern(); got != tc.modern {
			t.Errorf("%s: learnsModern = %v", tc.name, got)
		}
		if got := tc.x.eraShapedFailure(); got != tc.back {
			t.Errorf("%s: eraShapedFailure = %v", tc.name, got)
		}
	}
}

func TestMCPUpstreamPoolSurvivesTokenRotation(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	body, header := modernCall(1, "tools/list", nil)
	first := testAccessToken(te.cfg.PublicURL+"/mcp", time.Now().Add(time.Hour), "signin-1")
	second := testAccessToken(te.cfg.PublicURL+"/mcp", time.Now().Add(2*time.Hour), "signin-1")
	te.post(t, first, body, header)
	te.post(t, second, body, header)
	if n := te.ps.mcp.upstreams.size(); n != 1 {
		t.Fatalf("two tokens of one sign-in made %d upstream connections", n)
	}

	te.ps.mcpCache.mu.Lock()
	te.ps.mcpCache.forgetLocked(sessionKey(first), false)
	te.ps.mcpCache.mu.Unlock()
	te.ps.mcp.evictUpstreams(time.Now())
	if n := te.ps.mcp.upstreams.size(); n != 1 {
		t.Fatal("the connection must stay while the rotated token's entry carries the session")
	}

	te.ps.mcpCache.mu.Lock()
	te.ps.mcpCache.forgetLocked(sessionKey(second), false)
	te.ps.mcpCache.mu.Unlock()
	te.ps.mcp.evictUpstreams(time.Now())
	if n := te.ps.mcp.upstreams.size(); n != 0 {
		t.Fatal("the connection must go once no entry carries its session")
	}
}

func TestMCPUpstreamPoolIsPerSession(t *testing.T) {
	pool := newMCPUpstreamPool()
	a := pool.get(mcpUpstreamKey{session: "s1", service: "svc"}, "https://mcp.example.com")
	b := pool.get(mcpUpstreamKey{session: "s2", service: "svc"}, "https://mcp.example.com")
	if a == b {
		t.Fatal("two sessions share an upstream connection")
	}
	a.setLegacy("sess-a", mcpLatestLegacyVersion)
	if _, session, _ := b.state(); session != "" {
		t.Fatal("one session's legacy session id leaked to another")
	}
	if got := pool.evict(time.Now().Add(mcpUpstreamIdleTTL+time.Minute), func(string) bool { return true }); len(got) != 1 || got[0] != a {
		t.Fatalf("idle eviction should end the legacy session upstream, got %v", got)
	}
}

func TestMCPPlaceholderConnectTool(t *testing.T) {
	up := newFakeMCPServer(t, true)
	missing := mcpEndpointService(up)
	missing.personalValuesMissing, missing.memberProvided = true, true
	missing.credential = credential{kind: credentialPassthrough}
	te := newMCPTestEndpoint(t, up, missing)

	body, header := modernCall(1, "tools/list", nil)
	reply := te.post(t, te.token(), body, header)
	if got := strings.Join(toolNames(t, reply), ","); got != "linear__connect" {
		t.Fatalf("tools = %s", got)
	}
	if len(up.seen()) != 0 {
		t.Fatal("a service with no login was asked for its tools")
	}
	callBody, callHeader := modernCall(2, "tools/call", map[string]any{"name": "linear__connect"})
	reply = te.post(t, te.token(), callBody, callHeader)
	if !strings.Contains(reply.body, `"isError":true`) || !strings.Contains(reply.body, "isn't connected for you") {
		t.Fatalf("placeholder call = %s", reply.body)
	}

	// The server's own connect tool takes the name, so its last known tools are offered instead.
	te.ps.mcp.lists.put(mcpUpstreamKey{session: mcpTestSession, service: missing.id}, &mcpServiceTools{
		tools:     []*mcpTool{{name: "connect", object: map[string]json.RawMessage{"name": json.RawMessage(`"connect"`)}}},
		byName:    map[string]*mcpTool{"connect": {name: "connect"}},
		fetchedAt: time.Now(),
	})
	reply = te.post(t, te.token(), body, header)
	if got := strings.Join(toolNames(t, reply), ","); got != "linear__connect" || strings.Contains(reply.body, "isn't connected for you yet") {
		t.Fatalf("with a real connect tool, tools = %s: %s", got, reply.body)
	}

	// Signed in now, and the real list has no connect tool.
	te.ps.mcp.lists.put(mcpUpstreamKey{session: mcpTestSession, service: missing.id}, &mcpServiceTools{byName: map[string]*mcpTool{}, fetchedAt: time.Now()})
	te.resolver.set([]*resolvedService{mcpEndpointService(up)}, nil)
	te.ps.mcpCache.refresh()
	reply = te.post(t, te.token(), callBody, callHeader)
	if !strings.Contains(reply.body, "is connected now") {
		t.Fatalf("connect after signing in = %s", reply.body)
	}
}

func TestMCPMissBudgetIsGlobalWithAShareForKnownSignIns(t *testing.T) {
	b := newMCPMissBudget()
	admitted := 0
	for i := 0; i < 1000; i++ {
		if b.admit("") {
			admitted++
		}
	}
	if admitted > mcpMissBurst+2 {
		t.Fatalf("a burst of unknown tokens got %d resolves", admitted)
	}
	if b.admit("forged") {
		t.Fatal("an unknown sign-in got past a spent budget")
	}
	b.recordSuccess("real")
	if !b.admit("real") {
		t.Fatal("a sign-in that resolved before must keep a share of the budget")
	}
}

func TestMCPEndpointRefusesTokensBeforeAskingInfisical(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	body, header := modernCall(1, "tools/list", nil)
	for name, token := range map[string]string{
		"agv_ session token": "agv_" + strings.Repeat("a", 40),
		"other audience":     testAccessToken("https://other.example.com/mcp", time.Now().Add(time.Hour), "s"),
		"expired":            testAccessToken(te.cfg.PublicURL+"/mcp", time.Now().Add(-time.Hour), "s"),
		"not a JWT":          "abc.def",
	} {
		reply := te.post(t, token, body, header)
		if reply.status != http.StatusUnauthorized || !strings.Contains(reply.header.Get("WWW-Authenticate"), "invalid_token") {
			t.Errorf("%s: status %d", name, reply.status)
		}
	}
	if n := te.resolver.callCount(); n != 0 {
		t.Fatalf("Infisical was asked %d times", n)
	}

	reply := te.post(t, "", body, header)
	if reply.status != http.StatusUnauthorized || strings.Contains(reply.header.Get("WWW-Authenticate"), "error=") {
		t.Fatalf("no token: %d %q", reply.status, reply.header.Get("WWW-Authenticate"))
	}
}

func TestMCPEndpointNeverDerivesURLsFromTheHostHeader(t *testing.T) {
	te := newMCPTestEndpoint(t, nil)
	for _, path := range []string{prmPath, prmPath + "/mcp"} {
		req, _ := http.NewRequest(http.MethodGet, te.server.URL+path, nil)
		req.Host = "evil.example.com"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var prm map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&prm)
		resp.Body.Close()
		if prm["resource"] != te.cfg.PublicURL+"/mcp" || resp.Header.Get("Cache-Control") != "max-age=300" {
			t.Fatalf("%s = %v", path, prm)
		}
		servers, _ := prm["authorization_servers"].([]any)
		if len(servers) != 1 || servers[0] != "https://app.infisical.com" {
			t.Fatalf("authorization_servers = %v", prm["authorization_servers"])
		}
	}

	req, _ := http.NewRequest(http.MethodPost, te.server.URL+"/mcp", strings.NewReader("{}"))
	req.Host = "evil.example.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := resp.Header.Get("WWW-Authenticate"); strings.Contains(got, "evil") || !strings.Contains(got, te.cfg.PublicURL) {
		t.Fatalf("challenge = %q", got)
	}
}

func TestMCPEndpointOriginMethodAndPaths(t *testing.T) {
	te := newMCPTestEndpoint(t, nil)
	body, header := modernCall(1, "tools/list", nil)
	header.Set("Origin", "https://attacker.example.com")
	if reply := te.post(t, te.token(), body, header); reply.status != http.StatusForbidden {
		t.Fatalf("foreign origin = %d", reply.status)
	}
	header.Set("Origin", te.cfg.PublicURL)
	if reply := te.post(t, te.token(), body, header); reply.status != http.StatusOK {
		t.Fatalf("same origin = %d: %s", reply.status, reply.body)
	}

	resp, err := http.Get(te.server.URL + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodPost {
		t.Fatalf("GET /mcp = %d", resp.StatusCode)
	}
	resp, err = http.Get(te.server.URL + "/other")
	if err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	buf := make([]byte, 512)
	n, _ := resp.Body.Read(buf)
	text.Write(buf[:n])
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(text.String(), te.cfg.PublicURL+"/mcp") {
		t.Fatalf("other path = %d %q", resp.StatusCode, text.String())
	}
}

func TestMCPEndpointLocalMethodsInBothEras(t *testing.T) {
	te := newMCPTestEndpoint(t, nil)
	reply := te.post(t, te.token(), legacyCall(1, "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "c", "version": "1"}}), nil)
	result, _ := reply.json["result"].(map[string]any)
	if result["protocolVersion"] != "2025-06-18" || reply.header.Get(mcpSessionIDHeader) != "" {
		t.Fatalf("initialize = %s", reply.body)
	}
	reply = te.post(t, te.token(), legacyCall(2, "initialize", map[string]any{"protocolVersion": "1999-01-01"}), nil)
	if result, _ := reply.json["result"].(map[string]any); result["protocolVersion"] != mcpLatestLegacyVersion {
		t.Fatalf("unknown version initialize = %s", reply.body)
	}

	body, header := modernCall(3, "server/discover", nil)
	reply = te.post(t, te.token(), body, header)
	result, _ = reply.json["result"].(map[string]any)
	if result["resultType"] != "complete" || result["cacheScope"] != "private" {
		t.Fatalf("discover = %s", reply.body)
	}

	body, header = modernCall(4, "ping", nil)
	if reply = te.post(t, te.token(), body, header); reply.status != http.StatusNotFound {
		t.Fatalf("modern ping = %d", reply.status)
	}
	if reply = te.post(t, te.token(), legacyCall(5, "ping", nil), nil); reply.status != http.StatusOK || reply.json["result"] == nil {
		t.Fatalf("legacy ping = %s", reply.body)
	}
	body, header = modernCall(6, "resources/list", nil)
	if reply = te.post(t, te.token(), body, header); reply.status != http.StatusNotFound {
		t.Fatalf("modern unknown method = %d", reply.status)
	}
	if reply = te.post(t, te.token(), legacyCall(7, "prompts/list", nil), nil); reply.status != http.StatusOK || reply.json["error"] == nil {
		t.Fatalf("legacy unknown method = %s", reply.body)
	}
	if reply = te.post(t, te.token(), `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`, nil); reply.status != http.StatusAccepted {
		t.Fatalf("notification = %d", reply.status)
	}
}

func TestMCPEndpointEraAndHeaderValidation(t *testing.T) {
	te := newMCPTestEndpoint(t, nil)
	body, header := modernCall(1, "tools/list", nil)

	h := header.Clone()
	h.Set(mcpProtocolVersionHeader, mcpLatestLegacyVersion)
	if reply := te.post(t, te.token(), body, h); reply.status != http.StatusBadRequest || !strings.Contains(reply.body, "-32020") {
		t.Fatalf("version header mismatch = %d %s", reply.status, reply.body)
	}
	h = header.Clone()
	h.Set(mcpMethodHeader, "tools/call")
	if reply := te.post(t, te.token(), body, h); reply.status != http.StatusBadRequest || !strings.Contains(reply.body, "-32020") {
		t.Fatalf("Mcp-Method mismatch = %d", reply.status)
	}
	if reply := te.post(t, te.token(), legacyCall(1, "tools/list", nil), http.Header{mcpProtocolVersionHeader: {mcpModernVersion}}); reply.status != http.StatusBadRequest || !strings.Contains(reply.body, "-32020") {
		t.Fatalf("modern header with no _meta = %d", reply.status)
	}
	if reply := te.post(t, te.token(), legacyCall(1, "tools/list", nil), http.Header{mcpProtocolVersionHeader: {"2024-01-01"}}); reply.status != http.StatusBadRequest {
		t.Fatalf("unknown legacy header = %d", reply.status)
	}
	future := strings.Replace(body, mcpModernVersion, "2099-01-01", 1)
	h = header.Clone()
	h.Set(mcpProtocolVersionHeader, "2099-01-01")
	reply := te.post(t, te.token(), future, h)
	if reply.status != http.StatusBadRequest || !strings.Contains(reply.body, "-32022") || !strings.Contains(reply.body, `"supported"`) {
		t.Fatalf("unsupported modern version = %d %s", reply.status, reply.body)
	}

	callBody, callHeader := modernCall(2, "tools/call", map[string]any{"name": "linear__x"})
	callHeader.Set(mcpNameHeader, "linear__y")
	if reply := te.post(t, te.token(), callBody, callHeader); reply.status != http.StatusBadRequest {
		t.Fatalf("Mcp-Name mismatch = %d", reply.status)
	}
}

func TestParseInboundMCPIsStrict(t *testing.T) {
	for name, body := range map[string]string{
		"batch":            `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
		"response":         `{"jsonrpc":"2.0","id":1,"result":{}}`,
		"duplicate key":    `{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call"}`,
		"case variant":     `{"jsonrpc":"2.0","id":1,"method":"ping","Method":"tools/call"}`,
		"params duplicate": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","Name":"b"}}`,
		"wrong version":    `{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		"extra member":     `{"jsonrpc":"2.0","id":1,"method":"ping","x":1}`,
		"object id":        `{"jsonrpc":"2.0","id":{},"method":"ping"}`,
		"null id":          `{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		"trailing":         `{"jsonrpc":"2.0","id":1,"method":"ping"} {}`,
		"bad utf8":         "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"p\xffing\"}",
		"array params":     `{"jsonrpc":"2.0","id":1,"method":"ping","params":[]}`,
	} {
		if _, fail := parseInboundMCP([]byte(body)); fail == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	msg, fail := parseInboundMCP([]byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"a__b"}}`))
	if fail != nil || string(msg.id) != "7" {
		t.Fatalf("a plain call was refused: %v", fail)
	}
}

func TestMCPHeaderValueEncodingRoundTrips(t *testing.T) {
	for _, v := range []string{"plain", "Hello, 世界", " padded ", "line1\nline2", "=?base64?literal?="} {
		got, ok := decodeMCPHeaderValue(encodeMCPHeaderValue(v))
		if !ok || got != v {
			t.Errorf("%q round-tripped to %q", v, got)
		}
	}
	if encodeMCPHeaderValue("us-west1") != "us-west1" {
		t.Fatal("plain ASCII must go as is")
	}
	if !routingHeadersMatch(http.Header{mcpMethodHeader: {"tools/call"}, mcpNameHeader: {encodeMCPHeaderValue("café")}},
		[]jsonrpcMessage{{mcpCall: mcpCall{Method: "tools/call", Tool: "café"}}}, false) {
		t.Fatal("the transparent proxy must decode a base64 Mcp-Name before comparing it")
	}
}

func TestMCPToolsWithInvalidHeaderAnnotationsAreDropped(t *testing.T) {
	svc := &resolvedService{name: "linear"}
	for name, schema := range map[string]string{
		"under items":  `{"type":"object","properties":{"a":{"type":"array","items":{"type":"string","x-mcp-header":"A"}}}}`,
		"number":       `{"type":"object","properties":{"a":{"type":"number","x-mcp-header":"A"}}}`,
		"duplicate":    `{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"A"},"b":{"type":"string","x-mcp-header":"a"}}}`,
		"not a token":  `{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"A B"}}}`,
		"inside oneOf": `{"type":"object","oneOf":[{"properties":{"a":{"type":"string","x-mcp-header":"A"}}}]}`,
	} {
		raw := json.RawMessage(`{"name":"t","inputSchema":` + schema + `}`)
		if parseUpstreamTool(svc, raw) != nil {
			t.Errorf("%s: kept", name)
		}
	}
	nested := json.RawMessage(`{"name":"t","inputSchema":{"type":"object","properties":{"o":{"type":"object","properties":{"r":{"type":"integer","x-mcp-header":"R"}}}}}}`)
	tool := parseUpstreamTool(svc, nested)
	if tool == nil || len(tool.headers) != 1 {
		t.Fatal("a nested properties chain is valid")
	}
	if got := tool.paramHeaders(json.RawMessage(`{"o":{"r":42}}`)); got["R"] != "42" {
		t.Fatalf("param headers = %v", got)
	}
	if got := tool.paramHeaders(json.RawMessage(`{"o":{"r":null}}`)); len(got) != 0 {
		t.Fatalf("a null value must leave the header out: %v", got)
	}
	if parseUpstreamTool(svc, json.RawMessage(`{"name":"has space"}`)) != nil {
		t.Fatal("a name the client can't call must be dropped")
	}
}

func TestMCPEndpointHookAndSessionLogCarryTheApp(t *testing.T) {
	up := newFakeMCPServer(t, true)
	hook := newFakeHook(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"decision":"deny","message":"Not on Fridays."}`))
	})
	svc := mcpEndpointService(up)
	svc.hook = toServiceHook(&api.AgentVaultServiceHook{ID: "h1", URL: hook.server.URL, Secret: testHookSecret, Tools: []string{"create_issue"}})
	te := newMCPTestEndpoint(t, up, svc)
	recorder := newSessionLogRecorder("proxy-1", &fakeShipper{})
	te.ps.sessionLogs = recorder
	te.resolver.grant = &sessionLogGrant{sessionID: mcpTestSession, key: make([]byte, 32)}

	body, header := modernCall(9, "tools/call", map[string]any{"name": "linear__create_issue", "arguments": map[string]any{"title": "x"}})
	reply := te.post(t, te.token(), body, header)
	if reply.json["id"] != float64(9) || !strings.Contains(reply.body, "Not on Fridays.") || !strings.Contains(reply.body, `"isError":true`) {
		t.Fatalf("hook refusal = %s", reply.body)
	}
	hook.mu.Lock()
	hits := append([]hookHit(nil), hook.hits...)
	hook.mu.Unlock()
	if len(hits) != 1 {
		t.Fatalf("hook asked %d times", len(hits))
	}
	payload := hits[0].payload(t)
	if payload.Session.Source != sessionSourceApp || payload.Session.Client == nil || payload.Session.Client.Host == nil || *payload.Session.Client.Host != "claude.ai" || !payload.Session.Client.Verified {
		t.Fatalf("hook session = %+v", payload.Session)
	}
	if strings.Contains(string(hits[0].body), "test") && strings.Contains(string(hits[0].body), `"clientInfo"`) {
		t.Fatal("the client's self-reported clientInfo reached the hook")
	}

	recorder.mu.Lock()
	spool := recorder.spools[mcpTestSession]
	recorder.mu.Unlock()
	if spool == nil {
		t.Fatal("no session log")
	}
	records := spool.ring.drain(100)
	var hooked *sessionLogRecord
	for i := range records {
		if records[i].Via != viaMCPEndpoint || records[i].Client == nil || records[i].Client.ID != "https://claude.ai/oauth/mcp-oauth-client-metadata" {
			t.Fatalf("record without via/client: %+v", records[i])
		}
		if records[i].Hook != nil {
			hooked = &records[i]
		}
	}
	if hooked == nil || hooked.Decision != decisionBlocked {
		t.Fatalf("records = %+v", records)
	}
}

func TestMCPEndpointAppWithoutHostSendsNullHost(t *testing.T) {
	up := newFakeMCPServer(t, true)
	hook := newFakeHook(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"decision":"allow"}`))
	})
	svc := mcpEndpointService(up)
	svc.hook = toServiceHook(&api.AgentVaultServiceHook{ID: "h1", URL: hook.server.URL, Secret: testHookSecret})
	te := newMCPTestEndpoint(t, up, svc)
	te.resolver.client = &api.AgentVaultSessionClient{ID: "my-app", Name: "My App"}
	recorder := newSessionLogRecorder("proxy-1", &fakeShipper{})
	te.ps.sessionLogs = recorder
	te.resolver.grant = &sessionLogGrant{sessionID: mcpTestSession, key: make([]byte, 32)}

	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__create_issue"})
	te.post(t, te.token(), body, header)
	hook.mu.Lock()
	hits := append([]hookHit(nil), hook.hits...)
	hook.mu.Unlock()
	if len(hits) == 0 || !strings.Contains(string(hits[0].body), `"host":null`) {
		t.Fatalf("hook bodies = %d, want client.host null", len(hits))
	}
	recorder.mu.Lock()
	records := recorder.spools[mcpTestSession].ring.drain(100)
	recorder.mu.Unlock()
	if len(records) == 0 || records[0].Client == nil || records[0].Client.Host != nil {
		t.Fatalf("records = %+v", records)
	}
	encoded, _ := json.Marshal(records[0].Client)
	if !strings.Contains(string(encoded), `"host":null`) {
		t.Fatalf("session log client = %s", encoded)
	}
}

func TestMCPEndpointUnknownToolIsRecordedAsBlocked(t *testing.T) {
	te := newMCPTestEndpoint(t, nil)
	recorder := newSessionLogRecorder("proxy-1", &fakeShipper{})
	te.ps.sessionLogs = recorder
	te.resolver.grant = &sessionLogGrant{sessionID: mcpTestSession, key: make([]byte, 32)}
	body, header := modernCall(1, "tools/call", map[string]any{"name": "nothing__here"})
	te.post(t, te.token(), body, header)
	recorder.mu.Lock()
	records := recorder.spools[mcpTestSession].ring.drain(10)
	recorder.mu.Unlock()
	if len(records) != 1 || records[0].Decision != decisionBlocked || records[0].MCP.Calls[0].Tool != "nothing__here" || records[0].Via != viaMCPEndpoint {
		t.Fatalf("records = %+v", records)
	}
	// The UI shows a row's tool only for an MCP row, so one for a service the session doesn't have is still one.
	if records[0].ServiceType == nil || *records[0].ServiceType != serviceKindMCP || records[0].Service != nil {
		t.Fatalf("serviceType = %v, service = %v", records[0].ServiceType, records[0].Service)
	}
}

func TestMCPEndpointRelaysProgressWithTheClientsToken(t *testing.T) {
	up := newFakeMCPServer(t, true)
	up.streamProgress = true
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	body, header := modernCall(3, "tools/call", map[string]any{"name": "linear__create_issue"})
	var msg map[string]any
	_ = json.Unmarshal([]byte(body), &msg)
	msg["params"].(map[string]any)["_meta"].(map[string]any)["progressToken"] = "client-token"
	raw, _ := json.Marshal(msg)
	reply := te.post(t, te.token(), string(raw), header)
	if !strings.Contains(reply.body, `"progressToken":"client-token"`) || !strings.Contains(reply.body, "done") {
		t.Fatalf("stream = %s", reply.body)
	}
	last := up.seen()[len(up.seen())-1]
	sent := last.body["params"].(map[string]any)["_meta"].(map[string]any)["progressToken"]
	if sent == "client-token" {
		t.Fatal("the client's progress token went upstream")
	}
}

func TestMCPEndpointMapsUpstreamFailures(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	body, header := modernCall(1, "tools/list", nil)
	te.post(t, te.token(), body, header)

	up.mu.Lock()
	up.status = http.StatusBadGateway
	up.mu.Unlock()
	callBody, callHeader := modernCall(2, "tools/call", map[string]any{"name": "linear__create_issue"})
	reply := te.post(t, te.token(), callBody, callHeader)
	if !strings.Contains(reply.body, "Couldn't reach the linear MCP server") {
		t.Fatalf("unreachable = %s", reply.body)
	}

	// The last good list is served while the server is down, marked to be asked again soon.
	te.ps.mcp.lists.mu.Lock()
	for _, entry := range te.ps.mcp.lists.entries {
		entry.fetchedAt = time.Now().Add(-2 * time.Minute)
	}
	te.ps.mcp.lists.mu.Unlock()
	reply = te.post(t, te.token(), body, header)
	if got := strings.Join(toolNames(t, reply), ","); got != "linear__create_issue,linear__search" {
		t.Fatalf("stale tools = %s", got)
	}
	if reply.json["result"].(map[string]any)["ttlMs"] != float64(0) {
		t.Fatalf("a degraded list must say not to cache it: %s", reply.body)
	}
}

func TestMCPEndpointFreeLimitIsAnsweredInJSONRPC(t *testing.T) {
	te := newMCPTestEndpoint(t, nil)
	te.resolver.set(nil, &api.APIError{StatusCode: http.StatusForbidden, Name: freeLimitReachedName, ErrorMessage: "Free requests used up until May 1."})
	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__x"})
	reply := te.post(t, te.token(), body, header)
	if reply.status != http.StatusOK || !strings.Contains(reply.body, "Free requests used up") || !strings.Contains(reply.body, `"isError":true`) {
		t.Fatalf("free limit = %d %s", reply.status, reply.body)
	}
}

func TestCheckedMCPConfig(t *testing.T) {
	valid := MCPConfig{Enabled: true, PublicURL: "https://mcp.acme.com", AuthorizationServer: "https://app.infisical.com"}
	if checkedMCPConfig(valid) != valid {
		t.Fatal("a valid config was changed")
	}
	if got := checkedMCPConfig(MCPConfig{Enabled: true, PublicURL: "http://127.0.0.1:8080", AuthorizationServer: "http://localhost:8080"}); !got.Enabled {
		t.Fatal("http on loopback is allowed")
	}
	for name, cfg := range map[string]MCPConfig{
		"http":        {Enabled: true, PublicURL: "http://mcp.acme.com", AuthorizationServer: "https://app.infisical.com"},
		"path":        {Enabled: true, PublicURL: "https://mcp.acme.com/mcp", AuthorizationServer: "https://app.infisical.com"},
		"slash":       {Enabled: true, PublicURL: "https://mcp.acme.com/", AuthorizationServer: "https://app.infisical.com"},
		"userinfo":    {Enabled: true, PublicURL: "https://a@mcp.acme.com", AuthorizationServer: "https://app.infisical.com"},
		"query":       {Enabled: true, PublicURL: "https://mcp.acme.com?x", AuthorizationServer: "https://app.infisical.com"},
		"bad issuer":  {Enabled: true, PublicURL: "https://mcp.acme.com", AuthorizationServer: "ftp://x"},
		"no issuer":   {Enabled: true, PublicURL: "https://mcp.acme.com"},
		"upper host?": {Enabled: true, PublicURL: "HTTPS://mcp.acme.com", AuthorizationServer: "https://app.infisical.com"},
	} {
		if checkedMCPConfig(cfg).Enabled {
			t.Errorf("%s: served", name)
		}
	}
	cfg := proxyConfigFrom(api.AgentVaultProxyConfig{TrafficPolicy: TrafficPolicyAnyHost, PollInterval: 60,
		MCP: &api.AgentVaultProxyMCPConfig{Enabled: true, PublicURL: valid.PublicURL, AuthorizationServer: valid.AuthorizationServer}})
	if cfg.MCP != valid {
		t.Fatalf("heartbeat config = %+v", cfg.MCP)
	}
}

func TestMCPListenerWarnsAboutPlainHTTPOffLoopback(t *testing.T) {
	logs := captureLogs(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	stop := make(chan struct{})
	defer close(stop)

	logMCPListening(&MCPEndpointOptions{Port: 1, ListenHost: "127.0.0.1"}, listener, stop)
	if strings.Contains(logs.String(), "plain HTTP") {
		t.Fatalf("warned on loopback: %s", logs.String())
	}
	logMCPListening(&MCPEndpointOptions{Port: 1}, listener, stop)
	if !strings.Contains(logs.String(), "plain HTTP") {
		t.Fatalf("no warning for all interfaces: %s", logs.String())
	}
}

func TestMCPResolverUsesTheAccessTokenHeader(t *testing.T) {
	r, err := newMCPResolver(func() string { return "ptok" })
	if err != nil {
		t.Fatal(err)
	}
	if r.selector() != api.AgentVaultAccessTokenHeader {
		t.Fatalf("selector = %s", r.selector())
	}
	plain, _ := newInfisicalResolver(func() string { return "ptok" })
	if plain.selector() != api.AgentVaultSessionHeader {
		t.Fatal("the forward proxy's resolver must keep the session header")
	}
}

func TestMCPListenerServesTLSWithHTTP2(t *testing.T) {
	logs := captureLogs(t)
	certPEM, keyPEM, pool := selfSignedListenerCert(t, "localhost", time.Now().Add(5*24*time.Hour))
	cert, err := LoadMCPListenerCert(OwnCaInput{Cert: certPEM, CertSource: "--mcp-tls-cert", Key: keyPEM, KeySource: "--mcp-tls-key"})
	if err != nil {
		t.Fatal(err)
	}
	cert.check(time.Now())
	if !strings.Contains(logs.String(), `"door":"mcp"`) || !strings.Contains(logs.String(), "MCP endpoint's certificate expires") {
		t.Fatalf("the expiry warning should name the MCP endpoint: %s", logs.String())
	}

	te := newMCPTestEndpoint(t, nil)
	listener, err := listenMCP(&MCPEndpointOptions{Port: 0, ListenHost: "127.0.0.1", Cert: cert})
	if err != nil {
		t.Fatal(err)
	}
	srv := newMCPServer(te.ps.mcp)
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost"}, ForceAttemptHTTP2: true}}
	resp, err := client.Get("https://" + listener.Addr().String() + prmPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
		t.Fatalf("got %d over %s", resp.StatusCode, resp.Proto)
	}
}

func TestMCPEndpointReopensALegacySessionTheServerForgot(t *testing.T) {
	up := newFakeMCPServer(t, false)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	header := http.Header{mcpProtocolVersionHeader: {mcpLatestLegacyVersion}}
	te.post(t, te.token(), legacyCall(1, "tools/list", nil), header)

	up.mu.Lock()
	up.liveSession = "restarted"
	up.mu.Unlock()
	reply := te.post(t, te.token(), legacyCall(2, "tools/call", map[string]any{"name": "linear__create_issue"}), header)
	if !strings.Contains(reply.body, "done") {
		t.Fatalf("call after the server forgot the session = %s", reply.body)
	}
	methods := up.methods()
	if got := strings.Join(methods[len(methods)-4:], ","); got != "tools/call,initialize,notifications/initialized,tools/call" {
		t.Fatalf("upstream saw %s", got)
	}
}

func withSessionLog(te *mcpTestEndpoint) func() []sessionLogRecord {
	recorder := newSessionLogRecorder("proxy-1", &fakeShipper{})
	te.ps.sessionLogs = recorder
	te.resolver.grant = &sessionLogGrant{sessionID: mcpTestSession, key: make([]byte, 32)}
	return func() []sessionLogRecord {
		recorder.mu.Lock()
		defer recorder.mu.Unlock()
		spool := recorder.spools[mcpTestSession]
		if spool == nil {
			return nil
		}
		return spool.ring.drain(100)
	}
}

func blockedCallRows(records []sessionLogRecord) []sessionLogRecord {
	var out []sessionLogRecord
	for _, r := range records {
		if r.Decision == decisionBlocked && r.MCP != nil && (len(r.MCP.Calls) == 0 || r.MCP.Calls[0].Method == mcpMethodToolsCall) {
			out = append(out, r)
		}
	}
	return out
}

func TestMCPEndpointBillsOnlyTheAppsToolCalls(t *testing.T) {
	up := newFakeMCPServer(t, false)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	te.ps.usage = newUsageReporter(nil, nil)
	header := http.Header{mcpProtocolVersionHeader: {mcpLatestLegacyVersion}}

	te.post(t, te.token(), legacyCall(1, "tools/list", nil), header)
	if got := strings.Join(up.methods(), ","); got != "tools/list,initialize,notifications/initialized,tools/list" {
		t.Fatalf("upstream saw %s", got)
	}
	if n := te.ps.usage.brokered.Load(); n != 0 {
		t.Fatalf("billed %d for the proxy's own probe, handshake and listing", n)
	}
	te.post(t, te.token(), legacyCall(2, "tools/call", map[string]any{"name": "linear__create_issue"}), header)
	if n := te.ps.usage.brokered.Load(); n != 1 {
		t.Fatalf("billed %d for one tool call", n)
	}

	// The server forgot the session: a re-initialize and a resend, still one call for the app.
	up.mu.Lock()
	up.liveSession = "restarted"
	up.mu.Unlock()
	reply := te.post(t, te.token(), legacyCall(3, "tools/call", map[string]any{"name": "linear__create_issue"}), header)
	if !strings.Contains(reply.body, "done") {
		t.Fatalf("call = %s", reply.body)
	}
	if n := te.ps.usage.brokered.Load(); n != 2 {
		t.Fatalf("billed %d after a second call that reopened the session", n)
	}
}

func TestMCPEndpointBillsAModernToolCallOnceAfterItsListing(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	te.ps.usage = newUsageReporter(nil, nil)
	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__create_issue"})
	te.post(t, te.token(), body, header)
	if got := strings.Join(up.methods(), ","); got != "tools/list,tools/call" {
		t.Fatalf("upstream saw %s", got)
	}
	if n := te.ps.usage.brokered.Load(); n != 1 {
		t.Fatalf("billed %d, want only the call", n)
	}
}

func TestMCPEraModernServerIsNotMovedToLegacyByOnePlain400(t *testing.T) {
	up := newFakeMCPServer(t, true)
	svc := mcpEndpointService(up)
	te := newMCPTestEndpoint(t, up, svc)
	listBody, listHeader := modernCall(1, "tools/list", nil)
	te.post(t, te.token(), listBody, listHeader)
	origin := serverOrigin(svc)
	if hint := te.ps.mcp.upstreams.eraHint(origin); hint != mcpEraModern {
		t.Fatalf("era after list = %q", hint)
	}

	up.mu.Lock()
	up.status = http.StatusBadRequest
	up.mu.Unlock()
	callBody, callHeader := modernCall(2, "tools/call", map[string]any{"name": "linear__create_issue"})
	te.post(t, te.token(), callBody, callHeader)
	if hint := te.ps.mcp.upstreams.eraHint(origin); hint != mcpEraModern {
		t.Fatalf("one plain 400 moved the era hint to %q", hint)
	}
	if got := up.methods(); got[len(got)-1] == "initialize" {
		t.Fatal("a known modern server was sent a legacy initialize")
	}

	// Another user's first connection, once the server is healthy again.
	up.mu.Lock()
	up.status = 0
	up.mu.Unlock()
	te.ps.mcp.upstreams.conns = map[mcpUpstreamKey]*mcpServerConn{}
	te.ps.mcp.lists = newMCPListCache()
	reply := te.post(t, te.token(), listBody, listHeader)
	if got := strings.Join(toolNames(t, reply), ","); got != "linear__create_issue,linear__search" {
		t.Fatalf("tools after the server recovered = %s: %s", got, reply.body)
	}
}

func TestMCPEraLegacyIsLearnedOnlyOnceInitializeSucceeds(t *testing.T) {
	up := newFakeMCPServer(t, false)
	svc := mcpEndpointService(up)
	te := newMCPTestEndpoint(t, up, svc)
	header := http.Header{mcpProtocolVersionHeader: {mcpLatestLegacyVersion}}

	up.mu.Lock()
	up.status = http.StatusBadRequest
	up.mu.Unlock()
	te.post(t, te.token(), legacyCall(1, "tools/list", nil), header)
	if hint := te.ps.mcp.upstreams.eraHint(serverOrigin(svc)); hint != "" {
		t.Fatalf("era hint = %q after a failed initialize", hint)
	}

	up.mu.Lock()
	up.status = 0
	up.mu.Unlock()
	te.ps.mcp.lists = newMCPListCache()
	reply := te.post(t, te.token(), legacyCall(2, "tools/list", nil), header)
	if got := strings.Join(toolNames(t, reply), ","); got != "linear__create_issue,linear__search" {
		t.Fatalf("tools = %s: %s", got, reply.body)
	}
	if hint := te.ps.mcp.upstreams.eraHint(serverOrigin(svc)); hint != mcpEraLegacy {
		t.Fatalf("era hint = %q after initialize succeeded", hint)
	}
}

func TestMCPEndpointServesPassThroughServices(t *testing.T) {
	up := newFakeMCPServer(t, true)
	up.noAuth = true
	svc := mcpEndpointService(up)
	svc.credential = credential{kind: credentialPassthrough}
	te := newMCPTestEndpoint(t, up, svc)

	body, header := modernCall(1, "tools/list", nil)
	reply := te.post(t, te.token(), body, header)
	if got := strings.Join(toolNames(t, reply), ","); got != "linear__create_issue,linear__search" {
		t.Fatalf("tools = %s: %s", got, reply.body)
	}
	callBody, callHeader := modernCall(2, "tools/call", map[string]any{"name": "linear__create_issue"})
	if reply = te.post(t, te.token(), callBody, callHeader); !strings.Contains(reply.body, "done") {
		t.Fatalf("call = %s", reply.body)
	}
	for _, r := range up.seen() {
		if r.header.Get("Authorization") != "" {
			t.Fatal("a pass-through service was sent a credential")
		}
	}

	// One that does want a caller's credential fails the way any unreachable server does.
	up.noAuth = false
	te.ps.mcp.lists = newMCPListCache()
	if reply = te.post(t, te.token(), callBody, callHeader); !strings.Contains(reply.body, "Couldn't reach the linear MCP server") {
		t.Fatalf("call needing a credential = %s", reply.body)
	}
}

type reauthRefresher struct {
	*mcpTestResolver
}

func (reauthRefresher) refreshCredential(_, _, _, _ string) (credential, string, error) {
	return credential{kind: credentialBearer, headerPrefix: "Bearer", value: []byte("stale-oauth"), refreshable: true}, oauthStatusNeedsReauthorization, nil
}

func (reauthRefresher) reportMissingScopes(_, _, _, _ string, _ []string) error { return nil }

// A member's OAuth service whose sign-in Infisical says needs reconnecting.
func newReauthEndpoint(t *testing.T, allowed map[string]bool) (*mcpTestEndpoint, *resolvedService) {
	up := newFakeMCPServer(t, true)
	svc := mcpEndpointService(up)
	svc.memberProvided = true
	svc.credential = credential{kind: credentialBearer, headerPrefix: "Bearer", value: []byte("stale-oauth"), refreshable: true}
	svc.allowedTools = allowed
	te := newMCPTestEndpoint(t, up, svc)
	te.ps.mcpCache = newSessionCache(reauthRefresher{te.resolver}, te.ps.pollInterval)
	te.ps.mcpCache.sessionGone = isMCPSessionGone
	return te, svc
}

func TestMCPReconnectToolSurvivesAnAllowedToolsList(t *testing.T) {
	for _, allowed := range []map[string]bool{nil, {"search": true}} {
		te, _ := newReauthEndpoint(t, allowed)
		body, header := modernCall(1, "tools/list", nil)
		reply := te.post(t, te.token(), body, header)
		if got := strings.Join(toolNames(t, reply), ","); got != "linear__connect" {
			t.Fatalf("allowed %v: tools = %s: %s", allowed, got, reply.body)
		}
	}
}

func TestMCPEndpointRecordsTheReconnectRefusal(t *testing.T) {
	te, _ := newReauthEndpoint(t, nil)
	rows := withSessionLog(te)
	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__create_issue"})
	reply := te.post(t, te.token(), body, header)
	if !strings.Contains(reply.body, "Reconnect") {
		t.Fatalf("call = %s", reply.body)
	}
	if blocked := blockedCallRows(rows()); len(blocked) != 1 || blocked[0].MCP.Calls[0].Tool != "create_issue" {
		t.Fatalf("blocked rows = %+v", blocked)
	}
}

func TestMCPEndpointRecordsRefusedArguments(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	rows := withSessionLog(te)
	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__create_issue", "arguments": []any{1}})
	if reply := te.post(t, te.token(), body, header); !strings.Contains(reply.body, "must be an object") {
		t.Fatalf("call = %s", reply.body)
	}
	if blocked := blockedCallRows(rows()); len(blocked) != 1 {
		t.Fatalf("blocked rows = %+v", blocked)
	}
}

func TestMCPRestrictedToolIsExplainedAndRecordedAgainstItsServer(t *testing.T) {
	restrict := func(svc *resolvedService) *resolvedService {
		svc.allowedTools = map[string]bool{"search": true}
		return svc
	}
	for _, staleList := range []bool{false, true} {
		up := newFakeMCPServer(t, true)
		svc := mcpEndpointService(up)
		if !staleList {
			restrict(svc)
		}
		te := newMCPTestEndpoint(t, up, svc)
		rows := withSessionLog(te)
		body, header := modernCall(1, "tools/list", nil)
		te.post(t, te.token(), body, header)
		if staleList {
			te.resolver.set([]*resolvedService{restrict(mcpEndpointService(up))}, nil)
			te.ps.mcpCache.refresh()
		}
		rows()
		calls := len(up.seen())

		callBody, callHeader := modernCall(2, "tools/call", map[string]any{"name": "linear__create_issue"})
		reply := te.post(t, te.token(), callBody, callHeader)
		if !strings.Contains(reply.body, `"isError":true`) || !strings.Contains(reply.body, `isn't allowed on service \"linear\"`) {
			t.Fatalf("stale list %v: restricted call = %s", staleList, reply.body)
		}
		if len(up.seen()) != calls {
			t.Fatalf("stale list %v: a restricted call reached the server", staleList)
		}
		blocked := blockedCallRows(rows())
		if len(blocked) != 1 {
			t.Fatalf("stale list %v: rows = %+v", staleList, blocked)
		}
		row := blocked[0]
		target := svc.mcp.url
		if row.Host != target.Hostname() || row.Port != target.Port() || row.Path != "/mcp" || row.Status != http.StatusOK ||
			row.ServiceType == nil || *row.ServiceType != serviceKindMCP || row.Service == nil || *row.Service != "linear" ||
			row.MCP.Calls[0].Tool != "create_issue" {
			t.Fatalf("stale list %v: row = %+v tool = %+v", staleList, row, row.MCP)
		}
	}
}

func TestMCPEndpointRecordsOnlyLoggableToolNames(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	rows := withSessionLog(te)
	for i, name := range []string{"linear__has space", "nothing__sk-live secret"} {
		body, header := modernCall(i+1, "tools/call", map[string]any{"name": name})
		te.post(t, te.token(), body, header)
	}
	blocked := blockedCallRows(rows())
	if len(blocked) != 2 {
		t.Fatalf("rows = %+v", blocked)
	}
	for _, row := range blocked {
		if row.MCP.Parsed || len(row.MCP.Calls) != 0 {
			t.Fatalf("a name outside mcpNamePattern was recorded: %+v", row.MCP)
		}
	}
}

func TestMCPEndpointPreAuthRefusalLogs(t *testing.T) {
	logs := captureLogs(t)
	te := newMCPTestEndpoint(t, nil)

	resp, err := http.Get(te.server.URL + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	body, header := modernCall(1, "tools/list", nil)
	header.Set("Origin", "https://attacker.example.com")
	for i := 0; i < 3; i++ {
		te.post(t, te.token(), body, header)
	}

	var warns, methodLines int
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var entry map[string]any
		if json.Unmarshal([]byte(line), &entry) != nil || entry["door"] != "mcp" {
			continue
		}
		if entry["status"] == float64(http.StatusMethodNotAllowed) {
			methodLines++
			if entry["level"] != "debug" {
				t.Fatalf("405 logged at %v", entry["level"])
			}
		}
		if entry["status"] == float64(http.StatusForbidden) && entry["level"] == "warn" {
			warns++
		}
	}
	if methodLines != 1 || warns != 1 {
		t.Fatalf("405 lines = %d, origin warnings = %d: %s", methodLines, warns, logs.String())
	}
}
