package agentvault

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
)

func unauthorizedAPIError() error {
	return &api.APIError{StatusCode: http.StatusUnauthorized, Name: infisicalUnauthorizedName}
}

func proxyTypeMismatchAPIError() error {
	return &api.APIError{StatusCode: http.StatusForbidden, Name: proxyTypeMismatchName, ErrorMessage: "This token belongs to a proxy."}
}

func TestMCPClassifierTreatsOnlyTokenRefusalsAsTerminal(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"plain 401", unauthorizedAPIError(), true},
		{"type mismatch", proxyTypeMismatchAPIError(), false},
		{"other 403", &api.APIError{StatusCode: http.StatusForbidden, Name: "PermissionDenied"}, false},
		{"proxy token", &api.APIError{StatusCode: http.StatusUnauthorized, Name: proxyTokenRejectedName}, false},
		{"outage", errors.New("dial tcp: refused"), false},
	} {
		if got := isSessionGone(tc.err); got != tc.want {
			t.Errorf("%s: isSessionGone = %v, want %v", tc.name, got, tc.want)
		}
	}
	if refreshEndedSession(proxyTypeMismatchAPIError()) {
		t.Fatal("a type mismatch is not a verdict on the session")
	}

	resolver := &mcpTestResolver{}
	cache := newTestCache(resolver)
	if _, err := cache.get("tok"); err != nil {
		t.Fatal(err)
	}
	resolver.set(nil, proxyTypeMismatchAPIError())
	cache.refresh()
	if !cache.hasSession(mcpTestSession) {
		t.Fatal("a type mismatch on a poll must not drop the session")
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

func TestMCPGatewayAnswersATypeMismatchAsUnavailable(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	te.resolver.set(nil, proxyTypeMismatchAPIError())
	body, header := modernCall(1, "tools/list", nil)
	reply := te.post(t, te.token(), body, header)
	if reply.status != http.StatusServiceUnavailable || reply.header.Get("WWW-Authenticate") != "" {
		t.Fatalf("resolve 403 AgentVaultProxyTypeMismatch must answer 503 without a sign-in challenge, got %d %q", reply.status, reply.header.Get("WWW-Authenticate"))
	}
}

// mcpConnEra is the era the session's connection to the service learned, "" before it learned one.
func mcpConnEra(te *mcpTestEndpoint, svc *resolvedService) string {
	te.ps.mcp.upstreams.mu.Lock()
	up := te.ps.mcp.upstreams.conns[mcpUpstreamKey{session: mcpTestSession, service: svc.id}]
	te.ps.mcp.upstreams.mu.Unlock()
	if up == nil {
		return ""
	}
	era, _, _ := up.state()
	return era
}

func TestMCPEndpointCallGoesStraightToTheServer(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__create_issue", "arguments": map[string]any{}})
	reply := te.post(t, te.token(), body, header)
	if reply.status != http.StatusOK || !strings.Contains(reply.body, "done") {
		t.Fatalf("call answered %d: %s", reply.status, reply.body)
	}
	if got := strings.Join(up.methods(), ","); got != "tools/call" {
		t.Fatalf("upstream saw %s", got)
	}

	for i, name := range []string{"nothing__here", "linear__has space", "linear__", "linear"} {
		body, header = modernCall(i+2, "tools/call", map[string]any{"name": name})
		reply = te.post(t, te.token(), body, header)
		errObj, _ := reply.json["error"].(map[string]any)
		if errObj == nil || errObj["code"] != float64(jsonrpcInvalidParams) || !strings.Contains(errObj["message"].(string), "Unknown tool") {
			t.Fatalf("%q answered %s", name, reply.body)
		}
	}
	if got := strings.Join(up.methods(), ","); got != "tools/call" {
		t.Fatalf("a tool no listing could offer reached the server: %s", got)
	}
}

func TestMCPEndpointKeepsNoToolList(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	body, header := modernCall(1, "tools/list", nil)
	te.post(t, te.token(), body, header)

	up.mu.Lock()
	up.tools = append(up.tools, map[string]any{"name": "delete_issue", "inputSchema": map[string]any{"type": "object"}})
	up.mu.Unlock()
	reply := te.post(t, te.token(), body, header)
	if got := strings.Join(toolNames(t, reply), ","); got != "linear__create_issue,linear__delete_issue,linear__search" {
		t.Fatalf("second listing = %s", got)
	}
	callBody, callHeader := modernCall(2, "tools/call", map[string]any{"name": "linear__delete_issue"})
	if reply = te.post(t, te.token(), callBody, callHeader); !strings.Contains(reply.body, "done") {
		t.Fatalf("call = %s", reply.body)
	}
	if got := strings.Join(up.methods(), ","); got != "tools/list,tools/list,tools/call" {
		t.Fatalf("upstream saw %s, want a listing per tools/list and no listing before the call", got)
	}

	// A server that fails a listing leaves its tools out of that listing: nothing older is served.
	up.mu.Lock()
	up.status = http.StatusBadGateway
	up.mu.Unlock()
	reply = te.post(t, te.token(), body, header)
	if got := toolNames(t, reply); len(got) != 0 {
		t.Fatalf("tools from a failed listing = %v", got)
	}
	if reply.json["result"].(map[string]any)["ttlMs"] != float64(0) {
		t.Fatalf("a degraded list must say not to cache it: %s", reply.body)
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
	if era := mcpConnEra(te, mcpEndpointService(up)); era != mcpEraLegacy {
		t.Fatalf("era = %q", era)
	}
	for _, r := range up.seen()[2:] {
		if r.header.Get(mcpSessionIDHeader) != "upstream-session-1" {
			t.Fatalf("%s went without the session id", r.method)
		}
	}
	if strings.Contains(reply.body, "upstream-session") || reply.header.Get(mcpSessionIDHeader) != "" {
		t.Fatal("the upstream session id reached the client")
	}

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
	answered := func(status int) mcpExchange {
		return mcpExchange{id: "av-1", status: status, verdict: forwardVerdict{decision: decisionBrokered, status: status},
			reply: map[string]json.RawMessage{"id": json.RawMessage(`"av-1"`), "error": json.RawMessage(`{"code":-32000,"message":"x"}`)}}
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
		{"400 answering the request", answered(400), false, false},
		{"404 answering the request", answered(404), false, false},
		{"405 answering the request", answered(405), false, false},
		{"400 with a null id", mcpExchange{id: "av-1", status: 400, verdict: forwardVerdict{decision: decisionBrokered, status: 400},
			reply: map[string]json.RawMessage{"id": json.RawMessage(`null`), "error": json.RawMessage(`{"code":-32000,"message":"x"}`)}}, false, true},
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

	// Signed in now: a listing shows the server has no connect tool, so the app is told to list again.
	te.resolver.set([]*resolvedService{mcpEndpointService(up)}, nil)
	te.ps.mcpCache.refresh()
	reply = te.post(t, te.token(), callBody, callHeader)
	if !strings.Contains(reply.body, "is connected now") {
		t.Fatalf("connect after signing in = %s", reply.body)
	}
	if got := strings.Join(up.methods(), ","); got != "tools/list" {
		t.Fatalf("upstream saw %s", got)
	}

	// The server's own connect tool takes the name, and a call to it goes through.
	up.mu.Lock()
	up.tools = append(up.tools, map[string]any{"name": "connect", "inputSchema": map[string]any{"type": "object"}})
	up.mu.Unlock()
	reply = te.post(t, te.token(), callBody, callHeader)
	if !strings.Contains(reply.body, "done") {
		t.Fatalf("the server's own connect tool = %s", reply.body)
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
		if prm["resource"] != te.cfg.PublicURL+"/mcp" || resp.Header.Get("Cache-Control") != "max-age=300" ||
			resp.Header.Get("Access-Control-Allow-Origin") != "" {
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
		if tool, badName := parseUpstreamTool(svc, raw); tool != nil || badName {
			t.Errorf("%s: kept, or counted as a bad name", name)
		}
	}
	nested := json.RawMessage(`{"name":"t","inputSchema":{"type":"object","properties":{"o":{"type":"object","properties":{"r":{"type":"integer","x-mcp-header":"R"}}}}}}`)
	tool, _ := parseUpstreamTool(svc, nested)
	if tool == nil || len(tool.headers) != 1 {
		t.Fatal("a nested properties chain is valid")
	}
	if got := tool.paramHeaders(json.RawMessage(`{"o":{"r":42}}`), nil); got["R"] != "42" {
		t.Fatalf("param headers = %v", got)
	}
	if got := tool.paramHeaders(json.RawMessage(`{"o":{"r":null}}`), nil); len(got) != 0 {
		t.Fatalf("a null value must leave the header out: %v", got)
	}
	if tool, badName := parseUpstreamTool(svc, json.RawMessage(`{"name":"has space"}`)); tool != nil || !badName {
		t.Fatal("a name the client can't call must be dropped and counted")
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
	if payload.Session.Source != sessionSourceApp || payload.Session.Client == nil || payload.Session.Client.Host == nil || *payload.Session.Client.Host != "claude.ai" || payload.Session.Client.Key == nil || *payload.Session.Client.Key != "claude" {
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
		if records[i].Via != viaMCPEndpoint || records[i].Client == nil || records[i].Client.ID != "https://claude.ai/oauth/mcp-oauth-client-metadata" ||
			records[i].Client.Key == nil || *records[i].Client.Key != "claude" {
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
	if len(hits) == 0 || !strings.Contains(string(hits[0].body), `"host":null`) || !strings.Contains(string(hits[0].body), `"key":null`) {
		t.Fatalf("hook bodies = %d, want client.host and client.key null", len(hits))
	}
	if strings.Contains(string(hits[0].body), `"verified"`) || strings.Contains(string(hits[0].body), `"iconKey"`) {
		t.Fatalf("hook body carries removed client fields: %s", hits[0].body)
	}
	recorder.mu.Lock()
	records := recorder.spools[mcpTestSession].ring.drain(100)
	recorder.mu.Unlock()
	if len(records) == 0 || records[0].Client == nil || records[0].Client.Host != nil {
		t.Fatalf("records = %+v", records)
	}
	encoded, _ := json.Marshal(records[0].Client)
	if string(encoded) != `{"id":"my-app","name":"My App","host":null,"key":null}` {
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

func TestMCPEndpointBlockedOrgIsAnsweredInJSONRPCAndResumesOnceLifted(t *testing.T) {
	up := newFakeMCPServer(t, true)
	svc := mcpEndpointService(up)
	te := newMCPTestEndpoint(t, up, svc)
	token := te.token()
	const message = "This organization has been blocked. Contact support."
	te.resolver.set(nil, &api.APIError{StatusCode: http.StatusForbidden, Name: organizationBlockedName, ErrorMessage: message})

	body, header := modernCall(1, "tools/list", nil)
	reply := te.post(t, token, body, header)
	errObj, _ := reply.json["error"].(map[string]any)
	if reply.status != http.StatusOK || errObj == nil || errObj["message"] != message || errObj["code"] != float64(jsonrpcProxyRefused) {
		t.Fatalf("blocked tools/list = %d %s", reply.status, reply.body)
	}
	callBody, callHeader := modernCall(2, "tools/call", map[string]any{"name": "linear__x"})
	if reply := te.post(t, token, callBody, callHeader); reply.status != http.StatusOK ||
		!strings.Contains(reply.body, message) || !strings.Contains(reply.body, `"isError":true`) {
		t.Fatalf("blocked tools/call = %d %s", reply.status, reply.body)
	}

	te.resolver.set([]*resolvedService{svc}, nil)
	te.ps.mcpCache.mu.Lock()
	for key, entry := range te.ps.mcpCache.refused {
		entry.until = time.Now().Add(-time.Second)
		te.ps.mcpCache.refused[key] = entry
	}
	te.ps.mcpCache.mu.Unlock()
	reply = te.post(t, token, body, header)
	if reply.status != http.StatusOK || reply.json["result"] == nil {
		t.Fatalf("after the block was lifted = %d %s", reply.status, reply.body)
	}
}

func TestCheckedMCPConfig(t *testing.T) {
	valid := MCPConfig{PublicURL: "https://mcp.acme.com", AuthorizationServer: "https://app.infisical.com"}
	if usable, problem := checkedMCPConfig(valid); !usable || problem != "" {
		t.Fatalf("a valid config was refused: %q", problem)
	}
	if usable, _ := checkedMCPConfig(MCPConfig{PublicURL: "http://127.0.0.1:8080", AuthorizationServer: "http://localhost:8080"}); !usable {
		t.Fatal("http on loopback is allowed")
	}
	if usable, problem := checkedMCPConfig(MCPConfig{}); usable || problem != "" {
		t.Fatalf("no settings = %v %q", usable, problem)
	}
	const badURL = "its public URL isn't an https origin without a path"
	const badIssuer = "its authorization server isn't an https URL"
	for name, tc := range map[string]struct {
		cfg     MCPConfig
		problem string
	}{
		"http":        {MCPConfig{PublicURL: "http://mcp.acme.com", AuthorizationServer: "https://app.infisical.com"}, badURL},
		"path":        {MCPConfig{PublicURL: "https://mcp.acme.com/mcp", AuthorizationServer: "https://app.infisical.com"}, badURL},
		"slash":       {MCPConfig{PublicURL: "https://mcp.acme.com/", AuthorizationServer: "https://app.infisical.com"}, badURL},
		"userinfo":    {MCPConfig{PublicURL: "https://a@mcp.acme.com", AuthorizationServer: "https://app.infisical.com"}, badURL},
		"query":       {MCPConfig{PublicURL: "https://mcp.acme.com?x", AuthorizationServer: "https://app.infisical.com"}, badURL},
		"no url":      {MCPConfig{AuthorizationServer: "https://app.infisical.com"}, badURL},
		"bad issuer":  {MCPConfig{PublicURL: "https://mcp.acme.com", AuthorizationServer: "ftp://x"}, badIssuer},
		"no issuer":   {MCPConfig{PublicURL: "https://mcp.acme.com"}, badIssuer},
		"upper host?": {MCPConfig{PublicURL: "HTTPS://mcp.acme.com", AuthorizationServer: "https://app.infisical.com"}, badURL},
	} {
		if usable, problem := checkedMCPConfig(tc.cfg); usable || problem != tc.problem {
			t.Errorf("%s: usable %v, problem %q", name, usable, problem)
		}
	}
	cfg := proxyConfigFrom(api.AgentVaultProxyConfig{TrafficPolicy: TrafficPolicyAnyHost, PollInterval: 60,
		MCP: &api.AgentVaultProxyMCPConfig{PublicURL: valid.PublicURL, AuthorizationServer: valid.AuthorizationServer}})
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

	logMCPListening(&MCPEndpointOptions{Port: 1, ListenHost: "127.0.0.1"}, listener, startup{}, stop)
	if strings.Contains(logs.String(), "plain HTTP") {
		t.Fatalf("warned on loopback: %s", logs.String())
	}
	logMCPListening(&MCPEndpointOptions{Port: 1}, listener, startup{}, stop)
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
	cert, err := LoadMCPListenerCert(OwnCaInput{Cert: certPEM, CertSource: "--tls-cert", Key: keyPEM, KeySource: "--tls-key"})
	if err != nil {
		t.Fatal(err)
	}
	cert.check(time.Now())
	if !strings.Contains(logs.String(), `"door":"mcp"`) || !strings.Contains(logs.String(), "MCP gateway's certificate expires") || !strings.Contains(logs.String(), "restart the MCP gateway") {
		t.Fatalf("the expiry warning should name the MCP gateway: %s", logs.String())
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

func TestMCPEndpointBillsAModernToolCallOnceAfterAListingForHeaders(t *testing.T) {
	up := newFakeMCPServer(t, true)
	up.requireParamHeaders = true
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	te.ps.usage = newUsageReporter(nil, nil)
	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__search", "arguments": map[string]any{"team": "Platform"}})
	if reply := te.post(t, te.token(), body, header); !strings.Contains(reply.body, "done") {
		t.Fatalf("call = %s", reply.body)
	}
	if got := strings.Join(up.methods(), ","); got != "tools/call,tools/list,tools/call" {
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
	if era := mcpConnEra(te, svc); era != mcpEraModern {
		t.Fatalf("era after list = %q", era)
	}

	up.mu.Lock()
	up.status = http.StatusBadRequest
	up.mu.Unlock()
	callBody, callHeader := modernCall(2, "tools/call", map[string]any{"name": "linear__create_issue"})
	te.post(t, te.token(), callBody, callHeader)
	if era := mcpConnEra(te, svc); era != mcpEraModern {
		t.Fatalf("one plain 400 moved the era to %q", era)
	}
	if got := up.methods(); got[len(got)-1] == "initialize" {
		t.Fatal("a known modern server was sent a legacy initialize")
	}

	up.mu.Lock()
	up.status = 0
	up.mu.Unlock()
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
	if era := mcpConnEra(te, svc); era != "" {
		t.Fatalf("era = %q after a failed initialize", era)
	}

	up.mu.Lock()
	up.status = 0
	up.mu.Unlock()
	reply := te.post(t, te.token(), legacyCall(2, "tools/list", nil), header)
	if got := strings.Join(toolNames(t, reply), ","); got != "linear__create_issue,linear__search" {
		t.Fatalf("tools = %s: %s", got, reply.body)
	}
	if era := mcpConnEra(te, svc); era != mcpEraLegacy {
		t.Fatalf("era = %q after initialize succeeded", era)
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

func TestMCPEndpointToolCallIsCutOnlyAtItsCap(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	te.ps.mcp.callMax = 1500 * time.Millisecond

	// A call that sends nothing for most of the cap is waited for, however long it stays quiet.
	up.callDelay = time.Second
	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__create_issue"})
	if reply := te.post(t, te.token(), body, header); !strings.Contains(reply.body, "done") {
		t.Fatalf("a quiet call inside the cap = %s", reply.body)
	}

	up.callDelay = 3 * time.Second
	start := time.Now()
	reply := te.post(t, te.token(), body, header)
	if !strings.Contains(reply.body, "Couldn't reach the linear MCP server") || time.Since(start) > 2500*time.Millisecond {
		t.Fatalf("a call past the cap answered after %v: %s", time.Since(start), reply.body)
	}
}

func TestMCPRestrictedServiceStillAsksToReconnect(t *testing.T) {
	te, _ := newReauthEndpoint(t, map[string]bool{"search": true})
	for i, name := range []string{"linear__search", "linear__connect"} {
		body, header := modernCall(i+1, "tools/call", map[string]any{"name": name})
		reply := te.post(t, te.token(), body, header)
		if !strings.Contains(reply.body, `"isError":true`) || !strings.Contains(reply.body, "Reconnect your account for the linear service") {
			t.Fatalf("%s on a restricted service whose sign-in needs reconnecting = %s", name, reply.body)
		}
	}
}

// legacyHandshakeServer wraps a legacy fake so a test can delay or refuse notifications/initialized, and notes every
// request that carried a session before its notification was accepted.
type legacyHandshakeServer struct {
	*fakeMCPServer
	mu          sync.Mutex
	delay       time.Duration
	refuseNext  bool
	initialized map[string]bool
	early       []string
}

func newLegacyHandshakeServer(t *testing.T) *legacyHandshakeServer {
	h := &legacyHandshakeServer{fakeMCPServer: newFakeMCPServer(t, false), initialized: map[string]bool{}}
	h.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(raw))
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		method, _ := body["method"].(string)
		session := r.Header.Get(mcpSessionIDHeader)
		switch {
		case method == "notifications/initialized":
			h.mu.Lock()
			delay, refuse := h.delay, h.refuseNext
			h.refuseNext = false
			h.mu.Unlock()
			time.Sleep(delay)
			if refuse {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			h.mu.Lock()
			h.initialized[session] = true
			h.mu.Unlock()
		case method != "initialize" && session != "":
			h.mu.Lock()
			if !h.initialized[session] {
				h.early = append(h.early, method)
			}
			h.mu.Unlock()
		}
		h.serve(w, r)
	})
	return h
}

func TestMCPLegacySessionIsReadyOnlyOnceInitializedIsAccepted(t *testing.T) {
	up := newLegacyHandshakeServer(t)
	up.delay = 400 * time.Millisecond
	te := newMCPTestEndpoint(t, up.fakeMCPServer, mcpEndpointService(up.fakeMCPServer))
	header := http.Header{mcpProtocolVersionHeader: {mcpLatestLegacyVersion}}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		te.post(t, te.token(), legacyCall(1, "tools/list", nil), header)
	}()
	time.Sleep(150 * time.Millisecond)
	var call mcpTestReply
	go func() {
		defer wg.Done()
		call = te.post(t, te.token(), legacyCall(2, "tools/call", map[string]any{"name": "linear__create_issue"}), header)
	}()
	wg.Wait()
	if len(up.early) != 0 {
		t.Fatalf("sent with a session before notifications/initialized was accepted: %v (order %v)", up.early, up.methods())
	}
	if !strings.Contains(call.body, "done") {
		t.Fatalf("call = %s", call.body)
	}
}

func TestMCPLegacyInitializedRefusedFailsTheHandshake(t *testing.T) {
	up := newLegacyHandshakeServer(t)
	up.refuseNext = true
	svc := mcpEndpointService(up.fakeMCPServer)
	te := newMCPTestEndpoint(t, up.fakeMCPServer, svc)
	header := http.Header{mcpProtocolVersionHeader: {mcpLatestLegacyVersion}}

	reply := te.post(t, te.token(), legacyCall(1, "tools/list", nil), header)
	if got := toolNames(t, reply); len(got) != 0 {
		t.Fatalf("tools after a refused handshake = %v", got)
	}
	if era := mcpConnEra(te, svc); era != "" {
		t.Fatalf("era = %q after a refused handshake", era)
	}

	reply = te.post(t, te.token(), legacyCall(2, "tools/list", nil), header)
	if got := strings.Join(toolNames(t, reply), ","); got != "linear__create_issue,linear__search" {
		t.Fatalf("tools once the handshake succeeds = %s: %s", got, reply.body)
	}
	initializes := 0
	for _, m := range up.methods() {
		if m == "initialize" {
			initializes++
		}
	}
	if initializes != 2 || len(up.early) != 0 {
		t.Fatalf("upstream saw %v, early %v", up.methods(), up.early)
	}
}

type chunkedReader struct{ chunks []string }

func (c *chunkedReader) Read(p []byte) (int, error) {
	if len(c.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.chunks[0])
	c.chunks[0] = c.chunks[0][n:]
	if c.chunks[0] == "" {
		c.chunks = c.chunks[1:]
	}
	return n, nil
}

func TestReadMCPStreamJoinsACRLFSplitAcrossReads(t *testing.T) {
	for name, chunks := range map[string][]string{
		"single line, CRLF split":     {"event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"av-1\",\"result\":{}}\r", "\n\r\n"},
		"two data lines, CRLF whole":  {"data: {\"jsonrpc\":\"2.0\",\r\ndata: \"id\":\"av-1\",\"result\":{}}\r\n\r\n"},
		"two data lines, CRLF split":  {"data: {\"jsonrpc\":\"2.0\",\r", "\ndata: \"id\":\"av-1\",\"result\":{}}\r\n\r\n"},
		"two data lines, blank split": {"data: {\"jsonrpc\":\"2.0\",\r\ndata: \"id\":\"av-1\",\"result\":{}}\r\n\r", "\n"},
		"two data lines, LF split":    {"data: {\"jsonrpc\":\"2.0\",\n", "data: \"id\":\"av-1\",\"result\":{}}\n\n"},
		"two data lines, CR only":     {"data: {\"jsonrpc\":\"2.0\",\r", "data: \"id\":\"av-1\",\"result\":{}}\r\r"},
	} {
		reply, err := readMCPStream(context.Background(), &chunkedReader{chunks: chunks}, "av-1", 1<<20, newByteBudget(1<<30), false, nil)
		if err != nil || reply == nil {
			t.Errorf("%s: reply %v, err %v", name, reply, err)
		}
	}
}

func TestMCPLegacyCallIsResentOnlyWhenItsSessionIsLost(t *testing.T) {
	up := newFakeMCPServer(t, false)
	var mu sync.Mutex
	refusal := ""
	serve := up.server.Config.Handler
	up.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(raw))
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		answer := refusal
		if body["method"] == "tools/call" && r.Header.Get(mcpSessionIDHeader) != "" {
			refusal = ""
		}
		mu.Unlock()
		if body["method"] == "tools/call" && r.Header.Get(mcpSessionIDHeader) != "" && answer != "" {
			up.mu.Lock()
			up.requests = append(up.requests, fakeMCPRequest{method: "tools/call", header: r.Header.Clone(), body: body})
			up.mu.Unlock()
			id := json.RawMessage("null")
			if answer == "request" {
				id = json.RawMessage(strconv.Quote(body["id"].(string)))
			}
			status := http.StatusBadRequest
			if answer == "request404" {
				id, status = json.RawMessage(strconv.Quote(body["id"].(string))), http.StatusNotFound
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(jsonrpcErrorBody(id, jsonrpcInvalidParams, "Bad Request", nil))
			return
		}
		serve.ServeHTTP(w, r)
	})
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	header := http.Header{mcpProtocolVersionHeader: {mcpLatestLegacyVersion}}
	te.post(t, te.token(), legacyCall(1, "tools/list", nil), header)

	tail := func(n int) string {
		methods := up.methods()
		return strings.Join(methods[len(methods)-n:], ",")
	}
	mu.Lock()
	refusal = "request"
	mu.Unlock()
	reply := te.post(t, te.token(), legacyCall(2, "tools/call", map[string]any{"name": "linear__create_issue"}), header)
	if strings.Contains(reply.body, "done") || tail(2) != "tools/list,tools/call" {
		t.Fatalf("a 400 about the request was resent: %s, upstream saw %v", reply.body, up.methods())
	}

	mu.Lock()
	refusal = "request404"
	mu.Unlock()
	reply = te.post(t, te.token(), legacyCall(4, "tools/call", map[string]any{"name": "linear__create_issue"}), header)
	if strings.Contains(reply.body, "done") || tail(2) != "tools/call,tools/call" {
		t.Fatalf("a 404 about the request was resent: %s, upstream saw %v", reply.body, up.methods())
	}

	mu.Lock()
	refusal = "null"
	mu.Unlock()
	reply = te.post(t, te.token(), legacyCall(5, "tools/call", map[string]any{"name": "linear__create_issue"}), header)
	if !strings.Contains(reply.body, "done") || tail(4) != "tools/call,initialize,notifications/initialized,tools/call" {
		t.Fatalf("a 400 refusing the session: %s, upstream saw %v", reply.body, up.methods())
	}
}

func TestMCPReplyToTheRequestIsNotTakenForALegacyServer(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusNotFound} {
		up := newFakeMCPServer(t, true)
		calls := atomic.Int32{}
		serve := up.server.Config.Handler
		up.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(raw))
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			if body["method"] != "tools/call" {
				serve.ServeHTTP(w, r)
				return
			}
			calls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(jsonrpcErrorBody(json.RawMessage(strconv.Quote(body["id"].(string))), jsonrpcInvalidParams, "no such issue", nil))
		})
		svc := mcpEndpointService(up)
		te := newMCPTestEndpoint(t, up, svc)
		callBody, callHeader := modernCall(1, "tools/call", map[string]any{"name": "linear__create_issue"})
		reply := te.post(t, te.token(), callBody, callHeader)
		if !strings.Contains(reply.body, "no such issue") {
			t.Errorf("%d: reply = %s", status, reply.body)
		}
		if n := calls.Load(); n != 1 {
			t.Errorf("%d answering the call was sent %d times", status, n)
		}
		for _, m := range up.methods() {
			if m == "initialize" {
				t.Errorf("%d answering the call fell back to a legacy initialize", status)
			}
		}
	}
}

func TestReadMCPStreamGivesBackALargeIgnoredEvent(t *testing.T) {
	big := "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"pad\":\"" + strings.Repeat("x", 1<<20) + "\"}}\n\n"
	src, sink := io.Pipe()
	budget := newByteBudget(4 << 20)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := readMCPStream(ctx, src, "av-1", 8<<20, budget, false, nil)
		done <- err
	}()
	if _, err := io.WriteString(sink, big); err != nil {
		t.Fatal(err)
	}
	waitForMCP(t, "the ignored event's bytes to be given back while the stream stays open", func() bool { return budget.used.Load() == 0 })
	cancel()
	_ = sink.Close()
	<-done
	if n := budget.used.Load(); n != 0 {
		t.Fatalf("budget holds %d after the stream ended", n)
	}
}

func TestReadMCPStreamCountsOnlyTheEventItHolds(t *testing.T) {
	src, sink := io.Pipe()
	budget := newByteBudget(4 << 20)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := readMCPStream(ctx, src, "av-1", 8<<20, budget, false, nil)
		done <- err
	}()
	// More comment lines than the whole budget, with no blank line to end an event: each is let go once read.
	comment := ": " + strings.Repeat("c", 1<<10) + "\n"
	for i := 0; i < 6<<10; i++ {
		if _, err := io.WriteString(sink, comment); err != nil {
			t.Fatal(err)
		}
	}
	waitForMCP(t, "the comment lines to be given back", func() bool { return budget.used.Load() < 4<<10 })
	// A data line stays counted for as long as its event is held.
	if _, err := io.WriteString(sink, "data: "+strings.Repeat("d", 1<<20)+"\n"); err != nil {
		t.Fatal(err)
	}
	waitForMCP(t, "the held event to stay counted", func() bool { return budget.used.Load() >= 1<<20 })
	cancel()
	_ = sink.Close()
	<-done
	if n := budget.used.Load(); n != 0 {
		t.Fatalf("budget holds %d after the stream ended", n)
	}
}

func TestMCPListingRefusesAServerThatSwitchesProtocols(t *testing.T) {
	saved := mcpListPerUpstream
	mcpListPerUpstream = 300 * time.Millisecond
	t.Cleanup(func() { mcpListPerUpstream = saved })

	// With an allowed-tools list a JSON body goes through the tool filter inside forward, which must not read it.
	for _, tc := range []struct {
		contentType string
		allowed     map[string]bool
	}{{"text/event-stream", nil}, {"application/json", map[string]bool{"search": true}}} {
		healthy := newFakeMCPServer(t, true)
		upgrading := newFakeMCPServer(t, true)
		release := make(chan struct{})
		upgrading.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, buf, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\nContent-Type: " + tc.contentType + "\r\n\r\n")
			_ = buf.Flush()
			<-release
		})
		odd := mcpEndpointService(upgrading)
		odd.id, odd.name, odd.allowedTools = "svc-odd", "odd", tc.allowed
		te := newMCPTestEndpoint(t, healthy, mcpEndpointService(healthy), odd)

		body, header := modernCall(1, "tools/list", nil)
		start := time.Now()
		reply := te.post(t, te.token(), body, header)
		close(release)
		if took := time.Since(start); took > 2*time.Second {
			t.Fatalf("%s: the listing waited %v on a server that switched protocols", tc.contentType, took)
		}
		if got := strings.Join(toolNames(t, reply), ","); got != "linear__create_issue,linear__search" {
			t.Fatalf("%s: tools = %s", tc.contentType, got)
		}
	}
}

func TestReadWithBudgetCountsItsReadBuffer(t *testing.T) {
	budget := newByteBudget(budgetChunk - 1)
	if _, _, err := readWithBudget(strings.NewReader("{}"), 1<<20, budget, false); !errors.Is(err, errMCPBusy) {
		t.Fatalf("a read without room for its buffer = %v, want busy", err)
	}
	budget = newByteBudget(budgetChunk + 2)
	body, release, err := readWithBudget(strings.NewReader("{}"), 1<<20, budget, false)
	if err != nil || string(body) != "{}" || budget.used.Load() != budgetChunk+2 {
		t.Fatalf("read = %q %v, budget %d", body, err, budget.used.Load())
	}
	release()
	release()
	if n := budget.used.Load(); n != 0 {
		t.Fatalf("budget holds %d after release", n)
	}
}

func TestMCPLegacyCancelsAreCappedAndSkipped(t *testing.T) {
	te := newMCPTestEndpoint(t, nil)
	e := te.ps.mcp
	rc := &mcpRequestCtx{e: e, token: te.token(), found: cacheLookup{sessionID: "s-1"}}

	for i := 0; i < mcpCancelsPerSession; i++ {
		e.cancels.acquire("s-1")
	}
	rc.cancelLegacy(nil, nil, "av-1")
	if n := len(e.cancelSlots); n != 0 {
		t.Fatalf("a sign-in at its cap still took %d endpoint slots", n)
	}
	for i := 0; i < mcpCancelsPerSession; i++ {
		e.cancels.release("s-1")
	}

	for i := 0; i < mcpGlobalCancels; i++ {
		e.cancelSlots <- struct{}{}
	}
	rc.cancelLegacy(nil, nil, "av-1")
	e.cancels.mu.Lock()
	held := len(e.cancels.used)
	e.cancels.mu.Unlock()
	if held != 0 {
		t.Fatal("a skipped cancel kept its sign-in's slot")
	}
}

func TestMCPListingWaitsForAHangingServerOnlyItsOwnBudget(t *testing.T) {
	saved := mcpListPerUpstream
	mcpListPerUpstream = 300 * time.Millisecond
	t.Cleanup(func() { mcpListPerUpstream = saved })

	healthy := newFakeMCPServer(t, true)
	hanging := newFakeMCPServer(t, true)
	hanging.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	})
	slow := mcpEndpointService(hanging)
	slow.id, slow.name = "svc-slow", "slow"
	te := newMCPTestEndpoint(t, healthy, mcpEndpointService(healthy), slow)

	body, header := modernCall(1, "tools/list", nil)
	start := time.Now()
	reply := te.post(t, te.token(), body, header)
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the listing waited %v on a hanging server", took)
	}
	if got := strings.Join(toolNames(t, reply), ","); got != "linear__create_issue,linear__search" {
		t.Fatalf("tools = %s", got)
	}
	if reply.json["result"].(map[string]any)["ttlMs"] != float64(0) {
		t.Fatalf("a listing missing a server must say not to cache it: %s", reply.body)
	}
}

func TestMCPMissBudgetGivesEachSignInOneReservedResolveAtATime(t *testing.T) {
	b := newMCPMissBudget()
	for b.admit("") {
	}
	b.recordSuccess("forged-with-a-real-id")
	b.recordSuccess("real")
	if !b.admit("forged-with-a-real-id") {
		t.Fatal("a known sign-in gets the reserved share")
	}
	for i := 0; i < mcpKnownMissBurst; i++ {
		if b.admit("forged-with-a-real-id") {
			t.Fatal("one sign-in took the reserved share twice in a row")
		}
	}
	if !b.admit("real") {
		t.Fatal("another known sign-in must still get the reserved share")
	}
	b.mu.Lock()
	b.known["forged-with-a-real-id"].reservedAt = time.Now().Add(-mcpKnownMissEvery)
	b.mu.Unlock()
	if !b.admit("forged-with-a-real-id") {
		t.Fatal("a sign-in gets the reserved share again once its wait is over")
	}
}

func TestMCPEndpointCapsListensAcrossSessions(t *testing.T) {
	te := newMCPTestEndpoint(t, nil)
	for i := 0; i < mcpGlobalListens; i++ {
		te.ps.mcp.listenSlots <- struct{}{}
	}
	body, header := modernCall(1, "subscriptions/listen", nil)
	reply := te.post(t, te.token(), body, header)
	if reply.status != http.StatusTooManyRequests || !strings.Contains(reply.body, "Too many subscriptions are open on this MCP gateway") {
		t.Fatalf("listen with every slot taken = %d %s", reply.status, reply.body)
	}
	te.ps.mcp.listens.mu.Lock()
	held := len(te.ps.mcp.listens.used)
	te.ps.mcp.listens.mu.Unlock()
	if held != 0 {
		t.Fatal("a refused listen kept its session's slot")
	}

	<-te.ps.mcp.listenSlots
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, te.server.URL+"/mcp", strings.NewReader(body))
	req.Header = header.Clone()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+te.token())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("listen with a free slot = %d", resp.StatusCode)
	}
}

func TestMCPListenGivesBackItsBodyBeforeStreaming(t *testing.T) {
	te := newMCPTestEndpoint(t, nil)
	body, header := modernCall(1, "subscriptions/listen", map[string]any{"pad": strings.Repeat("x", 1<<20)})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, te.server.URL+"/mcp", strings.NewReader(body))
	req.Header = header.Clone()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+te.token())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("listen = %d", resp.StatusCode)
	}
	waitForMCP(t, "the listen's body to be given back while it streams", func() bool {
		te.ps.mcp.uploads.mu.Lock()
		defer te.ps.mcp.uploads.mu.Unlock()
		return te.ps.mcp.buffered.used.Load() == 0 && len(te.ps.mcp.uploads.used) == 0
	})
	cancel()
	resp.Body.Close()
	waitForMCP(t, "the budget to stay balanced after the stream ends", func() bool { return te.ps.mcp.buffered.used.Load() == 0 })
}

func TestMCPEndpointCapsRequestsWaitingOnTokenChecks(t *testing.T) {
	te := newMCPTestEndpoint(t, nil)
	body, header := modernCall(1, "tools/list", nil)
	te.ps.mcp.tokenWaits.Store(mcpMaxTokenWaits)
	if reply := te.post(t, te.token(), body, header); reply.status != http.StatusServiceUnavailable || !strings.Contains(reply.body, "Too many sign-ins are being checked") {
		t.Fatalf("a request past the waiting cap = %d %s", reply.status, reply.body)
	}
	if got := te.ps.mcp.tokenWaits.Load(); got != mcpMaxTokenWaits {
		t.Fatalf("a refused request left %d waiting, want %d", got, mcpMaxTokenWaits)
	}
	te.ps.mcp.tokenWaits.Store(0)
	if reply := te.post(t, te.token(), body, header); reply.status != http.StatusOK {
		t.Fatalf("a request under the cap = %d %s", reply.status, reply.body)
	}
	if got := te.ps.mcp.tokenWaits.Load(); got != 0 {
		t.Fatalf("a finished request left %d waiting", got)
	}
}

func TestMCPEndpointWaitingCapSparesSignInsAlreadyChecked(t *testing.T) {
	te := newMCPTestEndpoint(t, nil)
	body, header := modernCall(1, "tools/list", nil)
	known := te.token()
	if reply := te.post(t, known, body, header); reply.status != http.StatusOK {
		t.Fatalf("first request = %d %s", reply.status, reply.body)
	}
	te.ps.mcp.tokenWaits.Store(mcpMaxTokenWaits)
	if reply := te.post(t, known, body, header); reply.status != http.StatusOK {
		t.Fatalf("a checked sign-in past the waiting cap = %d %s", reply.status, reply.body)
	}
	unknown := testAccessToken(te.cfg.PublicURL+"/mcp", time.Now().Add(2*time.Hour), "signin-2")
	if reply := te.post(t, unknown, body, header); reply.status != http.StatusServiceUnavailable || !strings.Contains(reply.body, "Too many sign-ins are being checked") {
		t.Fatalf("an unchecked sign-in past the waiting cap = %d %s", reply.status, reply.body)
	}
	if got := te.ps.mcp.tokenWaits.Load(); got != mcpMaxTokenWaits {
		t.Fatalf("requests left %d waiting, want %d", got, mcpMaxTokenWaits)
	}
}

func TestMCPServerURLWithAnInternationalHostIsSentAsPunycode(t *testing.T) {
	for raw, want := range map[string]string{
		"https://bücher.example/mcp":      "xn--bcher-kva.example",
		"https://bücher.example:8443/mcp": "xn--bcher-kva.example:8443",
		"https://my_server.internal/mcp":  "my_server.internal",
		"https://MCP.Example.com/mcp":     "MCP.Example.com",
	} {
		server := toMCPServer(serviceKindMCP, &api.AgentVaultServiceMCP{ServerURL: raw, Transport: mcpTransportStreamableHTTP})
		if server == nil || server.url.Host != want {
			t.Errorf("%s: host = %+v, want %s", raw, server, want)
		}
	}
}

func TestAgentVaultSessionClientDecodesTheAppKey(t *testing.T) {
	var known, unknown api.AgentVaultSessionClient
	if err := json.Unmarshal([]byte(`{"id":"https://claude.ai/oauth/mcp-oauth-client-metadata","name":"Claude","host":"claude.ai","key":"claude"}`), &known); err != nil {
		t.Fatal(err)
	}
	if known.Key == nil || *known.Key != "claude" || known.Host == nil || *known.Host != "claude.ai" {
		t.Fatalf("known app = %+v", known)
	}
	if err := json.Unmarshal([]byte(`{"id":"my-app","name":"My App","host":null,"key":null}`), &unknown); err != nil {
		t.Fatal(err)
	}
	if unknown.Key != nil || unknown.Host != nil {
		t.Fatalf("unknown app = %+v", unknown)
	}
	encoded, _ := json.Marshal(unknown)
	if string(encoded) != `{"id":"my-app","name":"My App","host":null,"key":null}` {
		t.Fatalf("hook payload client = %s", encoded)
	}
}

// A legacy server whose initialize answers initStatus after initDelay. It refuses a 2026-07-28 request the way the
// TypeScript SDK does, so the proxy falls back to legacy.
func newFailingLegacyMCPServer(t *testing.T, initDelay time.Duration, initStatus int) *fakeMCPServer {
	f := &fakeMCPServer{}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		method, _ := body["method"].(string)
		f.mu.Lock()
		f.requests = append(f.requests, fakeMCPRequest{method: method, header: r.Header.Clone(), body: body})
		f.mu.Unlock()
		params, _ := body["params"].(map[string]any)
		meta, _ := params["_meta"].(map[string]any)
		if _, modern := meta[mcpMetaProtocolVersion]; modern {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","error":{"code":-32000,"message":"Bad Request: No valid session ID provided"},"id":null}`))
			return
		}
		if method == "initialize" && initDelay > 0 {
			select {
			case <-time.After(initDelay):
			case <-r.Context().Done():
			}
		}
		w.WriteHeader(initStatus)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func TestMCPEndpointDoesNotBillAToolCallWhoseLegacyInitializeFailed(t *testing.T) {
	up := newFailingLegacyMCPServer(t, 0, http.StatusInternalServerError)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	te.ps.usage = newUsageReporter(nil, nil)
	header := http.Header{mcpProtocolVersionHeader: {mcpLatestLegacyVersion}}
	for i := 1; i <= 3; i++ {
		te.post(t, te.token(), legacyCall(i, "tools/call", map[string]any{"name": "linear__create_issue"}), header)
	}
	if n := te.ps.usage.brokered.Load(); n != 0 {
		t.Fatalf("billed %d for calls whose initialize failed", n)
	}
}

func TestMCPListingLeavesALegacyInitializeAtItsOwnDeadline(t *testing.T) {
	saved := mcpListPerUpstream
	mcpListPerUpstream = 300 * time.Millisecond
	t.Cleanup(func() { mcpListPerUpstream = saved })
	up := newFailingLegacyMCPServer(t, 4*time.Second, http.StatusInternalServerError)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	body, header := modernCall(1, "tools/list", nil)
	start := time.Now()
	te.post(t, te.token(), body, header)
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("tools/list took %v with a 300ms per-server budget: it waited out the shared initialize", took)
	}
}

func TestMCPEndpointClosesARequestWhoseBodyNeverArrives(t *testing.T) {
	saved := mcpBodyReadTimeout
	mcpBodyReadTimeout = 300 * time.Millisecond
	t.Cleanup(func() { mcpBodyReadTimeout = saved })
	te := newMCPTestEndpoint(t, nil)
	srv := newMCPServer(te.ps.mcp)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Refused before the body is read, which the server then waits for before it answers.
	_, _ = fmt.Fprintf(conn, "POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 1\r\n\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/1.1 401") {
		t.Fatalf("a request whose body never arrives was held: first line %q, %v", line, err)
	}
}

func TestMCPEndpointClosesARefusedUploadThatStalls(t *testing.T) {
	saved := mcpBodyReadTimeout
	mcpBodyReadTimeout = 300 * time.Millisecond
	t.Cleanup(func() { mcpBodyReadTimeout = saved })
	te := newMCPTestEndpoint(t, nil)
	budget := te.ps.mcp.buffered
	budget.used.Store(budget.limit)
	conn, err := net.Dial("tcp", strings.TrimPrefix(te.server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The full budget refuses the first chunk, and the server waits on the rest of the body before it answers.
	_, _ = fmt.Fprintf(conn, "POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nAuthorization: Bearer %s\r\n"+
		"Transfer-Encoding: chunked\r\n\r\n5\r\n{\"a\":\r\n", te.token())
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/1.1 503") {
		t.Fatalf("a refused upload that stalls was held: first line %q, %v", line, err)
	}
}

// startMCPUpload posts to the endpoint with a body of contentLength bytes that arrives only as the test writes it.
func startMCPUpload(t *testing.T, te *mcpTestEndpoint, token string, header http.Header, contentLength int) (*io.PipeWriter, <-chan int) {
	t.Helper()
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pw.CloseWithError(errors.New("test over")) })
	req, err := http.NewRequest(http.MethodPost, te.server.URL+"/mcp", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = int64(contentLength)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	for k, v := range header {
		req.Header[k] = v
	}
	status := make(chan int, 1)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			status <- 0
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		status <- resp.StatusCode
	}()
	return pw, status
}

func waitForMCP(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func uploadBytesHeld(te *mcpTestEndpoint, session string) (int64, int) {
	te.ps.mcp.uploads.mu.Lock()
	defer te.ps.mcp.uploads.mu.Unlock()
	return te.ps.mcp.uploads.used[session], len(te.ps.mcp.uploads.used)
}

func TestMCPEndpointSlowUploadsSpendOnlyTheirSessionsShare(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	busy := testAccessToken(te.cfg.PublicURL+"/mcp", time.Now().Add(time.Hour), "signin-busy")
	te.resolver.sessions = map[string]string{busy: "session-busy"}
	header := http.Header{mcpProtocolVersionHeader: {mcpLatestLegacyVersion}}

	var pipes []*io.PipeWriter
	for i := 0; i < 2; i++ {
		pw, _ := startMCPUpload(t, te, busy, header, mcpMaxRequestBody)
		pipes = append(pipes, pw)
		// Each upload also holds its read buffer, so the two together fill the share to within two bytes.
		go func() { _, _ = pw.Write(bytes.Repeat([]byte(" "), mcpMaxRequestBody-1-budgetChunk)) }()
	}
	waitForMCP(t, "the slow uploads to fill their session's share", func() bool {
		held, _ := uploadBytesHeld(te, "session-busy")
		return held == 2*(mcpMaxRequestBody-1)
	})

	body := legacyCall(1, "tools/list", nil)
	reply := te.post(t, busy, body, header)
	if reply.status != http.StatusServiceUnavailable || !strings.Contains(reply.body, mcpBusyText) {
		t.Fatalf("an upload past its session's share answered %d: %s", reply.status, reply.body)
	}
	if reply = te.post(t, te.token(), body, header); reply.status != http.StatusOK {
		t.Fatalf("another session's upload answered %d: %s", reply.status, reply.body)
	}

	for _, pw := range pipes {
		_ = pw.CloseWithError(errors.New("upload abandoned"))
	}
	waitForMCP(t, "the abandoned uploads to give their share back", func() bool {
		_, sessions := uploadBytesHeld(te, "session-busy")
		return sessions == 0
	})
}

func TestMCPEndpointPublicURLChangedDuringAnUploadSendsNothing(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__create_issue"})
	pw, status := startMCPUpload(t, te, te.token(), header, len(body))
	half := len(body) / 2
	if _, err := pw.Write([]byte(body[:half])); err != nil {
		t.Fatal(err)
	}
	waitForMCP(t, "the upload to start", func() bool {
		held, _ := uploadBytesHeld(te, mcpTestSession)
		return held > 0
	})

	moved := te.cfg
	moved.PublicURL = "https://moved.example.com"
	te.ps.setConfig(ProxyConfig{PollInterval: 60, MCP: moved})
	if _, err := pw.Write([]byte(body[half:])); err != nil {
		t.Fatal(err)
	}
	_ = pw.Close()
	if got := <-status; got != http.StatusNotFound {
		t.Fatalf("a call whose public URL changed during its upload answered %d", got)
	}
	if len(up.seen()) != 0 {
		t.Fatalf("a call whose public URL changed during its upload reached the server: %v", up.methods())
	}
}

func TestMCPEndpointRefusesNewRequestsOnceShuttingDown(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	te.ps.mcp.close()
	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__create_issue"})
	reply := te.post(t, te.token(), body, header)
	if reply.status != http.StatusServiceUnavailable || reply.header.Get("Retry-After") != mcpUnavailableRetry ||
		!strings.Contains(reply.body, "The MCP gateway is shutting down. Try again in a moment.") {
		t.Fatalf("reply = %d %v: %s", reply.status, reply.header, reply.body)
	}
	if len(up.seen()) != 0 {
		t.Fatalf("a call during shutdown reached the server: %v", up.methods())
	}
}

func TestMCPRequestLogWritesOnlyPlausibleNames(t *testing.T) {
	up := newFakeMCPServer(t, false)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	logs := captureLogs(t)
	header := http.Header{mcpProtocolVersionHeader: {mcpLatestLegacyVersion}}
	te.post(t, te.token(), legacyCall(1, "tools/call", map[string]any{"name": "linear__ pasted-tool-value"}), header)
	te.post(t, te.token(), legacyCall(2, "pasted-method-value please", nil), header)
	te.post(t, te.token(), legacyCall(3, "tools/list", nil), header)
	out := logs.String()
	if strings.Contains(out, "pasted-") {
		t.Fatalf("a name the app sent reached the log: %s", out)
	}
	if !strings.Contains(out, `"tool":"unparsed"`) || !strings.Contains(out, `"mcpMethod":"unparsed"`) || !strings.Contains(out, `"mcpMethod":"tools/list"`) {
		t.Fatalf("log lines = %s", out)
	}
}

func TestMCPStrictObjectCapsItsMembers(t *testing.T) {
	object := func(n int) []byte {
		var b bytes.Buffer
		b.WriteString("{")
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `"%x":0`, i)
		}
		b.WriteString("}")
		return b.Bytes()
	}
	if m, err := strictObject(object(strictObjectMaxMembers)); err != nil || len(m) != strictObjectMaxMembers {
		t.Fatalf("an object at the cap: %d members, %v", len(m), err)
	}
	if _, err := strictObject(object(strictObjectMaxMembers + 1)); err == nil {
		t.Fatal("an object over the cap was accepted")
	}

	// A body of millions of short keys stops at the cap rather than holding them all.
	var b bytes.Buffer
	b.WriteString(`{"jsonrpc":"2.0"`)
	for i := 0; b.Len() < mcpMaxRequestBody-32; i++ {
		fmt.Fprintf(&b, `,"%x":0`, i)
	}
	b.WriteString("}")
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, fail := parseInboundMCP(b.Bytes()); fail == nil {
		t.Fatal("a message of millions of members was accepted")
	}
	runtime.ReadMemStats(&after)
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 16<<20 {
		t.Fatalf("refusing it allocated %d MiB", grew>>20)
	}
}

func TestMCPHeaderAnnotationsAreBoundedInDepthAndNumber(t *testing.T) {
	svc := &resolvedService{name: "linear"}
	nested := func(depth int) string {
		var b strings.Builder
		b.WriteString(`{"type":"object"`)
		for i := 1; i < depth; i++ {
			b.WriteString(`,"properties":{"p":{"type":"object"`)
		}
		b.WriteString(`,"properties":{"h":{"type":"string","x-mcp-header":"H"}}`)
		b.WriteString(strings.Repeat("}}", depth-1))
		b.WriteString("}")
		return b.String()
	}
	flat := func(n int) string {
		props := make([]string, n)
		for i := range props {
			props[i] = fmt.Sprintf(`"p%d":{"type":"string","x-mcp-header":"H%d"}`, i, i)
		}
		return `{"type":"object","properties":{` + strings.Join(props, ",") + `}}`
	}
	named := func(n int) string {
		return `{"type":"object","properties":{"` + strings.Repeat("p", n) + `":{"type":"string","x-mcp-header":"H"}}}`
	}
	for name, tc := range map[string]struct {
		schema string
		kept   bool
	}{
		"at the depth cap":        {nested(mcpMaxHeaderPathDepth), true},
		"past the depth cap":      {nested(mcpMaxHeaderPathDepth + 1), false},
		"at the annotation cap":   {flat(mcpMaxHeadersPerTool), true},
		"past the annotation cap": {flat(mcpMaxHeadersPerTool + 1), false},
		"at the name cap":         {named(mcpMaxHeaderPathName), true},
		"past the name cap":       {named(300), false},
		// Without annotations the schema isn't decoded, however many objects it holds; with one, it isn't past the cap.
		"many objects, no annotation": {`{"type":"object","examples":[` + strings.TrimSuffix(strings.Repeat("{},", 200000), ",") + `]}`, true},
		"past the object cap":         {`{"type":"object","properties":{"p":{"type":"string","x-mcp-header":"H"}},"examples":[` + strings.TrimSuffix(strings.Repeat("{},", mcpMaxSchemaContainers), ",") + `]}`, false},
	} {
		tool, _ := parseUpstreamTool(svc, json.RawMessage(`{"name":"t","inputSchema":`+tc.schema+`}`))
		if (tool != nil) != tc.kept {
			t.Errorf("%s: kept = %v", name, tool != nil)
		}
	}

	// A deep shared prefix over many annotations used to copy the whole path once per annotation.
	depth, n := 2000, 20000
	var b strings.Builder
	b.WriteString(`{"type":"object"`)
	b.WriteString(strings.Repeat(`,"properties":{"p":{"type":"object"`, depth))
	b.WriteString(`,"properties":{`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"b%d":{"type":"string","x-mcp-header":"H%d"}`, i, i)
	}
	b.WriteString("}")
	b.WriteString(strings.Repeat("}}", depth))
	b.WriteString("}")
	dec := json.NewDecoder(strings.NewReader(b.String()))
	dec.UseNumber()
	var schema any
	if err := dec.Decode(&schema); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, ok := collectMCPHeaders(schema, nil, true, map[string]bool{})
	runtime.ReadMemStats(&after)
	if ok {
		t.Fatal("a tool with annotations 2000 levels deep was kept")
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 16<<20 {
		t.Fatalf("checking it allocated %d MiB", grew>>20)
	}
}

func TestMCPLegacyStateIsTiedToTheFullServerURL(t *testing.T) {
	pool := newMCPUpstreamPool()
	key := mcpUpstreamKey{session: "s1", service: "svc"}
	a := pool.get(key, "https://mcp.example.com/a")
	a.setLegacy("session-a", mcpLatestLegacyVersion)
	if pool.get(key, "https://mcp.example.com/a") != a {
		t.Fatal("the same URL lost its state")
	}
	if b := pool.get(key, "https://mcp.example.com/b"); b == a {
		t.Fatal("another path on the same host kept the first server's session")
	}

	up := newFakeMCPServer(t, false)
	svc := mcpEndpointService(up)
	te := newMCPTestEndpoint(t, up, svc)
	header := http.Header{mcpProtocolVersionHeader: {mcpLatestLegacyVersion}}
	te.post(t, te.token(), legacyCall(1, "tools/list", nil), header)
	te.ps.mcp.upstreams.mu.Lock()
	conn := te.ps.mcp.upstreams.conns[mcpUpstreamKey{session: mcpTestSession, service: svc.id}]
	te.ps.mcp.upstreams.mu.Unlock()
	if conn == nil {
		t.Fatal("no upstream state after a listing")
	}

	moved := *svc.mcp.url
	moved.Path = "/other"
	svc.mcp.url = &moved
	te.ps.mcp.endLegacySession(conn)
	for _, method := range up.methods() {
		if method == "DELETE" {
			t.Fatal("idle cleanup sent the old session id to the service's new URL")
		}
	}

	moved.Path = "/mcp"
	te.ps.mcp.endLegacySession(conn)
	if got := up.methods(); got[len(got)-1] != "DELETE" {
		t.Fatalf("idle cleanup on an unchanged URL sent no DELETE: %v", got)
	}
}

func TestMCPEndpointDropsOversizedProgress(t *testing.T) {
	up := newFakeMCPServer(t, true)
	up.streamProgress = true
	up.progressPadding = strings.Repeat("x", mcpMaxProgressBytes)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	body, header := modernCall(3, "tools/call", map[string]any{"name": "linear__create_issue"})
	var msg map[string]any
	_ = json.Unmarshal([]byte(body), &msg)
	msg["params"].(map[string]any)["_meta"].(map[string]any)["progressToken"] = "client-token"
	raw, _ := json.Marshal(msg)
	reply := te.post(t, te.token(), string(raw), header)
	if strings.Contains(reply.body, "client-token") || !strings.Contains(reply.body, "done") {
		t.Fatalf("stream = %.300s", reply.body)
	}
}

func TestMCPEveryListingTakesASharedSlot(t *testing.T) {
	up := newFakeMCPServer(t, true)
	svc := mcpEndpointService(up)
	te := newMCPTestEndpoint(t, up, svc)
	for i := 0; i < cap(te.ps.mcp.listSlots); i++ {
		te.ps.mcp.listSlots <- struct{}{}
	}
	rc := &mcpRequestCtx{e: te.ps.mcp, token: te.token()}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	l := rc.listService(ctx, svc)
	if l.outcome != listFailed || l.failure.class != "no listing slot in time" || len(up.seen()) != 0 {
		t.Fatalf("a listing ran with every shared slot taken: %+v, upstream saw %v", l, up.methods())
	}
}

func TestMCPListingRefusalLogsNoServerMessage(t *testing.T) {
	logs := captureLogs(t)
	f := &fakeMCPServer{}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		writeMCPJSON(w, http.StatusOK, marshalJSONRPC(map[string]any{"jsonrpc": "2.0", "id": body["id"], "error": map[string]any{"code": -32001, "message": "bad key echoed-credential-value"}}))
	}))
	t.Cleanup(f.server.Close)
	te := newMCPTestEndpoint(t, f, mcpEndpointService(f))
	body, header := modernCall(1, "tools/list", nil)
	te.post(t, te.token(), body, header)
	out := logs.String()
	if !strings.Contains(out, "refused tools/list") {
		t.Fatalf("the refusal was not logged: %s", out)
	}
	if strings.Contains(out, "echoed-credential-value") {
		t.Fatalf("the server's message reached the log: %s", out)
	}
}

func TestMCPLegacyHandshakeKeepsNoCallersRequest(t *testing.T) {
	up := newFailingLegacyMCPServer(t, 2*time.Second, http.StatusInternalServerError)
	svc := mcpEndpointService(up)
	te := newMCPTestEndpoint(t, up, svc)
	found, err := te.ps.mcpCache.lookup(te.token(), nil)
	if err != nil {
		t.Fatal(err)
	}
	released := make(chan struct{})
	func() {
		rc := &mcpRequestCtx{e: te.ps.mcp, token: te.token(), found: found, msg: &inboundMCP{method: mcpMethodToolsCall}}
		runtime.AddCleanup(rc.msg, func(ch chan struct{}) { close(ch) }, released)
		conn := te.ps.mcp.upstreams.get(rc.upstreamKey(svc), serverURL(svc))
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		if _, _, x := rc.ensureLegacySession(ctx, svc, conn); x == nil {
			t.Fatal("the handshake finished before the caller's deadline")
		}
	}()
	deadline := time.Now().Add(time.Second)
	for {
		runtime.GC()
		select {
		case <-released:
			if got := strings.Join(up.methods(), ","); got != "initialize" {
				t.Fatalf("upstream saw %s", got)
			}
			return
		case <-time.After(20 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("the shared initialize still holds the request of a caller that left")
		}
	}
}

func TestMCPListingSlotWaitIsCappedWithoutACallerDeadline(t *testing.T) {
	saved := mcpListPerUpstream
	mcpListPerUpstream = 200 * time.Millisecond
	t.Cleanup(func() { mcpListPerUpstream = saved })
	up := newFakeMCPServer(t, true)
	svc := mcpEndpointService(up)
	te := newMCPTestEndpoint(t, up, svc)
	for i := 0; i < cap(te.ps.mcp.listSlots); i++ {
		te.ps.mcp.listSlots <- struct{}{}
	}
	rc := &mcpRequestCtx{e: te.ps.mcp, token: te.token()}
	done := make(chan serviceListing, 1)
	go func() { done <- rc.listService(context.Background(), svc) }()
	select {
	case l := <-done:
		if l.outcome != listFailed || l.failure.class != "no listing slot in time" {
			t.Fatalf("listing = %+v", l)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a listing with no deadline waited for a slot without limit")
	}
}

func TestMCPListingsAreCappedPerSignIn(t *testing.T) {
	saved := mcpListPerUpstream
	mcpListPerUpstream = 5 * time.Second
	t.Cleanup(func() { mcpListPerUpstream = saved })
	release := make(chan struct{})
	hanging := newFakeMCPServer(t, true)
	hanging.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	svc := mcpEndpointService(hanging)
	te := newMCPTestEndpoint(t, hanging, svc)
	busy := testAccessToken(te.cfg.PublicURL+"/mcp", time.Now().Add(time.Hour), "signin-busy")
	te.resolver.sessions = map[string]string{busy: "session-busy"}
	lookup := func(token string) *mcpRequestCtx {
		found, err := te.ps.mcpCache.lookup(token, nil)
		if err != nil {
			t.Fatal(err)
		}
		return &mcpRequestCtx{e: te.ps.mcp, token: token, found: found}
	}
	held := lookup(busy)
	done := make(chan struct{}, mcpListSlotsPerSession)
	for i := 0; i < mcpListSlotsPerSession; i++ {
		go func() {
			held.listService(context.Background(), svc)
			done <- struct{}{}
		}()
	}
	t.Cleanup(func() {
		close(release)
		for i := 0; i < mcpListSlotsPerSession; i++ {
			<-done
		}
	})
	waitForMCP(t, "the sign-in's listings to hold its slots", func() bool {
		te.ps.mcp.signInLists.mu.Lock()
		defer te.ps.mcp.signInLists.mu.Unlock()
		q := te.ps.mcp.signInLists.queues["session-busy"]
		return q != nil && len(q.slots) == mcpListSlotsPerSession
	})

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if l := held.listService(ctx, svc); l.failure.class != "no listing slot in time" {
		t.Fatalf("a sign-in ran a listing past its %d slots: %+v", mcpListSlotsPerSession, l)
	}
	other := lookup(te.token())
	if other.signIn() == held.signIn() {
		t.Fatal("the two tokens resolved to one sign-in")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if l := other.listService(ctx, svc); l.failure.class == "no listing slot in time" {
		t.Fatalf("another sign-in got no listing slot: %+v", l)
	}
}

func TestMCPToolsListIsCappedPerSignIn(t *testing.T) {
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	busy := testAccessToken(te.cfg.PublicURL+"/mcp", time.Now().Add(time.Hour), "signin-busy")
	te.resolver.sessions = map[string]string{busy: "session-busy"}
	for i := 0; i < mcpListingsPerSession; i++ {
		if !te.ps.mcp.listings.acquire("session-busy") {
			t.Fatalf("listing %d was refused", i)
		}
	}
	body, header := modernCall(1, "tools/list", nil)
	reply := te.post(t, busy, body, header)
	if reply.status != http.StatusServiceUnavailable || !strings.Contains(reply.body, mcpBusyText) {
		t.Fatalf("a listing past the sign-in's %d answered %d: %s", mcpListingsPerSession, reply.status, reply.body)
	}
	if reply = te.post(t, te.token(), body, header); reply.status != http.StatusOK || !strings.Contains(reply.body, "linear__create_issue") {
		t.Fatalf("another sign-in's listing answered %d: %s", reply.status, reply.body)
	}
	te.ps.mcp.listings.release("session-busy")
	if reply = te.post(t, busy, body, header); reply.status != http.StatusOK {
		t.Fatalf("the sign-in's listing after one ended answered %d: %s", reply.status, reply.body)
	}
	te.ps.mcp.listings.mu.Lock()
	held := te.ps.mcp.listings.used["session-busy"]
	te.ps.mcp.listings.mu.Unlock()
	if held != mcpListingsPerSession-1 {
		t.Fatalf("the sign-in holds %d listings after its own ended, want %d", held, mcpListingsPerSession-1)
	}
}

// listAllWorkers counts the goroutines listAll has running.
func listAllWorkers() int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	count := 0
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, ").listAll.func") {
			count++
		}
	}
	return count
}

func TestMCPListingRunsAFixedPoolOfWorkers(t *testing.T) {
	up := newFakeMCPServer(t, true)
	gate := make(chan struct{})
	var mu sync.Mutex
	inFlight := 0
	up.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		inFlight++
		mu.Unlock()
		<-gate
		mu.Lock()
		inFlight--
		mu.Unlock()
		up.serve(w, r)
	})
	services := make([]*resolvedService, 50)
	for i := range services {
		svc := mcpEndpointService(up)
		svc.id, svc.name = fmt.Sprintf("svc-%d", i), fmt.Sprintf("service%d", i)
		services[i] = svc
	}
	te := newMCPTestEndpoint(t, up, services...)
	found, err := te.ps.mcpCache.lookup(te.token(), nil)
	if err != nil {
		t.Fatal(err)
	}
	rc := &mcpRequestCtx{e: te.ps.mcp, token: te.token(), found: found}
	done := make(chan []serviceListing, 1)
	go func() {
		listings, held, _ := rc.listAll(context.Background(), services)
		te.ps.mcp.buffered.give(held)
		done <- listings
	}()
	waitForMCP(t, "the listing to fill its workers", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return inFlight == mcpListFanOut
	})
	if got := listAllWorkers(); got != mcpListFanOut {
		close(gate)
		t.Fatalf("a listing of %d services runs %d goroutines, want %d", len(services), got, mcpListFanOut)
	}
	close(gate)
	listings := <-done
	if len(listings) != len(services) {
		t.Fatalf("got %d listings for %d services", len(listings), len(services))
	}
	for i, l := range listings {
		if l.svc != services[i] || l.outcome != listOK {
			t.Fatalf("listing %d = %s %v, want %s listed", i, l.svc.name, l.outcome, services[i].name)
		}
	}
}

func TestMCPEndpointAnswersOutsideTheMCPPathWithAWriteDeadline(t *testing.T) {
	te := newMCPTestEndpoint(t, nil)
	check := func(what, path string) {
		t.Helper()
		rec := &deadlineWriter{ResponseWriter: httptest.NewRecorder()}
		te.ps.mcp.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if len(rec.deadlines) == 0 {
			t.Fatalf("%s got no write deadline", what)
		}
		if got := time.Until(rec.deadlines[len(rec.deadlines)-1]); got < streamIdleTimeout-time.Second {
			t.Fatalf("%s got a write deadline only %v away, want about %v", what, got, streamIdleTimeout)
		}
	}
	check("discovery", prmPath)
	check("discovery for the MCP path", prmPath+mcpEndpointPath)
	check("an unknown path", "/nothing")
}

func TestMCPToolReplyCountsAgainstTheBudgetUntilWritten(t *testing.T) {
	up := newFakeMCPServer(t, true)
	big := strings.Repeat("x", 20<<20)
	up.callResult = map[string]any{"content": []map[string]any{{"type": "text", "text": big}}}
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__create_issue"})
	req, _ := http.NewRequest(http.MethodPost, te.server.URL+"/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+te.token())
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if used := te.ps.mcp.buffered.used.Load(); used < int64(len(big)) {
		resp.Body.Close()
		t.Fatalf("a reply the client hasn't read holds %d budget bytes", used)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(raw), big[:64]) {
		t.Fatalf("reply = %.200s", raw)
	}
	deadline := time.Now().Add(2 * time.Second)
	for te.ps.mcp.buffered.used.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("budget still holds %d bytes after the reply was written", te.ps.mcp.buffered.used.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestMCPSignInBudgetRefusalsAreLoggedOncePerWindow(t *testing.T) {
	logs := captureLogs(t)
	te := newMCPTestEndpoint(t, nil)
	for te.ps.mcp.budget.admit("") {
	}
	body, header := modernCall(1, "tools/list", nil)
	for i := 0; i < 5; i++ {
		token := testAccessToken(te.cfg.PublicURL+"/mcp", time.Now().Add(time.Hour), fmt.Sprintf("forged-%d", i))
		if reply := te.post(t, token, body, header); reply.status != http.StatusServiceUnavailable {
			t.Fatalf("status = %d", reply.status)
		}
	}
	var errorLines int
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var entry map[string]any
		if json.Unmarshal([]byte(line), &entry) == nil && entry["reason"] == mcpSignInBudgetSpent && entry["level"] == "error" {
			errorLines++
		}
	}
	if errorLines != 1 {
		t.Fatalf("%d error lines for a flood of sign-in budget refusals: %s", errorLines, logs.String())
	}
}

func TestMCPParamHeadersSkipLargeSiblings(t *testing.T) {
	tool, _ := parseUpstreamTool(&resolvedService{name: "linear"}, json.RawMessage(`{"name":"t","inputSchema":{"type":"object","properties":{
		"team":{"type":"string","x-mcp-header":"Team"},
		"o":{"type":"object","properties":{"r":{"type":"integer","x-mcp-header":"R"}}}}}}`))
	if tool == nil || len(tool.headers) != 2 {
		t.Fatal("the tool's headers were not collected")
	}
	huge := "[" + strings.Repeat("1,", 512<<10) + "1]"
	arguments := json.RawMessage(`{"files":` + huge + `,"team":"eng","o":{"blob":` + huge + `,"r":42}}`)
	if got := tool.paramHeaders(arguments, nil); got["Team"] != "eng" || got["R"] != "42" {
		t.Fatalf("param headers = %v", got)
	}
	for args, want := range map[string]string{
		`{"team":"eng","o":[1]}`:           "Team=eng R=",
		`{"team":{"a":1},"o":{"r":42}}`:    "Team= R=42",
		`{"team":"eng","o":{"r":1,"r":2}}`: "Team=eng R=2",
	} {
		got := tool.paramHeaders(json.RawMessage(args), nil)
		if summary := "Team=" + got["Team"] + " R=" + got["R"]; summary != want {
			t.Errorf("%s: %s, want %s", args, summary, want)
		}
	}

	// Decoding the arguments whole allocates dozens of times their size; walking the path stays near it.
	allocated := uint64(1 << 62)
	for i := 0; i < 3; i++ {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		tool.paramHeaders(arguments, nil)
		runtime.ReadMemStats(&after)
		allocated = min(allocated, after.TotalAlloc-before.TotalAlloc)
	}
	if limit := uint64(8 * len(arguments)); allocated > limit {
		t.Fatalf("param headers for %d bytes of arguments allocated %d bytes", len(arguments), allocated)
	}
}

func TestMCPParamHeadersMatchKeysExactly(t *testing.T) {
	tool, _ := parseUpstreamTool(&resolvedService{name: "linear"}, json.RawMessage(`{"name":"t","inputSchema":{"type":"object","properties":{
		"team":{"type":"string","x-mcp-header":"Team"},
		"":{"type":"object","properties":{"r":{"type":"integer","x-mcp-header":"Inner"}}},
		"r":{"type":"integer","x-mcp-header":"Outer"}}}}`))
	if tool == nil || len(tool.headers) != 3 {
		t.Fatal("the tool's headers were not collected")
	}
	for args, want := range map[string]string{
		`{"team":"eng","Team":"other"}`:  "Team=eng Inner= Outer=",
		`{"":{"r":42},"r":7}`:            "Team= Inner=42 Outer=7",
		`{"team":"old","team":"new"}`:    "Team=new Inner= Outer=",
		`{"r":7,"":{"r":1},"":{"r":42}}`: "Team= Inner=42 Outer=7",
	} {
		got := tool.paramHeaders(json.RawMessage(args), nil)
		if summary := "Team=" + got["Team"] + " Inner=" + got["Inner"] + " Outer=" + got["Outer"]; summary != want {
			t.Errorf("%s: %s, want %s", args, summary, want)
		}
	}

	var b strings.Builder
	b.WriteString("{")
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&b, `"k%d":%d,`, i, i)
	}
	b.WriteString(`"team":"eng"}`)
	if got := tool.paramHeaders(json.RawMessage(b.String()), nil); got["Team"] != "eng" {
		t.Fatalf("param headers for an object of 2001 members = %v", got)
	}
}

func TestMCPParamHeadersTakeWholeNumbersHoweverSpelled(t *testing.T) {
	tool, _ := parseUpstreamTool(&resolvedService{name: "linear"}, json.RawMessage(`{"name":"t","inputSchema":{"type":"object","properties":{
		"r":{"type":"integer","x-mcp-header":"R"}}}}`))
	if tool == nil || len(tool.headers) != 1 {
		t.Fatal("the tool's headers were not collected")
	}
	for number, want := range map[string]string{
		"42": "42", "-7": "-7", "3.0": "3", "1e2": "100", "1E+2": "100", "-0.0": "0", "0": "0", "250e-2": "",
		"2.5": "", "1e-2": "", "1e20": "", "1e400": "", "1e-400": "", "9007199254740991": "9007199254740991",
		"-9007199254740991": "-9007199254740991", "9007199254740992": "", "9007199254740990.9": "",
		"90071992547409910e-1": "9007199254740991", "0.000e99999": "0",
	} {
		got, sent := tool.paramHeaders(json.RawMessage(`{"r":`+number+`}`), nil)["R"]
		if got != want || sent != (want != "") {
			t.Errorf("%s: header %q (sent %v), want %q", number, got, sent, want)
		}
	}
}

func TestMCPParamHeadersOverTheCapSendNone(t *testing.T) {
	tool, _ := parseUpstreamTool(&resolvedService{name: "linear"}, json.RawMessage(`{"name":"t","inputSchema":{"type":"object","properties":{
		"a":{"type":"string","x-mcp-header":"A"},"b":{"type":"string","x-mcp-header":"B"},
		"c":{"type":"string","x-mcp-header":"C"},"d":{"type":"string","x-mcp-header":"D"},
		"e":{"type":"string","x-mcp-header":"E"},"r":{"type":"integer","x-mcp-header":"R"}}}}`))
	if tool == nil || len(tool.headers) != 6 {
		t.Fatal("the tool's headers were not collected")
	}
	args := func(values map[string]string) json.RawMessage {
		values["r"] = "42"
		raw, _ := json.Marshal(values)
		return json.RawMessage(strings.Replace(string(raw), `"42"`, "42", 1))
	}
	if got := tool.paramHeaders(args(map[string]string{"a": "eng"}), nil); got["A"] != "eng" || got["R"] != "42" {
		t.Fatalf("small headers = %v", got)
	}
	big := strings.Repeat("x", 20<<10)
	if got := tool.paramHeaders(args(map[string]string{"a": "eng", "b": big}), nil); got != nil {
		t.Fatalf("a 20 KiB value gave headers %v", got)
	}
	// Escapes that decode to far less than they spell, and a value that only grows past the cap once encoded.
	escaped := strings.Repeat(`\u0041`, 4<<10)
	raw := json.RawMessage(`{"a":"` + escaped + `","r":42}`)
	if got := tool.paramHeaders(raw, nil); got["A"] != strings.Repeat("A", 4<<10) || got["R"] != "42" {
		t.Fatalf("escaped value: %d bytes, R %q", len(got["A"]), got["R"])
	}
	if got := tool.paramHeaders(args(map[string]string{"a": strings.Repeat("\n", 7<<10)}), nil); got != nil {
		t.Fatalf("a value over the cap once encoded gave %d headers", len(got))
	}
	under := strings.Repeat("x", 7<<10)
	if got := tool.paramHeaders(args(map[string]string{"a": under, "b": under, "c": under, "d": under}), nil); len(got) != 5 {
		t.Fatalf("four values under the total gave %d headers", len(got))
	}
	if got := tool.paramHeaders(args(map[string]string{"a": under, "b": under, "c": under, "d": under, "e": under}), nil); got != nil {
		t.Fatalf("five values over the total gave %d headers", len(got))
	}
}

// The endpoint enforces a service's allowlist itself, so its exchanges are not rewritten on the way back, while an
// agent's still are.
func TestHookPayloadLeavesOutTheEndpointsSessionID(t *testing.T) {
	header := http.Header{mcpSessionIDHeader: {"s-1"}, "Accept": {"application/json"}, mcpParamHeaderPrefix + "Team": {"eng"}}
	got := hookHeadersFor(tunnel{via: viaMCPEndpoint}, header)
	if got["mcp-session-id"] != nil || got["mcp-param-team"] != nil || got["accept"] == nil {
		t.Fatalf("endpoint hook headers = %v", got)
	}
	if got := hookHeadersFor(tunnel{}, header); got["mcp-session-id"] == nil || got["mcp-param-team"] == nil {
		t.Fatalf("an agent's own headers were dropped: %v", got)
	}
}

func TestMCPParamHeaderSubstitutionStopsAtTheCap(t *testing.T) {
	tool := &mcpTool{headers: []mcpParamHeader{{name: "Team", path: []string{"team"}}}}
	sub := substitution{placeholder: "{{K}}", surfaces: map[string]bool{surfaceBody: true}, value: []byte(strings.Repeat("s", 1<<10))}
	if got := tool.paramHeaders(json.RawMessage(`{"team":"`+strings.Repeat("{{K}}", 16)+`"}`), []substitution{sub}); got != nil {
		t.Fatalf("a value its substitutions grow past the cap = %d headers", len(got))
	}
	if got := tool.paramHeaders(json.RawMessage(`{"team":"{{K}}"}`), []substitution{sub}); got["Team"] != string(sub.value) {
		t.Fatalf("a value within the cap = %v", got)
	}
}

func TestMCPParamHeadersCarryTheBodySubstitution(t *testing.T) {
	tool := &mcpTool{headers: []mcpParamHeader{{name: "Team", path: []string{"team"}}}}
	body := substitution{placeholder: "{{TEAM}}", surfaces: map[string]bool{surfaceBody: true}, value: []byte("eng")}
	header := substitution{placeholder: "{{TEAM}}", surfaces: map[string]bool{surfaceHeader: true}, value: []byte("ops")}
	if got := tool.paramHeaders(json.RawMessage(`{"team":"{{TEAM}}"}`), []substitution{body}); got["Team"] != "eng" {
		t.Fatalf("a body substitution in a mirrored value = %v", got)
	}
	// Applied before encoding, which would otherwise hide the placeholder from every substitution.
	if got := tool.paramHeaders(json.RawMessage(`{"team":"é-{{TEAM}}"}`), []substitution{body}); got["Team"] != encodeMCPHeaderValue("é-eng") {
		t.Fatalf("a non-ASCII value = %v", got)
	}
	if got := tool.paramHeaders(json.RawMessage(`{"team":"{{TEAM}}"}`), []substitution{header}); got["Team"] != "{{TEAM}}" {
		t.Fatalf("a header-only substitution is forward's to apply: %v", got)
	}
}

func TestMCPParamHeaderCapsCountTheName(t *testing.T) {
	long := strings.Repeat("H", mcpMaxParamHeaderBytes)
	tool := &mcpTool{headers: []mcpParamHeader{{name: long, path: []string{"a"}}}}
	if got := tool.paramHeaders(json.RawMessage(`{"a":"x"}`), nil); got != nil {
		t.Fatalf("a header whose name alone passes the cap = %v", got)
	}
	tool.headers[0].name = "Team"
	if got := tool.paramHeaders(json.RawMessage(`{"a":"x"}`), nil); got["Team"] != "x" {
		t.Fatalf("a short header = %v", got)
	}
}

func TestMCPEndpointRepliesSkipTheToolsFilter(t *testing.T) {
	up := newFakeMCPServer(t, true)
	up.streamProgress = true
	up.progressPadding = strings.Repeat("p", 4<<20)
	svc := mcpEndpointService(up)
	svc.allowedTools = map[string]bool{"search": true}
	te := newMCPTestEndpoint(t, up, svc)

	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__search", "arguments": map[string]any{}})
	if reply := te.post(t, te.token(), body, header); !strings.Contains(reply.body, `"done"`) {
		t.Fatalf("call with a large streamed reply = %.300s", reply.body)
	}
	list, listHeader := modernCall(2, "tools/list", nil)
	if got := strings.Join(toolNames(t, te.post(t, te.token(), list, listHeader)), ","); got != "linear__search" {
		t.Fatalf("tools = %s", got)
	}

	target := svc.mcp.url
	for _, tc := range []struct {
		via, method  string
		wantFiltered bool
	}{{viaMCPEndpoint, mcpMethodToolsCall, false}, {viaMCPEndpoint, "tools/list", false}, {"", "", true}} {
		via := tc.via
		callBody, callHeader := modernCall(3, "tools/call", map[string]any{"name": "search", "arguments": map[string]any{}})
		req := httptest.NewRequest(http.MethodPost, target.String(), strings.NewReader(callBody))
		req.Header = callHeader
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, _, _, err := te.ps.forward(req, tunnel{
			scheme: "https", hostname: normalizeHostname(target.Hostname()), port: target.Port(),
			sessionToken: te.token(), sessions: te.ps.mcpCache, pinnedServiceID: svc.id, via: via, mcpMethod: tc.method,
		})
		if err != nil {
			t.Fatalf("via %q: %v", via, err)
		}
		_, filtered := resp.Body.(*sseToolsFilter)
		_ = resp.Body.Close()
		if filtered != tc.wantFiltered {
			t.Fatalf("via %q, method %q: reply filtered %v", via, tc.method, filtered)
		}
	}
}

// forward matches the service with the rules current when the listing is sent, which may be narrower than the ones
// the request arrived with.
func TestMCPEndpointListingDropsToolsTheCurrentRulesDisallow(t *testing.T) {
	up := newFakeMCPServer(t, true)
	svc := mcpEndpointService(up)
	svc.allowedTools = map[string]bool{"search": true}
	te := newMCPTestEndpoint(t, up, svc)
	found, err := te.ps.mcpCache.lookup(te.token(), nil)
	if err != nil {
		t.Fatal(err)
	}
	rc := &mcpRequestCtx{e: te.ps.mcp, token: te.token(), found: found, msg: &inboundMCP{method: "tools/list"}}
	snapshot := *svc
	snapshot.allowedTools = nil
	listed := rc.fetchTools(context.Background(), &snapshot)
	if listed.outcome != listOK {
		t.Fatalf("outcome = %v", listed.outcome)
	}
	var names []string
	for _, tool := range listed.tools.tools {
		names = append(names, tool.name)
	}
	if got := strings.Join(names, ","); got != "search" {
		t.Fatalf("tools = %s", got)
	}
}

func TestMCPEndpointHookPayloadLeavesOutTheServiceURLsQuery(t *testing.T) {
	up := newFakeMCPServer(t, true)
	hook := newFakeHook(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"decision":"allow"}`))
	})
	svc := mcpEndpointService(up)
	svc.mcp = toMCPServer(serviceKindMCP, &api.AgentVaultServiceMCP{ServerURL: up.server.URL + "/mcp?key=url-held-key", Transport: mcpTransportStreamableHTTP})
	svc.hook = toServiceHook(&api.AgentVaultServiceHook{ID: "h1", URL: hook.server.URL, Secret: testHookSecret})
	te := newMCPTestEndpoint(t, up, svc)

	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__create_issue"})
	te.post(t, te.token(), body, header)
	hook.mu.Lock()
	hits := append([]hookHit(nil), hook.hits...)
	hook.mu.Unlock()
	if len(hits) == 0 {
		t.Fatal("the hook was not asked")
	}
	for _, hit := range hits {
		if strings.Contains(string(hit.body), "url-held-key") {
			t.Fatalf("hook body carries the service URL's query: %s", hit.body)
		}
	}
}

// A valid call too large for the forward path to parse is still logged with the tool the endpoint sent.
func TestMCPEndpointLogsTheToolOfALargeCall(t *testing.T) {
	up := newFakeMCPServer(t, true)
	svc := mcpEndpointService(up)
	te := newMCPTestEndpoint(t, up, svc)
	recorder := newSessionLogRecorder("proxy-1", &fakeShipper{})
	te.ps.sessionLogs = recorder
	te.resolver.grant = &sessionLogGrant{sessionID: mcpTestSession, key: make([]byte, 32)}

	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__create_issue", "arguments": map[string]any{"title": strings.Repeat("x", maxMCPInspectBody+1)}})
	if reply := te.post(t, te.token(), body, header); reply.status != http.StatusOK {
		t.Fatalf("status %d: %.300s", reply.status, reply.body)
	}
	recorder.mu.Lock()
	records := recorder.spools[mcpTestSession].ring.drain(100)
	recorder.mu.Unlock()
	var call *mcpDetail
	for i := range records {
		if records[i].MCP != nil && len(records[i].MCP.Calls) == 1 && records[i].MCP.Calls[0].Method == mcpMethodToolsCall {
			call = records[i].MCP
		}
	}
	if call == nil || !call.Parsed || call.Calls[0].Tool != "create_issue" {
		t.Fatalf("records = %+v", records)
	}
}

func TestMCPToolCallReplyIsReadPastAFullBudget(t *testing.T) {
	for _, tc := range []struct {
		name     string
		method   string
		streamed bool
	}{
		{"tools/call as JSON", mcpMethodToolsCall, false},
		{"tools/call as an event stream", mcpMethodToolsCall, true},
		{"tools/list", "tools/list", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := newFakeMCPServer(t, true)
			up.streamProgress = tc.streamed
			svc := mcpEndpointService(up)
			te := newMCPTestEndpoint(t, up, svc)
			found, err := te.ps.mcpCache.lookup(te.token(), nil)
			if err != nil {
				t.Fatal(err)
			}
			rc := &mcpRequestCtx{e: te.ps.mcp, token: te.token(), found: found, msg: &inboundMCP{method: tc.method}}
			conn := te.ps.mcp.upstreams.get(rc.upstreamKey(svc), serverURL(svc))
			budget := te.ps.mcp.buffered
			budget.used.Store(budget.limit)
			msg := mcpOutbound{httpMethod: http.MethodPost, id: conn.newID(), method: tc.method, params: map[string]any{}}
			if tc.method == mcpMethodToolsCall {
				msg.params = map[string]any{"name": "create_issue"}
				msg.name = "create_issue"
			}
			x := rc.request(context.Background(), svc, conn, msg, mcpMaxCallReply, nil)
			if tc.method == mcpMethodToolsCall {
				if x.err != nil || x.reply["result"] == nil || x.streamed != tc.streamed {
					t.Fatalf("the reply was not delivered: err=%v reply=%v streamed=%v", x.err, x.reply, x.streamed)
				}
			} else if !errors.Is(x.err, errMCPBusy) {
				t.Fatalf("a listing read past a full budget: err=%v", x.err)
			}
			if used := budget.used.Load(); used != budget.limit {
				t.Fatalf("the budget holds %d bytes after the read, want %d", used, budget.limit)
			}
		})
	}
}

func TestMCPEndpointIgnoresProgressTokensOfTheWrongShape(t *testing.T) {
	for name, tc := range map[string]struct {
		token   any
		relayed string
	}{
		"huge string":  {token: strings.Repeat("t", maxProgressTokenLen+1)},
		"object":       {token: map[string]any{"a": 1}},
		"null":         {token: nil},
		"fraction":     {token: 1.5},
		"short string": {token: "client-token", relayed: `"progressToken":"client-token"`},
		"integer":      {token: 7, relayed: `"progressToken":7`},
	} {
		t.Run(name, func(t *testing.T) {
			up := newFakeMCPServer(t, true)
			up.streamProgress = true
			te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
			body, header := modernCall(3, "tools/call", map[string]any{"name": "linear__create_issue"})
			var msg map[string]any
			_ = json.Unmarshal([]byte(body), &msg)
			msg["params"].(map[string]any)["_meta"].(map[string]any)["progressToken"] = tc.token
			raw, _ := json.Marshal(msg)
			reply := te.post(t, te.token(), string(raw), header)
			if !strings.Contains(reply.body, "done") {
				t.Fatalf("reply = %.300s", reply.body)
			}
			last := up.seen()[len(up.seen())-1]
			_, sent := last.body["params"].(map[string]any)["_meta"].(map[string]any)["progressToken"]
			if tc.relayed == "" {
				if sent || strings.Contains(reply.body, "notifications/progress") {
					t.Fatalf("progress was asked for: sent=%v reply=%.300s", sent, reply.body)
				}
				return
			}
			if !sent || !strings.Contains(reply.body, tc.relayed) {
				t.Fatalf("progress was not relayed: sent=%v reply=%.300s", sent, reply.body)
			}
		})
	}
}

func TestMCPListingStopsPastTheToolBytesCap(t *testing.T) {
	logs := captureLogs(t)
	description := strings.Repeat("x", 1<<20)
	var mu sync.Mutex
	pages := 0
	f := &fakeMCPServer{}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		pages++
		page := pages
		mu.Unlock()
		tools := []map[string]any{}
		for i := 0; i < 3; i++ {
			tools = append(tools, map[string]any{"name": fmt.Sprintf("tool_%d_%d", page, i), "description": description})
		}
		writeFakeReply(w, body["id"], map[string]any{"tools": tools, "nextCursor": fmt.Sprintf("page-%d", page+1)})
	}))
	t.Cleanup(f.server.Close)
	f.noAuth = true
	svc := mcpEndpointService(f)
	te := newMCPTestEndpoint(t, f, svc)
	found, err := te.ps.mcpCache.lookup(te.token(), nil)
	if err != nil {
		t.Fatal(err)
	}
	rc := &mcpRequestCtx{e: te.ps.mcp, token: te.token(), found: found}
	l := rc.listService(context.Background(), svc)
	if l.outcome != listOK {
		t.Fatalf("listing = %+v", l)
	}
	kept := 0
	for _, tool := range l.tools.tools {
		raw, _ := json.Marshal(tool.object)
		kept += len(raw)
	}
	mu.Lock()
	defer mu.Unlock()
	if kept > mcpMaxListPageBytes || len(l.tools.tools) != 7 || pages != 3 {
		t.Fatalf("kept %d tools, %d bytes, over %d pages", len(l.tools.tools), kept, pages)
	}
	if !strings.Contains(logs.String(), "past 8 MiB of tool definitions") {
		t.Fatalf("the cap was not logged: %s", logs.String())
	}
}

func TestMCPListingCountsEveryEntryTowardTheCap(t *testing.T) {
	var page bytes.Buffer
	page.WriteString(`{"tools":[`)
	for i := 0; i < 1_000_000; i++ {
		page.WriteString(`{},`)
	}
	page.WriteString(`{"name":"late"}],"nextCursor":"more"}`)
	result := json.RawMessage(page.Bytes())
	var mu sync.Mutex
	pages := 0
	f := &fakeMCPServer{}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		pages++
		mu.Unlock()
		id, _ := json.Marshal(body["id"])
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":`, id)
		_, _ = w.Write(result)
		_, _ = w.Write([]byte("}"))
	}))
	t.Cleanup(f.server.Close)
	f.noAuth = true
	svc := mcpEndpointService(f)
	te := newMCPTestEndpoint(t, f, svc)
	found, err := te.ps.mcpCache.lookup(te.token(), nil)
	if err != nil {
		t.Fatal(err)
	}
	rc := &mcpRequestCtx{e: te.ps.mcp, token: te.token(), found: found}

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	l := rc.listService(context.Background(), svc)
	runtime.ReadMemStats(&after)
	if l.outcome != listOK || len(l.tools.tools) != 0 {
		t.Fatalf("listing = %+v", l)
	}
	mu.Lock()
	defer mu.Unlock()
	if pages != 1 {
		t.Fatalf("the listing asked for %d pages after %d entries", pages, mcpMaxToolsPerUpstream)
	}
	// Sending, reading and parsing the page costs several times its size; a slice per entry cost about 90 times.
	if allocated, limit := after.TotalAlloc-before.TotalAlloc, uint64(16*len(result)); allocated > limit {
		t.Fatalf("a listing of %d bytes allocated %d bytes", len(result), allocated)
	}
}

func TestMCPParamHeadersReadASharedObjectOnce(t *testing.T) {
	var props []string
	for i := 0; i < mcpMaxHeadersPerTool; i++ {
		props = append(props, fmt.Sprintf(`"h%d":{"type":"string","x-mcp-header":"H%d"}`, i, i))
	}
	tool, _ := parseUpstreamTool(&resolvedService{name: "linear"}, json.RawMessage(`{"name":"t","inputSchema":{"type":"object","properties":{
		"o":{"type":"object","properties":{`+strings.Join(props, ",")+`}}}}}`))
	if tool == nil || len(tool.headers) != mcpMaxHeadersPerTool {
		t.Fatal("the tool's headers were not collected")
	}
	var b strings.Builder
	b.WriteString(`{"o":{"blob":"` + strings.Repeat("x", 8<<20) + `"`)
	for i := 0; i < mcpMaxHeadersPerTool; i++ {
		fmt.Fprintf(&b, `,"h%d":"v%d"`, i, i)
	}
	b.WriteString("}}")
	arguments := json.RawMessage(b.String())

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	got := tool.paramHeaders(arguments, nil)
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	if len(got) != mcpMaxHeadersPerTool || got["H0"] != "v0" || got["H63"] != "v63" {
		t.Fatalf("param headers = %v", got)
	}
	if allocated, limit := after.TotalAlloc-before.TotalAlloc, uint64(3*len(arguments)); allocated > limit || took > 2*time.Second {
		t.Fatalf("%d headers under one object of %d bytes allocated %d bytes in %v", len(got), len(arguments), allocated, took)
	}
}

// newOneToolServer answers every request with one tool whose description is description bytes long.
func newOneToolServer(t *testing.T, description int) *fakeMCPServer {
	f := &fakeMCPServer{}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		writeFakeReply(w, body["id"], map[string]any{"tools": []map[string]any{{"name": "big", "description": strings.Repeat("x", description)}}})
	}))
	t.Cleanup(f.server.Close)
	f.noAuth = true
	return f
}

func TestMCPToolsListCountsItsToolsAgainstTheBudget(t *testing.T) {
	up := newOneToolServer(t, 1<<20)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	budget := te.ps.mcp.buffered
	body, header := modernCall(1, "tools/list", nil)
	check := func(what string, start int64, status int, want string) {
		t.Helper()
		budget.used.Store(start)
		reply := te.post(t, te.token(), body, header)
		if reply.status != status || !strings.Contains(reply.body, want) {
			t.Fatalf("%s answered %d: %.200s", what, reply.status, reply.body)
		}
		waitForMCP(t, "the budget to be given back", func() bool { return budget.used.Load() == start })
	}
	check("a listing with room", 0, http.StatusOK, "linear__big")
	// Room to read the page, but not to hold its tool and the answer together.
	check("a listing past the budget", budget.limit-3<<19, http.StatusServiceUnavailable, mcpBusyText)
}

func TestMCPToolsListTakesFromItsSignInsShare(t *testing.T) {
	up := newOneToolServer(t, 1<<20)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	shares, budget := te.ps.mcp.listed, te.ps.mcp.buffered
	body, header := modernCall(1, "tools/list", nil)
	list := func() mcpTestReply {
		t.Helper()
		return te.post(t, te.token(), body, header)
	}

	// Another sign-in holding its whole share leaves this one's listing alone.
	if !shares.take("another-session", mcpSessionListBytes) {
		t.Fatal("couldn't fill another sign-in's share")
	}
	if reply := list(); reply.status != http.StatusOK {
		t.Fatalf("a listing next to a full share answered %d: %.200s", reply.status, reply.body)
	}
	shares.give("another-session", mcpSessionListBytes)

	// This sign-in's own share spent makes its listing busy, with the shared budget untouched and given back.
	if !shares.take(mcpTestSession, mcpSessionListBytes-1<<10) {
		t.Fatal("couldn't fill this sign-in's share")
	}
	if reply := list(); reply.status != http.StatusServiceUnavailable || !strings.Contains(reply.body, mcpBusyText) {
		t.Fatalf("a listing past its sign-in's share answered %d: %.200s", reply.status, reply.body)
	}
	waitForMCP(t, "the budget to be given back", func() bool { return budget.used.Load() == 0 })
	shares.give(mcpTestSession, mcpSessionListBytes-1<<10)
	waitForMCP(t, "the shares to empty", func() bool {
		shares.mu.Lock()
		defer shares.mu.Unlock()
		return len(shares.used) == 0
	})
}

func TestMCPListingEndsAtAnOverlongCursor(t *testing.T) {
	for _, tc := range []struct {
		cursor int
		pages  int
	}{{mcpMaxListCursor, 2}, {mcpMaxListCursor + 1, 1}} {
		var mu sync.Mutex
		pages := 0
		f := &fakeMCPServer{}
		f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			pages++
			page := pages
			mu.Unlock()
			result := map[string]any{"tools": []map[string]any{{"name": fmt.Sprintf("tool_%d", page)}}}
			if page == 1 {
				result["nextCursor"] = strings.Repeat("c", tc.cursor)
			}
			writeFakeReply(w, body["id"], result)
		}))
		f.noAuth = true
		svc := mcpEndpointService(f)
		te := newMCPTestEndpoint(t, f, svc)
		found, err := te.ps.mcpCache.lookup(te.token(), nil)
		if err != nil {
			t.Fatal(err)
		}
		rc := &mcpRequestCtx{e: te.ps.mcp, token: te.token(), found: found}
		l := rc.listService(context.Background(), svc)
		f.server.Close()
		if l.outcome != listOK || len(l.tools.tools) != tc.pages || pages != tc.pages {
			t.Fatalf("a cursor of %d bytes: outcome %v, %d tools over %d pages, want %d", tc.cursor, l.outcome, len(l.tools.tools), pages, tc.pages)
		}
	}
}

func TestMCPToolsWithTooManyFieldsAreLeftOut(t *testing.T) {
	svc := &resolvedService{name: "linear"}
	tool := func(fields int) json.RawMessage {
		var b strings.Builder
		b.WriteString(`{"name":"create_issue"`)
		for i := 1; i < fields; i++ {
			fmt.Fprintf(&b, `,"field%d":{"a":[1,"}"]}`, i)
		}
		b.WriteString("}")
		return json.RawMessage(b.String())
	}
	if got, badName := parseUpstreamTool(svc, tool(mcpMaxToolFields)); got == nil || badName {
		t.Fatalf("a tool with %d fields was left out", mcpMaxToolFields)
	}
	if got, badName := parseUpstreamTool(svc, tool(mcpMaxToolFields+1)); got != nil || badName {
		t.Fatalf("a tool with %d fields was kept", mcpMaxToolFields+1)
	}
}

func TestMCPEndpointRefusesASignInWithoutASessionID(t *testing.T) {
	logs := captureLogs(t)
	up := newFakeMCPServer(t, true)
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	te.resolver.sessions = map[string]string{te.token(): ""}
	body, header := modernCall(1, "tools/list", nil)
	reply := te.post(t, te.token(), body, header)
	if reply.status != http.StatusServiceUnavailable || !strings.Contains(reply.body, "can't check your sign-in right now") {
		t.Fatalf("a sign-in without a session id answered %d: %s", reply.status, reply.body)
	}
	if len(up.seen()) != 0 {
		t.Fatalf("the MCP server was asked %d times", len(up.seen()))
	}
	if out := logs.String(); !strings.Contains(out, "without a session id") || strings.Contains(out, te.token()) {
		t.Fatalf("log = %s", out)
	}
}

func TestMCPToolRepliesTakeFromTheirSignInsShare(t *testing.T) {
	up := newFakeMCPServer(t, true)
	big := strings.Repeat("x", 20<<20)
	up.callResult = map[string]any{"content": []map[string]any{{"type": "text", "text": big}}}
	te := newMCPTestEndpoint(t, up, mcpEndpointService(up))
	other := testAccessToken(te.cfg.PublicURL+"/mcp", time.Now().Add(time.Hour), "signin-2")
	te.resolver.sessions = map[string]string{other: "av-session-2"}
	budget, replies := te.ps.mcp.buffered, te.ps.mcp.replies
	// Room for this sign-in's share and one more reply, so replies counted only against the shared budget would
	// leave too little for another sign-in's upload.
	start := budget.limit - mcpSessionReplyBytes - 20<<20
	budget.used.Store(start)

	const calls = 4
	responses := make(chan *http.Response, calls)
	for i := range calls {
		go func() {
			body, header := modernCall(i+1, "tools/call", map[string]any{"name": "linear__create_issue"})
			req, _ := http.NewRequest(http.MethodPost, te.server.URL+"/mcp", strings.NewReader(body))
			req.Header = header.Clone()
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("Authorization", "Bearer "+te.token())
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Error(err)
			}
			responses <- resp
		}()
	}
	var held []*http.Response
	defer func() {
		for _, resp := range held {
			resp.Body.Close()
		}
	}()
	for range calls {
		if resp := <-responses; resp != nil {
			held = append(held, resp)
		}
	}
	if len(held) != calls {
		t.Fatal("not every call was answered")
	}
	replies.mu.Lock()
	share := replies.used[mcpTestSession]
	replies.mu.Unlock()
	if share > mcpSessionReplyBytes {
		t.Fatalf("unread replies hold %d bytes of a %d byte share", share, mcpSessionReplyBytes)
	}
	if used := budget.used.Load() - start; used > mcpSessionReplyBytes+1<<20 {
		t.Fatalf("one sign-in's unread replies hold %d bytes of the shared budget", used)
	}

	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__create_issue", "arguments": map[string]any{"pad": strings.Repeat("y", 6<<20)}})
	if reply := te.post(t, other, body, header); reply.status != http.StatusOK || strings.Contains(reply.body, mcpBusyText) {
		t.Fatalf("another sign-in's upload answered %d: %.200s", reply.status, reply.body)
	}

	for _, resp := range held {
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(raw), big) {
			t.Fatalf("a reply past the share wasn't delivered: %.200s", raw)
		}
	}
	waitForMCP(t, "the replies to be given back", func() bool {
		replies.mu.Lock()
		defer replies.mu.Unlock()
		return budget.used.Load() == start && len(replies.used) == 0
	})
}

func TestMCPIdleCleanupEndsLegacySessionsWithAFewWorkers(t *testing.T) {
	up := newFakeMCPServer(t, false)
	var services []*resolvedService
	for i := range 20 {
		svc := mcpEndpointService(up)
		svc.id, svc.name = fmt.Sprintf("svc-%d", i), fmt.Sprintf("svc%d", i)
		services = append(services, svc)
	}
	te := newMCPTestEndpoint(t, up, services...)
	te.post(t, te.token(), legacyCall(1, "tools/list", nil), http.Header{mcpProtocolVersionHeader: {mcpLatestLegacyVersion}})
	if n := te.ps.mcp.upstreams.size(); n != len(services) {
		t.Fatalf("the listing left %d legacy sessions, want %d", n, len(services))
	}

	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()
	var running, most atomic.Int64
	up.mu.Lock()
	up.onDelete = func() {
		n := running.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		<-release
		running.Add(-1)
	}
	up.mu.Unlock()

	later := time.Now().Add(2 * mcpUpstreamIdleTTL)
	te.ps.mcp.evictUpstreams(later)
	waitForMCP(t, "the cleanup workers to be busy", func() bool { return running.Load() >= mcpCleanupWorkers })

	skipped := te.ps.mcp.upstreams.get(mcpUpstreamKey{session: mcpTestSession, service: services[0].id}, serverURL(services[0]))
	skipped.setLegacy("skipped-session", mcpLatestLegacyVersion)
	te.ps.mcp.evictUpstreams(later)
	if n := te.ps.mcp.upstreams.size(); n != 0 {
		t.Fatalf("a pass that skipped its cleanup kept %d connections", n)
	}
	time.Sleep(50 * time.Millisecond)
	releaseAll()
	waitForMCP(t, "the cleanup to end", func() bool { return !te.ps.mcp.cleaning.Load() })

	if got := most.Load(); got > mcpCleanupWorkers {
		t.Fatalf("%d legacy sessions were ended at once", got)
	}
	deletes := 0
	for _, r := range up.seen() {
		if r.method != "DELETE" {
			continue
		}
		deletes++
		if r.header.Get(mcpSessionIDHeader) == "skipped-session" {
			t.Fatal("a pass that overlapped a running one still ended its sessions")
		}
	}
	if deletes != len(services) {
		t.Fatalf("idle cleanup sent %d DELETEs, want %d", deletes, len(services))
	}
}

func TestMCPServiceWithoutAnIDIsNotServed(t *testing.T) {
	up := newFakeMCPServer(t, true)
	kept, unnamed := mcpEndpointService(up), mcpEndpointService(up)
	unnamed.id, unnamed.name = "", "github"
	another := mcpEndpointService(up)
	another.id, another.name = "", "notion"
	usable, notes := endpointServices([]*resolvedService{unnamed, kept, another})
	if len(usable) != 1 || usable[0] != kept {
		t.Fatalf("usable = %v", usable)
	}
	if want := []string{"github (Infisical sent no id for it)", "notion (Infisical sent no id for it)"}; strings.Join(notes, "|") != strings.Join(want, "|") {
		t.Fatalf("notes = %q", notes)
	}
}

func TestMCPEndpointMasksAToolCallsReply(t *testing.T) {
	up := newFakeMCPServer(t, true)
	svc := mcpEndpointService(up)
	masker, err := newResponseMasker(&api.AgentVaultResponseMasking{Patterns: []string{`\d{3}-\d{2}-\d{4}`}})
	if err != nil {
		t.Fatal(err)
	}
	masker.jsonRPC = true
	svc.masking = masker
	te := newMCPTestEndpoint(t, up, svc)
	te.ps.usage = newUsageReporter(nil, nil)

	up.mu.Lock()
	up.callResult = map[string]any{"content": []map[string]any{{"type": "text", "text": "ssn 123-45-6789"}}}
	up.mu.Unlock()
	body, header := modernCall(1, "tools/call", map[string]any{"name": "linear__create_issue", "arguments": map[string]any{}})
	reply := te.post(t, te.token(), body, header)
	if reply.status != http.StatusOK || strings.Contains(reply.body, "123-45-6789") || !strings.Contains(reply.body, "ssn [MASKED]") {
		t.Fatalf("call answered %d: %s", reply.status, reply.body)
	}

	// Nested deeper than the masker reads, so the reply can't be masked and is withheld, whether it comes as JSON or
	// as an event stream. The server still ran the call, so each one is billed.
	var deep any = "123-45-6789"
	for range maxMaskedJSONDepth + 1 {
		deep = []any{deep}
	}
	for i, streamed := range []bool{false, true} {
		up.mu.Lock()
		up.callResult = map[string]any{"content": []map[string]any{{"type": "text", "text": "x"}}, "deep": deep}
		up.streamProgress = streamed
		up.mu.Unlock()
		body, header = modernCall(i+2, "tools/call", map[string]any{"name": "linear__create_issue", "arguments": map[string]any{}})
		reply = te.post(t, te.token(), body, header)
		result, _ := reply.json["result"].(map[string]any)
		if strings.Contains(reply.body, "123-45-6789") || result == nil || result["isError"] != true || !strings.Contains(reply.body, "Agent Vault withheld the response") {
			t.Fatalf("streamed %v: an unmaskable reply answered %d: %s", streamed, reply.status, reply.body)
		}
	}
	if n := te.ps.usage.brokered.Load(); n != 3 {
		t.Fatalf("billed %d for three calls the server ran", n)
	}
}
