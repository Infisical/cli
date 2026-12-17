package agentvault

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/config"
)

func TestAResolveDoesNotRetryA429WhileTheAgentWaits(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"statusCode":429,"message":"Too many requests","error":"RateLimit"}`))
	}))
	defer srv.Close()
	old := config.INFISICAL_URL
	config.INFISICAL_URL = srv.URL + "/api"
	defer func() { config.INFISICAL_URL = old }()

	resolver, err := newInfisicalResolver(func() string { return "ptok" })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.resolve("tok", nil); err == nil {
		t.Fatal("a 429 resolved successfully")
	}
	if got := atomic.LoadInt64(&hits); got != 1 {
		t.Fatalf("one resolve against a 429 made %d requests; retries belong to the poll loop, not the request path", got)
	}
}

func TestAResolveAsksForTheKeyUntilItHoldsOne(t *testing.T) {
	key := aKey(7)
	var mu sync.Mutex
	var asked []bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			HasSessionLogKey bool `json:"hasSessionLogKey"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("the resolve body did not decode: %v", err)
		}
		mu.Lock()
		asked = append(asked, body.HasSessionLogKey)
		mu.Unlock()

		sessionKey := ""
		if !body.HasSessionLogKey {
			sessionKey = base64.StdEncoding.EncodeToString(key)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sessionId":   "s1",
			"services":    []any{},
			"sessionLogs": map[string]any{"enabled": true, "sessionKey": sessionKey},
		})
	}))
	defer srv.Close()
	old := config.INFISICAL_URL
	config.INFISICAL_URL = srv.URL + "/api"
	defer func() { config.INFISICAL_URL = old }()

	resolver, err := newInfisicalResolver(func() string { return "ptok" })
	if err != nil {
		t.Fatal(err)
	}

	first, err := resolver.resolve("tok", nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.SessionLog == nil || string(first.SessionLog.key) != string(key) {
		t.Fatal("the first resolve did not come back with the key Infisical sent")
	}

	again, err := resolver.resolve("tok", first.SessionLog)
	if err != nil {
		t.Fatal(err)
	}
	if again.SessionLog == nil || string(again.SessionLog.key) != string(key) {
		t.Fatal("the key was lost once the proxy said it already held it")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 2 || asked[0] || !asked[1] {
		t.Fatalf("hasSessionLogKey went out as %v; it must be false until the proxy holds the key, then true", asked)
	}
}

func TestAResolveCarriesPersonalValuesMissingAndMemberProvided(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// An older server leaves both fields out, which has to read as set up and shared.
		_, _ = w.Write([]byte(`{"sessionId":"s1","services":[
			{"id":"a","name":"github","accessBundleName":"b","hostPattern":"api.github.com","credential":{"type":"passthrough"},"personalValuesMissing":true,"memberProvided":true},
			{"id":"b","name":"slack","accessBundleName":"b","hostPattern":"slack.com","credential":{"type":"passthrough"}}
		],"sessionLogs":{"enabled":false}}`))
	}))
	defer srv.Close()
	old := config.INFISICAL_URL
	config.INFISICAL_URL = srv.URL + "/api"
	defer func() { config.INFISICAL_URL = old }()

	resolver, err := newInfisicalResolver(func() string { return "ptok" })
	if err != nil {
		t.Fatal(err)
	}
	result, err := resolver.resolve("tok", nil)
	if err != nil {
		t.Fatal(err)
	}

	missing := map[string]bool{}
	memberProvided := map[string]bool{}
	for _, svc := range result.Services {
		missing[svc.name] = svc.personalValuesMissing
		memberProvided[svc.name] = svc.memberProvided
	}
	if !missing["github"] {
		t.Fatal("personalValuesMissing: true on the wire did not reach the resolved service")
	}
	if missing["slack"] {
		t.Fatal("a service without the field resolved as missing its personal values")
	}
	if !memberProvided["github"] {
		t.Fatal("memberProvided: true on the wire did not reach the resolved service")
	}
	if memberProvided["slack"] {
		t.Fatal("a service without the field resolved as member provided")
	}
}

// A database or SSH service whose host pattern isn't null, with or without a target, must still get no HTTP patterns,
// or an HTTP request to that host would carry its password.
func TestAResolvedNativeServiceGetsNoHTTPHostPatterns(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sessionId":"s1","services":[
			{"id":"a","name":"with-target","type":"postgres","hostPattern":"db.internal","native":{"host":"db.internal","port":5432,"database":"app"},"credential":{"type":"basic","username":"u","password":"p"}},
			{"id":"b","name":"no-target","type":"postgres","hostPattern":"db.internal","native":null,"credential":{"type":"basic","username":"u","password":"p"}},
			{"id":"c","name":"api","type":"http","hostPattern":"api.internal","credential":{"type":"passthrough"}}
		],"sessionLogs":{"enabled":false}}`))
	}))
	defer srv.Close()
	old := config.INFISICAL_URL
	config.INFISICAL_URL = srv.URL + "/api"
	defer func() { config.INFISICAL_URL = old }()

	resolver, err := newInfisicalResolver(func() string { return "ptok" })
	if err != nil {
		t.Fatal(err)
	}
	result, err := resolver.resolve("tok", nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, svc := range result.Services {
		if svc.kind == serviceKindPostgres && len(svc.hostPatterns) != 0 {
			t.Fatalf("native service %q resolved with HTTP host patterns %v", svc.name, svc.hostPatterns)
		}
		if svc.kind == serviceKindHTTP && len(svc.hostPatterns) == 0 {
			t.Fatal("the HTTP service lost its host patterns, so the check above proves nothing")
		}
	}
}

// A tls object the server leaves out, or sends only in part, must not turn TLS or verification off.
func TestADatabaseTargetKeepsTLSOnUnlessTheServerTurnsItOff(t *testing.T) {
	for _, tc := range []struct {
		name               string
		tls                string
		wantTLS, wantCheck bool
	}{
		{"missing", ``, true, true},
		{"null", `,"tls":null`, true, true},
		{"empty", `,"tls":{}`, true, true},
		{"enabled only", `,"tls":{"enabled":true}`, true, true},
		{"verify off", `,"tls":{"enabled":true,"verify":false}`, true, false},
		{"off", `,"tls":{"enabled":false,"verify":false}`, false, false},
	} {
		var wire api.AgentVaultNativeTarget
		if err := json.Unmarshal([]byte(`{"host":"db.internal","port":5432,"database":"app"`+tc.tls+`}`), &wire); err != nil {
			t.Fatal(err)
		}
		target := toNativeTarget(serviceKindPostgres, &wire)
		if target == nil || target.tlsEnabled != tc.wantTLS || target.tlsVerify != tc.wantCheck {
			t.Errorf("%s: target %+v, want tls %v and verify %v", tc.name, target, tc.wantTLS, tc.wantCheck)
		}
	}
}

func resolveBody(t *testing.T, body string) *resolveResult {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	old := config.INFISICAL_URL
	config.INFISICAL_URL = srv.URL + "/api"
	defer func() { config.INFISICAL_URL = old }()

	resolver, err := newInfisicalResolver(func() string { return "ptok" })
	if err != nil {
		t.Fatal(err)
	}
	res, err := resolver.resolve("tok", nil)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestAResolveCarriesEachServicesHookAndTheSession(t *testing.T) {
	res := resolveBody(t, `{"sessionId":"s1","services":[
			{"id":"a","name":"stripe","accessBundleId":"b-1","accessBundleName":"payments","hostPattern":"api.stripe.com","credential":{"type":"passthrough"},
				"hook":{"id":"h-1","name":"refund-gate","url":"https://hooks.example.com/stripe","secret":"`+testHookSecret+`","methods":["post"],"paths":["/v1/refunds/"],"tools":null}},
			{"id":"b","name":"linear","accessBundleId":null,"hostPattern":"x.example","credential":{"type":"passthrough"},
				"hook":{"id":"h-1","name":"refund-gate","url":"not a url","secret":"`+testHookSecret+`","tools":["delete_issue"]}},
			{"id":"c","name":"plain","accessBundleId":"b-1","hostPattern":"y.example","credential":{"type":"passthrough"},"hook":null},
			{"id":"d","name":"older","hostPattern":"z.example","credential":{"type":"passthrough"}}
		],"sessionLogs":{"enabled":false},
		"session":{"label":"Nightly refunds","actor":{"type":"machineIdentity","id":"m-1","name":"support-agent","email":null},"onBehalfOf":{"id":"u-1","name":"Ana Silva","email":"ana@acme.com"},"metadata":{"ticket":"T-1"}}}`)

	stripe, linear, plain, older := res.Services[0], res.Services[1], res.Services[2], res.Services[3]
	hook := stripe.hook
	if stripe.accessBundleID != "b-1" || hook == nil || hook.id != "h-1" || hook.name == nil || *hook.name != "refund-gate" ||
		hook.origin() != "https://hooks.example.com" || string(hook.secret) != testHookSecret {
		t.Fatalf("stripe = %+v hook %+v", stripe, hook)
	}
	if !reflect.DeepEqual(hook.methods, map[string]bool{"POST": true}) || !reflect.DeepEqual(hook.paths, []string{"/v1/refunds"}) || hook.tools != nil {
		t.Fatalf("stripe narrowing = %+v", hook)
	}
	if linear.accessBundleID != "" || linear.hook == nil || linear.hook.url != nil || !linear.hook.tools["delete_issue"] {
		t.Fatalf("an unusable hook must stay a hook that fails, got %+v", linear.hook)
	}
	if plain.hook != nil || older.hook != nil {
		t.Fatal("a service with no hook got one")
	}
	s := res.Session
	if s == nil || *s.Label != "Nightly refunds" || s.Actor.Type != "machineIdentity" || s.Actor.Email != nil ||
		s.OnBehalfOf == nil || *s.OnBehalfOf.Email != "ana@acme.com" || s.Metadata["ticket"] != "T-1" {
		t.Fatalf("session = %+v", s)
	}
}

// Servers before named hooks send only the URL and secret, which asks the hook about everything.
func TestAnOlderServersHookIsAskedAboutEveryRequestOfItsService(t *testing.T) {
	res := resolveBody(t, `{"sessionId":"s1","services":[
			{"id":"a","name":"stripe","hostPattern":"api.stripe.com","credential":{"type":"passthrough"},"hook":{"url":"https://hooks.example.com/stripe","secret":"`+testHookSecret+`"}}
		],"sessionLogs":{"enabled":false}}`)

	svc := res.Services[0]
	hook := svc.hook
	if hook == nil || hook.url == nil || hook.id != "" || hook.name != nil || hook.methods != nil || hook.paths != nil || hook.tools != nil {
		t.Fatalf("hook = %+v", hook)
	}
	if !hook.matches(svc, httptest.NewRequest(http.MethodDelete, "https://api.stripe.com/v1/anything", nil), nil) {
		t.Fatal("an older server's hook skipped a request")
	}
}

func TestAResolveCarriesCredentialRemoved(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// An older server leaves the field out, which has to read as still signed in.
		_, _ = w.Write([]byte(`{"sessionId":"s1","services":[
			{"id":"a","name":"gdrive","hostPattern":"www.googleapis.com","credential":{"type":"passthrough"},"personalValuesMissing":true,"credentialRemoved":true},
			{"id":"b","name":"slack","hostPattern":"slack.com","credential":{"type":"passthrough"}},
			{"id":"c","name":"linear","hostPattern":"mcp.linear.app","credential":{"type":"passthrough"},"personalValuesMissing":true,"credentialNotConnected":true}
		],"sessionLogs":{"enabled":false}}`))
	}))
	defer srv.Close()
	old := config.INFISICAL_URL
	config.INFISICAL_URL = srv.URL + "/api"
	defer func() { config.INFISICAL_URL = old }()

	resolver, err := newInfisicalResolver(func() string { return "ptok" })
	if err != nil {
		t.Fatal(err)
	}
	result, err := resolver.resolve("tok", nil)
	if err != nil {
		t.Fatal(err)
	}

	removed := map[string]bool{}
	notConnected := map[string]bool{}
	for _, svc := range result.Services {
		removed[svc.name] = svc.credentialRemoved
		notConnected[svc.name] = svc.credentialNotConnected
	}
	if !notConnected["linear"] || removed["linear"] {
		t.Fatal("credentialNotConnected: true on the wire did not reach the resolved service on its own")
	}
	if notConnected["gdrive"] || notConnected["slack"] {
		t.Fatal("a service without credentialNotConnected resolved as not connected")
	}
	if !removed["gdrive"] {
		t.Fatal("credentialRemoved: true on the wire did not reach the resolved service")
	}
	if removed["slack"] {
		t.Fatal("a service without the field resolved as having its sign-in removed")
	}
}

// The proxy announces that it masks, and builds a masker from what Infisical sends: an HTTP one, an MCP one that
// leaves the JSON-RPC protocol fields as sent, and a refusal for rules it can't apply.
func TestAResolveCarriesResponseMasking(t *testing.T) {
	var sent api.ResolveAgentVaultSessionRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&sent)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sessionId":"s1","services":[
			{"id":"a","name":"crm","hostPattern":"crm.example","credential":{"type":"passthrough"},"responseMasking":{"patterns":["SN-\\d+"],"jsonKeys":["email"],"cardNumbers":true}},
			{"id":"b","name":"notion","type":"mcp","hostPattern":"mcp.notion.com","credential":{"type":"passthrough"},"responseMasking":{"patterns":[],"jsonKeys":["email"]}},
			{"id":"c","name":"unreadable","hostPattern":"c.example","credential":{"type":"passthrough"},"responseMasking":null,"responseMaskingUnavailable":true},
			{"id":"d","name":"lookbehind","hostPattern":"d.example","credential":{"type":"passthrough"},"responseMasking":{"patterns":["(?<=x)y"],"jsonKeys":[]}},
			{"id":"e","name":"plain","hostPattern":"e.example","credential":{"type":"passthrough"},"responseMasking":null}
		],"sessionLogs":{"enabled":false}}`))
	}))
	defer srv.Close()
	old := config.INFISICAL_URL
	config.INFISICAL_URL = srv.URL + "/api"
	defer func() { config.INFISICAL_URL = old }()

	resolver, err := newInfisicalResolver(func() string { return "ptok" })
	if err != nil {
		t.Fatal(err)
	}
	result, err := resolver.resolve("tok", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sent.Capabilities, []string{capabilityResponseMasking}) {
		t.Fatalf("capabilities sent = %v", sent.Capabilities)
	}
	byName := map[string]*resolvedService{}
	for _, svc := range result.Services {
		byName[svc.name] = svc
	}
	if crm := byName["crm"]; crm.masking == nil || crm.masking.jsonRPC || len(crm.masking.matchers) != 2 || !crm.masking.jsonKeys["email"] || crm.maskingUnavailable {
		t.Fatalf("crm = %+v", crm.masking)
	}
	if notion := byName["notion"]; notion.masking == nil || !notion.masking.jsonRPC {
		t.Fatalf("an MCP service's masker must treat its JSON as JSON-RPC, got %+v", notion.masking)
	}
	for _, name := range []string{"unreadable", "lookbehind"} {
		if svc := byName[name]; svc.masking != nil || !svc.maskingUnavailable {
			t.Fatalf("%s: masking %+v, unavailable %v, want it refused", name, svc.masking, svc.maskingUnavailable)
		}
	}
	if plain := byName["plain"]; plain.masking != nil || plain.maskingUnavailable {
		t.Fatalf("a service without masking resolved as %+v, %v", plain.masking, plain.maskingUnavailable)
	}
}

func TestTheMCPResolverDoesNotFollowARedirectWithTheAppsToken(t *testing.T) {
	var otherHits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otherHits.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer other.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer api.Close()
	old := config.INFISICAL_URL
	config.INFISICAL_URL = api.URL + "/api"
	defer func() { config.INFISICAL_URL = old }()

	resolver, err := newMCPResolver(func() string { return "ptok" })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.resolve("app-access-token", nil); err == nil {
		t.Fatal("a redirect resolved successfully")
	}
	if got := otherHits.Load(); got != 0 {
		t.Fatalf("the resolver followed a 307 and sent the app's token to another host (%d requests)", got)
	}
}

func TestTheNewDatabaseTypesResolveAsNativeServices(t *testing.T) {
	for _, kind := range []string{serviceKindRedis, serviceKindCockroachDB, serviceKindClickHouse} {
		if got := toServiceKind(kind); got != kind {
			t.Errorf("%s resolved as %s", kind, got)
		}
		if toNativeTarget(kind, &api.AgentVaultNativeTarget{Host: "db.internal", Port: 1}) == nil {
			t.Errorf("%s got no native target", kind)
		}
	}
}

// The server sends nativePort only for ClickHouse, and null when the service has none.
func TestANativeTargetReadsClickHousesNativePort(t *testing.T) {
	for _, tc := range []struct {
		field string
		want  int
	}{
		{``, 0},
		{`,"nativePort":null`, 0},
		{`,"nativePort":9440`, 9440},
	} {
		var wire api.AgentVaultNativeTarget
		if err := json.Unmarshal([]byte(`{"host":"ch.internal","port":8443,"database":"default"`+tc.field+`}`), &wire); err != nil {
			t.Fatalf("%q: %v", tc.field, err)
		}
		target := toNativeTarget(serviceKindClickHouse, &wire)
		if target == nil || target.port != 8443 || target.nativePort != tc.want {
			t.Errorf("%q: target %+v, want HTTP port 8443 and native port %d", tc.field, target, tc.want)
		}
	}
}
