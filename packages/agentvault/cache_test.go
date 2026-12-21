package agentvault

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
)

type stubResolver struct {
	mu       sync.Mutex
	calls    int
	result   *resolveResult
	err      error
	delay    time.Duration
	lastHeld *sessionLogGrant
}

func (s *stubResolver) resolve(_ string, held *sessionLogGrant) (*resolveResult, error) {
	s.mu.Lock()
	s.calls++
	s.lastHeld = held
	result, err, delay := s.result, s.err, s.delay
	s.mu.Unlock()
	time.Sleep(delay)
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *stubResolver) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func serviceWithSecret(secret string) *resolvedService {
	return &resolvedService{
		id:           "c1",
		name:         "svc",
		hostPatterns: parseHostPatterns("api.foo.com"),
		credential:   credential{kind: credentialBearer, value: []byte(secret)},
	}
}

func newTestCache(resolver sessionResolver) *sessionCache {
	return newSessionCache(resolver, func() time.Duration { return time.Minute })
}

func TestCacheKeyIsTheTokenHashNotTheToken(t *testing.T) {
	token := "agv_super_secret_session_token"
	resolver := &stubResolver{result: &resolveResult{SessionID: "s1", Services: []*resolvedService{serviceWithSecret("v")}}}
	cache := newTestCache(resolver)

	if _, err := cache.get(token); err != nil {
		t.Fatalf("get: %v", err)
	}

	for key := range cache.entries {
		if key == token {
			t.Fatal("the raw session token is being used as a cache key")
		}
	}
	if _, ok := cache.entries[sessionKey(token)]; !ok {
		t.Fatal("the entry should be keyed by the token hash")
	}
}

func TestExpiredSessionIsDroppedWithoutACall(t *testing.T) {
	past := time.Now().Add(-time.Minute)
	resolver := &stubResolver{result: &resolveResult{SessionID: "s1", ExpiresAt: &past}}
	cache := newTestCache(resolver)

	if _, err := cache.get("agv_token"); err != nil {
		t.Fatalf("first get: %v", err)
	}
	callsAfterFirst := resolver.calls

	if _, err := cache.get("agv_token"); !errors.Is(err, errSessionGone) {
		t.Fatalf("expected the session to be gone, got %v", err)
	}
	if resolver.calls != callsAfterFirst {
		t.Fatalf("an expired entry should be dropped without a call; calls went %d -> %d", callsAfterFirst, resolver.calls)
	}
}

func TestRefreshDropsAGoneSessionImmediately(t *testing.T) {
	for _, status := range []int{401, 404} {
		t.Run(map[int]string{401: "revoked or expired", 404: "actor deleted or org mismatch"}[status], func(t *testing.T) {
			resolver := &stubResolver{result: &resolveResult{SessionID: "s1", Services: []*resolvedService{serviceWithSecret("v")}}}
			cache := newTestCache(resolver)
			if _, err := cache.get("agv_token"); err != nil {
				t.Fatalf("get: %v", err)
			}

			resolver.err = &api.APIError{StatusCode: status, Name: map[int]string{401: infisicalUnauthorizedName, 404: infisicalNotFoundName}[status]}
			cache.refresh()

			if len(cache.entries) != 0 {
				t.Fatalf("a %d should drop the session now, %d entries remain", status, len(cache.entries))
			}
		})
	}
}

func TestRefreshKeepsServingWhileInfisicalIsUnreachable(t *testing.T) {
	resolver := &stubResolver{result: &resolveResult{SessionID: "s1", Services: []*resolvedService{serviceWithSecret("v")}}}
	cache := newTestCache(resolver)
	if _, err := cache.get("agv_token"); err != nil {
		t.Fatalf("get: %v", err)
	}

	resolver.err = &api.APIError{StatusCode: 503}
	cache.refresh()
	if len(cache.entries) != 1 {
		t.Fatal("an unreachable Infisical should not drop the session immediately")
	}

	key := sessionKey("agv_token")
	cache.entries[key].fetchedAt = time.Now().Add(-(unreachableGraceIntervals + 1) * time.Minute)
	cache.refresh()
	if len(cache.entries) != 0 {
		t.Fatal("the session should be dropped once the grace window has passed")
	}
}

// The bound is held by get, which evicts one before inserting one, so it is driven through get.
func TestCacheIsBounded(t *testing.T) {
	resolver := &stubResolver{result: &resolveResult{SessionID: "s1", Services: []*resolvedService{serviceWithSecret("v")}}}
	cache := newTestCache(resolver)

	for i := 0; i < maxSessionCacheEntries+50; i++ {
		if _, err := cache.get(fmt.Sprintf("agv_%d", i)); err != nil {
			t.Fatalf("get %d: %v", i, err)
		}
	}

	if len(cache.entries) != maxSessionCacheEntries {
		t.Fatalf("cache holds %d entries, want the cap of %d", len(cache.entries), maxSessionCacheEntries)
	}
	if len(cache.tokens) != maxSessionCacheEntries {
		t.Fatalf("token map holds %d entries, want %d", len(cache.tokens), maxSessionCacheEntries)
	}
}

func TestEvictionPrefersAnIdleSession(t *testing.T) {
	cache := newTestCache(&stubResolver{})
	for i := 0; i < maxSessionCacheEntries; i++ {
		cache.entries[sessionKey(fmt.Sprintf("k%d", i))] = &sessionEntry{lastSeen: time.Now()}
	}
	idle := sessionKey("idle")
	cache.entries[idle] = &sessionEntry{lastSeen: time.Now().Add(-(sessionInactiveTTL + time.Minute))}

	cache.mu.Lock()
	cache.evictIfFullLocked()
	cache.mu.Unlock()

	if _, ok := cache.entries[idle]; ok {
		t.Fatal("the idle session survived and an active one was evicted instead")
	}
	if len(cache.entries) != maxSessionCacheEntries {
		t.Fatalf("cache holds %d entries after eviction, want %d", len(cache.entries), maxSessionCacheEntries)
	}
}

func TestStaleEntryIsNotServedFromTheCache(t *testing.T) {
	resolver := &stubResolver{result: &resolveResult{SessionID: "s1", Services: []*resolvedService{serviceWithSecret("old")}}}
	cache := newTestCache(resolver)

	if _, err := cache.get("agv_tok"); err != nil {
		t.Fatalf("first get: %v", err)
	}

	key := sessionKey("agv_tok")
	cache.mu.Lock()
	cache.entries[key].fetchedAt = time.Now().Add(-cache.grace() - time.Second)
	cache.mu.Unlock()

	resolver.result = &resolveResult{SessionID: "s1", Services: []*resolvedService{serviceWithSecret("fresh")}}
	svcs, err := cache.get("agv_tok")
	if err != nil {
		t.Fatalf("stale get: %v", err)
	}
	if resolver.calls != 2 || string(svcs[0].credential.value) != "fresh" {
		t.Fatalf("a stale entry must be re-resolved, got %d calls and %q", resolver.calls, svcs[0].credential.value)
	}

	cache.mu.Lock()
	cache.entries[key].fetchedAt = time.Now().Add(-cache.grace() - time.Second)
	cache.mu.Unlock()
	resolver.err = errors.New("control plane hung")
	if _, err := cache.get("agv_tok"); err == nil {
		t.Fatal("a stale entry that cannot be re-resolved must not be served")
	}
}

// Only the refusals resolve answers by contract end a session. A 400, 403 or 422, or a 404 that is not
// Infisical's NotFound, cannot come from resolve itself, so it is a proxy-side fault or a middlebox and rides
// the grace window like an outage.
func TestRefreshTreatsOnlyTheContractRefusalsAsTerminal(t *testing.T) {
	for _, tc := range []struct {
		status int
		name   string
		kept   bool
	}{
		{401, infisicalUnauthorizedName, false}, {404, infisicalNotFoundName, false},
		{401, "", true}, {401, "Unauthorized", true},
		{404, "", true}, {404, "Not Found", true},
		{400, "", true}, {403, "", true}, {405, "", true}, {407, "", true}, {422, "", true},
		{408, "", true}, {429, "", true}, {500, "", true}, {502, "", true},
	} {
		resolver := &stubResolver{result: &resolveResult{SessionID: "s1", Services: []*resolvedService{serviceWithSecret("v")}}}
		cache := newTestCache(resolver)
		if _, err := cache.get("tok"); err != nil {
			t.Fatal(err)
		}
		resolver.err = &api.APIError{StatusCode: tc.status, Name: tc.name}
		cache.refresh()
		_, kept := cache.get("tok")
		if (kept == nil) != tc.kept {
			t.Fatalf("status %d %q: credential still served = %v, want %v", tc.status, tc.name, kept == nil, tc.kept)
		}
	}
}

func TestARejectedProxyTokenDropsTheSessionButIsNotASessionVerdict(t *testing.T) {
	err := &api.APIError{StatusCode: 401, Name: proxyTokenRejectedName, ErrorMessage: "Agent Vault proxy token has been revoked"}
	if isSessionGone(err) {
		t.Fatal("a rejected proxy token was read as the session being gone")
	}
	if !isProxyTokenRejected(err) {
		t.Fatal("the named 401 was not recognised")
	}

	resolver := &stubResolver{result: &resolveResult{SessionID: "s1", Services: []*resolvedService{serviceWithSecret("v")}}}
	cache := newTestCache(resolver)
	if _, e := cache.get("tok"); e != nil {
		t.Fatal(e)
	}
	resolver.err = err
	cache.refresh()
	if _, e := cache.get("tok"); e == nil {
		t.Fatal("the credential kept flowing after the proxy's own token was rejected")
	}
}

func TestAFreeLimitRefusalDropsTheSessionAtOnceAndIsNotASessionVerdict(t *testing.T) {
	err := &api.APIError{StatusCode: 400, Name: freeLimitReachedName, ErrorMessage: "This organization used its 5,000 free Agent Vault requests this month."}
	if isSessionGone(err) || isProxyTokenRejected(err) {
		t.Fatal("a free limit refusal was read as the session or the proxy being gone")
	}

	resolver := &stubResolver{result: &resolveResult{SessionID: "s1", Services: []*resolvedService{serviceWithSecret("v")}}}
	cache := newTestCache(resolver)
	if _, e := cache.get("tok"); e != nil {
		t.Fatal(e)
	}
	resolver.err = err
	cache.refresh()
	if _, e := cache.get("tok"); !isFreeLimitReached(e) {
		t.Fatalf("the credential kept flowing after the org used its free requests: %v", e)
	}
}

func TestAFreeLimitRefusalIsNotReResolvedEveryRequest(t *testing.T) {
	resolver := &stubResolver{err: &api.APIError{StatusCode: 400, Name: freeLimitReachedName}}
	cache := newTestCache(resolver)
	for i := 0; i < 20; i++ {
		_, _ = cache.get("agv_tok")
	}
	if got := resolver.callCount(); got != 1 {
		t.Fatalf("20 requests from an org past its free requests made %d resolves, want 1", got)
	}
}

func TestABlockInInfisicalDropsTheSessionAtOnceAndIsNotASessionVerdict(t *testing.T) {
	for _, name := range []string{accountBlockedName, organizationBlockedName} {
		err := &api.APIError{StatusCode: 403, Name: name, ErrorMessage: "This account has been blocked."}
		if isSessionGone(err) || isProxyTokenRejected(err) || isProxyTypeMismatch(err) {
			t.Fatalf("%s: a block was read as the session or the proxy being gone", name)
		}

		resolver := &stubResolver{result: &resolveResult{SessionID: "s1", Services: []*resolvedService{serviceWithSecret("v")}}}
		cache := newTestCache(resolver)
		if _, e := cache.get("tok"); e != nil {
			t.Fatal(e)
		}
		resolver.err = err
		cache.refresh()
		_, e := cache.get("tok")
		if !isBlockedInInfisical(e) || infisicalRefusalBody(e) != err.ErrorMessage {
			t.Fatalf("%s: the credential kept flowing after the block, or the refusal lost its message: %v", name, e)
		}
		if got := resolver.callCount(); got != 2 {
			t.Fatalf("%s: got %d resolves, want the block remembered rather than asked again", name, got)
		}
	}
}

func TestAnUnnamed401StillEndsTheSession(t *testing.T) {
	if !isSessionGone(&api.APIError{StatusCode: 401, Name: "UnauthorizedError", ErrorMessage: "Session revoked"}) {
		t.Fatal("a plain 401 from an older server must still end the session")
	}
}

func TestConcurrentMissesForOneSessionShareOneResolve(t *testing.T) {
	resolver := &stubResolver{result: &resolveResult{SessionID: "s1"}, delay: 100 * time.Millisecond}
	cache := newTestCache(resolver)

	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := cache.get("same-token"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if got := resolver.callCount(); got != 1 {
		t.Fatalf("five concurrent misses made %d resolves, want 1", got)
	}
}

func TestRefreshRunsSessionsInParallel(t *testing.T) {
	resolver := &stubResolver{result: &resolveResult{SessionID: "s1"}, delay: 100 * time.Millisecond}
	cache := newTestCache(resolver)
	for i := 0; i < refreshParallelism; i++ {
		if _, err := cache.get(fmt.Sprintf("tok-%d", i)); err != nil {
			t.Fatal(err)
		}
	}

	start := time.Now()
	cache.refresh()
	if took := time.Since(start); took > 4*resolver.delay {
		t.Fatalf("refreshing %d sessions took %s, which is serial; want about one round trip", refreshParallelism, took)
	}
}

func TestOnlyOneRefreshRunsAtATime(t *testing.T) {
	resolver := &stubResolver{result: &resolveResult{SessionID: "s1"}, delay: 200 * time.Millisecond}
	cache := newTestCache(resolver)
	if _, err := cache.get("tok"); err != nil {
		t.Fatal(err)
	}
	before := resolver.callCount()

	cache.refreshInBackground()
	cache.refreshInBackground()
	time.Sleep(50 * time.Millisecond)
	if !cache.refreshing.Load() {
		t.Fatal("the background refresh should still be running")
	}
	time.Sleep(300 * time.Millisecond)
	if got := resolver.callCount() - before; got != 1 {
		t.Fatalf("two back-to-back background refreshes made %d resolves, want 1", got)
	}
}

func TestADefinitiveRefusalIsNotReResolvedEveryRequest(t *testing.T) {
	resolver := &stubResolver{err: &api.APIError{StatusCode: 404, Name: infisicalNotFoundName}}
	cache := newTestCache(resolver)

	for i := 0; i < 20; i++ {
		if _, err := cache.get("agv_dead"); err == nil {
			t.Fatal("a refused session resolved")
		}
	}
	if got := resolver.callCount(); got != 1 {
		t.Fatalf("20 requests on a dead session made %d resolves, want 1", got)
	}

	// A different dead token is its own resolve: the memory is per session, not global.
	_, _ = cache.get("agv_other_dead")
	if got := resolver.callCount(); got != 2 {
		t.Fatalf("a second token should resolve once more, got %d total", got)
	}
}

func TestAnOutageIsNotRememberedAsARefusal(t *testing.T) {
	for name, err := range map[string]error{
		"502":           &api.APIError{StatusCode: 502},
		"429":           &api.APIError{StatusCode: 429},
		"middlebox 403": &api.APIError{StatusCode: 403},
		"timeout":       errors.New("context deadline exceeded"),
	} {
		resolver := &stubResolver{err: err}
		cache := newTestCache(resolver)
		for i := 0; i < 5; i++ {
			_, _ = cache.get("agv_tok")
		}
		if got := resolver.callCount(); got != 5 {
			t.Fatalf("%s: %d resolves for 5 requests, an outage must not be cached", name, got)
		}
	}
}

func TestARefusalExpires(t *testing.T) {
	resolver := &stubResolver{err: &api.APIError{StatusCode: 404, Name: infisicalNotFoundName}}
	cache := newTestCache(resolver)
	_, _ = cache.get("agv_dead")
	cache.mu.Lock()
	entry := cache.refused[sessionKey("agv_dead")]
	entry.until = time.Now().Add(-time.Second)
	cache.refused[sessionKey("agv_dead")] = entry
	cache.mu.Unlock()
	_, _ = cache.get("agv_dead")
	if got := resolver.callCount(); got != 2 {
		t.Fatalf("an expired refusal should resolve again, got %d resolves", got)
	}
}

func TestARejectedProxyTokenIsNotReResolvedEveryRequest(t *testing.T) {
	resolver := &stubResolver{err: &api.APIError{StatusCode: 401, Name: proxyTokenRejectedName}}
	cache := newTestCache(resolver)
	for i := 0; i < 20; i++ {
		_, _ = cache.get("agv_tok")
	}
	if got := resolver.callCount(); got != 1 {
		t.Fatalf("20 requests against a revoked proxy made %d resolves, want 1", got)
	}
}

// == rather than Equal: Equal ignores the monotonic reading, which pauses while the machine sleeps.
func TestCacheTimesIgnoreTheSleepingClock(t *testing.T) {
	resolver := &stubResolver{result: &resolveResult{SessionID: "s1", Services: []*resolvedService{serviceWithSecret("v")}}}
	cache := newTestCache(resolver)
	key := sessionKey("agv_token")

	if _, err := cache.get("agv_token"); err != nil {
		t.Fatalf("get: %v", err)
	}
	if e := cache.entries[key]; e.fetchedAt != e.fetchedAt.Round(0) || e.lastSeen != e.lastSeen.Round(0) {
		t.Fatal("a fresh entry carries a monotonic reading, so time asleep would not count toward its grace or idle window")
	}

	if _, err := cache.get("agv_token"); err != nil {
		t.Fatalf("get: %v", err)
	}
	if e := cache.entries[key]; e.lastSeen != e.lastSeen.Round(0) {
		t.Fatal("a cache hit stamps lastSeen with a monotonic reading")
	}

	cache.refresh()
	if e := cache.entries[key]; e.fetchedAt != e.fetchedAt.Round(0) {
		t.Fatal("a refresh stamps fetchedAt with a monotonic reading")
	}
}

func TestTheSessionAHookIsToldAboutIsKeptAndRefreshed(t *testing.T) {
	label := "Nightly refunds"
	first := &api.AgentVaultResolvedSession{Label: &label, Actor: api.AgentVaultSessionActor{Type: "machineIdentity", ID: "a-1", Name: "agent"}}
	svc := serviceWithSecret("v")
	svc.hook = &serviceHook{secret: []byte("s")}
	resolver := &stubResolver{result: &resolveResult{SessionID: "s1", Services: []*resolvedService{svc}, Session: first}}
	cache := newTestCache(resolver)

	found, err := cache.lookup("agv_token", nil)
	if err != nil || found.session != first || found.sessionID != "s1" || found.services[0].hook != svc.hook {
		t.Fatalf("lookup = %+v, %v", found, err)
	}

	second := &api.AgentVaultResolvedSession{Actor: api.AgentVaultSessionActor{Type: "user", ID: "u-1", Name: "Ana"}}
	edited := serviceWithSecret("v")
	edited.hook = &serviceHook{secret: []byte("edited")}
	resolver.mu.Lock()
	resolver.result = &resolveResult{SessionID: "s1", Services: []*resolvedService{edited}, Session: second}
	resolver.mu.Unlock()
	cache.refresh()
	if found, _ := cache.lookup("agv_token", nil); found.session != second || found.services[0].hook != edited.hook {
		t.Fatalf("the refresh kept the old session info: %+v, hook %+v", found.session, found.services[0].hook)
	}

	resolver.mu.Lock()
	resolver.result = &resolveResult{SessionID: "s1", Services: []*resolvedService{serviceWithSecret("v")}, Session: second}
	resolver.mu.Unlock()
	cache.refresh()
	if found, _ := cache.lookup("agv_token", nil); found.services[0].hook != nil {
		t.Fatalf("a removed hook stayed on the service: %+v", found.services[0].hook)
	}
}

func TestACredentialSwapKeepsThePolledHook(t *testing.T) {
	polledHook := &serviceHook{secret: []byte("new")}
	polled := &resolvedService{id: "svc-1", hostPattern: "h", credential: oauthToken("stale"), hook: polledHook}
	entry := &sessionEntry{swaps: map[string]*credentialSwap{"svc-1": {
		installed: oauthToken("fresh"), hostPattern: "h", replaced: map[string]bool{credentialHash(&polled.credential): true}, gen: 2,
	}}}
	got := keepNewerSwaps(entry, []*resolvedService{polled}, 1)
	if string(got[0].credential.value) != "fresh" || got[0].hook != polledHook {
		t.Fatalf("merged service = %+v", got[0])
	}
}
