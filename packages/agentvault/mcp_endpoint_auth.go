package agentvault

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	// Infisical's limit on the access token header.
	maxMCPBearerLen = 8192

	// Every lookup of a token the proxy hasn't seen costs Infisical a resolve, and the endpoint faces the internet
	// behind tunnels and ingresses that hide the caller's address, so the budget is global rather than per address.
	mcpMissesPerSecond = 10
	mcpMissBurst       = 20
	// Held back for sign-ins that resolved before, so a flood of made-up tokens can't lock out a real user whose app
	// just swapped its hourly token for a new one.
	mcpKnownMissesPerSecond = 5
	mcpKnownMissBurst       = 10
	mcpKnownSignInTTL       = 7 * 24 * time.Hour
	mcpMaxKnownSignIns      = 4096
	// One sign-in's misses beyond one in this long fall to the general share, so tokens forged with a single real
	// sign-in id can't spend the reserved share every other sign-in relies on.
	mcpKnownMissEvery = 5 * time.Second

	// Allowed between this machine's clock and Infisical's when the token's expiry is checked before asking.
	mcpTokenClockSkew = 30 * time.Second

	mcpAccessTokenType = "accessToken"
)

// mcpBearer reads the access token from the one Authorization header a request may carry. ok is false with no
// header at all; malformed is true when there is one the proxy can't use.
func mcpBearer(r *http.Request) (token string, ok, malformed bool) {
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		return "", false, false
	}
	if len(values) > 1 {
		return "", false, true
	}
	scheme, rest, found := strings.Cut(values[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false, true
	}
	token = strings.TrimLeft(rest, " ")
	if token == "" || len(token) > maxMCPBearerLen || !isToken68(token) {
		return "", false, true
	}
	return token, true, false
}

// RFC 6750's b64token: what a bearer token may be made of.
func isToken68(s string) bool {
	end := len(s)
	for end > 0 && s[end-1] == '=' {
		end--
	}
	if end == 0 {
		return false
	}
	for i := 0; i < end; i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if strings.IndexByte("-._~+/", c) < 0 {
			return false
		}
	}
	return true
}

// The claims the pre-filter reads. Nothing here is trusted: the signature can only be checked by Infisical, so
// these only spare it tokens that can't be valid.
type mcpTokenClaims struct {
	Exp            json.Number     `json:"exp"`
	Aud            json.RawMessage `json:"aud"`
	AuthTokenType  string          `json:"authTokenType"`
	TokenVersionID string          `json:"tokenVersionId"`
}

// plausibleMCPToken is a pre-filter, never an allow decision: a token that isn't a JWT, has expired, or was issued
// for another resource can't pass Infisical's check, so it is refused here without asking. The audience is compared
// byte for byte with the resource the proxy advertises, which is what Infisical signs.
func plausibleMCPToken(token, resource string, now time.Time) (mcpTokenClaims, bool) {
	var claims mcpTokenClaims
	if strings.HasPrefix(token, sessionTokenPrefix) {
		return claims, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[2] == "" {
		return claims, false
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return claims, false
	}
	var jwtHeader struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(header, &jwtHeader) != nil || jwtHeader.Alg == "" || strings.EqualFold(jwtHeader.Alg, "none") {
		return claims, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims, false
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if dec.Decode(&claims) != nil {
		return claims, false
	}
	exp, err := claims.Exp.Int64()
	if err != nil || time.Unix(exp, 0).Add(mcpTokenClockSkew).Before(now) {
		return claims, false
	}
	if claims.AuthTokenType != "" && claims.AuthTokenType != mcpAccessTokenType {
		return claims, false
	}
	return claims, audienceIncludes(claims.Aud, resource)
}

func audienceIncludes(raw json.RawMessage, resource string) bool {
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return single == resource
	}
	var many []string
	if json.Unmarshal(raw, &many) != nil {
		return false
	}
	for _, aud := range many {
		if aud == resource {
			return true
		}
	}
	return false
}

func mcpResourceURL(cfg MCPConfig) string { return cfg.PublicURL + mcpEndpointPath }

func mcpResourceMetadataURL(cfg MCPConfig) string {
	return cfg.PublicURL + prmPath + mcpEndpointPath
}

// writeBearerChallenge answers 401 (or 400 for a malformed header) with the RFC 9728 pointer an MCP client follows
// to sign in. The URL is the configured one, never anything derived from the request.
func writeBearerChallenge(w http.ResponseWriter, cfg MCPConfig, status int, oauthError, message string) {
	challenge := `Bearer resource_metadata="` + mcpResourceMetadataURL(cfg) + `"`
	if oauthError != "" {
		challenge += `, error="` + oauthError + `"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	writeMCPJSON(w, status, jsonrpcErrorBody(nil, jsonrpcInvalidRequest, message, nil))
}

// mcpMissBudget rations resolves of tokens the proxy hasn't seen. Sign-ins are recognized by the token session id
// in their unverified claims, which an app's refreshed token keeps; a forged token can claim one too, but only
// spends from the smaller reserved share, never anyone's access. Tokens can't be checked here (Infisical signs them
// with its own secret), so a flood of forged ones can still use up the general share and delay first sign-ins; that
// is the accepted cost of a public endpoint, and known sign-ins keep working through it.
type mcpMissBudget struct {
	general  *rate.Limiter
	reserved *rate.Limiter

	mu sync.Mutex
	// The one map the endpoint keys on a token claim, tokenVersionId, which a forged token can carry too. It only
	// decides which share pays for a resolve and never admits a token, so keep it that way: anything that lets a
	// request in is keyed on what resolve returns.
	known map[string]*mcpKnownSignIn
}

type mcpKnownSignIn struct {
	resolvedAt time.Time
	reservedAt time.Time
}

func newMCPMissBudget() *mcpMissBudget {
	return &mcpMissBudget{
		general:  rate.NewLimiter(mcpMissesPerSecond, mcpMissBurst),
		reserved: rate.NewLimiter(mcpKnownMissesPerSecond, mcpKnownMissBurst),
		known:    make(map[string]*mcpKnownSignIn),
	}
}

func (b *mcpMissBudget) admit(signIn string) bool {
	if signIn != "" && b.admitReserved(signIn, time.Now()) {
		return true
	}
	return b.general.Allow()
}

func (b *mcpMissBudget) admitReserved(signIn string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	known, ok := b.known[signIn]
	if !ok || now.Sub(known.resolvedAt) >= mcpKnownSignInTTL || now.Sub(known.reservedAt) < mcpKnownMissEvery {
		return false
	}
	if !b.reserved.Allow() {
		return false
	}
	known.reservedAt = now
	return true
}

func (b *mcpMissBudget) recordSuccess(signIn string) {
	if signIn == "" {
		return
	}
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if known, ok := b.known[signIn]; ok {
		known.resolvedAt = now
		return
	}
	if len(b.known) >= mcpMaxKnownSignIns {
		for key, known := range b.known {
			if now.Sub(known.resolvedAt) >= mcpKnownSignInTTL {
				delete(b.known, key)
			}
		}
		if len(b.known) >= mcpMaxKnownSignIns {
			return
		}
	}
	b.known[signIn] = &mcpKnownSignIn{resolvedAt: now}
}
