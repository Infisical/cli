package agentvault

import (
	"encoding/base64"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/go-resty/resty/v2"
	"github.com/rs/zerolog/log"
	"golang.org/x/net/idna"
)

const (
	// The column, the API and the UI all use these two words, so the proxy compares them verbatim.
	TrafficPolicyAnyHost     = "any-host"
	TrafficPolicyBundleHosts = "bundle-hosts"
)

type resolveResult struct {
	SessionID  string
	ExpiresAt  *time.Time
	Services   []*resolvedService
	SessionLog *sessionLogGrant
	Session    *api.AgentVaultResolvedSession
}

const sessionLogKeyBytes = 32

// A seam so the cache can be tested without a server, not because a second implementation is expected.
type infisicalResolver struct {
	client *resty.Client
	// The header the token goes in, which tells Infisical what kind of token it is. Empty is a session token.
	selectorHeader string
}

// One client for the life of the proxy, so resolves share a connection pool instead of paying a TLS
// handshake each. Retries are off: a resolve runs while an agent's request waits, and a 429 means
// "later", which the poll loop already provides once an interval. The token is fixed for the run.
func newInfisicalResolver(proxyToken func() string) (*infisicalResolver, error) {
	client, err := util.GetRestyClientWithPolicy(util.RetryPolicy{})
	if err != nil {
		return nil, err
	}
	client.SetAuthToken(proxyToken()).SetTimeout(controlPlaneTimeout)
	return &infisicalResolver{client: client, selectorHeader: api.AgentVaultSessionHeader}, nil
}

// The MCP endpoint's resolver: the token is the access token an app signed in for.
func newMCPResolver(proxyToken func() string) (*infisicalResolver, error) {
	r, err := newInfisicalResolver(proxyToken)
	if err != nil {
		return nil, err
	}
	r.selectorHeader = api.AgentVaultAccessTokenHeader
	// Go drops only Authorization on a redirect to another host, so following one would send the app's token along.
	r.client.SetRedirectPolicy(resty.NoRedirectPolicy())
	return r, nil
}

func (r *infisicalResolver) selector() string {
	if r.selectorHeader == "" {
		return api.AgentVaultSessionHeader
	}
	return r.selectorHeader
}

func (r *infisicalResolver) resolve(sessionToken string, held *sessionLogGrant) (*resolveResult, error) {
	res, err := api.CallResolveAgentVaultSessionBy(r.client, r.selector(), sessionToken, api.ResolveAgentVaultSessionRequest{
		HasSessionLogKey: held != nil,
		Capabilities:     []string{capabilityResponseMasking},
	})
	if err != nil {
		return nil, err
	}

	var expiresAt *time.Time
	if res.ExpiresAt != "" {
		if parsed, parseErr := time.Parse(time.RFC3339, res.ExpiresAt); parseErr == nil {
			expiresAt = &parsed
		}
	}

	services := make([]*resolvedService, 0, len(res.Services))
	for _, wire := range res.Services {
		kind := toServiceKind(wire.Type)
		native := toNativeTarget(kind, wire.Native)
		// A database or SSH service is reached by name only. It never gets host patterns, so no HTTP request can
		// pick it and carry its password, whatever its host pattern holds.
		var hostPatterns []hostPattern
		if !isNativeKind(kind) {
			hostPatterns = parseHostPatterns(wire.HostPattern)
		}
		masking, maskingUnavailable := toResponseMasker(wire, kind)
		services = append(services, &resolvedService{
			id:                     wire.ID,
			name:                   wire.Name,
			kind:                   kind,
			description:            wire.Description,
			accessBundleID:         derefString(wire.AccessBundleID),
			accessBundleName:       wire.AccessBundleName,
			hostPattern:            wire.HostPattern,
			hostPatterns:           hostPatterns,
			native:                 native,
			allowedMethods:         toMethodSet(wire.AllowedMethods),
			allowedPathPrefixes:    toPathPrefixes(wire.AllowedPathPrefixes),
			allowedTools:           toToolSet(wire.AllowedTools),
			credential:             toCredential(wire.Credential),
			customHeaders:          toCustomHeaders(wire.CustomHeaders),
			substitutions:          toSubstitutions(wire.Substitutions),
			personalValuesMissing:  wire.PersonalValuesMissing,
			memberProvided:         wire.MemberProvided,
			credentialRemoved:      wire.CredentialRemoved,
			credentialNotConnected: wire.CredentialNotConnected,
			hook:                   toServiceHook(wire.Hook),
			masking:                masking,
			maskingUnavailable:     maskingUnavailable,
			mcp:                    toMCPServer(kind, wire.MCP),
		})
	}

	return &resolveResult{
		SessionID:  res.SessionID,
		ExpiresAt:  expiresAt,
		Services:   services,
		SessionLog: toSessionLogGrant(res.SessionID, res.SessionLogs, held),
		Session:    res.Session,
	}, nil
}

// Bounded by the resolver client's timeout, so a stalled control plane fails the refresh rather than
// holding the agent's request open.
func (r *infisicalResolver) refreshCredential(sessionToken, serviceID, hostPattern, rejectedHash string) (credential, string, error) {
	res, err := api.CallRefreshAgentVaultServiceCredentialBy(r.client, r.selector(), sessionToken, serviceID, api.RefreshAgentVaultServiceCredentialRequest{
		HostPattern:       hostPattern,
		RejectedTokenHash: rejectedHash,
	})
	if err != nil {
		return credential{}, "", err
	}
	return toCredential(res.Credential), res.Status, nil
}

func (r *infisicalResolver) reportMissingScopes(sessionToken, serviceID, hostPattern, rejectedHash string, requiredScopes []string) error {
	return api.CallReportAgentVaultServiceMissingScopesBy(r.client, r.selector(), sessionToken, serviceID, api.ReportAgentVaultServiceMissingScopesRequest{
		HostPattern:       hostPattern,
		RejectedTokenHash: rejectedHash,
		RequiredScopes:    requiredScopes,
	})
}

func toSessionLogGrant(sessionID string, wire api.AgentVaultSessionLogGrant, held *sessionLogGrant) *sessionLogGrant {
	if !wire.Enabled {
		return nil
	}
	if wire.SessionKey == "" {
		if held != nil {
			return newSessionLogGrant(sessionID, held.key)
		}
		log.Warn().Str("sessionId", sessionID).Msg("agent-vault: session logs are on but no key was sent, not recording")
		return nil
	}

	key, err := base64.StdEncoding.DecodeString(wire.SessionKey)
	if err != nil || len(key) != sessionLogKeyBytes {
		log.Warn().Str("sessionId", sessionID).Msg("agent-vault: the session log key Infisical sent is unusable, not recording")
		return nil
	}

	return newSessionLogGrant(sessionID, key)
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// Anything unrecognised is http, so a newer backend's type is brokered the way this proxy already knows how.
func toServiceKind(wire string) string {
	switch wire {
	case serviceKindMCP, serviceKindPostgres, serviceKindMySQL, serviceKindSSH, serviceKindRedis, serviceKindCockroachDB, serviceKindClickHouse:
		return wire
	}
	return serviceKindHTTP
}

// Nil unless the service is a database or SSH service and the server said where it is.
func toNativeTarget(kind string, wire *api.AgentVaultNativeTarget) *nativeTarget {
	if !isNativeKind(kind) || wire == nil || wire.Host == "" || wire.Port == 0 {
		return nil
	}
	// TLS on and verified unless the server says otherwise, so a missing or partial tls object fails closed.
	target := &nativeTarget{host: wire.Host, port: wire.Port, nativePort: wire.NativePort, database: wire.Database, tlsEnabled: true, tlsVerify: true}
	if wire.TLS != nil {
		if wire.TLS.Enabled != nil {
			target.tlsEnabled = *wire.TLS.Enabled
		}
		if wire.TLS.Verify != nil {
			target.tlsVerify = *wire.TLS.Verify
		}
		target.ca = wire.TLS.CA
	}
	return target
}

func toCredential(wire api.AgentVaultCredential) credential {
	switch wire.Type {
	case credentialBearer:
		cred := credential{
			kind:         credentialBearer,
			headerName:   wire.HeaderName,
			headerPrefix: wire.HeaderPrefix,
			value:        []byte(wire.Value),
		}
		if wire.Source == credentialSourceOAuth {
			cred.refreshable = true
		}
		return cred
	case credentialBasic:
		return credential{
			kind:     credentialBasic,
			username: wire.Username,
			password: []byte(wire.Password),
		}
	case credentialSSHKey:
		return credential{
			kind:        credentialSSHKey,
			username:    wire.Username,
			privateKey:  []byte(wire.PrivateKey),
			certificate: wire.Certificate,
		}
	default:
		return credential{kind: credentialPassthrough}
	}
}

func toMethodSet(methods []string) map[string]bool {
	if methods == nil {
		return nil
	}
	set := make(map[string]bool, len(methods))
	for _, method := range methods {
		set[strings.ToUpper(strings.TrimSpace(method))] = true
	}
	return set
}

// Exact names, case and all, since that is how an MCP server matches them. Fails closed like toMethodSet:
// only nil means every tool, so a list that arrived empty allows none.
func toToolSet(tools []string) map[string]bool {
	if tools == nil {
		return nil
	}
	set := make(map[string]bool, len(tools))
	for _, tool := range tools {
		set[tool] = true
	}
	return set
}

// Normalised the same way the backend stores them, so a trailing slash cannot make a prefix unmatchable.
//
// Fails closed like toMethodSet: nil means unrestricted, and anything else means restricted, including a
// list the server sent with nothing usable in it. Dropping to a zero-length slice there would read as
// unrestricted at every call site, which is the opposite of what a restriction that arrived empty means.
func toPathPrefixes(prefixes []string) []string {
	if prefixes == nil {
		return nil
	}
	out := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		if prefix = normalizePathPrefix(prefix); prefix != "" {
			out = append(out, prefix)
		}
	}
	if len(out) == 0 {
		// A prefix no request can match, so a restriction the server sent empty allows nothing.
		return []string{"\x00"}
	}
	return out
}

// Empty when nothing usable is left. Checked after the trim, so an all-slashes prefix cannot arrive as "" and match
// every path.
func normalizePathPrefix(prefix string) string {
	prefix = strings.TrimSpace(prefix)
	if prefix != "/" {
		prefix = strings.TrimRight(prefix, "/")
	}
	return prefix
}

func toCustomHeaders(wire []api.AgentVaultCustomHeader) []customHeader {
	if len(wire) == 0 {
		return nil
	}
	customHeaders := make([]customHeader, 0, len(wire))
	for _, h := range wire {
		customHeaders = append(customHeaders, customHeader{name: h.Name, prefix: h.Prefix, value: []byte(h.Value)})
	}
	return customHeaders
}

func toSubstitutions(wire []api.AgentVaultSubstitution) []substitution {
	if len(wire) == 0 {
		return nil
	}
	subs := make([]substitution, 0, len(wire))
	for _, s := range wire {
		surfaces := make(map[string]bool, len(s.Surfaces))
		for _, surface := range s.Surfaces {
			surfaces[surface] = true
		}
		subs = append(subs, substitution{placeholder: s.Placeholder, surfaces: surfaces, value: []byte(s.Value)})
	}
	// Longest first, so a placeholder that starts with another one is swapped before the shorter one can
	// eat its prefix and leave the tail behind. Sorted here rather than per request: the slice is shared by
	// every request the session serves.
	sort.SliceStable(subs, func(i, j int) bool {
		return len(subs[i].placeholder) > len(subs[j].placeholder)
	})
	return subs
}

const (
	mcpTransportStreamableHTTP = "streamable-http"
	mcpTransportSSE            = "sse"
)

// Nil unless the service is an MCP service whose server URL is https, the only scheme Infisical accepts for one.
func toMCPServer(kind string, wire *api.AgentVaultServiceMCP) *mcpServer {
	if kind != serviceKindMCP || wire == nil {
		return nil
	}
	parsed, err := url.Parse(wire.ServerURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || parsed.Opaque != "" {
		return nil
	}
	// Infisical keeps the URL as typed but matches the service's host in its ASCII form, so an internationalized
	// host is sent and matched as punycode. ASCII hosts are left alone, since the lookup rules would refuse an
	// underscore.
	if host := parsed.Hostname(); !isASCII(host) {
		ascii, err := idna.Lookup.ToASCII(host)
		if err != nil {
			return nil
		}
		if port := parsed.Port(); port != "" {
			ascii = net.JoinHostPort(ascii, port)
		}
		parsed.Host = ascii
	}
	return &mcpServer{url: parsed, transport: wire.Transport}
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}
