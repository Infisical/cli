package agentvault

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

const (
	mcpToolSeparator             = "__"
	mcpConnectTool               = "connect"
	mcpListFanOut                = 8
	mcpListOverall               = 30 * time.Second
	mcpMaxListPages              = 10
	mcpMaxToolsPerUpstream       = 2000
	mcpToolsWarnAbove            = 256
	mcpHealthyTTLMillis          = 300000
	mcpMaxSafeInteger      int64 = 1<<53 - 1
	// Larger header values than these are ones most servers refuse anyway, and would only let an argument such as a
	// file's contents be copied into the retry's headers.
	mcpMaxParamHeaderBytes  = 8 << 10
	mcpMaxParamHeadersBytes = 32 << 10
)

const (
	// Real cursors are short tokens. A longer one ends the listing rather than being held and sent back.
	mcpMaxListCursor = 1024
	// Real tools have a handful of fields. A tool with more is left out before it's decoded into a map.
	mcpMaxToolFields = 64
)

// How long one server's listing may take. Every tools/list waits for the slowest server, since nothing is kept
// between listings, so one that hangs costs each listing this much. A variable so tests can shorten it.
var mcpListPerUpstream = 5 * time.Second

var mcpPrefixedToolPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// One tool as an upstream listed it: its object as the client will see it, and the arguments it mirrors into
// headers on a 2026-07-28 call.
type mcpTool struct {
	name    string
	object  map[string]json.RawMessage
	headers []mcpParamHeader
}

type mcpParamHeader struct {
	name string
	path []string
}

type mcpServiceTools struct {
	tools  []*mcpTool
	byName map[string]*mcpTool
}

func (t *mcpServiceTools) has(name string) bool {
	return t != nil && t.byName[name] != nil
}

// Service names become the prefix of every tool name, split off at the first "__", so a name that holds one, or
// ends in "_", can't be told apart from its tools.
func usableServiceName(name string) bool {
	return name != "" && !strings.Contains(name, mcpToolSeparator) && !strings.HasSuffix(name, "_") &&
		mcpPrefixedToolPattern.MatchString(name)
}

// endpointServices splits the session's services into those the endpoint serves and notes on those it can't: MCP
// servers, and the databases it has a query tool for. Duplicates, by id or name, keep the first.
func endpointServices(services []*resolvedService) ([]*resolvedService, []string) {
	var usable []*resolvedService
	var notes []string
	seenID, seenName := map[string]bool{}, map[string]bool{}
	for _, svc := range services {
		if (svc.kind != serviceKindMCP && !isMCPDatabaseKind(svc.kind)) || seenID[svc.id] {
			continue
		}
		if svc.id != "" {
			seenID[svc.id] = true
		}
		switch {
		case !usableServiceName(svc.name) || seenName[svc.name]:
			notes = append(notes, svc.name+" (its name can't prefix tool names)")
		case svc.id == "":
			// Without an id the forward can't be pinned to the service and would fall back to matching hosts.
			notes = append(notes, svc.name+" (Infisical sent no id for it)")
		case isMCPDatabaseKind(svc.kind) && svc.native == nil:
			notes = append(notes, svc.name+" (Infisical sent no connection details for it)")
		case isMCPDatabaseKind(svc.kind):
			seenName[svc.name] = true
			usable = append(usable, svc)
		case svc.mcp == nil:
			notes = append(notes, svc.name+" (Infisical sent no server URL for it)")
		case svc.mcp.transport == mcpTransportSSE:
			notes = append(notes, svc.name+" (it uses the older HTTP+SSE transport)")
		case svc.mcp.transport != mcpTransportStreamableHTTP:
			notes = append(notes, svc.name+" (its transport isn't supported here)")
		default:
			seenName[svc.name] = true
			usable = append(usable, svc)
		}
	}
	sort.SliceStable(usable, func(i, j int) bool { return usable[i].name < usable[j].name })
	return usable, notes
}

// A service whose credential Infisical left out because someone still has to set it up.
func credentialPending(svc *resolvedService) bool {
	return svc.personalValuesMissing || svc.credentialNotConnected || svc.credentialRemoved
}

func (rc *mcpRequestCtx) instructions() string {
	text := mcpInstructionsText
	if rc.refused {
		return text
	}
	_, notes := endpointServices(rc.found.services)
	if len(notes) > 0 {
		text += " Not available through this MCP gateway: " + strings.Join(notes, "; ") + "."
	}
	return text
}

type mcpListOutcome int

const (
	listOK mcpListOutcome = iota
	listFailed
	listLoginMissing
	listReconnect
	listAdminBroken
	listSessionEnded
	listInfisicalRefused
)

// classifyExchange reads what one upstream exchange says about the service, apart from a usable reply.
func classifyExchange(x mcpExchange, svc *resolvedService) (mcpListOutcome, string) {
	switch {
	case x.verdict.code == errorCodeSessionInvalid:
		return listSessionEnded, ""
	case refusesInInfisical(x.verdict.code):
		return listInfisicalRefused, x.verdict.body
	case x.outcome.upstreamAuth != nil:
		reply := x.outcome.upstreamAuth
		if svc.memberProvided && reply.kind != upstreamAuthUnavailable {
			return listReconnect, reply.message
		}
		if reply.kind == upstreamAuthUnavailable {
			return listFailed, reply.message
		}
		return listAdminBroken, reply.message
	case x.verdict.code == errorCodePolicyBlocked && svc.personalValuesMissing:
		return listLoginMissing, ""
	case x.verdict.code == errorCodePolicyBlocked && (svc.credentialNotConnected || svc.credentialRemoved):
		return listAdminBroken, ""
	case x.verdict.refusal != nil, x.err != nil, x.verdict.decision == decisionBlocked, x.verdict.decision == decisionError:
		return listFailed, ""
	case x.status < 200 || x.status >= 300 || x.reply == nil:
		return listFailed, ""
	}
	return listOK, ""
}

// What a failed upstream exchange was, for the proxy log: enough to tell a server error from a timeout, a TLS
// failure or a refusal. Never a body or a header.
type mcpFailure struct {
	status  int
	code    string
	rpcCode int
	class   string
}

func failureOf(x mcpExchange) mcpFailure {
	f := mcpFailure{status: x.status, code: x.verdict.code}
	if code, _, ok := x.replyError(); ok {
		f.rpcCode = code
	}
	switch {
	case x.verdict.refusal != nil:
		f.class = "refused by the MCP gateway"
	case x.outcome.upstreamAuth != nil:
		f.class = "credential refused"
	case x.verdict.code != "" && x.verdict.code != errorCodeUpstreamUnreachable:
		f.class = "refused"
	case x.forwardErr != nil:
		f.class = transportErrorClass(x.forwardErr)
	case x.err != nil:
		f.class = replyErrorClass(x.err)
	case x.status < 200 || x.status >= 300:
		f.class = "http status"
	case x.reply == nil:
		f.class = "no reply"
	case f.rpcCode != 0:
		f.class = "json-rpc error"
	}
	return f
}

func transportErrorClass(err error) string {
	var netErr net.Error
	var dnsErr *net.DNSError
	var certErr *tls.CertificateVerificationError
	var recordErr tls.RecordHeaderError
	var opErr *net.OpError
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &dnsErr):
		return "dns"
	case errors.As(err, &certErr), errors.As(err, &recordErr):
		return "tls"
	case errors.As(err, &opErr):
		return "connection"
	}
	return "other"
}

func replyErrorClass(err error) string {
	var netErr net.Error
	switch {
	case errors.Is(err, errMCPUpstreamReply):
		return "unreadable reply"
	case errors.Is(err, errMCPUpstreamEra):
		return "unsupported protocol version"
	case errors.Is(err, errMCPBodyTooLarge):
		return "reply too large"
	case errors.Is(err, errMCPBusy):
		return "MCP gateway busy"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	return "other"
}

func (f mcpFailure) fields(event *zerolog.Event) *zerolog.Event {
	if f.status != 0 {
		event = event.Int("status", f.status)
	}
	if f.code != "" {
		event = event.Str("code", f.code)
	}
	if f.rpcCode != 0 {
		event = event.Int("rpcCode", f.rpcCode)
	}
	if f.class != "" {
		event = event.Str("errorClass", f.class)
	}
	return event
}

func (rc *mcpRequestCtx) upstreamKey(svc *resolvedService) mcpUpstreamKey {
	return mcpUpstreamKey{session: rc.found.sessionID, service: svc.id}
}

// The whole URL, not just the origin: one host can serve several MCP servers on different paths, and a session id
// one of them issued means nothing to another.
func serverURL(svc *resolvedService) string {
	u := *svc.mcp.url
	u.Host = strings.ToLower(u.Host)
	return u.String()
}

// listService asks the service's server for its tools, once one of the sign-in's mcpListSlotsPerSession and then
// one of the endpoint's mcpGlobalListSlots is free, so every listing counts against both limits whoever asks for
// it. Waiting for the slots and the listing each get mcpListPerUpstream, since not every caller's context has a
// deadline. Nothing is kept: every listing asks again, and it ends with the request that wanted it.
func (rc *mcpRequestCtx) listService(ctx context.Context, svc *resolvedService) serviceListing {
	if credentialPending(svc) {
		outcome := listAdminBroken
		if svc.personalValuesMissing && !svc.credentialNotConnected && !svc.credentialRemoved {
			outcome = listLoginMissing
		}
		return serviceListing{svc: svc, outcome: outcome}
	}
	// A database's tool is the gateway's own, so listing it asks nothing upstream and takes no listing slot.
	if isMCPDatabaseKind(svc.kind) {
		return serviceListing{svc: svc, tools: databaseTools(svc), outcome: listOK}
	}
	wait := time.NewTimer(mcpListPerUpstream)
	defer wait.Stop()
	own, leave := rc.e.signInLists.join(rc.signIn())
	defer leave()
	select {
	case own <- struct{}{}:
	case <-ctx.Done():
		return listingSlotTimedOut(svc)
	case <-wait.C:
		return listingSlotTimedOut(svc)
	}
	defer func() { <-own }()
	select {
	case rc.e.listSlots <- struct{}{}:
	case <-ctx.Done():
		return listingSlotTimedOut(svc)
	case <-wait.C:
		return listingSlotTimedOut(svc)
	}
	defer func() { <-rc.e.listSlots }()
	ctx, cancel := context.WithTimeout(ctx, mcpListPerUpstream)
	defer cancel()
	return rc.fetchTools(ctx, svc)
}

// listingShare takes a listing's bytes from the sign-in's share and the endpoint's budget together.
func (rc *mcpRequestCtx) listingShare() *sessionShare {
	return &sessionShare{shared: rc.e.buffered, shares: rc.e.listed, session: rc.signIn()}
}

// replyShare takes the bytes of upstream replies from the sign-in's share and the endpoint's budget together.
func (rc *mcpRequestCtx) replyShare() *sessionShare {
	return &sessionShare{shared: rc.e.buffered, shares: rc.e.replies, session: rc.signIn()}
}

// signIn names the sign-in the request counts against: its Agent Vault session, or the token for one Infisical
// gave no session id.
func (rc *mcpRequestCtx) signIn() string {
	if rc.found.sessionID != "" {
		return rc.found.sessionID
	}
	return "token:" + tokenKey(rc.token)
}

var mcpListResultMembers = map[string]bool{"tools": true, "nextCursor": true}

func (rc *mcpRequestCtx) fetchTools(ctx context.Context, svc *resolvedService) serviceListing {
	e := rc.e
	up := e.upstreams.get(rc.upstreamKey(svc), serverURL(svc))
	tools := &mcpServiceTools{byName: map[string]*mcpTool{}}
	cursors := map[string]bool{}
	cursor := ""
	badNames, entries := 0, 0
	// Each page is capped on its own, but the tools kept from every page stay in memory together.
	toolBytes, overBytes := 0, false
	for page := 0; page < mcpMaxListPages; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		x := rc.request(ctx, svc, up, mcpOutbound{httpMethod: http.MethodPost, id: up.newID(), method: "tools/list", params: params}, mcpMaxListPageBytes, nil)
		if outcome, message := classifyExchange(x, svc); outcome != listOK {
			return serviceListing{svc: svc, outcome: outcome, message: message, failure: failureOf(x)}
		}
		if code, _, ok := x.replyError(); ok {
			// Not the server's message: it controls that text, and it can echo the credential the proxy sent it.
			log.Warn().Str("service", svc.name).Int("code", code).
				Msg("agent-vault: the MCP server refused tools/list")
			return serviceListing{svc: svc, outcome: listFailed, failure: failureOf(x)}
		}
		// Read in place: a page of a million tiny entries would otherwise become a million slices before the cap.
		result := x.reply["result"]
		var members map[string]json.RawMessage
		if json.Valid(result) {
			members = objectMembers(result, mcpListResultMembers)
		}
		var nextCursor string
		// Measured as sent, quotes aside, so an overlong cursor is never decoded.
		rawCursor := members["nextCursor"]
		if len(rawCursor) > mcpMaxListCursor+2 {
			rawCursor = nil
		}
		if (members == nil && !bytes.Equal(bytes.TrimSpace(result), []byte("null"))) ||
			(rawCursor != nil && json.Unmarshal(rawCursor, &nextCursor) != nil) {
			return serviceListing{svc: svc, outcome: listFailed, failure: mcpFailure{status: x.status, class: "unreadable result"}}
		}
		if list := members["tools"]; list != nil && !bytes.Equal(list, []byte("null")) {
			// Every entry counts toward the cap, broken or not, so entries that are never kept can't run on without end.
			isArray := eachArrayElement(list, func(raw json.RawMessage) bool {
				if entries >= mcpMaxToolsPerUpstream {
					return false
				}
				entries++
				tool, badName := parseUpstreamTool(svc, raw)
				if badName {
					badNames++
				}
				// The rules may have narrowed since the request arrived, and appendTools only knows those.
				if tool != nil && x.allowedTools != nil && !x.allowedTools[tool.name] {
					tool = nil
				}
				if tool != nil && tools.byName[tool.name] == nil {
					if toolBytes+len(raw) > mcpMaxListPageBytes {
						overBytes = true
						return false
					}
					toolBytes += len(raw)
					tools.tools = append(tools.tools, tool)
					tools.byName[tool.name] = tool
				}
				return true
			})
			if !isArray {
				return serviceListing{svc: svc, outcome: listFailed, failure: mcpFailure{status: x.status, class: "unreadable result"}}
			}
		}
		if overBytes || nextCursor == "" || cursors[nextCursor] || entries >= mcpMaxToolsPerUpstream {
			break
		}
		cursors[nextCursor] = true
		cursor = nextCursor
	}
	if badNames > 0 {
		// Every listing finds the same names again, so one line per service a minute is enough.
		if emit, _ := e.ps.refusalLogs.admit("mcp tool names "+svc.id, time.Now()); emit {
			log.Warn().Str("door", "mcp").Str("service", svc.name).Int("tools", badNames).
				Msg("agent-vault: left out tools whose prefixed names are longer than 128 characters or use characters MCP clients don't accept")
		}
	}
	if overBytes {
		if emit, _ := e.ps.refusalLogs.admit("mcp tool bytes "+svc.id, time.Now()); emit {
			log.Warn().Str("door", "mcp").Str("service", svc.name).Int("kept", len(tools.tools)).
				Msg("agent-vault: left out tools past 8 MiB of tool definitions for this MCP server")
		}
	}
	sort.Slice(tools.tools, func(i, j int) bool { return tools.tools[i].name < tools.tools[j].name })
	return serviceListing{svc: svc, tools: tools, outcome: listOK, toolBytes: toolBytes}
}

// parseUpstreamTool keeps a tool the client can call by its prefixed name and whose x-mcp-header annotations are
// valid. The annotations are taken out of what the client sees: the proxy mirrors them itself on the way up. badName
// is set when the tool was left out for its name.
func parseUpstreamTool(svc *resolvedService, raw json.RawMessage) (*mcpTool, bool) {
	fields := 0
	eachObjectMember(raw, func(_, _ []byte) bool {
		fields++
		return fields <= mcpMaxToolFields
	})
	if fields > mcpMaxToolFields {
		return nil, false
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil {
		return nil, false
	}
	name, ok := jsonString(object["name"])
	if !ok || name == "" || !mcpPrefixedToolPattern.MatchString(svc.name+mcpToolSeparator+name) {
		return nil, true
	}
	tool := &mcpTool{name: name, object: object}
	// Decoding a schema makes a value for every object in it, so only one that may carry annotations is decoded, and
	// only when it's small enough. A key spelled with escapes can't be ruled out by its bytes, so those decode too.
	if schemaRaw, ok := object["inputSchema"]; ok && (bytes.Contains(schemaRaw, []byte("x-mcp-header")) || bytes.Contains(schemaRaw, []byte(`\u`))) {
		if jsonContainers(schemaRaw) > mcpMaxSchemaContainers {
			log.Warn().Str("service", svc.name).Str("tool", truncateLogged(name, mcpMaxLoggedTool)).
				Msg("agent-vault: left out a tool whose x-mcp-header annotations are invalid")
			return nil, false
		}
		dec := json.NewDecoder(bytes.NewReader(schemaRaw))
		dec.UseNumber()
		var schema any
		if dec.Decode(&schema) != nil {
			return nil, false
		}
		headers, valid := collectMCPHeaders(schema, nil, true, map[string]bool{})
		if !valid {
			log.Warn().Str("service", svc.name).Str("tool", truncateLogged(name, mcpMaxLoggedTool)).
				Msg("agent-vault: left out a tool whose x-mcp-header annotations are invalid")
			return nil, false
		}
		tool.headers = headers
		if len(headers) > 0 {
			stripped, ok := encodeJSON(stripMCPHeaders(schema))
			if !ok {
				return nil, false
			}
			copied := make(map[string]json.RawMessage, len(object))
			for k, v := range object {
				copied[k] = v
			}
			copied["inputSchema"] = stripped
			tool.object = copied
		}
	}
	return tool, false
}

// Real annotations are a few shallow properties with short names. Each one keeps a copy of its path, so a deep
// schema with many of them would otherwise copy the same long path over and over.
const (
	mcpMaxHeaderPathDepth = 16
	mcpMaxHeaderPathName  = 256
	mcpMaxHeadersPerTool  = 64
)

// The most objects and arrays a schema with annotations may hold before it's decoded. Real ones hold a few dozen.
const mcpMaxSchemaContainers = 10000

// jsonContainers counts the objects and arrays in raw, stepping over strings.
func jsonContainers(raw []byte) int {
	n := 0
	for i := 0; i < len(raw); {
		switch raw[i] {
		case '"':
			i = rawStringEnd(raw, i)
			continue
		case '{', '[':
			n++
		}
		i++
	}
	return n
}

// collectMCPHeaders finds every x-mcp-header annotation and checks it against the 2026-07-28 rules: reachable from
// the root through properties alone, on a string, integer or boolean, a header token, and unique ignoring case. A
// tool with an annotation deeper than mcpMaxHeaderPathDepth, under a property name longer than
// mcpMaxHeaderPathName bytes, or more than mcpMaxHeadersPerTool of them is refused.
func collectMCPHeaders(node any, path []string, reachable bool, seen map[string]bool) ([]mcpParamHeader, bool) {
	switch v := node.(type) {
	case []any:
		var out []mcpParamHeader
		for _, item := range v {
			found, ok := collectMCPHeaders(item, path, false, seen)
			if !ok {
				return nil, false
			}
			out = append(out, found...)
		}
		return out, true
	case map[string]any:
		var out []mcpParamHeader
		if raw, ok := v["x-mcp-header"]; ok {
			name, isString := raw.(string)
			typ, _ := v["type"].(string)
			if !reachable || len(path) == 0 || !isString || name == "" || !isHeaderToken(name) || seen[strings.ToLower(name)] ||
				(typ != "string" && typ != "integer" && typ != "boolean") || len(seen) >= mcpMaxHeadersPerTool {
				return nil, false
			}
			seen[strings.ToLower(name)] = true
			out = append(out, mcpParamHeader{name: name, path: append([]string(nil), path...)})
		}
		for key, child := range v {
			if key == "x-mcp-header" {
				continue
			}
			if key == "properties" {
				props, ok := child.(map[string]any)
				if !ok {
					continue
				}
				for prop, schema := range props {
					// Past the depth cap, or under an overlong name, the path stops growing and nothing below counts
					// as reachable, so an annotation down there refuses the tool without its path being copied.
					childPath, childReachable := path, false
					if len(path) < mcpMaxHeaderPathDepth && len(prop) <= mcpMaxHeaderPathName {
						childPath, childReachable = append(path, prop), reachable
					}
					found, ok := collectMCPHeaders(schema, childPath, childReachable, seen)
					if !ok {
						return nil, false
					}
					out = append(out, found...)
				}
				continue
			}
			found, ok := collectMCPHeaders(child, path, false, seen)
			if !ok {
				return nil, false
			}
			out = append(out, found...)
		}
		return out, true
	}
	return nil, true
}

func isHeaderToken(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isTokenChar(s[i]) {
			return false
		}
	}
	return true
}

func stripMCPHeaders(node any) any {
	switch v := node.(type) {
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = stripMCPHeaders(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, child := range v {
			if key == "x-mcp-header" {
				continue
			}
			out[key] = stripMCPHeaders(child)
		}
		return out
	}
	return node
}

// paramHeaders computes the Mcp-Param-* headers a 2026-07-28 server expects for a call's arguments. A value that
// is missing, null or of another type is left out, as the specification says, and so is every one when the
// arguments aren't valid JSON, or when a value is over mcpMaxParamHeaderBytes or all of them over
// mcpMaxParamHeadersBytes. Keys match exactly and a repeated key's last value wins, as in the JSON the server
// decodes. Each object on the headers' paths is scanned once, for the members some header goes through, and
// values are slices of the arguments, so a large sibling, such as a file's contents, is never decoded or copied.
func (t *mcpTool) paramHeaders(arguments json.RawMessage, subs []substitution) map[string]string {
	if t == nil || len(t.headers) == 0 || len(arguments) == 0 || !json.Valid(arguments) {
		return nil
	}
	wanted := map[string]map[string]bool{}
	for _, h := range t.headers {
		for i, step := range h.path {
			prefix := headerPathKey(h.path[:i])
			if wanted[prefix] == nil {
				wanted[prefix] = map[string]bool{}
			}
			wanted[prefix][step] = true
		}
	}
	objects := map[string]map[string]json.RawMessage{}
	out := map[string]string{}
	total := 0
	for _, h := range t.headers {
		raw := arguments
		for i, step := range h.path {
			prefix := headerPathKey(h.path[:i])
			members, read := objects[prefix]
			if !read {
				members = objectMembers(raw, wanted[prefix])
				objects[prefix] = members
			}
			if raw = members[step]; raw == nil {
				break
			}
		}
		if raw == nil {
			continue
		}
		// Each escape decodes to at least one byte, so a string this long is over the cap before it's decoded.
		if raw[0] == '"' && len(raw) > 6*mcpMaxParamHeaderBytes+2 {
			return nil
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		value, err := dec.Token()
		if err != nil {
			continue
		}
		var encoded string
		switch v := value.(type) {
		case string:
			v, fits := substituteBodyValue(v, subs)
			if !fits || len(v) > mcpMaxParamHeaderBytes {
				return nil
			}
			encoded = encodeMCPHeaderValue(v)
		case bool:
			encoded = strconv.FormatBool(v)
		case json.Number:
			n, ok := safeJSONInteger(v.String())
			if !ok {
				continue
			}
			encoded = strconv.FormatInt(n, 10)
		default:
			continue
		}
		// Too large a value leaves out every header, not just its own, so the call isn't sent again with only some of
		// them and the server refuses it as it did the first time.
		// The name comes from the server's tool definition, so it counts as much as the value does.
		size := len(mcpParamHeaderPrefix) + len(h.name) + len(encoded)
		if total += size; size > mcpMaxParamHeaderBytes || total > mcpMaxParamHeadersBytes {
			return nil
		}
		out[h.name] = encoded
	}
	return out
}

// substituteBodyValue applies the service's body substitutions to a value the header mirrors from the body, so the
// header carries what the body will once forward substitutes it. It runs before encoding, which would otherwise hide
// the placeholder, and refuses a value the substitutions would grow past the header cap before building it.
func substituteBodyValue(value string, subs []substitution) (string, bool) {
	for _, sub := range subs {
		if sub.surfaces[surfaceBody] && sub.placeholder != "" {
			replaced, ok := replaceWithinLimit(value, sub.placeholder, string(sub.value), mcpMaxParamHeaderBytes)
			if !ok {
				return "", false
			}
			value = replaced
		}
	}
	return value, true
}

// safeJSONInteger returns the value of a JSON number that is a whole number within ±mcpMaxSafeInteger, however it
// is spelled, so 1.0 and 1e2 count and 2.5 doesn't. It works on the digits rather than a float, which would round
// a fraction near the limit to a whole number.
func safeJSONInteger(number string) (int64, bool) {
	mantissa, exponent := number, int64(0)
	if i := strings.IndexAny(number, "eE"); i >= 0 {
		e, err := strconv.ParseInt(number[i+1:], 10, 32)
		if err != nil {
			return 0, false
		}
		mantissa, exponent = number[:i], e
	}
	negative := strings.HasPrefix(mantissa, "-")
	whole, fraction, _ := strings.Cut(strings.TrimPrefix(mantissa, "-"), ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	significant := strings.TrimRight(digits, "0")
	exponent += int64(len(digits)-len(significant)) - int64(len(fraction))
	if significant == "" {
		return 0, true
	}
	if exponent < 0 || int64(len(significant))+exponent > 16 {
		return 0, false
	}
	n, err := strconv.ParseInt(significant+strings.Repeat("0", int(exponent)), 10, 64)
	if err != nil || n > mcpMaxSafeInteger {
		return 0, false
	}
	if negative {
		n = -n
	}
	return n, true
}

// A JSON array keeps keys that hold "/" or "." apart from paths that split there.
func headerPathKey(path []string) string {
	key, _ := json.Marshal(path)
	return string(key)
}

// objectMembers returns the values of raw's members whose keys are in want, the last of a repeated key, as slices
// of raw. raw must be valid JSON; when it isn't an object, there are none.
func objectMembers(raw []byte, want map[string]bool) map[string]json.RawMessage {
	found := map[string]json.RawMessage{}
	isObject := eachObjectMember(raw, func(key, value []byte) bool {
		// A key without escapes or invalid UTF-8 decodes to its own bytes, so it can be looked up without a copy.
		if inner := key[1 : len(key)-1]; bytes.IndexByte(inner, '\\') < 0 && utf8.Valid(inner) {
			if want[string(inner)] {
				found[string(inner)] = value
			}
		} else if name := ""; json.Unmarshal(key, &name) == nil && want[name] {
			found[name] = value
		}
		return true
	})
	if !isObject {
		return nil
	}
	return found
}

// eachObjectMember calls each with every member of raw, its key still quoted and its value, as slices of raw, until
// each returns false. raw must be valid JSON; it returns false when raw isn't an object.
func eachObjectMember(raw []byte, each func(key, value []byte) bool) bool {
	i := rawSpaceEnd(raw, 0)
	if i >= len(raw) || raw[i] != '{' {
		return false
	}
	for i = rawSpaceEnd(raw, i+1); i < len(raw) && raw[i] == '"'; {
		keyEnd := rawStringEnd(raw, i)
		start := rawSpaceEnd(raw, rawSpaceEnd(raw, keyEnd)+1)
		end := rawValueEnd(raw, start)
		if !each(raw[i:keyEnd], raw[start:end:end]) {
			return true
		}
		if i = rawSpaceEnd(raw, end); i < len(raw) && raw[i] == ',' {
			i = rawSpaceEnd(raw, i+1)
		}
	}
	return true
}

// eachArrayElement calls each with every element of raw, as a slice of it, until each returns false. raw must be
// valid JSON; it returns false when raw isn't an array.
func eachArrayElement(raw []byte, each func(json.RawMessage) bool) bool {
	i := rawSpaceEnd(raw, 0)
	if i >= len(raw) || raw[i] != '[' {
		return false
	}
	for i = rawSpaceEnd(raw, i+1); i < len(raw) && raw[i] != ']'; {
		end := rawValueEnd(raw, i)
		if !each(raw[i:end:end]) {
			return true
		}
		if i = rawSpaceEnd(raw, end); i < len(raw) && raw[i] == ',' {
			i = rawSpaceEnd(raw, i+1)
		}
	}
	return true
}

func rawSpaceEnd(raw []byte, i int) int {
	for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\n' || raw[i] == '\r') {
		i++
	}
	return i
}

// rawStringEnd returns the end of the string that opens at raw[i]. A quote ends it unless an odd run of
// backslashes comes before it.
func rawStringEnd(raw []byte, i int) int {
	start := i + 1
	for i = start; ; {
		q := bytes.IndexByte(raw[i:], '"')
		if q < 0 {
			return len(raw)
		}
		i += q
		slashes := 0
		for j := i - 1; j >= start && raw[j] == '\\'; j-- {
			slashes++
		}
		i++
		if slashes%2 == 0 {
			return i
		}
	}
}

// rawValueEnd returns the end of the valid JSON value that starts at raw[i].
func rawValueEnd(raw []byte, i int) int {
	depth := 0
	for i < len(raw) {
		switch c := raw[i]; {
		case c == '"':
			i = rawStringEnd(raw, i)
			if depth == 0 {
				return i
			}
			continue
		case c == '{' || c == '[':
			depth++
		case c == '}' || c == ']':
			depth--
			if depth == 0 {
				return i + 1
			}
		case depth == 0:
			for i < len(raw) && raw[i] != ',' && raw[i] != '}' && raw[i] != ']' && rawSpaceEnd(raw, i) == i {
				i++
			}
			return i
		}
		i++
	}
	return i
}

func placeholderTool(svc *resolvedService) map[string]any {
	return map[string]any{
		"name":        svc.name + mcpToolSeparator + mcpConnectTool,
		"title":       "Connect " + svc.name,
		"description": svc.name + " isn't connected for you yet. Call this tool to see how to connect it.",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
	}
}

type serviceListing struct {
	svc     *resolvedService
	tools   *mcpServiceTools
	outcome mcpListOutcome
	message string
	failure mcpFailure
	// The bytes of the tools kept, as the server sent them.
	toolBytes int
}

func listingSlotTimedOut(svc *resolvedService) serviceListing {
	return serviceListing{svc: svc, outcome: listFailed, failure: mcpFailure{class: "no listing slot in time"}}
}

// listAll lists every usable service, mcpListFanOut at a time per request and at most mcpGlobalListSlots across the
// endpoint, within an overall deadline. A service no worker reached before the deadline counts as timed out.
// The tools each listing keeps stay in memory until the answer is written, so they are taken from the endpoint's
// buffer budget as the listing finishes; the caller gives back held. Once one doesn't fit, busy is set and the
// services not listed yet are skipped.
func (rc *mcpRequestCtx) listAll(ctx context.Context, services []*resolvedService) (out []serviceListing, held int, busy bool) {
	ctx, cancel := context.WithTimeout(ctx, mcpListOverall)
	defer cancel()
	out = make([]serviceListing, len(services))
	var next, taken atomic.Int64
	var full atomic.Bool
	share := rc.listingShare()
	var wg sync.WaitGroup
	for range min(mcpListFanOut, len(services)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= len(services) {
					return
				}
				if ctx.Err() != nil || full.Load() {
					out[i] = listingSlotTimedOut(services[i])
					continue
				}
				l := rc.listService(ctx, services[i])
				if l.toolBytes > 0 {
					if share.take(l.toolBytes) {
						taken.Add(int64(l.toolBytes))
					} else {
						full.Store(true)
						l.tools = nil
					}
				}
				out[i] = l
			}
		}()
	}
	wg.Wait()
	return out, int(taken.Load()), full.Load()
}

func (e *mcpEndpoint) serveToolsList(w http.ResponseWriter, r *http.Request, rc *mcpRequestCtx) {
	if rc.msg.params["cursor"] != nil {
		rc.log.status = http.StatusOK
		writeMCPJSON(w, http.StatusOK, jsonrpcErrorBody(rc.msg.id, jsonrpcInvalidParams, "This server lists every tool on one page, so it takes no cursor.", nil))
		return
	}
	if rc.refused {
		rc.log.decision = decisionBlocked
		writeMCPJSON(w, http.StatusOK, jsonrpcErrorBody(rc.msg.id, jsonrpcProxyRefused, infisicalRefusalBody(rc.refusalErr), nil))
		return
	}
	// A listing has no side effects, so the app can simply ask again.
	writeBusy := func() {
		rc.log.status = http.StatusServiceUnavailable
		writeMCPJSON(w, http.StatusServiceUnavailable, jsonrpcErrorBody(rc.msg.id, jsonrpcInternalError, mcpBusyText, nil))
	}
	signIn := rc.signIn()
	if !e.listings.acquire(signIn) {
		writeBusy()
		return
	}
	defer e.listings.release(signIn)
	usable, _ := endpointServices(rc.found.services)
	listings, held, busy := rc.listAll(r.Context(), usable)
	share := rc.listingShare()
	defer share.give(held)

	tools := []any{}
	degraded := false
	for _, l := range listings {
		switch l.outcome {
		case listSessionEnded:
			rc.endSession(w)
			return
		case listInfisicalRefused:
			rc.log.decision = decisionBlocked
			writeMCPJSON(w, http.StatusOK, jsonrpcErrorBody(rc.msg.id, jsonrpcProxyRefused, l.message, nil))
			return
		case listOK:
			tools = appendTools(tools, l.svc, l.tools)
		case listFailed:
			degraded = true
			l.failure.fields(log.Warn().Str("door", "mcp").Str("service", l.svc.name)).
				Msg("agent-vault: couldn't list the MCP server's tools, so they are left out of this listing")
		case listLoginMissing, listReconnect:
			tools = append(tools, placeholderTool(l.svc))
		case listAdminBroken:
			log.Warn().Str("door", "mcp").Str("service", l.svc.name).
				Msg("agent-vault: an MCP service's credential needs an admin, so its tools are left out")
		}
	}
	if busy {
		writeBusy()
		return
	}
	if len(tools) > mcpToolsWarnAbove {
		log.Warn().Str("door", "mcp").Int("tools", len(tools)).Str("sessionId", rc.found.sessionID).
			Msg("agent-vault: a session offers more tools than some MCP clients use")
	}
	result := map[string]any{"tools": tools}
	if rc.modern() {
		ttl := mcpHealthyTTLMillis
		if degraded {
			ttl = 0
		}
		result["resultType"] = "complete"
		result["ttlMs"] = ttl
		result["cacheScope"] = "private"
	}
	// A client that reads slowly holds the answer until the write deadline, so it counts until it's written.
	body := jsonrpcResultBody(rc.msg.id, result)
	if !share.take(len(body)) {
		writeBusy()
		return
	}
	defer share.give(len(body))
	rc.log.decision = decisionBrokered
	writeMCPJSON(w, http.StatusOK, body)
}

func appendTools(out []any, svc *resolvedService, tools *mcpServiceTools) []any {
	if tools == nil {
		return out
	}
	for _, tool := range tools.tools {
		if svc.allowedTools != nil && !svc.allowedTools[tool.name] {
			continue
		}
		object := make(map[string]json.RawMessage, len(tool.object)+1)
		for k, v := range tool.object {
			object[k] = v
		}
		object["name"], _ = json.Marshal(svc.name + mcpToolSeparator + tool.name)
		if _, ok := object["title"]; !ok {
			object["title"], _ = json.Marshal(tool.name)
		}
		out = append(out, object)
	}
	return out
}

// serveToolsCall sends the call straight to its server: the proxy keeps no tool list to check it against, so the
// server answers for a tool it doesn't have. Only what the proxy decides itself is answered here.
func (e *mcpEndpoint) serveToolsCall(w http.ResponseWriter, r *http.Request, rc *mcpRequestCtx) {
	name, ok := jsonString(rc.msg.params["name"])
	if !ok || name == "" {
		rc.log.status = http.StatusOK
		writeMCPJSON(w, http.StatusOK, jsonrpcErrorBody(rc.msg.id, jsonrpcInvalidParams, "tools/call needs the tool's name.", nil))
		return
	}
	rc.log.tool = name
	usable, _ := endpointServices(rc.found.services)
	serviceName, tool, split := strings.Cut(name, mcpToolSeparator)
	var svc *resolvedService
	// A name no listing could have offered is unknown without asking the server.
	if split && tool != "" && mcpPrefixedToolPattern.MatchString(name) {
		for _, candidate := range usable {
			if candidate.name == serviceName {
				svc = candidate
			}
		}
	}
	// Every refusal below gets a session log row, which no upstream request writes for it.
	refuse := func(text string) {
		rc.log.decision = decisionBlocked
		rc.recordInbound(svc, name, decisionBlocked, text)
		rc.writeToolError(w, text)
	}
	arguments := rc.msg.params["arguments"]
	if arguments != nil && !isJSONObject(arguments) && string(bytes.TrimSpace(arguments)) != "null" {
		rc.log.decision = decisionBlocked
		rc.recordInbound(svc, name, decisionBlocked, mcpArgumentsNotObjectText)
		writeMCPJSON(w, http.StatusOK, jsonrpcErrorBody(rc.msg.id, jsonrpcInvalidParams, mcpArgumentsNotObjectText, nil))
		return
	}
	if rc.refused {
		refuse(infisicalRefusalBody(rc.refusalErr))
		return
	}
	if svc == nil {
		rc.unknownTool(w, nil, name)
		return
	}
	rc.log.service = svc.name

	switch {
	case svc.credentialRemoved || svc.credentialNotConnected:
		refuse(adminSetupText(svc))
		return
	case svc.personalValuesMissing:
		refuse(connectText(svc))
		return
	// The listing already hides the tool, but the app may still offer it from a list it read before the restriction,
	// and should hear why it can't be called rather than that it doesn't exist.
	case svc.allowedTools != nil && !svc.allowedTools[tool] && tool != mcpConnectTool:
		refuse(unlistedToolMessage(tool, svc.name))
		return
	}

	// A database has only the gateway's query tool, so nothing below, which asks an MCP server, applies to it.
	if isMCPDatabaseKind(svc.kind) {
		switch tool {
		case mcpDatabaseQueryTool:
		case mcpConnectTool:
			refuse(connectedNowText(svc))
			return
		default:
			rc.unknownTool(w, svc, name)
			return
		}
		if !e.calls.acquire(rc.found.sessionID) {
			refuse(mcpTooManyCallsText)
			return
		}
		defer e.calls.release(rc.found.sessionID)
		e.callDatabase(w, r, rc, svc, arguments)
		return
	}

	// The placeholder connect tool is the proxy's own, so a call to it takes a listing to tell it from the server's
	// own connect tool and to say whether the member still has to reconnect.
	if tool == mcpConnectTool {
		l := rc.listService(r.Context(), svc)
		switch l.outcome {
		case listSessionEnded:
			rc.endSession(w)
			return
		case listInfisicalRefused:
			refuse(l.message)
			return
		case listReconnect:
			refuse(firstNonEmpty(l.message, reconnectText(svc)))
			return
		case listAdminBroken:
			refuse(firstNonEmpty(l.message, adminSetupText(svc)))
			return
		case listOK:
			if !l.tools.has(mcpConnectTool) {
				refuse(connectedNowText(svc))
				return
			}
		}
	}

	if !e.calls.acquire(rc.found.sessionID) {
		refuse(mcpTooManyCallsText)
		return
	}
	defer e.calls.release(rc.found.sessionID)
	e.callTool(w, r, rc, svc, e.upstreams.get(rc.upstreamKey(svc), serverURL(svc)), tool, arguments)
}

func (t *mcpServiceTools) byNameOrNil(name string) *mcpTool {
	if t == nil {
		return nil
	}
	return t.byName[name]
}

func (rc *mcpRequestCtx) unknownTool(w http.ResponseWriter, svc *resolvedService, name string) {
	rc.log.decision = decisionBlocked
	text := "Unknown tool: " + truncateLogged(name, mcpMaxLoggedTool)
	rc.recordInbound(svc, name, decisionBlocked, text)
	writeMCPJSON(w, http.StatusOK, jsonrpcErrorBody(rc.msg.id, jsonrpcInvalidParams, text, nil))
}

// recordInbound writes the session log row for a call the endpoint refused itself, which no upstream request
// records. With the service known, the row names its server and the tool as the server calls it, the same as a row
// for a call that went through. A database's row is a database row, with note as its reason, as its queries' rows are.
func (rc *mcpRequestCtx) recordInbound(svc *resolvedService, name string, decision string, note string) {
	grant := rc.found.sessionLog
	if grant == nil {
		return
	}
	if svc != nil && isMCPDatabaseKind(svc.kind) && svc.native != nil {
		rc.databaseLogger(svc).recordRefusal(decision, note, nil)
		return
	}
	host, port := endpointHostPort(rc.cfg.PublicURL)
	path := mcpEndpointPath
	tool := name
	kind := serviceKindMCP
	rec := sessionLogRecord{
		Method:      http.MethodPost,
		Status:      http.StatusOK,
		Decision:    decision,
		ServiceType: &kind,
		Via:         viaMCPEndpoint,
		Client:      rc.found.sessionLogClient(),
	}
	if svc != nil {
		rec.Service, rec.AccessBundle = &svc.name, &svc.accessBundleName
		tool = strings.TrimPrefix(name, svc.name+mcpToolSeparator)
		if target := svc.mcp.url; target != nil {
			host, port, path = normalizeHostname(target.Hostname()), target.Port(), truncatePath(target.EscapedPath())
			if port == "" {
				port = "443"
			}
			if path == "" {
				path = "/"
			}
		}
	}
	rec.Host, rec.Port, rec.Path = host, port, path
	// The same bound the forward path applies: a name outside it leaves the row unparsed.
	rec.MCP = unparsedMCP()
	if mcpNamePattern.MatchString(tool) {
		rec.MCP = &mcpDetail{Calls: []mcpCall{{Method: mcpMethodToolsCall, Tool: tool}}, Parsed: true}
	}
	rc.e.ps.sessionLogs.record(grant, rec)
}

func endpointHostPort(publicURL string) (string, string) {
	u, err := url.Parse(publicURL)
	if err != nil {
		return "", ""
	}
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	return strings.ToLower(u.Hostname()), port
}
