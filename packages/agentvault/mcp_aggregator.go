package agentvault

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sync/singleflight"
)

const (
	mcpToolSeparator             = "__"
	mcpConnectTool               = "connect"
	mcpListFanOut                = 8
	mcpListPerUpstream           = 15 * time.Second
	mcpListOverall               = 30 * time.Second
	mcpMaxListPages              = 10
	mcpMaxToolsPerUpstream       = 2000
	mcpMaxListCacheEntries       = 4096
	mcpListFreshMax              = 60 * time.Second
	mcpListStaleMax              = mcpUpstreamIdleTTL
	mcpToolsWarnAbove            = 256
	mcpToolNameWarnAbove         = 64
	mcpHealthyTTLMillis          = 300000
	mcpReconnectMemory           = 10 * time.Minute
	mcpMaxSafeInteger      int64 = 1<<53 - 1
)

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
	tools     []*mcpTool
	byName    map[string]*mcpTool
	fetchedAt time.Time
}

func (t *mcpServiceTools) has(name string) bool {
	return t != nil && t.byName[name] != nil
}

// mcpListCache keeps each session's tool lists per service, briefly fresh and longer stale, so a server that
// fails a list keeps its last good tools. Keyed by Agent Vault session, never shared between users.
type mcpListCache struct {
	mu        sync.Mutex
	entries   map[mcpUpstreamKey]*mcpServiceTools
	reconnect map[mcpUpstreamKey]time.Time
	flights   singleflight.Group
}

func newMCPListCache() *mcpListCache {
	return &mcpListCache{entries: make(map[mcpUpstreamKey]*mcpServiceTools), reconnect: make(map[mcpUpstreamKey]time.Time)}
}

func (c *mcpListCache) get(key mcpUpstreamKey) *mcpServiceTools {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := c.entries[key]
	if entry != nil && time.Since(entry.fetchedAt) > mcpListStaleMax {
		delete(c.entries, key)
		return nil
	}
	return entry
}

func (c *mcpListCache) put(key mcpUpstreamKey, tools *mcpServiceTools) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[key]; !ok && len(c.entries) >= mcpMaxListCacheEntries {
		c.entries = make(map[mcpUpstreamKey]*mcpServiceTools)
	}
	c.entries[key] = tools
	delete(c.reconnect, key)
}

func (c *mcpListCache) markReconnect(key mcpUpstreamKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.reconnect) >= mcpMaxListCacheEntries {
		c.reconnect = make(map[mcpUpstreamKey]time.Time)
	}
	c.reconnect[key] = time.Now()
}

func (c *mcpListCache) needsReconnect(key mcpUpstreamKey) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	at, ok := c.reconnect[key]
	return ok && time.Since(at) < mcpReconnectMemory
}

func (c *mcpListCache) evict(now time.Time, live func(string) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, entry := range c.entries {
		if now.Sub(entry.fetchedAt) > mcpListStaleMax || !live(key.session) {
			delete(c.entries, key)
		}
	}
	for key, at := range c.reconnect {
		if now.Sub(at) > mcpReconnectMemory || !live(key.session) {
			delete(c.reconnect, key)
		}
	}
}

func (e *mcpEndpoint) listFreshFor() time.Duration {
	return min(e.ps.pollInterval(), mcpListFreshMax)
}

// Service names become the prefix of every tool name, split off at the first "__", so a name that holds one, or
// ends in "_", can't be told apart from its tools.
func usableServiceName(name string) bool {
	return name != "" && !strings.Contains(name, mcpToolSeparator) && !strings.HasSuffix(name, "_") &&
		mcpPrefixedToolPattern.MatchString(name)
}

// endpointServices splits the session's services into those the endpoint serves and notes on those it can't.
// Duplicates, by id or name, keep the first.
func endpointServices(services []*resolvedService) ([]*resolvedService, []string) {
	var usable []*resolvedService
	var notes []string
	seenID, seenName := map[string]bool{}, map[string]bool{}
	for _, svc := range services {
		if svc.kind != serviceKindMCP || seenID[svc.id] {
			continue
		}
		seenID[svc.id] = true
		switch {
		case !usableServiceName(svc.name) || seenName[svc.name]:
			notes = append(notes, svc.name+" (its name can't prefix tool names)")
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
	text := "Agent Vault brokers the MCP servers your organization connected for you. Each tool is named <service>__<tool>."
	if rc.freeLimit {
		return text
	}
	_, notes := endpointServices(rc.found.services)
	if len(notes) > 0 {
		text += " Not available through this endpoint: " + strings.Join(notes, "; ") + "."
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
	listEndpointDisabled
	listFreeLimit
)

// classifyExchange reads what one upstream exchange says about the service, apart from a usable reply.
func classifyExchange(x mcpExchange, svc *resolvedService) (mcpListOutcome, string) {
	switch {
	case isMCPEndpointDisabled(x.err):
		return listEndpointDisabled, ""
	case x.verdict.code == errorCodeSessionInvalid:
		return listSessionEnded, ""
	case x.verdict.code == errorCodeFreeLimitReached:
		return listFreeLimit, x.verdict.body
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

func (rc *mcpRequestCtx) upstreamKey(svc *resolvedService) mcpUpstreamKey {
	return mcpUpstreamKey{session: rc.found.sessionID, service: svc.id}
}

func serverOrigin(svc *resolvedService) string {
	return svc.mcp.url.Scheme + "://" + strings.ToLower(svc.mcp.url.Host)
}

// listService returns the service's tools, from the cache while fresh. Concurrent misses for one session and
// service share one listing, which runs to its own deadline so one client leaving doesn't fail the rest.
func (rc *mcpRequestCtx) listService(ctx context.Context, svc *resolvedService, force bool) (*mcpServiceTools, mcpListOutcome, string) {
	e := rc.e
	key := rc.upstreamKey(svc)
	if credentialPending(svc) {
		if svc.personalValuesMissing && !svc.credentialNotConnected && !svc.credentialRemoved {
			return e.lists.get(key), listLoginMissing, ""
		}
		return e.lists.get(key), listAdminBroken, ""
	}
	cached := e.lists.get(key)
	if !force && cached != nil && time.Since(cached.fetchedAt) < e.listFreshFor() {
		return cached, listOK, ""
	}
	type listed struct {
		tools   *mcpServiceTools
		outcome mcpListOutcome
		message string
	}
	flightKey := key.session + "\x00" + key.service
	result, _, _ := e.lists.flights.Do(flightKey, func() (any, error) {
		listCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mcpListPerUpstream)
		defer cancel()
		tools, outcome, message := rc.fetchTools(listCtx, svc)
		switch outcome {
		case listOK:
			e.lists.put(key, tools)
		case listReconnect:
			e.lists.markReconnect(key)
		}
		return listed{tools, outcome, message}, nil
	})
	got := result.(listed)
	if got.outcome != listOK && got.tools == nil {
		got.tools = cached
	}
	return got.tools, got.outcome, got.message
}

func (rc *mcpRequestCtx) fetchTools(ctx context.Context, svc *resolvedService) (*mcpServiceTools, mcpListOutcome, string) {
	e := rc.e
	up := e.upstreams.get(rc.upstreamKey(svc), serverOrigin(svc))
	tools := &mcpServiceTools{byName: map[string]*mcpTool{}}
	cursors := map[string]bool{}
	cursor := ""
	for page := 0; page < mcpMaxListPages; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		x := rc.request(ctx, svc, up, mcpOutbound{httpMethod: http.MethodPost, id: up.newID(), method: "tools/list", params: params}, mcpMaxListPageBytes, nil)
		if outcome, message := classifyExchange(x, svc); outcome != listOK {
			return nil, outcome, message
		}
		if code, message, ok := x.replyError(); ok {
			log.Warn().Str("service", svc.name).Int("code", code).Str("upstreamMessage", truncateLogged(message, 256)).
				Msg("agent-vault: the MCP server refused tools/list")
			return nil, listFailed, ""
		}
		var result struct {
			Tools      []json.RawMessage `json:"tools"`
			NextCursor string            `json:"nextCursor"`
		}
		if json.Unmarshal(x.reply["result"], &result) != nil {
			return nil, listFailed, ""
		}
		for _, raw := range result.Tools {
			if len(tools.tools) >= mcpMaxToolsPerUpstream {
				break
			}
			if tool := parseUpstreamTool(svc, raw); tool != nil && tools.byName[tool.name] == nil {
				tools.tools = append(tools.tools, tool)
				tools.byName[tool.name] = tool
			}
		}
		if result.NextCursor == "" || cursors[result.NextCursor] || len(tools.tools) >= mcpMaxToolsPerUpstream {
			break
		}
		cursors[result.NextCursor] = true
		cursor = result.NextCursor
	}
	sort.Slice(tools.tools, func(i, j int) bool { return tools.tools[i].name < tools.tools[j].name })
	tools.fetchedAt = time.Now()
	return tools, listOK, ""
}

// parseUpstreamTool keeps a tool the client can call by its prefixed name and whose x-mcp-header annotations are
// valid. The annotations are taken out of what the client sees: the proxy mirrors them itself on the way up.
func parseUpstreamTool(svc *resolvedService, raw json.RawMessage) *mcpTool {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil {
		return nil
	}
	name, ok := jsonString(object["name"])
	prefixed := svc.name + mcpToolSeparator + name
	if !ok || name == "" || !mcpPrefixedToolPattern.MatchString(prefixed) {
		log.Debug().Str("service", svc.name).Msg("agent-vault: left out a tool whose name can't be offered through the MCP endpoint")
		return nil
	}
	if len(prefixed) > mcpToolNameWarnAbove {
		log.Debug().Str("tool", prefixed).Msg("agent-vault: a tool name is longer than some MCP clients accept")
	}
	tool := &mcpTool{name: name, object: object}
	if schemaRaw, ok := object["inputSchema"]; ok {
		dec := json.NewDecoder(bytes.NewReader(schemaRaw))
		dec.UseNumber()
		var schema any
		if dec.Decode(&schema) != nil {
			return nil
		}
		headers, valid := collectMCPHeaders(schema, nil, true, map[string]bool{})
		if !valid {
			log.Warn().Str("service", svc.name).Str("tool", truncateLogged(name, mcpMaxLoggedTool)).
				Msg("agent-vault: left out a tool whose x-mcp-header annotations are invalid")
			return nil
		}
		tool.headers = headers
		if len(headers) > 0 {
			stripped, ok := encodeJSON(stripMCPHeaders(schema))
			if !ok {
				return nil
			}
			copied := make(map[string]json.RawMessage, len(object))
			for k, v := range object {
				copied[k] = v
			}
			copied["inputSchema"] = stripped
			tool.object = copied
		}
	}
	return tool
}

// collectMCPHeaders finds every x-mcp-header annotation and checks it against the 2026-07-28 rules: reachable from
// the root through properties alone, on a string, integer or boolean, a header token, and unique ignoring case.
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
				(typ != "string" && typ != "integer" && typ != "boolean") {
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
					found, ok := collectMCPHeaders(schema, append(path, prop), reachable, seen)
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
// is missing, null or of another type is left out, as the specification says.
func (t *mcpTool) paramHeaders(arguments json.RawMessage) map[string]string {
	if t == nil || len(t.headers) == 0 || len(arguments) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(arguments))
	dec.UseNumber()
	var args any
	if dec.Decode(&args) != nil {
		return nil
	}
	out := map[string]string{}
	for _, h := range t.headers {
		value := args
		for _, step := range h.path {
			obj, ok := value.(map[string]any)
			if !ok {
				value = nil
				break
			}
			value = obj[step]
		}
		switch v := value.(type) {
		case string:
			out[h.name] = encodeMCPHeaderValue(v)
		case bool:
			out[h.name] = strconv.FormatBool(v)
		case json.Number:
			if n, err := v.Int64(); err == nil && n <= mcpMaxSafeInteger && n >= -mcpMaxSafeInteger {
				out[h.name] = strconv.FormatInt(n, 10)
			}
		}
	}
	return out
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
}

// listAll lists every usable service at once, at most mcpListFanOut per request and mcpGlobalListSlots across the
// endpoint, within an overall deadline.
func (rc *mcpRequestCtx) listAll(ctx context.Context, services []*resolvedService) []serviceListing {
	e := rc.e
	ctx, cancel := context.WithTimeout(ctx, mcpListOverall)
	defer cancel()
	out := make([]serviceListing, len(services))
	slots := make(chan struct{}, mcpListFanOut)
	var wg sync.WaitGroup
	for i, svc := range services {
		wg.Add(1)
		go func(i int, svc *resolvedService) {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				out[i] = serviceListing{svc: svc, tools: e.lists.get(rc.upstreamKey(svc)), outcome: listFailed}
				return
			}
			defer func() { <-slots }()
			select {
			case e.listSlots <- struct{}{}:
			case <-ctx.Done():
				out[i] = serviceListing{svc: svc, tools: e.lists.get(rc.upstreamKey(svc)), outcome: listFailed}
				return
			}
			defer func() { <-e.listSlots }()
			tools, outcome, message := rc.listService(ctx, svc, false)
			out[i] = serviceListing{svc: svc, tools: tools, outcome: outcome, message: message}
		}(i, svc)
	}
	wg.Wait()
	return out
}

func (e *mcpEndpoint) serveToolsList(w http.ResponseWriter, r *http.Request, rc *mcpRequestCtx) {
	if rc.msg.params["cursor"] != nil {
		rc.log.status = http.StatusOK
		writeMCPJSON(w, http.StatusOK, jsonrpcErrorBody(rc.msg.id, jsonrpcInvalidParams, "This server lists every tool on one page, so it takes no cursor.", nil))
		return
	}
	if rc.freeLimit {
		rc.log.decision = decisionBlocked
		writeMCPJSON(w, http.StatusOK, jsonrpcErrorBody(rc.msg.id, jsonrpcProxyRefused, freeLimitReachedBody(rc.freeLimitErr), nil))
		return
	}
	usable, _ := endpointServices(rc.found.services)
	listings := rc.listAll(r.Context(), usable)

	tools := []any{}
	degraded := false
	for _, l := range listings {
		switch l.outcome {
		case listSessionEnded, listEndpointDisabled:
			rc.endSession(w, l.outcome)
			return
		case listFreeLimit:
			rc.log.decision = decisionBlocked
			writeMCPJSON(w, http.StatusOK, jsonrpcErrorBody(rc.msg.id, jsonrpcProxyRefused, l.message, nil))
			return
		case listOK:
			tools = appendTools(tools, l.svc, l.tools)
		case listFailed:
			degraded = true
			tools = appendTools(tools, l.svc, l.tools)
			log.Warn().Str("door", "mcp").Str("service", l.svc.name).Bool("stale", l.tools != nil).
				Msg("agent-vault: couldn't list the MCP server's tools")
		case listLoginMissing, listReconnect:
			// A server's own connect tool takes the name, so its last known tools are offered instead; calling any of
			// them says how to connect.
			if l.tools.has(mcpConnectTool) {
				tools = appendTools(tools, l.svc, l.tools)
			} else {
				tools = append(tools, placeholderTool(l.svc))
			}
		case listAdminBroken:
			log.Warn().Str("door", "mcp").Str("service", l.svc.name).
				Msg("agent-vault: an MCP service's credential needs an admin, so its tools are left out")
		}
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
	rc.log.decision = decisionBrokered
	e.writeResult(w, rc, result)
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
	if split && tool != "" {
		for _, candidate := range usable {
			if candidate.name == serviceName {
				svc = candidate
			}
		}
	}
	// Every refusal below gets a session log row, which no upstream request writes for it.
	refuse := func(text string) {
		rc.log.decision = decisionBlocked
		rc.recordInbound(svc, name, decisionBlocked)
		rc.writeToolError(w, text)
	}
	arguments := rc.msg.params["arguments"]
	if arguments != nil && !isJSONObject(arguments) && string(bytes.TrimSpace(arguments)) != "null" {
		rc.log.decision = decisionBlocked
		rc.recordInbound(svc, name, decisionBlocked)
		writeMCPJSON(w, http.StatusOK, jsonrpcErrorBody(rc.msg.id, jsonrpcInvalidParams, "The tool's arguments must be an object.", nil))
		return
	}
	if rc.freeLimit {
		refuse(freeLimitReachedBody(rc.freeLimitErr))
		return
	}
	if svc == nil {
		rc.unknownTool(w, nil, name)
		return
	}
	rc.log.service = svc.name
	key := rc.upstreamKey(svc)

	switch {
	case svc.credentialRemoved || svc.credentialNotConnected:
		refuse(adminSetupText(svc))
		return
	case svc.personalValuesMissing:
		refuse(connectText(svc))
		return
	// Before the tool list, which already hides the tool: the app may still offer it from a list it read before the
	// restriction, and should hear why it can't be called rather than that it doesn't exist.
	case svc.allowedTools != nil && !svc.allowedTools[tool] && tool != mcpConnectTool:
		refuse(unlistedToolMessage(tool, svc.name))
		return
	}

	up := e.upstreams.get(key, serverOrigin(svc))
	era, _, _ := up.state()
	var listed *mcpServiceTools
	if era != mcpEraLegacy {
		tools, outcome, message := rc.listService(r.Context(), svc, false)
		switch outcome {
		case listSessionEnded, listEndpointDisabled:
			rc.endSession(w, outcome)
			return
		case listFreeLimit:
			refuse(message)
			return
		case listReconnect:
			refuse(firstNonEmpty(message, reconnectText(svc)))
			return
		case listAdminBroken:
			refuse(firstNonEmpty(message, adminSetupText(svc)))
			return
		}
		listed = tools
	} else {
		listed = e.lists.get(key)
	}

	if tool == mcpConnectTool && listed != nil && !listed.has(mcpConnectTool) {
		if e.lists.needsReconnect(key) {
			refuse(reconnectText(svc))
			return
		}
		refuse(connectedNowText(svc))
		return
	}
	if listed != nil && !listed.has(tool) {
		rc.unknownTool(w, svc, name)
		return
	}

	if !e.calls.acquire(rc.found.sessionID) {
		refuse("Too many tool calls are running for this sign-in. Try again when one finishes.")
		return
	}
	defer e.calls.release(rc.found.sessionID)
	e.callTool(w, r, rc, svc, up, listed.byNameOrNil(tool), tool, arguments)
}

func (t *mcpServiceTools) byNameOrNil(name string) *mcpTool {
	if t == nil {
		return nil
	}
	return t.byName[name]
}

func (rc *mcpRequestCtx) unknownTool(w http.ResponseWriter, svc *resolvedService, name string) {
	rc.log.decision = decisionBlocked
	rc.recordInbound(svc, name, decisionBlocked)
	writeMCPJSON(w, http.StatusOK, jsonrpcErrorBody(rc.msg.id, jsonrpcInvalidParams, "Unknown tool: "+truncateLogged(name, mcpMaxLoggedTool), nil))
}

// recordInbound writes the session log row for a call the endpoint refused itself, which no upstream request
// records. With the service known, the row names its server and the tool as the server calls it, the same as a row
// for a call that went through.
func (rc *mcpRequestCtx) recordInbound(svc *resolvedService, name string, decision string) {
	grant := rc.found.sessionLog
	if grant == nil {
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
