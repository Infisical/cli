# Agent Vault proxy

Rules for code in this package. The hook rules are in the root [AGENTS.md](../../AGENTS.md#agent-vault-hooks).

## Doors

The proxy has three listeners. The **forward proxy** (`proxy.go`, the HTTP port) and the **SOCKS5 port** (`socks5.go`) serve agents that hold an `agv_` session token. The **MCP endpoint** (`mcp_endpoint*.go`, `--mcp-port`) serves AI apps the customer doesn't run, such as Claude or ChatGPT, which sign in through Infisical's OAuth server and send an access token. Never call the MCP endpoint a "gateway" or a "head": Infisical Gateway is another product.

## MCP endpoint

- Every upstream request goes through `ps.forward` with a `tunnel` that names `sessions: ps.mcpCache`, the service as `pinnedServiceID` and `via: viaMCPEndpoint`, then `classifyForward` and `recordForward`. Never call the upstream transport directly: forward is where the service's policy, its hook, the credential and its refresh live, and usage and session logs are counted.
- Take URLs only from Infisical's settings (`MCPConfig.PublicURL`, `AuthorizationServer`) and from resolve (`services[].mcp.serverUrl`). Never build one from the request's Host header, and never follow an upstream redirect.
- Send the client's bearer only to Infisical, in `api.AgentVaultAccessTokenHeader` (resolve, credential refresh, missing scopes). Upstream requests carry a fixed header set built in `mcpRequestCtx.send`; never copy a client header upstream or an upstream header to the client, which is how an upstream `Mcp-Session-Id` stays on the proxy.
- Key per-user state by the Agent Vault session id resolve returns (`cacheLookup.sessionID`) plus the service id: the upstream pool (`mcpUpstreamPool`), the tool lists (`mcpListCache`) and the per-session call slots. Never key it on anything a client sends, such as a token claim or a client's session id. Only the era hint (`mcpUpstreamPool.eras`, by server origin) is shared between users.
- `plausibleMCPToken` is a pre-filter that spares Infisical tokens that can't be valid; it never admits a token. Only a successful resolve does.
- A token Infisical refuses is a plain 401 `UnauthorizedError`, and the endpoint turned off is 403 `AgentVaultMcpEndpointDisabled`. `ps.mcpCache.sessionGone` is `isMCPSessionGone`, so both drop the cache entry at once; the endpoint answers 401 `invalid_token` or 404. Answer 401 only for a token, and 503 for an outage.
- Learn an upstream's era only from its own answers (`mcpExchange.learnsModern`, `eraShapedFailure`): never from a 401, 403, 429, 5xx, a timeout or a proxy refusal.
- Hook payloads and session log rows carry the app from resolve (`session.source`, `session.client`), never the `clientInfo` an MCP client reports about itself.

Run `go test ./packages/agentvault -run 'MCP|ParseInbound'` after changing any `mcp_*.go` file.
