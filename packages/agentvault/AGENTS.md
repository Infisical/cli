# Agent Vault proxy

Rules for code in this package. The hook rules are in the root [AGENTS.md](../../AGENTS.md#agent-vault-hooks).

## Doors

`infisical agent-vault proxy` has two listeners, the **forward proxy** (`proxy.go`, the HTTP port) and the **SOCKS5 port** (`socks5.go`), which serve agents that hold an `agv_` session token. `infisical agent-vault mcp-gateway` (`Options.MCP` set) opens only the **MCP endpoint** (`mcp_endpoint*.go`, `serveMCPGateway`), for apps the customer doesn't run, such as Claude or ChatGPT, which sign in through Infisical's OAuth server and send an access token. Keep the two apart: a gateway loads no certificate authority and applies no traffic policy (`usableConfig` drops it), and a proxy opens no MCP listener. Bootstrap's request names the type the command expects, and a 403 `AgentVaultProxyTypeMismatch` there stops the start at once with the command to run (`tokenTypeMismatch`), without retrying or touching saved settings. For servers that don't check, the answer's `type` says which one a token belongs to, and `checkTokenType` stops a start with the other command. In anything a user reads, call it the "MCP gateway", never a bare "gateway": Infisical Gateway is another product.

## MCP endpoint

- Every upstream request goes through `ps.forward` with a `tunnel` that names `sessions: ps.mcpCache`, the service as `pinnedServiceID` and `via: viaMCPEndpoint`, then `classifyForward` and `recordForward`. Never call the upstream transport directly: forward is where the service's policy, its hook, the credential and its refresh live, and session logs are written.
- Count usage only for upstream calls the app asked for: one per brokered `tools/call` (`callTool`). Never count the proxy's own `initialize`, notifications, era probes, `DELETE` or tool listings, which the app didn't request.
- Take URLs only from Infisical's settings (`MCPConfig.PublicURL`, `AuthorizationServer`) and from resolve (`services[].mcp.serverUrl`). Never build one from the request's Host header, and never follow an upstream redirect.
- Send the client's bearer only to Infisical, in `api.AgentVaultAccessTokenHeader` (resolve, credential refresh, missing scopes). Upstream requests carry a fixed header set built in `mcpRequestCtx.send`; never copy a client header upstream or an upstream header to the client, which is how an upstream `Mcp-Session-Id` stays on the proxy.
- Key per-user state by the Agent Vault session id resolve returns (`cacheLookup.sessionID`) plus the service id: the upstream pool (`mcpUpstreamPool`, which holds each connection's era and legacy session) and the per-session call and listen slots. Never key it on anything a client sends, such as a token claim or a client's session id, and never share it between users.
- Keep no tool lists or other upstream answers between requests: every `tools/list` asks each server again, and a `tools/call` goes straight to its server.
- `plausibleMCPToken` is a pre-filter that spares Infisical tokens that can't be valid; it never admits a token. Only a successful resolve does.
- A token Infisical refuses is a plain 401 `UnauthorizedError`, which drops the cache entry at once; the endpoint answers 401 `invalid_token`. A 403 `AgentVaultProxyTypeMismatch` (a proxy's token on the gateway's routes) is not a verdict on the session: log it and answer 503. Answer 401 only for a token, and 503 for an outage.
- Learn an upstream's era only from its own answers (`mcpExchange.learnsModern`, `eraShapedFailure`): never from a 401, 403, 429, 5xx, a timeout or a proxy refusal. Learn legacy only after a legacy `initialize` and its `notifications/initialized` succeed, and never move a connection already known to be modern to legacy, since one plain 400 or a gateway's 404 says nothing about the era.
- Hook payloads and session log rows carry the app from resolve (`session.source`, `session.client`), never the `clientInfo` an MCP client reports about itself.

Run `go test ./packages/agentvault -run 'MCP|ParseInbound'` after changing any `mcp_*.go` file.
