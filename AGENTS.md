# AGENTS.md

This file provides guidance to coding agents working in this repository.

## Essential commands

- `go build -o infisical .`: build the CLI.
- `go test ./packages/cmd -run 'TestCommandSurfaceIsBackwardsCompatible|TestCommandConventions'`: the command guards described in [CLI.md](CLI.md).
- `go test ./test`: integration tests against a real Infisical instance. They need the `CLI_TESTS_*` environment variables and a binary built as `infisical-merge`.
- `e2e/`: a separate Go module with end-to-end suites (agent, airlock, PAM, proxy, relay). See `.github/workflows/run-cli-e2e-tests.yml` for how each one runs.

## Repository structure

- **`packages/cmd/`**: every cobra command. Secrets Management commands live under `infisical secrets-manager` (alias `sm`) in `sm.go`. The same builders also register the hidden legacy top-level `secrets`, `run`, `export`, and `dynamic-secrets`. Certificate Manager's one-shot commands (`cert-manager applications` and `cert-manager certificates`) live in the `cert_manager*.go` files, and the long-running `cert-manager agent` lives in `agent.go`. `cert_manager.go` holds the command tree, flags and shared helpers; `cert_manager_applications.go`, `cert_manager_certificates.go` and `cert_manager_requests.go` hold one resource each; `cert_manager_files.go` writes output files and handles `--force`; and `cert_manager_errors.go` holds the errors.
- **`packages/api/`**: HTTP calls to the Infisical API and their request and response models.
- **`packages/util/`**: shared helpers. Flag and environment resolution (`helper.go`), `.infisical.yaml` handling (`config.go`), output formatting, and error printing (`log.go`).
- **`packages/visualize/`**: table output.
- **`packages/models/`**: config file and CLI models.
- Product packages: `agent`, `agentproxy`, `agentvault`, `airlock` `gateway-v2`, `iac`, `relay`, `pam`, `kmip`, `sandbox`, `telemetry`.
- **`packages/iac/`**: Infrastructure Management runs on a gateway started with `--iac-runtime`. `worker.go` claims jobs with the gateway's token and starts one container per job through the `Runtime` interface (`docker.go` is the only implementation; add an orchestrator by implementing it). `exec.go` is the hidden `infisical iac exec` that runs inside the container with only the job's token. The gateway's own credential, the Docker socket and host paths never enter a run. Every run starts with the gateway's `ResourceLimits` (`--iac-memory`, `--iac-cpus`) and a size-capped log, because a run executes repository code on a host other runs share; a new runtime must apply them too. A new runtime must also hand the job token over at `JobTokenPath` (never in the environment, which stays readable at `/proc/1/environ`), keep it where `Runtime.Token` can read it back after a restart but the run cannot, start `iac exec` as the container's first process (it makes itself undumpable and kills every other process after each engine command, before it reads the plan), and keep runs from the cloud metadata address the way `firewall.go` does for Docker, or refuse runs unless `--iac-allow-metadata-access` is set. Never remove a rule that blocks the address: every run on the network it names is covered, whichever gateway started it, so a gateway that allows the address runs on a network of its own (`MetadataRunNetwork`) instead.
- **`packages/gateway-v2/diagnostics/`**: the running gateway's local status socket, its rotated log file, the `gateway doctor` checks, log scrubbing and the `gateway diagnostics` bundle.

## Cross-cutting patterns

### Commands

**Read [CLI.md](CLI.md) before adding or changing a command or a flag.** It sets the command structure (`infisical <product> <resource> <action>`), the action vocabulary, the error format, delete confirmation, and the backwards-compatibility rules.

The short version: never remove or rename a command or flag (hide it instead), and record new ones in `packages/cmd/testdata/command_surface.json` with `-update-command-surface`.

### Telemetry

Short commands use `Telemetry.CaptureEvent`, which flushes before exiting. Use `CaptureEventAsync` only for commands that go on to run something long-lived; a short command that uses it loses the event. The opt-out (`--telemetry=false`, `INFISICAL_DISABLE_TELEMETRY`, `DO_NOT_TRACK`) is applied globally in `initTelemetry`.

### Code comments

**Default to no comments.** One earns its place only by explaining *why*: a non-obvious constraint, a workaround, an ordering dependency, or logic that looks wrong until you know the reason.

Never write: narration restating the next line; section headers inside a function; change history; references to plans, tickets, PRs, or reviewers; docstrings restating the signature; commented-out code.

### Gateway logs

Gateway logs go into support bundles, and `ScrubLogLine` hides values by field name. When you log something sensitive, use a key it already hides (`query`, `command`, `password`, `token`, ...) or add yours to its lists. Pass any new status or bundle field through `Scrub`.

### Agent Vault proxy

**Read [packages/agentvault/AGENTS.md](packages/agentvault/AGENTS.md) before changing the proxy's doors or the MCP gateway (`mcp_*.go`).**

### Agent Vault hooks

A hook (`packages/agentvault/hook.go`) is the customer's server, which the proxy asks before it brokers. Resolve sends at most one per service, as `services[].hook`, with optional narrowing: HTTP methods and path prefixes, or MCP tools. Ask it only for what that narrowing picks (`serviceHook.matches`); a hook with none, including the `{ url, secret }` older servers send, is asked about every request of its service, and a database or SSH service asks about every connection. Ask at most once per request or connection; an OAuth resend reuses the answer.

- Lean every matching decision toward asking, because a miss sends the request through unchecked. A method override header or a `_method` query parameter counts as the method it names, and a form POST (`_method` in the body) as any method; paths compare without case; an ambiguous path, its decoded form and the path after path substitutions all count against the prefixes; an MCP body that can't be read matches.
- Ask in `forward()` after the proxy's own checks and before substitutions, custom headers and the credential, so the payload holds only what the agent sent. Ask a database or SSH service once per connection, after `registerNative` and before the tunnel opens. Keep any new path that attaches a credential behind the same call.
- Fail closed once asked: anything but an `allow` or `deny` within 3 seconds refuses, and a hook the proxy can't use is a hook that always fails, never no hook.
- Never log the hook URL beyond `scheme://host`.
- The payload's `session.source` and `session.client` come from resolve, the same shape as the audit log. Never put what an MCP client says about itself there, and keep `version` at "1" while fields are only added.

### Agent Vault response masking

Resolve sends a service's masking as `services[].responseMasking` (`patterns`, `jsonKeys`, `cardNumbers`), and `forward()` runs every response of that service through `responseMasker.mask` (`packages/agentvault/mask.go`) last, after any other rewrite. The LLM usage meter reads the body before it, so it is never fed masked usage.

- Fail closed. A text response the proxy can't mask (over `maxMaskedBody`, an encoding Go didn't decode, an event stream event over `maxMaskedSSEEvent`, JSON deeper than `maxMaskedJSONDepth` or nested in strings past `maxNestedJSONStrings`, no room in `maskBodyBudget` within `maskBodyBudgetWait` for the body or its matches, which are charged at `maskMatchBytes` each since every match is held before any is replaced, a 206, since part of a value matches no rule) never reaches the agent, and a service whose rules can't be applied (`maskingUnavailable`) is refused like any policy block. Only an `errResponseUnmaskable` marks a response withheld; an upstream or agent that hangs up mid-read is an ordinary upstream failure. Never fall back to masking valid JSON as text: key rules don't apply there, and escaped characters hide values from patterns.
- Only text types are masked: `isTextMediaType`, or no valid Content-Type. Every other type passes through unread, whatever its bytes, ranges or encoding, so files such as xlsx or sqlite aren't corrupted and ranged downloads keep working. Check the type before anything that refuses a response. Text an upstream labels as another type, such as JSON sent as `application/octet-stream`, isn't masked.
- Hold every buffered body against `maskBodyBudget` until the agent has it (`budgetedBody`), so parallel large responses can't run the proxy out of memory.
- Decide JSON or text only by `maskJSON`'s test: one JSON value, or one value to a line, whatever the Content-Type. A looser test splits plain text into values a pattern can't match across. Mask JSON value by value and never run patterns over its raw text, which can break its syntax. In text, the value after a ruled key written as a JSON key (`ruledKey`) is masked (`maskRuledKeyValues`), and an object or array there refuses the response, since text gives no safe way to find its end.
- For an MCP service (`jsonRPC`), leave what the client sends back or checks as sent, matched by shape in `mcpBodyShape`: the JSON-RPC envelope, tool and prompt names, schemas, resource URIs, cursors, progress tokens, `_meta`, the `initialize` result (its `instructions` too, which the server's author writes the same for every user), and on an event stream the `id`, `event` and `retry` fields and the legacy `endpoint` event. Masking them makes the client reject a list or lose track of replies. Tool results and resource contents stay masked.
- On an MCP POST's event stream, an event that can't be masked is answered with an error for each request not yet answered (`sseMasker.withhold`) and the stream ends cleanly, so the client isn't left waiting. A refused response was still run upstream, so it is counted as brokered and its session log record carries `withheld`.
- The promise is the comment at the top of `mask.go`: masking covers values as an API normally sends them and refuses what it can't read, and is a guardrail, not a security boundary. Fix a review finding inside it; answer one outside it (other encodings, values split across fields or lines, an upstream or agent working to evade it) by pointing to that comment.
- Resolve sends `capabilities: ["response-masking"]`, and Infisical refuses a masked service to a proxy that doesn't. Keep it in the request; dropping it makes every masked service unusable.
- A new path that returns upstream bytes to the agent has to go through the masker too.

### Airlock

`infisical secrets-manager airlock start` (`packages/airlock`, command in `packages/cmd/airlock.go`, added to the product in `sm.go`) runs one process with two parts. A DNS server answers every name with Airlock's own address (`dns.proxyIp`). A proxy on ports 80 and 443 of that address checks each request against an allowlist and sets Infisical secrets on it, so the workload never holds them. The config has `dns`, `tls`, `allowedHosts` (`domains`, `passthrough`, and `rules` with method and path limits) and an optional `secrets` block (`infisical` for the project and the login, and `mappings`). With no `secrets` block Airlock only applies the allowlist: it reads no token and never logs in.

- Airlock changes nothing on the machine, and it has no code for one CI system. What makes a workload use it (the resolver, trust in the CA) and what stops traffic that goes around it (firewall rules, removing sudo or Docker access) belong to a wrapper around the CLI, such as a GitHub Action, never to this package. Inputs come from generic sources: the OIDC token is in the environment variable that `secrets.infisical.auth.oidc.jwt.env` names, and an access token in `INFISICAL_TOKEN` takes the place of the login, so the `auth` block is optional.
- Fail closed. A config error, an unknown config key, a config over the size limit, a CA that can't be used, a secret that can't be read or that is empty, or a port that can't be opened stops the start. The ports open last, after the login and the secret fetch, and port 443 opens after the others, so an open port 443 means that Airlock is ready. A host that no rule names is refused.
- A config error names the field and the problem, never the content, because someone can put a secret in the wrong field and the error goes to a log. Don't print config content through `util.SuggestedValue` either: a secret can look like an identifier. The same holds when a secret can't be read: the error names the field, not the reference, and not the API error, whose request URL repeats the reference. That includes the YAML library's errors, which quote the value (`safeYAMLError`), the template engine's errors, which quote the format (`Mapping.render`), the `--config` path, the paths in `tls` (`loadCA`), and the name of the token variable. A name in a mapping's `source` is the user's own text too, and a secret swapped with its name is an easy mistake, so an error names the line of a source and never its name (`Sources` keeps the lines). `TestConfigErrorsNeverRepeatContent` covers it; add a case there for every new field.
- Read the config once, at start. Never add a reload. The Infisical server comes only from the Airlock config: the root command does not read `.infisical.yaml` for Airlock (`resolveDomain`), and `runAirlockStart` stops when `--domain` or a domain variable names another server. Without that stop the flag would be ignored in silence, and the token would go to a server that the operator did not mean.
- The DNS server answers every A question with `dns.proxyIp` and never asks another server, so a name can't carry data out. Every other type gets an empty answer with no error. A refusal for AAAA makes musl fail the whole lookup, an AAAA answer would be an address Airlock does not listen on, and an HTTPS record could turn on Encrypted Client Hello, which hides the server name.
- Airlock's own lookups (the upstream hosts, the login, the secret fetch) go to `dns.upstream`, or else to the resolver of its machine. A machine that uses Airlock as its resolver needs the key: without it Airlock asks itself, gets its own address, and `upstreamDialer` refuses that address. Airlock does not detect this case, and the help says so.
- Decide from the TLS server name or the `Host` header only, and connect upstream by name through `upstreamDialer`. Never let Airlock reach a private or metadata address: the workload chooses the name. A server name comes from the workload, so refuse one that is not a plain host name (`validHostName`) before any rule or dialer sees it: `::ffff:101:101%a.example.com` matches `*.example.com` as text and dials as 1.1.1.1.
- Every request that reaches the proxy gets the secrets that the config maps to it, so the listeners are on `dns.proxyIp` and not on every address. Keeping that address out of reach of other machines is the operator's job, and the help says so.
- Every mapping that matches a request applies, so one request can get several headers; for the same header name, the first mapping in the config wins.
- A mapping's `source` holds references to secrets, never values, and `replace.format` is a Go template over the source names with one function, `base64`. Keep `missingkey=error`: the engine's default sends the text `<no value>` as the credential. `checkFormat` renders the format with stand-in values at start, and refuses one that does not use every source: a format with no source in it is how a real token ends up written in the config.
- A workload that can get an OIDC token for the same identity can log in to Infisical with it. Airlock refuses a config that opens the Infisical host, and warn mode never opens that host either. An instance can have more than one name (`sameInfisicalInstance`), and all of them stay closed. Only what binds the identity (claims that only Airlock's token has, trusted IPs) stops a login that goes around Airlock, and the help says so.
- `RequestRule` (`domain`, `methods`, `paths`) is the one match shape: `allowedHosts.rules` and a mapping's `rules` both use it, so a new limit is one new key that works in both.
- The stricter line wins, in three places. The same name in `allowedHosts.domains` and in a rule is a config error. When a rule of `allowedHosts.rules` names a host, only such rules open it, also when a wildcard in `domains` covers it. And on that host a mapping only sets its secret on a request that a rule opens; warn mode lets the other requests through with no secret.
- A method rule judges the method on the wire, in upper case. Some frameworks perform the method that a header or a `_method` query parameter names, so on a host with a method rule refuse a request that `agentvault.HasMethodOverride` flags. Some servers read a header name with `_` as the name with `-`, so that check and the header removal below cover both forms. PHP hands other query names to a framework as `_method` (`.method`, spaces before the name, a NUL byte after it), so the check compares each name as PHP reads it (`phpParameterName`). A `_method` field in a form body is a stated limit: Airlock does not read bodies.
- A path rule covers whole segments (`cleanPath`, `rule.matches`): `/v1/users` matches `/v1/users/7` and never `/v1/users-export`. Do the path match in Airlock, not with `agentproxy`'s prefix match. Judge the path with `agentvault.NormalizedRequestPath`, which gives the escaped form that is sent upstream; never judge the request line, because Go escapes some raw bytes on the way out. Remove `X-Original-URL` and `X-Rewrite-URL`, which some servers route on, keep the query as the workload sent it (the standard proxy drops every parameter that it can't parse, and no rule reads the query), and only let a WebSocket upgrade through: after a 101, `httputil.ReverseProxy` copies bytes the handler never sees, so any other upgrade (h2c) would carry requests past the path rules.
- Decrypt TLS for every open host, except a host that only `allowedHosts.passthrough` names. Inside a connection that Airlock only copies, a workload can name another site in the `Host` header, and a server that holds many sites (a CDN, object storage) would serve it; on a decrypted host, the handler refuses a `Host` that differs from the server name. So `passthrough` is the stated exception, for a client that can't trust the CA or that needs HTTP/2, and the help names its limit. A `passthrough` line wins over a wider `allowedHosts.domains` line, and a rule or a mapping wins over `passthrough`: a secret or a limit is never applied to a connection that is not decrypted. The CA is in the two `tls` files, which `loadCA` creates when both are missing; a config with only `passthrough` hosts needs no CA. Never set a secret on plain HTTP, and a mapping alone never opens port 80. Never log a secret value.
- Airlock must not stop: both ports go on after an accept error (`retryListener`; the standard server loop returns on some errors), and connections are bounded. The decision log is the exception by design: each line is written before the decision takes effect, so a reader of stdout that stops makes requests wait, and the help says so. The logged host, method and path have a limit, because the workload chooses them.
- The limits that the code can't close are in the `airlock start` help; keep that list true when behavior changes.
- No command repairs a failed start, so the error says what does (CLI.md). A start that fails names its step (`StartError`), and `errAirlockStartFailed` holds the repair advice for each step; a new step gets a case there.
- `TestAirlockIntegration` runs the real `airlock start` on its real ports, with a mock Infisical API and curl as the workload. It points the machine's resolver at Airlock, so it only runs in throwaway containers: CI runs it in the `airlock-integration-test` job of `run-cli-tests.yml`, through `.github/scripts/airlock-test.sh`, which also runs it locally. It runs on Alpine and on Debian, because the unit tests can't show what a system resolver does with the DNS answers, and with a Docker daemon. `run-cli-tests.yml` lists the packages it tests, so a new package must be added there or CI never runs its tests.
- The login and the secret fetch are covered by `e2e/airlock`, which runs `airlock.Start` against the e2e suite's own Infisical with a mock OIDC issuer. Never point a airlock test at a live Infisical instance.
- Config keys are additive: a new auth method is a new `secrets.infisical.auth.<method>` block, a new token source is a new key beside `jwt.env`, a new action is a new block beside `replace` in a mapping, and a new limit is a new key of `RequestRule`.

## Issue and PR guidelines

- Never create a GitHub issue.
- When creating a pull request, use and fully complete `.github/pull_request_template.md`.

## Keeping AGENTS.md up to date

When a change adds a package, a cross-cutting pattern, or a new convention, update this file (and [CLI.md](CLI.md) for command conventions) so future sessions start with correct context.
