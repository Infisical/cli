# AGENTS.md

This file provides guidance to coding agents working in this repository.

## Essential commands

- `go build -o infisical .`: build the CLI.
- `go test ./packages/cmd -run 'TestCommandSurfaceIsBackwardsCompatible|TestCommandConventions'`: the command guards described in [CLI.md](CLI.md).
- `go test ./test`: integration tests against a real Infisical instance. They need the `CLI_TESTS_*` environment variables and a binary built as `infisical-merge`.
- `e2e/`: a separate Go module with end-to-end suites (agent, CI broker, PAM, proxy, relay). See `.github/workflows/run-cli-e2e-tests.yml` for how each one runs.

## Repository structure

- **`packages/cmd/`**: every cobra command. Secrets Management commands live under `infisical secrets-manager` (alias `sm`) in `sm.go`. The same builders also register the hidden legacy top-level `secrets`, `run`, `export`, and `dynamic-secrets`. Certificate Manager's one-shot commands (`cert-manager applications` and `cert-manager certificates`) live in the `cert_manager*.go` files, and the long-running `cert-manager agent` lives in `agent.go`. `cert_manager.go` holds the command tree, flags and shared helpers; `cert_manager_applications.go`, `cert_manager_certificates.go` and `cert_manager_requests.go` hold one resource each; `cert_manager_files.go` writes output files and handles `--force`; and `cert_manager_errors.go` holds the errors.
- **`packages/api/`**: HTTP calls to the Infisical API and their request and response models.
- **`packages/util/`**: shared helpers. Flag and environment resolution (`helper.go`), `.infisical.yaml` handling (`config.go`), output formatting, and error printing (`log.go`).
- **`packages/visualize/`**: table output.
- **`packages/models/`**: config file and CLI models.
- Product packages: `agent`, `agentproxy`, `agentvault`, `broker`, `gateway-v2`, `relay`, `pam`, `kmip`, `sandbox`, `telemetry`.

## Cross-cutting patterns

### Commands

**Read [CLI.md](CLI.md) before adding or changing a command or a flag.** It sets the command structure (`infisical <product> <resource> <action>`), the action vocabulary, the error format, delete confirmation, and the backwards-compatibility rules.

The short version: never remove or rename a command or flag (hide it instead), and record new ones in `packages/cmd/testdata/command_surface.json` with `-update-command-surface`.

### Telemetry

Short commands use `Telemetry.CaptureEvent`, which flushes before exiting. Use `CaptureEventAsync` only for commands that go on to run something long-lived; a short command that uses it loses the event. The opt-out (`--telemetry=false`, `INFISICAL_DISABLE_TELEMETRY`, `DO_NOT_TRACK`) is applied globally in `initTelemetry`.

### Code comments

**Default to no comments.** One earns its place only by explaining *why*: a non-obvious constraint, a workaround, an ordering dependency, or logic that looks wrong until you know the reason.

Never write: narration restating the next line; section headers inside a function; change history; references to plans, tickets, PRs, or reviewers; docstrings restating the signature; commented-out code.

### Agent Vault hooks

A hook (`packages/agentvault/hook.go`) is the customer's server, which the proxy asks before it brokers. Resolve sends at most one per service, as `services[].hook`, with optional narrowing: HTTP methods and path prefixes, or MCP tools. Ask it only for what that narrowing picks (`serviceHook.matches`); a hook with none, including the `{ url, secret }` older servers send, is asked about every request of its service, and a database or SSH service asks about every connection. Ask at most once per request or connection; an OAuth resend reuses the answer.

- Lean every matching decision toward asking, because a miss sends the request through unchecked. A method override header or a `_method` query parameter counts as the method it names, and a form POST (`_method` in the body) as any method; paths compare without case; an ambiguous path, its decoded form and the path after path substitutions all count against the prefixes; an MCP body that can't be read matches.
- Ask in `forward()` after the proxy's own checks and before substitutions, custom headers and the credential, so the payload holds only what the agent sent. Ask a database or SSH service once per connection, after `registerNative` and before the tunnel opens. Keep any new path that attaches a credential behind the same call.
- Fail closed once asked: anything but an `allow` or `deny` within 3 seconds refuses, and a hook the proxy can't use is a hook that always fails, never no hook.
- Never log the hook URL beyond `scheme://host`.

### CI broker

`infisical ci-broker start` (`packages/broker`, command in `packages/cmd/ci_broker.go`) closes a CI runner's network and sets Infisical secrets on the job's outbound requests, so the job never holds them. `start` does the runner setup as root, then launches the hidden `ci-broker serve` daemon as the `infisical-broker` user, which the firewall exempts.

- Fail closed. A config error, an unknown config key, a config over the size limit, a secret that can't be read, or a rule that can't be added stops the step. A host that no rule names is refused.
- A config error names the field and the problem, never the content, because someone can put a secret in the wrong field and the error goes to the CI log. Don't print config content through `util.SuggestedValue` either: a secret can look like an identifier. The same holds when a secret can't be read: the error names the field, not the reference, and not the API error, whose request URL repeats the reference. The limits that the code can't close are in the `ci-broker start` help; keep that list true when behavior changes. That includes the YAML library's errors, which quote the value (`safeYAMLError`), and the `--config` path. `TestConfigErrorsNeverRepeatContent` covers it; add a case there for every new field.
- Read the config once, at start. Never add a reload, and never read a config file on `pull_request_target` or `workflow_run` (`CheckSource`), where the checked-out files can come from an untrusted pull request. The Infisical domain comes only from the broker config, never from `.infisical.yaml`.
- Decide from the TLS server name or the `Host` header only, and connect upstream by name through the guarded dialer. Never use the address the client connected to, and never let the broker reach a private or metadata address: it is the one user the firewall lets out.
- Every secret rule that matches a request applies, so one host can get several headers; for the same header name, the first rule in the config wins. The DNS filter sends the resolver a query it builds from the checked question, never the client's packet.
- Every step of a job can ask GitHub for an OIDC token of its own, so the separate daemon user does not keep the login away from job code. The broker refuses a config that opens the Infisical host to the job, and the docs must say what is left: a step can send the request credential out through any open channel, and only binding the identity's trusted IPs to fixed runner addresses, or a backend limit of one login per run, stops its use.
- Judge a path with `agentvault.IsAmbiguousPath`, never with a list of your own, and only let a WebSocket upgrade through: after a 101, `httputil.ReverseProxy` copies bytes the handler never sees, so any other upgrade (h2c) would carry requests past the path rules.
- Intercept TLS only for a host with a secret or a path rule. Never set a secret on plain HTTP. Never log a secret value, and keep the daemon's input out of argv and the environment.
- The firewall rules are the security boundary. `FirewallRules` is a pure function with a golden file (`testdata/firewall_rules.golden`), and `TestRunnerIntegration` applies them for real in a throwaway container. CI runs it in the `broker-firewall-test` job of `run-cli-tests.yml`, through `.github/scripts/broker-firewall-test.sh`, which also runs it locally; the unit tests can't see netfilter behavior. `run-cli-tests.yml` lists the packages it tests, so a new package must be added there or CI never runs its tests.
- The login and the secret fetch are covered by `e2e/broker`, which runs the real `ci-broker serve` against the e2e suite's own Infisical with a mock OIDC issuer. Never point a broker test at a live Infisical instance.
- Config keys are additive: a new auth method is a new `auth.<method>` block, and a new credential action is a new block beside `header` in a `secretMap` rule.

## Issue and PR guidelines

- Never create a GitHub issue.
- When creating a pull request, use and fully complete `.github/pull_request_template.md`.

## Keeping AGENTS.md up to date

When a change adds a package, a cross-cutting pattern, or a new convention, update this file (and [CLI.md](CLI.md) for command conventions) so future sessions start with correct context.
