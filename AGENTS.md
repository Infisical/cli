# AGENTS.md

This file provides guidance to coding agents working in this repository.

## Essential commands

- `go build -o infisical .`: build the CLI.
- `go test ./packages/cmd -run 'TestCommandSurfaceIsBackwardsCompatible|TestCommandConventions'`: the command guards described in [CLI.md](CLI.md).
- `go test ./test`: integration tests against a real Infisical instance. They need the `CLI_TESTS_*` environment variables and a binary built as `infisical-merge`.
- `e2e/`: a separate Go module with end-to-end suites (agent, PAM, proxy, relay). See `.github/workflows/run-cli-e2e-tests.yml` for how each one runs.

## Repository structure

- **`packages/cmd/`**: every cobra command. Secrets Management commands live under `infisical secrets-manager` (alias `sm`) in `sm.go`. The same builders also register the hidden legacy top-level `secrets`, `run`, `export`, and `dynamic-secrets`. Certificate Manager's one-shot commands (`cert-manager applications` and `cert-manager certificates`) live in the `cert_manager*.go` files, and the long-running `cert-manager agent` lives in `agent.go`. `cert_manager.go` holds the command tree, flags and shared helpers; `cert_manager_applications.go`, `cert_manager_certificates.go` and `cert_manager_requests.go` hold one resource each; `cert_manager_files.go` writes output files and handles `--force`; and `cert_manager_errors.go` holds the errors.
- **`packages/api/`**: HTTP calls to the Infisical API and their request and response models.
- **`packages/util/`**: shared helpers. Flag and environment resolution (`helper.go`), `.infisical.yaml` handling (`config.go`), output formatting, and error printing (`log.go`).
- **`packages/visualize/`**: table output.
- **`packages/models/`**: config file and CLI models.
- Product packages: `agent`, `agentproxy`, `agentvault`, `gateway-v2`, `iac`, `relay`, `pam`, `kmip`, `sandbox`, `telemetry`.
- **`packages/xray/`**: `infisical kubernetes xray` (`packages/cmd/kubernetes.go`). It reads the cluster with the kubeconfig's credentials through the API server's REST paths (`cluster.go`), parses the Infisical operator's, External Secrets Operator's and cert-manager's resources (`resources.go`, `external.go`), builds the namespace graph and its problem checks (`graph.go`, `inspect.go`) and lays it out as a flowchart (`layout.go`, `svg.go`). It only lists, and never reads a Secret's or a ConfigMap's contents: `Reader.Get` refuses anything outside `readableResources`, pods are decoded into a struct with no field for env values, and Secret change times come from a metadata-only list behind `--secret-metadata`. Keep it that way, and keep it working without an Infisical login.
- **`packages/iac/`**: Infrastructure Management runs on a gateway started with `--iac-runtime`. `worker.go` claims jobs with the gateway's token and starts one container per job through the `Runtime` interface (`docker.go` is the only implementation; add an orchestrator by implementing it). `exec.go` is the hidden `infisical iac exec` that runs inside the container with only the job's token. The gateway's own credential, the Docker socket and host paths never enter a run. Every run starts with the gateway's `ResourceLimits` (`--iac-memory`, `--iac-cpus`) and a size-capped log, because a run executes repository code on a host other runs share; a new runtime must apply them too. A new runtime must also hand the job token over at `JobTokenPath` (never in the environment, which stays readable at `/proc/1/environ`), keep it where `Runtime.Token` can read it back after a restart but the run cannot, start `iac exec` as the container's first process (it makes itself undumpable and kills every other process after each engine command, before it reads the plan), and keep runs from the cloud metadata address the way `firewall.go` does for Docker, or refuse runs unless `--iac-allow-metadata-access` is set. Never remove a rule that blocks the address: every run on the network it names is covered, whichever gateway started it, so a gateway that allows the address runs on a network of its own (`MetadataRunNetwork`) instead.

## Cross-cutting patterns

### Commands

**Read [CLI.md](CLI.md) before adding or changing a command or a flag.** It sets the command structure (`infisical <product> <resource> <action>`), the action vocabulary, the error format, delete confirmation, and the backwards-compatibility rules.

The short version: never remove or rename a command or flag (hide it instead), and record new ones in `packages/cmd/testdata/command_surface.json` with `-update-command-surface`.

### Telemetry

Short commands use `Telemetry.CaptureEvent`, which flushes before exiting. Use `CaptureEventAsync` only for commands that go on to run something long-lived; a short command that uses it loses the event. The opt-out (`--telemetry=false`, `INFISICAL_DISABLE_TELEMETRY`, `DO_NOT_TRACK`) is applied globally in `initTelemetry`.

### Code comments

**Default to no comments.** One earns its place only by explaining *why*: a non-obvious constraint, a workaround, an ordering dependency, or logic that looks wrong until you know the reason.

Never write: narration restating the next line; section headers inside a function; change history; references to plans, tickets, PRs, or reviewers; docstrings restating the signature; commented-out code.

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

## Issue and PR guidelines

- Never create a GitHub issue.
- When creating a pull request, use and fully complete `.github/pull_request_template.md`.

## Keeping AGENTS.md up to date

When a change adds a package, a cross-cutting pattern, or a new convention, update this file (and [CLI.md](CLI.md) for command conventions) so future sessions start with correct context.
