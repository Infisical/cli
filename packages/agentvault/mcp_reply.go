package agentvault

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/rs/zerolog/log"
)

const (
	maxTraceparentLen   = 128
	maxProgressTokenLen = 256
	mcpMaxProgressBytes = 64 << 10
)

func connectText(svc *resolvedService) string {
	return fmt.Sprintf("%s isn't connected for you. Connect it under Services in Infisical Agent Vault, then try again.", svc.name)
}

func connectedNowText(svc *resolvedService) string {
	return fmt.Sprintf("%s is connected now. List the tools again to see its tools.", svc.name)
}

func reconnectText(svc *resolvedService) string {
	return fmt.Sprintf("Reconnect your account for the %s service under Services in Infisical Agent Vault, then try again.", svc.name)
}

func adminSetupText(svc *resolvedService) string {
	if svc.credentialRemoved {
		return fmt.Sprintf("The sign-in the %s service used was removed in Infisical Agent Vault. An admin has to connect it again.", svc.name)
	}
	return fmt.Sprintf("The sign-in the %s service uses isn't connected in Infisical Agent Vault. An admin has to connect it.", svc.name)
}

func unreachableText(svc *resolvedService) string {
	return fmt.Sprintf("Couldn't reach the %s MCP server. Try again in a moment.", svc.name)
}

const mcpBusyText = "The MCP endpoint is busy. Try again in a moment."

const inputRequiredText = "This tool needs more input from you, which Agent Vault can't pass on yet."

func (rc *mcpRequestCtx) writeToolError(w http.ResponseWriter, text string) {
	rc.log.status = http.StatusOK
	writeMCPJSON(w, http.StatusOK, jsonrpcResultBody(rc.msg.id, toolErrorResult(text)))
}

// endSession answers a request whose session Infisical ended part way: 401 so the app signs in again, or 404 when
// the endpoint itself was turned off.
func (rc *mcpRequestCtx) endSession(w http.ResponseWriter, outcome mcpListOutcome) {
	rc.log.decision = decisionBlocked
	if outcome == listEndpointDisabled {
		rc.log.status = http.StatusNotFound
		http.Error(w, "404 page not found", http.StatusNotFound)
		return
	}
	rc.log.status = http.StatusUnauthorized
	writeBearerChallenge(w, rc.cfg, http.StatusUnauthorized, "invalid_token", "The access token isn't valid any more. Sign in again.")
}

// callTool sends one tools/call upstream and relays the answer. Progress notifications are passed on, with the
// client's own token, once the client accepts an event stream; so are keep-alives while a call runs long, which an
// idle tunnel would otherwise cut.
func (e *mcpEndpoint) callTool(w http.ResponseWriter, r *http.Request, rc *mcpRequestCtx, svc *resolvedService, up *mcpServerConn, toolName string, arguments json.RawMessage) {
	params := map[string]any{"name": toolName}
	if arguments != nil && string(bytes.TrimSpace(arguments)) != "null" {
		params["arguments"] = arguments
	}
	meta := map[string]any{}
	clientProgress := clientProgressToken(rc.msg.meta["progressToken"])
	ourProgress := ""
	if clientProgress != nil {
		ourProgress = "avp-" + up.newID()
		meta["progressToken"] = ourProgress
	}
	if traceparent, ok := jsonString(rc.msg.meta["traceparent"]); ok && len(traceparent) <= maxTraceparentLen && upstreamHeaderSafe(traceparent) {
		meta["traceparent"] = traceparent
	}
	if len(meta) > 0 {
		params["_meta"] = meta
	}

	ctx, cancel := context.WithTimeout(r.Context(), e.callMax)
	defer cancel()

	progress := make(chan json.RawMessage, 64)
	done := make(chan mcpExchange, 1)
	go func() {
		// Queued events no longer count against the endpoint's byte budget, so only queue what will be forwarded,
		// and only events the size of a real progress note: 64 of them then hold at most 4 MiB.
		var onProgress func(json.RawMessage)
		if rc.acceptsSSE && clientProgress != nil {
			onProgress = func(p json.RawMessage) {
				if len(p) > mcpMaxProgressBytes {
					return
				}
				select {
				case progress <- p:
				default:
				}
			}
		}
		msg := mcpOutbound{httpMethod: http.MethodPost, id: up.newID(), method: mcpMethodToolsCall, params: params, name: toolName}
		x := rc.request(ctx, svc, up, msg, mcpMaxCallReply, onProgress)
		// The call goes without Mcp-Param headers, since the proxy keeps no tool schemas. A server that wants them
		// refuses before it runs the tool, so list the service for them and send the call once more.
		if code, _, ok := x.replyError(); ok && code == mcpHeaderMismatch && x.reachedServer() {
			if era, _, _ := up.state(); era == mcpEraModern {
				if listed := rc.listService(ctx, svc); listed.outcome == listOK {
					if headers := listed.tools.byNameOrNil(toolName).paramHeaders(arguments, svc.substitutions); len(headers) > 0 {
						msg.id = up.newID()
						msg.paramHdrs = headers
						x = rc.request(ctx, svc, up, msg, mcpMaxCallReply, onProgress)
					}
				}
			}
		}
		// Once per app call, however many exchanges the era probe, a forgotten session or a listing for headers took,
		// and only when the exchange handed back is the call: a legacy initialize that failed comes back instead.
		if x.method == mcpMethodToolsCall && x.verdict.decision == decisionBrokered {
			rc.e.ps.usage.add(1)
		}
		done <- x
	}()

	stream := newMCPEventStream(w)
	keepAlive := time.NewTicker(mcpKeepAliveEvery)
	defer keepAlive.Stop()
	for {
		select {
		case p := <-progress:
			if note := clientProgressNotification(p, ourProgress, clientProgress); note != nil {
				stream.send(note)
			}
		case <-keepAlive.C:
			if rc.acceptsSSE {
				stream.comment()
			}
		case x := <-done:
			if r.Context().Err() != nil {
				rc.log.decision, rc.log.reason = decisionError, "the client left before the reply"
				return
			}
			body, ended := rc.callReply(svc, x)
			if ended != listOK {
				if stream.started {
					stream.send(jsonrpcResultBody(rc.msg.id, toolErrorResult("Your sign-in to Agent Vault ended. Sign in again, then retry.")))
					return
				}
				rc.endSession(w, ended)
				return
			}
			// A client that reads slowly holds the reply until the write deadline, so it counts against the budget
			// until it is written. The tool has already run, so a reply that doesn't fit is still delivered rather
			// than refused: a refusal would make the app run it again.
			if share := rc.replyShare(); share.take(len(body)) {
				defer share.give(len(body))
			}
			if stream.started {
				stream.send(body)
				return
			}
			writeMCPJSON(w, http.StatusOK, body)
			return
		}
	}
}

// clientProgressToken is the client's progress token when it is one the specification allows, a string or an
// integer, and short. Any other is treated as absent: it is held for the whole call and echoed in every note.
func clientProgressToken(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		if token, ok := jsonString(trimmed); !ok || len(token) > maxProgressTokenLen {
			return nil
		}
		return raw
	}
	var n json.Number
	if json.Unmarshal(trimmed, &n) != nil {
		return nil
	}
	if _, err := n.Int64(); err != nil {
		return nil
	}
	return raw
}

// The server's progress notification, if it is for this call, with the client's token put back.
func clientProgressNotification(raw json.RawMessage, ours string, theirs json.RawMessage) []byte {
	params, err := strictObject(raw)
	if err != nil {
		return nil
	}
	if token, ok := jsonString(params["progressToken"]); !ok || token != ours {
		return nil
	}
	params["progressToken"] = theirs
	return marshalJSONRPC(map[string]any{"jsonrpc": "2.0", "method": "notifications/progress", "params": params})
}

// callReply maps one upstream exchange to the client's answer, with the client's id. ended is listOK unless the
// session ended, which the caller answers at the HTTP level.
func (rc *mcpRequestCtx) callReply(svc *resolvedService, x mcpExchange) ([]byte, mcpListOutcome) {
	id := rc.msg.id
	toolError := func(decision, text string) ([]byte, mcpListOutcome) {
		rc.log.decision = decision
		return jsonrpcResultBody(id, toolErrorResult(text)), listOK
	}
	outcome, message := classifyExchange(x, svc)
	// The server refused the credential, so the call's own row records it as sent; this one records the refusal.
	if x.outcome.upstreamAuth != nil && (outcome == listReconnect || outcome == listAdminBroken) {
		rc.recordInbound(svc, rc.log.tool, decisionBlocked)
	}
	switch outcome {
	case listSessionEnded, listEndpointDisabled:
		return nil, outcome
	case listInfisicalRefused:
		return toolError(decisionBlocked, message)
	case listReconnect:
		return toolError(decisionBlocked, firstNonEmpty(message, reconnectText(svc)))
	case listAdminBroken:
		return toolError(decisionBlocked, firstNonEmpty(message, adminSetupText(svc)))
	case listLoginMissing:
		return toolError(decisionBlocked, connectText(svc))
	}

	if refusal := x.verdict.refusal; refusal != nil {
		rc.log.decision = x.verdict.decision
		if body := withClientID(refusal.body, id); body != nil {
			return body, listOK
		}
		return toolError(x.verdict.decision, refusal.reason)
	}
	switch x.verdict.code {
	case errorCodePolicyBlocked, errorCodeHostNotAllowed, errorCodeHookDenied:
		return toolError(decisionBlocked, firstNonEmpty(x.verdict.body, unreachableText(svc)))
	case errorCodeHookFailed:
		return toolError(decisionError, hookFailedRequestMessage)
	}
	if x.err != nil || x.reply == nil || x.status < 200 || x.status >= 300 {
		if x.reply == nil || x.status >= 500 || x.err != nil {
			failureOf(x).fields(log.Warn().Str("door", "mcp").Str("service", svc.name)).
				Msg("agent-vault: an MCP tool call failed upstream")
			return toolError(decisionError, unreachableText(svc))
		}
	}
	rc.log.decision = decisionBrokered
	if code, message, ok := x.replyError(); ok {
		return jsonrpcErrorBody(id, code, message, nil), listOK
	}
	result := x.reply["result"]
	var shape struct {
		ResultType string `json:"resultType"`
	}
	if json.Unmarshal(result, &shape) == nil && shape.ResultType == "input_required" {
		return toolError(decisionBlocked, inputRequiredText)
	}
	return marshalJSONRPC(map[string]any{"jsonrpc": "2.0", "id": id, "result": result}), listOK
}

// withClientID puts the client's id on a single JSON-RPC message the proxy wrote with its own.
func withClientID(body []byte, id json.RawMessage) []byte {
	if len(body) == 0 {
		return nil
	}
	msg, err := strictObject(body)
	if err != nil {
		return nil
	}
	msg["id"] = id
	return marshalJSONRPC(msg)
}

func upstreamHeaderSafe(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
