package agentvault

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	mcpEraModern = "modern"
	mcpEraLegacy = "legacy"

	mcpModernVersion = "2026-07-28"
	// What a legacy client that sends no MCP-Protocol-Version header speaks, per the 2025-06-18 transport.
	mcpDefaultLegacyVersion = "2025-03-26"
	mcpLatestLegacyVersion  = "2025-11-25"

	mcpProtocolVersionHeader = "MCP-Protocol-Version"
	mcpSessionIDHeader       = "Mcp-Session-Id"
	mcpParamHeaderPrefix     = "Mcp-Param-"

	mcpMetaProtocolVersion    = "io.modelcontextprotocol/protocolVersion"
	mcpMetaClientInfo         = "io.modelcontextprotocol/clientInfo"
	mcpMetaClientCapabilities = "io.modelcontextprotocol/clientCapabilities"
	mcpMetaServerInfo         = "io.modelcontextprotocol/serverInfo"
	mcpMetaSubscriptionID     = "io.modelcontextprotocol/subscriptionId"
	mcpMetaReservedPrefix     = "io.modelcontextprotocol/"

	jsonrpcParseError     = -32700
	jsonrpcMethodNotFound = -32601
	jsonrpcInternalError  = -32603
	// The proxy's own refusals, such as the free limit, outside the ranges JSON-RPC and MCP reserve.
	jsonrpcProxyRefused   = jsonrpcHookRefused
	mcpHeaderMismatch     = -32020
	mcpUnsupportedVersion = -32022

	mcpHeaderSentinelPrefix = "=?base64?"
	mcpHeaderSentinelSuffix = "?="
)

// Newest first, so a legacy initialize asking for a version the proxy doesn't know is answered with the first.
var mcpLegacyVersions = []string{mcpLatestLegacyVersion, "2025-06-18", mcpDefaultLegacyVersion}

func mcpSupportedVersions() []string {
	return append([]string{mcpModernVersion}, mcpLegacyVersions...)
}

func isLegacyMCPVersion(v string) bool {
	for _, known := range mcpLegacyVersions {
		if v == known {
			return true
		}
	}
	return false
}

// An inbound message, parsed strictly and kept as raw JSON so what goes upstream is re-encoded from known fields only.
type inboundMCP struct {
	// Nil for a notification.
	id     json.RawMessage
	method string
	// Nil when the message has no params.
	params map[string]json.RawMessage
	meta   map[string]json.RawMessage
}

func (m *inboundMCP) isNotification() bool { return m.id == nil }

// An answer the endpoint gives before, or instead of, any JSON-RPC handling: an HTTP status with a JSON-RPC error
// whose id is the request's when it was read, or null.
type mcpHTTPError struct {
	status  int
	code    int
	message string
	data    any
}

func (e *mcpHTTPError) Error() string { return e.message }

func mcpBadRequest(code int, message string) *mcpHTTPError {
	return &mcpHTTPError{status: http.StatusBadRequest, code: code, message: message}
}

var errJSONRPCDuplicateKey = errors.New("a key appears twice, or in two spellings")

// Far more than any JSON-RPC message, its params or _meta hold. Each member is kept twice until the message is
// checked, so without a cap a body of millions of short keys holds many times its size.
const strictObjectMaxMembers = 1024

// strictObject decodes one JSON object into its members. A key repeated, or spelled twice in different cases, is
// refused: parsers disagree on which copy wins, and Go's own decoder matches field names without case.
func strictObject(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok != json.Delim('{') {
		return nil, errJSONRPCUnreadable
	}
	out := map[string]json.RawMessage{}
	folded := map[string]bool{}
	for dec.More() {
		if len(out) >= strictObjectMaxMembers {
			return nil, errJSONRPCUnreadable
		}
		key, err := readJSONString(dec)
		if err != nil {
			return nil, err
		}
		lower := strings.ToLower(key)
		if folded[lower] {
			return nil, errJSONRPCDuplicateKey
		}
		folded[lower] = true
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		out[key] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errJSONRPCUnreadable
	}
	return out, nil
}

func isJSONObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

func jsonString(raw json.RawMessage) (string, bool) {
	var s string
	if raw == nil || json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// parseInboundMCP accepts exactly one JSON-RPC 2.0 request or notification: no batch, no response, no member
// outside the four the protocol defines.
func parseInboundMCP(body []byte) (*inboundMCP, *mcpHTTPError) {
	if !utf8.Valid(body) {
		return nil, mcpBadRequest(jsonrpcParseError, "The request body isn't valid UTF-8.")
	}
	trimmed := bytes.TrimLeft(body, " \t\r\n")
	if len(trimmed) > 0 && trimmed[0] == '[' {
		return nil, mcpBadRequest(jsonrpcInvalidRequest, "JSON-RPC batches aren't supported. Send one message per request.")
	}
	members, err := strictObject(body)
	if err != nil {
		return nil, mcpBadRequest(jsonrpcParseError, "The request body isn't a single JSON-RPC message.")
	}
	for key := range members {
		switch key {
		case "jsonrpc", "id", "method", "params":
		case "result", "error":
			return nil, mcpBadRequest(jsonrpcInvalidRequest, "This MCP gateway doesn't accept JSON-RPC responses.")
		default:
			return nil, mcpBadRequest(jsonrpcInvalidRequest, "The message has a member JSON-RPC doesn't define.")
		}
	}
	if v, ok := jsonString(members["jsonrpc"]); !ok || v != "2.0" {
		return nil, mcpBadRequest(jsonrpcInvalidRequest, `The message must have "jsonrpc": "2.0".`)
	}
	method, ok := jsonString(members["method"])
	if !ok || method == "" {
		return nil, mcpBadRequest(jsonrpcInvalidRequest, "The message has no method.")
	}
	msg := &inboundMCP{method: method}
	if raw, ok := members["id"]; ok {
		id, ok := validJSONRPCID(raw)
		if !ok {
			return nil, mcpBadRequest(jsonrpcInvalidRequest, "The message's id must be a string or an integer.")
		}
		msg.id = id
	}
	if raw, ok := members["params"]; ok {
		if !isJSONObject(raw) {
			return nil, mcpBadRequest(jsonrpcInvalidParams, "The message's params must be an object.")
		}
		params, err := strictObject(raw)
		if err != nil {
			return nil, mcpBadRequest(jsonrpcInvalidParams, "The message's params can't be read.")
		}
		msg.params = params
		if rawMeta, ok := params["_meta"]; ok {
			if !isJSONObject(rawMeta) {
				return nil, mcpBadRequest(jsonrpcInvalidParams, "The message's _meta must be an object.")
			}
			meta, err := strictObject(rawMeta)
			if err != nil {
				return nil, mcpBadRequest(jsonrpcInvalidParams, "The message's _meta can't be read.")
			}
			msg.meta = meta
		}
	}
	return msg, nil
}

// A string, or a number without a fraction or exponent. Re-encoded, so the id handed back is the client's value in
// a canonical spelling.
func validJSONRPCID(raw json.RawMessage) (json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	switch v := tok.(type) {
	case string:
		if len(v) > 256 {
			return nil, false
		}
		out, _ := json.Marshal(v)
		return out, true
	case json.Number:
		if _, err := v.Int64(); err != nil {
			return nil, false
		}
		return json.RawMessage(v.String()), true
	}
	return nil, false
}

// detectEra decides which protocol revision a message speaks. A legacy initialize, or a request with no version in
// its _meta, is legacy; one with a version there is modern and its header has to agree.
func detectEra(msg *inboundMCP, header http.Header) (era, version string, fail *mcpHTTPError) {
	headerValues := header.Values(mcpProtocolVersionHeader)
	if len(headerValues) > 1 {
		return "", "", mcpBadRequest(mcpHeaderMismatch, "Send one MCP-Protocol-Version header.")
	}
	headerVersion := ""
	if len(headerValues) == 1 {
		headerVersion = strings.TrimSpace(headerValues[0])
	}

	if msg.method == "initialize" {
		requested, _ := jsonString(msg.params["protocolVersion"])
		if isLegacyMCPVersion(requested) {
			return mcpEraLegacy, requested, nil
		}
		return mcpEraLegacy, mcpLatestLegacyVersion, nil
	}

	if raw, ok := msg.meta[mcpMetaProtocolVersion]; ok {
		metaVersion, ok := jsonString(raw)
		if !ok {
			return "", "", mcpBadRequest(jsonrpcInvalidParams, "The protocol version in _meta must be a string.")
		}
		if headerVersion != metaVersion {
			return "", "", mcpBadRequest(mcpHeaderMismatch, "The MCP-Protocol-Version header doesn't match the protocol version in _meta.")
		}
		if metaVersion != mcpModernVersion {
			fail := mcpBadRequest(mcpUnsupportedVersion, "Unsupported protocol version")
			fail.data = map[string]any{"supported": mcpSupportedVersions(), "requested": metaVersion}
			return "", "", fail
		}
		return mcpEraModern, metaVersion, nil
	}

	switch {
	case headerVersion == "":
		return mcpEraLegacy, mcpDefaultLegacyVersion, nil
	case isLegacyMCPVersion(headerVersion):
		return mcpEraLegacy, headerVersion, nil
	case headerVersion == mcpModernVersion:
		return "", "", mcpBadRequest(mcpHeaderMismatch, "A request at protocol version "+mcpModernVersion+" must carry it in _meta too.")
	}
	return "", "", mcpBadRequest(jsonrpcInvalidRequest, fmt.Sprintf("Unsupported protocol version. This server supports %s.", strings.Join(mcpSupportedVersions(), ", ")))
}

// Modern requests mirror their method, and a tool call its tool's name, into headers an intermediary may route on, so
// both have to agree with the body.
func validateMCPRoutingHeaders(msg *inboundMCP, header http.Header) *mcpHTTPError {
	methods := header.Values(mcpMethodHeader)
	if len(methods) != 1 || methods[0] != msg.method {
		return mcpBadRequest(mcpHeaderMismatch, "The Mcp-Method header must be sent once and match the method in the body.")
	}
	names := header.Values(mcpNameHeader)
	if msg.method != mcpMethodToolsCall {
		if len(names) > 1 {
			return mcpBadRequest(mcpHeaderMismatch, "Send at most one Mcp-Name header.")
		}
		return nil
	}
	tool, _ := jsonString(msg.params["name"])
	if len(names) != 1 {
		return mcpBadRequest(mcpHeaderMismatch, "A tools/call request must send one Mcp-Name header.")
	}
	decoded, ok := decodeMCPHeaderValue(names[0])
	if !ok || decoded != tool {
		return mcpBadRequest(mcpHeaderMismatch, "The Mcp-Name header doesn't match the tool name in the body.")
	}
	return nil
}

// decodeMCPHeaderValue undoes the base64 sentinel encoding the 2026-07-28 transport defines for header values that
// aren't plain ASCII. A value that isn't encoded must be plain visible ASCII.
func decodeMCPHeaderValue(value string) (string, bool) {
	if strings.HasPrefix(value, mcpHeaderSentinelPrefix) && strings.HasSuffix(value, mcpHeaderSentinelSuffix) &&
		len(value) >= len(mcpHeaderSentinelPrefix)+len(mcpHeaderSentinelSuffix) {
		inner := value[len(mcpHeaderSentinelPrefix) : len(value)-len(mcpHeaderSentinelSuffix)]
		decoded, err := base64.StdEncoding.DecodeString(inner)
		if err != nil || !utf8.Valid(decoded) {
			return "", false
		}
		return string(decoded), true
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; (c < 0x20 || c > 0x7e) && c != '\t' {
			return "", false
		}
	}
	return value, true
}

func encodeMCPHeaderValue(value string) string {
	plain := value != "" && value == strings.TrimSpace(value) &&
		!(strings.HasPrefix(value, mcpHeaderSentinelPrefix) && strings.HasSuffix(value, mcpHeaderSentinelSuffix))
	for i := 0; plain && i < len(value); i++ {
		if c := value[i]; c < 0x20 || c > 0x7e {
			plain = false
		}
	}
	if plain {
		return value
	}
	return mcpHeaderSentinelPrefix + base64.StdEncoding.EncodeToString([]byte(value)) + mcpHeaderSentinelSuffix
}

type jsonrpcErrorWithData struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func jsonrpcErrorBody(id json.RawMessage, code int, message string, data any) []byte {
	if id == nil {
		id = json.RawMessage("null")
	}
	return marshalJSONRPC(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   jsonrpcErrorWithData{Code: code, Message: message, Data: data},
	})
}

func jsonrpcResultBody(id json.RawMessage, result any) []byte {
	return marshalJSONRPC(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func toolErrorResult(text string) mcpToolResult {
	return mcpToolResult{IsError: true, Content: []mcpTextContent{{Type: "text", Text: text}}}
}

func writeMCPJSON(w http.ResponseWriter, status int, body []byte) {
	// As on the event stream: a client that stops reading can't hold the reply, and the memory behind it, forever.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(streamIdleTimeout))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeMCPHTTPError(w http.ResponseWriter, id json.RawMessage, fail *mcpHTTPError) {
	writeMCPJSON(w, fail.status, jsonrpcErrorBody(id, fail.code, fail.message, fail.data))
}
