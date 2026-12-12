package agentvault

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
)

func sse(events ...string) string {
	var b strings.Builder
	for _, e := range events {
		b.WriteString(e)
		b.WriteString("\n\n")
	}
	return b.String()
}

func anthropicEvent(name, data string) string {
	return "event: " + name + "\ndata: " + data
}

func openAIData(data string) string {
	return "data: " + data
}

const (
	jsonType = "application/json"
	sseType  = "text/event-stream; charset=utf-8"
)

func meterBody(endpoint llmEndpoint, contentType, contentEncoding, body string, piece int, complete bool) *llmDetail {
	header := http.Header{}
	header.Set("Content-Type", contentType)
	if contentEncoding != "" {
		header.Set("Content-Encoding", contentEncoding)
	}
	m := newLLMMeter(endpoint, header)
	feedInPieces(m, body, piece)
	return m.finish(complete)
}

var anthropicStream = sse(
	anthropicEvent("message_start", `{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-5","content":[],"usage":{"input_tokens":2000,"cache_read_input_tokens":500,"cache_creation_input_tokens":300,"cache_creation":{"ephemeral_5m_input_tokens":100,"ephemeral_1h_input_tokens":200},"output_tokens":1,"service_tier":"standard","speed":"fast","inference_geo":"us"}}}`),
	anthropicEvent("ping", `{"type":"ping"}`),
	anthropicEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`),
	anthropicEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello \"usage\": {"}}`),
	anthropicEvent("content_block_stop", `{"type":"content_block_stop","index":0}`),
	anthropicEvent("message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":0,"cache_read_input_tokens":0,"output_tokens":321,"server_tool_use":{"web_search_requests":2}}}`),
	anthropicEvent("message_stop", `{"type":"message_stop"}`),
)

func TestLLMUsageFormats(t *testing.T) {
	tests := []struct {
		name     string
		endpoint llmEndpoint
		ctype    string
		encoding string
		body     string
		complete bool
		want     llmDetail
	}{
		{
			name: "anthropic json with the cache breakdown", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, complete: true,
			body: `{"id":"msg_1","model":"claude-sonnet-5-5","content":[{"type":"text","text":"hi"}],"usage":{"input_tokens":10,"output_tokens":20,"cache_read_input_tokens":30,"cache_creation_input_tokens":40,"cache_creation":{"ephemeral_5m_input_tokens":15,"ephemeral_1h_input_tokens":25},"server_tool_use":{"web_search_requests":3},"service_tier":"standard","speed":"standard","inference_geo":"global"}}`,
			want: llmDetail{Provider: "anthropic", Model: "claude-sonnet-5-5", Calls: []llmCall{{
				Model: "claude-sonnet-5-5", InputTokens: 10, OutputTokens: 20, CacheReadInputTokens: 30,
				CacheWrite5mInputTokens: 15, CacheWrite1hInputTokens: 25, WebSearchRequests: 3,
				Speed: "standard", ServiceTier: "standard", InferenceGeo: "global",
			}}},
		},
		{
			name: "anthropic json without the cache breakdown counts it all as 5m", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, complete: true,
			body: `{"model":"claude-haiku-5-5","usage":{"input_tokens":1,"output_tokens":2,"cache_creation_input_tokens":40}}`,
			want: llmDetail{Provider: "anthropic", Model: "claude-haiku-5-5", Calls: []llmCall{{
				Model: "claude-haiku-5-5", InputTokens: 1, OutputTokens: 2, CacheWrite5mInputTokens: 40,
			}}},
		},
		{
			name: "anthropic json with a server-side fallback bills each iteration", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, complete: true,
			body: `{"model":"claude-opus-4-8","usage":{"input_tokens":50,"output_tokens":60,"speed":"standard","server_tool_use":{"web_search_requests":1},"iterations":[{"type":"message","model":"claude-fable-5-2","input_tokens":50,"output_tokens":5},{"type":"fallback_message","input_tokens":50,"output_tokens":60}]}}`,
			want: llmDetail{Provider: "anthropic", Model: "claude-opus-4-8", Calls: []llmCall{
				{Model: "claude-fable-5-2", InputTokens: 50, OutputTokens: 5, Speed: "standard"},
				{Model: "claude-opus-4-8", InputTokens: 50, OutputTokens: 60, Speed: "standard", WebSearchRequests: 1},
			}},
		},
		{
			name: "anthropic json with a fallback attempt missing its counts is unrecognized", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, complete: true,
			body: `{"model":"claude-opus-4-8","usage":{"input_tokens":50,"output_tokens":60,"iterations":[{"type":"message","model":"claude-fable-5-2"},{"type":"fallback_message","input_tokens":50,"output_tokens":60}]}}`,
			want: llmDetail{Provider: "anthropic", Model: "claude-opus-4-8", UnknownReason: llmUnknownUnrecognized},
		},
		{
			name: "anthropic json past the cap sums iterations priced alike", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, complete: true,
			body: `{"model":"m","usage":{"input_tokens":1,"output_tokens":1,"iterations":[` + strings.Repeat(`{"input_tokens":1,"output_tokens":1},`, maxLLMCallsPerRecord+4) + `{"model":"b","input_tokens":4,"output_tokens":5}]}}`,
			want: llmDetail{Provider: "anthropic", Model: "m", Calls: []llmCall{
				{Model: "m", InputTokens: maxLLMCallsPerRecord + 4, OutputTokens: maxLLMCallsPerRecord + 4, PromptBand: llmBandUpTo100k, Steps: maxLLMCallsPerRecord + 4},
				{Model: "b", InputTokens: 4, OutputTokens: 5, PromptBand: llmBandUpTo100k},
			}},
		},
		{
			name: "anthropic json past the cap keeps the answering model's group last", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, complete: true,
			body: `{"model":"a","usage":{"input_tokens":1,"output_tokens":1,"iterations":[{"model":"a","input_tokens":1,"output_tokens":1},{"model":"b","input_tokens":2,"output_tokens":2},` + strings.TrimSuffix(strings.Repeat(`{"model":"a","input_tokens":1,"output_tokens":1},`, maxLLMCallsPerRecord-1), ",") + `]}}`,
			want: llmDetail{Provider: "anthropic", Model: "a", Calls: []llmCall{
				{Model: "b", InputTokens: 2, OutputTokens: 2, PromptBand: llmBandUpTo100k},
				{Model: "a", InputTokens: maxLLMCallsPerRecord, OutputTokens: maxLLMCallsPerRecord, PromptBand: llmBandUpTo100k, Steps: maxLLMCallsPerRecord},
			}},
		},
		{
			name: "anthropic json past the cap keeps each iteration's prompt band", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, complete: true,
			body: `{"model":"m","usage":{"input_tokens":1,"output_tokens":1,"iterations":[` + strings.TrimSuffix(strings.Repeat(`{"input_tokens":60000,"output_tokens":1},`, maxLLMCallsPerRecord+1), ",") + `]}}`,
			want: llmDetail{Provider: "anthropic", Model: "m", Calls: []llmCall{
				{Model: "m", InputTokens: 60000 * (maxLLMCallsPerRecord + 1), OutputTokens: maxLLMCallsPerRecord + 1, PromptBand: llmBandUpTo100k, Steps: maxLLMCallsPerRecord + 1},
			}},
		},
		{
			name: "anthropic json with more distinct prices than the cap is unrecognized", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, complete: true,
			body: `{"model":"m","usage":{"input_tokens":1,"output_tokens":1,"iterations":[` + func() string {
				parts := make([]string, maxLLMCallsPerRecord+1)
				for i := range parts {
					parts[i] = fmt.Sprintf(`{"model":"m%d","input_tokens":1,"output_tokens":1}`, i)
				}
				return strings.Join(parts, ",")
			}() + `]}}`,
			want: llmDetail{Provider: "anthropic", Model: "m", UnknownReason: llmUnknownUnrecognized},
		},
		{
			name: "anthropic stream keeps the one-hour split when message_delta repeats only the total", endpoint: llmEndpointAnthropicMessages, ctype: sseType, complete: true,
			body: sse(
				anthropicEvent("message_start", `{"type":"message_start","message":{"model":"claude-haiku-5-5","usage":{"input_tokens":3,"cache_creation_input_tokens":17463,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":17463},"output_tokens":1}}}`),
				anthropicEvent("message_delta", `{"type":"message_delta","usage":{"input_tokens":3,"cache_creation_input_tokens":17463,"cache_read_input_tokens":0,"output_tokens":40}}`),
				anthropicEvent("message_stop", `{"type":"message_stop"}`),
			),
			want: llmDetail{Provider: "anthropic", Model: "claude-haiku-5-5", Streamed: true, Calls: []llmCall{{
				Model: "claude-haiku-5-5", InputTokens: 3, OutputTokens: 40, CacheWrite1hInputTokens: 17463,
			}}},
		},
		{
			name: "anthropic stream adds a closing total past the opening split as five-minute writes", endpoint: llmEndpointAnthropicMessages, ctype: sseType, complete: true,
			body: sse(
				anthropicEvent("message_start", `{"type":"message_start","message":{"model":"claude-haiku-5-5","usage":{"input_tokens":3,"cache_creation_input_tokens":100,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":100},"output_tokens":1}}}`),
				anthropicEvent("message_delta", `{"type":"message_delta","usage":{"cache_creation_input_tokens":130,"output_tokens":40}}`),
				anthropicEvent("message_stop", `{"type":"message_stop"}`),
			),
			want: llmDetail{Provider: "anthropic", Model: "claude-haiku-5-5", Streamed: true, Calls: []llmCall{{
				Model: "claude-haiku-5-5", InputTokens: 3, OutputTokens: 40, CacheWrite5mInputTokens: 30, CacheWrite1hInputTokens: 100,
			}}},
		},
		{
			name: "openai responses json splits cache writes by lifetime", endpoint: llmEndpointOpenAIResponses, ctype: jsonType, complete: true,
			body: `{"model":"gpt-5.6-sol","usage":{"input_tokens":12000,"input_tokens_details":{"cached_tokens":4000,"cache_write_tokens":7000,"cache_write_tokens_details":{"ttl_30m_tokens":3000,"ttl_12h_tokens":4000}},"output_tokens":50}}`,
			want: llmDetail{Provider: "openai", Model: "gpt-5.6-sol", Calls: []llmCall{{
				Model: "gpt-5.6-sol", InputTokens: 1000, OutputTokens: 50, CacheReadInputTokens: 4000,
				CacheWrite30mInputTokens: 3000, CacheWrite12hInputTokens: 4000,
			}}},
		},
		{
			name: "openai chat json counts cache writes without a split as the 30-minute cache", endpoint: llmEndpointOpenAIChat, ctype: jsonType, complete: true,
			body: `{"model":"gpt-5.6-terra","usage":{"prompt_tokens":900,"completion_tokens":10,"prompt_tokens_details":{"cached_tokens":100,"cache_write_tokens":500}}}`,
			want: llmDetail{Provider: "openai", Model: "gpt-5.6-terra", Calls: []llmCall{{
				Model: "gpt-5.6-terra", InputTokens: 300, OutputTokens: 10, CacheReadInputTokens: 100, CacheWrite30mInputTokens: 500,
			}}},
		},
		{
			name: "openai json whose lifetime split exceeds its cache writes is unrecognized", endpoint: llmEndpointOpenAIResponses, ctype: jsonType, complete: true,
			body: `{"model":"gpt-5.6-sol","usage":{"input_tokens":100,"input_tokens_details":{"cache_write_tokens":5,"cache_write_tokens_details":{"ttl_30m_tokens":3,"ttl_12h_tokens":4}},"output_tokens":1}}`,
			want: llmDetail{Provider: "openai", Model: "gpt-5.6-sol", UnknownReason: llmUnknownUnrecognized},
		},
		{
			name: "anthropic json with a model outside the pattern keeps the usage", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, complete: true,
			body: `{"model":"claude <script>","usage":{"input_tokens":1,"output_tokens":2,"speed":"FAST!"}}`,
			want: llmDetail{Provider: "anthropic", Calls: []llmCall{{InputTokens: 1, OutputTokens: 2}}},
		},
		{
			name: "anthropic json without usage", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, complete: true,
			body: `{"model":"claude-sonnet-5-5","content":[]}`,
			want: llmDetail{Provider: "anthropic", Model: "claude-sonnet-5-5", UnknownReason: llmUnknownUnrecognized},
		},
		{
			name: "anthropic json with a negative count", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, complete: true,
			body: `{"model":"m","usage":{"input_tokens":-1,"output_tokens":2}}`,
			want: llmDetail{Provider: "anthropic", Model: "m", UnknownReason: llmUnknownUnrecognized},
		},
		{
			name: "anthropic json with an absurd count", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, complete: true,
			body: `{"model":"m","usage":{"input_tokens":1000000000001,"output_tokens":2}}`,
			want: llmDetail{Provider: "anthropic", Model: "m", UnknownReason: llmUnknownUnrecognized},
		},
		{
			name: "anthropic json with a fractional count", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, complete: true,
			body: `{"model":"m","usage":{"input_tokens":1.5,"output_tokens":2}}`,
			want: llmDetail{Provider: "anthropic", Model: "m", UnknownReason: llmUnknownUnrecognized},
		},
		{
			name: "anthropic json with a string where a count belongs", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, complete: true,
			body: `{"model":"m","usage":{"input_tokens":"lots","output_tokens":2}}`,
			want: llmDetail{Provider: "anthropic", Model: "m", UnknownReason: llmUnknownUnrecognized},
		},
		{
			name: "anthropic json cut off part way", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, complete: false,
			body: `{"model":"m","content":[{"type":"text","text":"half`,
			want: llmDetail{Provider: "anthropic", UnknownReason: llmUnknownIncomplete},
		},
		{
			name: "a body that is not json", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, complete: true,
			body: `<html>bad gateway</html>`,
			want: llmDetail{Provider: "anthropic", UnknownReason: llmUnknownUnrecognized},
		},
		{
			name: "anthropic stream", endpoint: llmEndpointAnthropicMessages, ctype: sseType, complete: true,
			body: anthropicStream,
			want: llmDetail{Provider: "anthropic", Model: "claude-opus-5-5", Streamed: true, Calls: []llmCall{{
				Model: "claude-opus-5-5", InputTokens: 2000, OutputTokens: 321, CacheReadInputTokens: 500,
				CacheWrite5mInputTokens: 100, CacheWrite1hInputTokens: 200, WebSearchRequests: 2,
				Speed: "fast", ServiceTier: "standard", InferenceGeo: "us",
			}}},
		},
		{
			name: "anthropic stream with crlf line endings", endpoint: llmEndpointAnthropicMessages, ctype: sseType, complete: true,
			body: strings.ReplaceAll(anthropicStream, "\n", "\r\n"),
			want: llmDetail{Provider: "anthropic", Model: "claude-opus-5-5", Streamed: true, Calls: []llmCall{{
				Model: "claude-opus-5-5", InputTokens: 2000, OutputTokens: 321, CacheReadInputTokens: 500,
				CacheWrite5mInputTokens: 100, CacheWrite1hInputTokens: 200, WebSearchRequests: 2,
				Speed: "fast", ServiceTier: "standard", InferenceGeo: "us",
			}}},
		},
		{
			name: "anthropic stream without message_stop", endpoint: llmEndpointAnthropicMessages, ctype: sseType, complete: false,
			body: anthropicStream[:strings.Index(anthropicStream, "event: message_stop")],
			want: llmDetail{Provider: "anthropic", Model: "claude-opus-5-5", Streamed: true, UnknownReason: llmUnknownIncomplete},
		},
		{
			name: "anthropic stream that stops after message_start", endpoint: llmEndpointAnthropicMessages, ctype: sseType, complete: false,
			body: anthropicStream[:strings.Index(anthropicStream, "event: ping")],
			want: llmDetail{Provider: "anthropic", Model: "claude-opus-5-5", Streamed: true, UnknownReason: llmUnknownIncomplete},
		},
		{
			name: "anthropic stream with a fallback in the closing usage", endpoint: llmEndpointAnthropicMessages, ctype: sseType, complete: true,
			body: sse(
				anthropicEvent("message_start", `{"type":"message_start","message":{"model":"claude-opus-4-8","usage":{"input_tokens":7,"output_tokens":0}}}`),
				anthropicEvent("message_delta", `{"type":"message_delta","usage":{"output_tokens":9,"iterations":[{"type":"message","model":"claude-fable-5-2","input_tokens":7,"output_tokens":2},{"type":"fallback_message","model":"claude-opus-4-8","input_tokens":7,"output_tokens":9}]}}`),
				anthropicEvent("message_stop", `{"type":"message_stop"}`),
			),
			want: llmDetail{Provider: "anthropic", Model: "claude-opus-4-8", Streamed: true, Calls: []llmCall{
				{Model: "claude-fable-5-2", InputTokens: 7, OutputTokens: 2},
				{Model: "claude-opus-4-8", InputTokens: 7, OutputTokens: 9},
			}},
		},
		{
			name: "anthropic stream with events named only by their data", endpoint: llmEndpointAnthropicMessages, ctype: sseType, complete: true,
			body: sse(
				`data: {"type":"message_start","message":{"model":"claude-haiku-5-5","usage":{"input_tokens":3,"output_tokens":1}}}`,
				`data: {"type":"message_delta","usage":{"output_tokens":4}}`,
				`data: {"type":"message_stop"}`,
			),
			want: llmDetail{Provider: "anthropic", Model: "claude-haiku-5-5", Streamed: true, Calls: []llmCall{{
				Model: "claude-haiku-5-5", InputTokens: 3, OutputTokens: 4,
			}}},
		},
		{
			name: "openai chat json", endpoint: llmEndpointOpenAIChat, ctype: jsonType, complete: true,
			body: `{"id":"chatcmpl-1","object":"chat.completion","model":"gpt-5.1-2025-11-13","choices":[{"index":0,"message":{"role":"assistant","content":"hi"}}],"usage":{"prompt_tokens":100,"completion_tokens":40,"total_tokens":140,"prompt_tokens_details":{"cached_tokens":64},"completion_tokens_details":{"reasoning_tokens":10}},"service_tier":"default"}`,
			want: llmDetail{Provider: "openai", Model: "gpt-5.1-2025-11-13", Calls: []llmCall{{
				Model: "gpt-5.1-2025-11-13", InputTokens: 36, OutputTokens: 40, CacheReadInputTokens: 64, ServiceTier: "default",
			}}},
		},
		{
			name: "openai chat json claiming more cached tokens than prompt tokens", endpoint: llmEndpointOpenAIChat, ctype: jsonType, complete: true,
			body: `{"model":"gpt-5","usage":{"prompt_tokens":10,"completion_tokens":4,"prompt_tokens_details":{"cached_tokens":64}}}`,
			want: llmDetail{Provider: "openai", Model: "gpt-5", UnknownReason: llmUnknownUnrecognized},
		},
		{
			name: "openai chat stream with include_usage", endpoint: llmEndpointOpenAIChat, ctype: sseType, complete: true,
			body: sse(
				openAIData(`{"id":"c1","object":"chat.completion.chunk","model":"gpt-5-mini","service_tier":"default","choices":[{"index":0,"delta":{"content":"he"}}],"usage":null}`),
				openAIData(`{"id":"c1","object":"chat.completion.chunk","model":"gpt-5-mini","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":null}`),
				openAIData(`{"id":"c1","object":"chat.completion.chunk","model":"gpt-5-mini","choices":[],"usage":{"prompt_tokens":20,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":0}}}`),
				openAIData(`[DONE]`),
			),
			want: llmDetail{Provider: "openai", Model: "gpt-5-mini", Streamed: true, Calls: []llmCall{{
				Model: "gpt-5-mini", InputTokens: 20, OutputTokens: 5, ServiceTier: "default",
			}}},
		},
		{
			name: "openai chat stream without include_usage", endpoint: llmEndpointOpenAIChat, ctype: sseType, complete: true,
			body: sse(
				openAIData(`{"id":"c1","model":"gpt-5-mini","choices":[{"index":0,"delta":{"content":"he"}}]}`),
				openAIData(`[DONE]`),
			),
			want: llmDetail{Provider: "openai", Model: "gpt-5-mini", Streamed: true, UnknownReason: llmUnknownStreamWithoutUsage},
		},
		{
			name: "openai chat stream cut before [DONE]", endpoint: llmEndpointOpenAIChat, ctype: sseType, complete: false,
			body: sse(openAIData(`{"id":"c1","model":"gpt-5-mini","choices":[{"index":0,"delta":{"content":"he"}}]}`)),
			want: llmDetail{Provider: "openai", Model: "gpt-5-mini", Streamed: true, UnknownReason: llmUnknownIncomplete},
		},
		{
			name: "openai chat stream cut in the middle of a chunk", endpoint: llmEndpointOpenAIChat, ctype: sseType, complete: false,
			body: sse(openAIData(`{"id":"c1","model":"gpt-5-mini","choices":[{"index":0,"delta":{"content":"he"}}]}`)) + `data: {"id":"c1","model":"gpt-5-mi`,
			want: llmDetail{Provider: "openai", Model: "gpt-5-mini", Streamed: true, UnknownReason: llmUnknownIncomplete},
		},
		{
			name: "openai chat stream with an empty data line", endpoint: llmEndpointOpenAIChat, ctype: sseType, complete: true,
			body: sse("data:", openAIData(`{"model":"gpt-5-mini","choices":[],"usage":{"prompt_tokens":2,"completion_tokens":1}}`), openAIData("[DONE]")),
			want: llmDetail{Provider: "openai", Model: "gpt-5-mini", Streamed: true, Calls: []llmCall{{
				Model: "gpt-5-mini", InputTokens: 2, OutputTokens: 1,
			}}},
		},
		{
			name: "openai chat stream whose usage arrived but [DONE] did not", endpoint: llmEndpointOpenAIChat, ctype: sseType, complete: false,
			body: sse(openAIData(`{"model":"gpt-5-mini","choices":[],"usage":{"prompt_tokens":2,"completion_tokens":1}}`)),
			want: llmDetail{Provider: "openai", Model: "gpt-5-mini", Streamed: true, Calls: []llmCall{{
				Model: "gpt-5-mini", InputTokens: 2, OutputTokens: 1,
			}}},
		},
		{
			name: "openai responses json", endpoint: llmEndpointOpenAIResponses, ctype: jsonType, complete: true,
			body: `{"id":"resp_1","object":"response","model":"gpt-5.1","output":[{"type":"message","content":[{"type":"output_text","text":"usage"}]}],"usage":{"input_tokens":328,"input_tokens_details":{"cached_tokens":128},"output_tokens":52,"output_tokens_details":{"reasoning_tokens":0},"total_tokens":380},"service_tier":"flex"}`,
			want: llmDetail{Provider: "openai", Model: "gpt-5.1", Calls: []llmCall{{
				Model: "gpt-5.1", InputTokens: 200, OutputTokens: 52, CacheReadInputTokens: 128, ServiceTier: "flex",
			}}},
		},
		{
			name: "openai responses stream", endpoint: llmEndpointOpenAIResponses, ctype: sseType, complete: true,
			body: sse(
				"event: response.created\n"+openAIData(`{"type":"response.created","response":{"id":"resp_1","model":"gpt-5.1","usage":null}}`),
				"event: response.output_text.delta\n"+openAIData(`{"type":"response.output_text.delta","delta":"hi"}`),
				"event: response.completed\n"+openAIData(`{"type":"response.completed","response":{"id":"resp_1","model":"gpt-5.1","output":[{"type":"message","model":"nope"}],"usage":{"input_tokens":30,"input_tokens_details":{"cached_tokens":10},"output_tokens":7},"service_tier":"default"}}`),
			),
			want: llmDetail{Provider: "openai", Model: "gpt-5.1", Streamed: true, Calls: []llmCall{{
				Model: "gpt-5.1", InputTokens: 20, OutputTokens: 7, CacheReadInputTokens: 10, ServiceTier: "default",
			}}},
		},
		{
			name: "openai responses stream that ends incomplete still bills", endpoint: llmEndpointOpenAIResponses, ctype: sseType, complete: true,
			body: sse(
				openAIData(`{"type":"response.incomplete","response":{"model":"gpt-5.1","usage":{"input_tokens":30,"output_tokens":100}}}`),
			),
			want: llmDetail{Provider: "openai", Model: "gpt-5.1", Streamed: true, Calls: []llmCall{{
				Model: "gpt-5.1", InputTokens: 30, OutputTokens: 100,
			}}},
		},
		{
			name: "openai responses stream without a closing event", endpoint: llmEndpointOpenAIResponses, ctype: sseType, complete: false,
			body: sse(openAIData(`{"type":"response.created","response":{"model":"gpt-5.1","usage":null}}`)),
			want: llmDetail{Provider: "openai", Model: "gpt-5.1", Streamed: true, UnknownReason: llmUnknownIncomplete},
		},
		{
			name: "an unexpected content type", endpoint: llmEndpointOpenAIChat, ctype: "text/plain", complete: true,
			body: `{"model":"gpt-5","usage":{"prompt_tokens":1,"completion_tokens":1}}`,
			want: llmDetail{Provider: "openai", UnknownReason: llmUnknownUnrecognized},
		},
		{
			name: "a body still compressed", endpoint: llmEndpointAnthropicMessages, ctype: jsonType, encoding: "br", complete: true,
			body: "\x1b\x00\x00binary",
			want: llmDetail{Provider: "anthropic", UnknownReason: llmUnknownCompressed},
		},
	}

	for _, tt := range tests {
		for _, piece := range []int{1, 5, len(tt.body) + 1} {
			t.Run(fmt.Sprintf("%s/%d", tt.name, piece), func(t *testing.T) {
				got := meterBody(tt.endpoint, tt.ctype, tt.encoding, tt.body, piece, tt.complete)
				if !reflect.DeepEqual(*got, tt.want) {
					t.Fatalf("got  %+v\nwant %+v", *got, tt.want)
				}
			})
		}
	}
}

func TestOnlyTheThreeLLMEndpointsAreMetered(t *testing.T) {
	tests := []struct {
		method, host, path string
		want               llmEndpoint
	}{
		{"POST", "api.anthropic.com", "/v1/messages", llmEndpointAnthropicMessages},
		{"post", "API.Anthropic.com.", "/v1/messages", llmEndpointAnthropicMessages},
		{"POST", "api.anthropic.com", "/v1/messages/count_tokens", llmEndpointNone},
		{"POST", "api.anthropic.com", "/v1/messages/batches", llmEndpointNone},
		{"GET", "api.anthropic.com", "/v1/messages", llmEndpointNone},
		{"POST", "api.openai.com", "/v1/chat/completions", llmEndpointOpenAIChat},
		{"POST", "api.openai.com", "/v1/responses", llmEndpointOpenAIResponses},
		{"POST", "api.openai.com", "/v1/responses/resp_1/cancel", llmEndpointNone},
		{"POST", "api.openai.com", "/v1/embeddings", llmEndpointNone},
		{"POST", "api.anthropic.com.evil.test", "/v1/messages", llmEndpointNone},
		{"POST", "proxy.example.com", "/v1/messages", llmEndpointNone},
	}
	for _, tt := range tests {
		if got := llmEndpointFor(tt.method, tt.host, tt.path); got != tt.want {
			t.Errorf("%s %s%s = %v, want %v", tt.method, tt.host, tt.path, got, tt.want)
		}
	}
}

func TestTheTeeHandsTheAgentEveryByteUnchanged(t *testing.T) {
	body := anthropicStream + strings.Repeat("data: {\"junk\": \"\\u0000\"}\n\n", 1000)
	header := http.Header{"Content-Type": []string{sseType}}
	m := newLLMMeter(llmEndpointAnthropicMessages, header)
	var out bytes.Buffer
	if _, err := io.Copy(&out, iotest.OneByteReader(m.tee(strings.NewReader(body)))); err != nil {
		t.Fatal(err)
	}
	if out.String() != body {
		t.Fatal("the agent received different bytes from the ones the upstream sent")
	}
	if got := m.finish(true); got.UnknownReason != "" || len(got.Calls) != 1 || got.Calls[0].OutputTokens != 321 {
		t.Fatalf("usage %+v", got)
	}
}

func llmRecord(provider string, calls ...llmCall) sessionLogRecord {
	rec := aRecord("api." + provider + ".com")
	rec.LLM = &llmDetail{Provider: provider, Calls: calls}
	return rec
}

func unknownRecord(provider, reason string) sessionLogRecord {
	rec := aRecord("api." + provider + ".com")
	rec.LLM = &llmDetail{Provider: provider, UnknownReason: reason}
	return rec
}

func TestAChunkSumsItsLLMUsageByModelAndPromptBand(t *testing.T) {
	records := []sessionLogRecord{
		aRecord("api.github.com"),
		llmRecord("anthropic", llmCall{Model: "claude-haiku-5-5", InputTokens: 1000, OutputTokens: 10, Speed: "standard"}),
		llmRecord("anthropic", llmCall{Model: "claude-haiku-5-5", InputTokens: 2000, OutputTokens: 20, CacheReadInputTokens: 5, Speed: "standard"}),
		llmRecord("anthropic", llmCall{Model: "claude-haiku-5-5", InputTokens: 60_000, CacheReadInputTokens: 30_000, CacheWrite5mInputTokens: 10_000, CacheWrite1hInputTokens: 1, Speed: "standard"}),
		llmRecord("anthropic", llmCall{Model: "claude-haiku-5-5", InputTokens: 200_000, Speed: "standard"}),
		llmRecord("openai", llmCall{Model: "gpt-5.1", InputTokens: 272_000, ServiceTier: "default"}),
		llmRecord("openai", llmCall{Model: "gpt-5.1", InputTokens: 272_001, ServiceTier: "default"}),
		llmRecord("anthropic",
			llmCall{Model: "claude-fable-5-2", InputTokens: 7, OutputTokens: 2},
			llmCall{Model: "claude-opus-4-8", InputTokens: 7, OutputTokens: 9, WebSearchRequests: 1}),
		unknownRecord("openai", llmUnknownStreamWithoutUsage),
		unknownRecord("openai", llmUnknownStreamWithoutUsage),
		unknownRecord("anthropic", llmUnknownIncomplete),
	}

	got := aggregateLLMUsage(records)
	want := &api.AgentVaultSessionLogLLMUsage{
		Calls: []api.AgentVaultSessionLogLLMCall{
			{Provider: "anthropic", Model: "claude-haiku-5-5", Speed: "standard", PromptBand: llmBandUpTo100k, Requests: 2, Calls: 2, InputTokens: 3000, OutputTokens: 30, CacheReadInputTokens: 5},
			// 100,001 and exactly 200,000 prompt tokens share the up_to_200k band.
			{Provider: "anthropic", Model: "claude-haiku-5-5", Speed: "standard", PromptBand: llmBandUpTo200k, Requests: 2, Calls: 2, InputTokens: 260_000, CacheReadInputTokens: 30_000, CacheWrite5mInputTokens: 10_000, CacheWrite1hInputTokens: 1},
			{Provider: "openai", Model: "gpt-5.1", ServiceTier: "default", PromptBand: llmBandUpTo272k, Requests: 1, Calls: 1, InputTokens: 272_000},
			{Provider: "openai", Model: "gpt-5.1", ServiceTier: "default", PromptBand: llmBandOver272k, Requests: 1, Calls: 1, InputTokens: 272_001},
			// A request counts once, under the model that answered it.
			{Provider: "anthropic", Model: "claude-fable-5-2", PromptBand: llmBandUpTo100k, Requests: 0, Calls: 1, InputTokens: 7, OutputTokens: 2},
			{Provider: "anthropic", Model: "claude-opus-4-8", PromptBand: llmBandUpTo100k, Requests: 1, Calls: 1, InputTokens: 7, OutputTokens: 9, WebSearchRequests: 1},
		},
		Unknown: []api.AgentVaultSessionLogLLMUnknown{
			{Provider: "openai", Reason: llmUnknownStreamWithoutUsage, Requests: 2},
			{Provider: "anthropic", Reason: llmUnknownIncomplete, Requests: 1},
		},
	}

	if !reflect.DeepEqual(got, want) {
		gotJSON, _ := json.MarshalIndent(got, "", "  ")
		wantJSON, _ := json.MarshalIndent(want, "", "  ")
		t.Fatalf("got  %s\nwant %s", gotJSON, wantJSON)
	}
}

func TestAChunkWithoutLLMRequestsSendsNoLLMUsage(t *testing.T) {
	if got := aggregateLLMUsage([]sessionLogRecord{aRecord("api.github.com")}); got != nil {
		t.Fatalf("got %+v", got)
	}
	onlyUnknown := aggregateLLMUsage([]sessionLogRecord{unknownRecord("openai", llmUnknownCompressed)})
	encoded, _ := json.Marshal(onlyUnknown)
	if string(encoded) != `{"calls":[],"unknown":[{"provider":"openai","reason":"compressed","requests":1}]}` {
		t.Fatalf("encoded %s", encoded)
	}
}

func TestAChunkCapsItsLLMUsageEntries(t *testing.T) {
	var records []sessionLogRecord
	for i := 0; i < maxLLMCallsPerChunk+20; i++ {
		records = append(records, llmRecord("openai", llmCall{Model: fmt.Sprintf("model-%d", i), InputTokens: 1}))
	}
	for i := 0; i < maxLLMUnknownPerChunk+5; i++ {
		records = append(records, unknownRecord(fmt.Sprintf("p%d", i), llmUnknownIncomplete))
	}
	got := aggregateLLMUsage(records)
	if len(got.Calls) != maxLLMCallsPerChunk || len(got.Unknown) != maxLLMUnknownPerChunk {
		t.Fatalf("%d calls and %d unknown entries", len(got.Calls), len(got.Unknown))
	}
}

func TestAChunkCountsEveryStepOfAMergedCall(t *testing.T) {
	got := aggregateLLMUsage([]sessionLogRecord{
		llmRecord("anthropic", llmCall{Model: "m", InputTokens: 9, OutputTokens: 9, PromptBand: llmBandUpTo100k, Steps: 9}),
	})
	if len(got.Calls) != 1 || got.Calls[0].Calls != 9 || got.Calls[0].Requests != 1 {
		t.Fatalf("calls %+v", got.Calls)
	}
}

func TestASealedChunkCarriesItsLLMUsage(t *testing.T) {
	log, advance, _ := newTestLog(&fakeShipper{})
	grant := testGrant("s1")
	log.record(grant, aRecord("api.github.com"))
	advance(time.Second)
	log.record(grant, llmRecord("anthropic", llmCall{Model: "claude-sonnet-5-5", InputTokens: 10, OutputTokens: 20, Speed: "standard", ServiceTier: "standard", InferenceGeo: "global"}))

	spool := log.spools["s1"]
	chunk, err := spool.sealSlice(spool.ring.drain(2), []byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(chunk.meta)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	llm, ok := decoded["llmUsage"].(map[string]any)
	if !ok {
		t.Fatalf("no llmUsage in %s", encoded)
	}
	wantCall := map[string]any{
		"provider": "anthropic", "model": "claude-sonnet-5-5", "speed": "standard", "serviceTier": "standard",
		"inferenceGeo": "global", "promptBand": "up_to_100k", "requests": 1.0, "calls": 1.0, "inputTokens": 10.0, "outputTokens": 20.0,
		"cacheReadInputTokens": 0.0, "cacheWrite5mInputTokens": 0.0, "cacheWrite1hInputTokens": 0.0,
		"cacheWrite30mInputTokens": 0.0, "cacheWrite12hInputTokens": 0.0, "webSearchRequests": 0.0,
	}
	if calls := llm["calls"].([]any); len(calls) != 1 || !reflect.DeepEqual(calls[0], wantCall) {
		t.Fatalf("calls %v", llm["calls"])
	}
	if unknown := llm["unknown"].([]any); len(unknown) != 0 {
		t.Fatalf("unknown %v", unknown)
	}
}

func TestTheRecordCarriesTheLLMShapeTheBrowserReads(t *testing.T) {
	rec := llmRecord("openai", llmCall{Model: "gpt-5.1", InputTokens: 1, OutputTokens: 2})
	rec.LLM.Model = "gpt-5.1"
	rec.LLM.Streamed = true
	encoded, err := json.Marshal(rec.LLM)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"provider":"openai","model":"gpt-5.1","streamed":true,"calls":[{"model":"gpt-5.1","inputTokens":1,"outputTokens":2,"cacheReadInputTokens":0,"cacheWrite5mInputTokens":0,"cacheWrite1hInputTokens":0,"cacheWrite30mInputTokens":0,"cacheWrite12hInputTokens":0,"webSearchRequests":0}]}`
	if string(encoded) != want {
		t.Fatalf("encoded %s", encoded)
	}
	unknown, _ := json.Marshal(&llmDetail{Provider: "openai", Model: "gpt-5", Streamed: true, UnknownReason: llmUnknownStreamWithoutUsage})
	if string(unknown) != `{"provider":"openai","model":"gpt-5","streamed":true,"unknownReason":"stream_without_usage"}` {
		t.Fatalf("encoded %s", unknown)
	}
}
