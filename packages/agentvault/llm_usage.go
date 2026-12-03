package agentvault

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/rs/zerolog/log"
)

const (
	llmProviderAnthropic = "anthropic"
	llmProviderOpenAI    = "openai"

	llmUnknownStreamWithoutUsage = "stream_without_usage"
	llmUnknownIncomplete         = "incomplete"
	llmUnknownCompressed         = "compressed"
	llmUnknownUnrecognized       = "unrecognized"

	llmMaxTokenCount = 1_000_000_000_000

	// Infisical prices each band separately, because some models charge more per token once a single request's
	// prompt passes a size, so requests on either side of one of these sizes must never be summed together.
	llmBandUpTo100k = "up_to_100k"
	llmBandUpTo200k = "up_to_200k"
	llmBandUpTo272k = "up_to_272k"
	llmBandOver272k = "over_272k"

	maxLLMCallsPerChunk   = 500
	maxLLMUnknownPerChunk = 16
	maxLLMCallsPerRecord  = 8
)

var (
	llmModelPattern = regexp.MustCompile(`^[A-Za-z0-9._:/@-]{1,128}$`)
	llmTagPattern   = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)

	llmChunkCapWarned atomic.Bool
)

type llmEndpoint uint8

const (
	llmEndpointNone llmEndpoint = iota
	llmEndpointAnthropicMessages
	llmEndpointOpenAIChat
	llmEndpointOpenAIResponses
)

func llmEndpointFor(method, hostname, path string) llmEndpoint {
	if !strings.EqualFold(method, http.MethodPost) {
		return llmEndpointNone
	}
	switch normalizeHostname(hostname) {
	case "api.anthropic.com":
		if path == "/v1/messages" {
			return llmEndpointAnthropicMessages
		}
	case "api.openai.com":
		switch path {
		case "/v1/chat/completions":
			return llmEndpointOpenAIChat
		case "/v1/responses":
			return llmEndpointOpenAIResponses
		}
	}
	return llmEndpointNone
}

func (e llmEndpoint) provider() string {
	if e == llmEndpointAnthropicMessages {
		return llmProviderAnthropic
	}
	return llmProviderOpenAI
}

type llmCall struct {
	Model                   string `json:"model"`
	InputTokens             int64  `json:"inputTokens"`
	OutputTokens            int64  `json:"outputTokens"`
	CacheReadInputTokens    int64  `json:"cacheReadInputTokens"`
	CacheWrite5mInputTokens int64  `json:"cacheWrite5mInputTokens"`
	CacheWrite1hInputTokens int64  `json:"cacheWrite1hInputTokens"`
	// OpenAI's cache lifetimes, which it bills at their own multiples of the input price.
	CacheWrite30mInputTokens int64  `json:"cacheWrite30mInputTokens"`
	CacheWrite12hInputTokens int64  `json:"cacheWrite12hInputTokens"`
	WebSearchRequests        int64  `json:"webSearchRequests"`
	Speed                    string `json:"speed,omitempty"`
	ServiceTier              string `json:"serviceTier,omitempty"`
	InferenceGeo             string `json:"inferenceGeo,omitempty"`
	// Set when the call sums several iterations, each of whose prompt fell in this band; the band of the summed counts
	// would price them as one larger prompt.
	PromptBand string `json:"promptBand,omitempty"`
	// How many iterations the call sums, when more than one.
	Steps int64 `json:"steps,omitempty"`
}

func (c llmCall) steps() int64 {
	return max(c.Steps, 1)
}

type llmDetail struct {
	Provider      string    `json:"provider"`
	Model         string    `json:"model,omitempty"`
	Streamed      bool      `json:"streamed"`
	UnknownReason string    `json:"unknownReason,omitempty"`
	Calls         []llmCall `json:"calls,omitempty"`
}

func (d *llmDetail) estimateSize() int {
	if d == nil {
		return 0
	}
	size := 96 + len(d.Provider) + len(d.Model) + len(d.UnknownReason)
	for _, c := range d.Calls {
		size += 224 + len(c.Model) + len(c.Speed) + len(c.ServiceTier) + len(c.InferenceGeo)
	}
	return size
}

func (c llmCall) promptBand() string {
	if c.PromptBand != "" {
		return c.PromptBand
	}
	prompt := c.InputTokens + c.CacheReadInputTokens + c.CacheWrite5mInputTokens + c.CacheWrite1hInputTokens +
		c.CacheWrite30mInputTokens + c.CacheWrite12hInputTokens
	switch {
	case prompt <= 100_000:
		return llmBandUpTo100k
	case prompt <= 200_000:
		return llmBandUpTo200k
	case prompt <= 272_000:
		return llmBandUpTo272k
	default:
		return llmBandOver272k
	}
}

func cleanLLMModel(model string) string {
	if llmModelPattern.MatchString(model) {
		return model
	}
	return ""
}

func cleanLLMTag(tag string) string {
	if llmTagPattern.MatchString(tag) {
		return tag
	}
	return ""
}

// An absent count is zero; a count that is not a whole number in range makes the whole usage unrecognized
// rather than a guess.
func llmCount(n json.Number) (int64, bool) {
	if n == "" {
		return 0, true
	}
	v, err := strconv.ParseInt(string(n), 10, 64)
	if err != nil || v < 0 || v > llmMaxTokenCount {
		return 0, false
	}
	return v, true
}

func isJSONNull(raw []byte) bool {
	return len(raw) == 0 || strings.TrimSpace(string(raw)) == "null"
}

func jsonStringValue(raw []byte) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

type llmMeter struct {
	endpoint llmEndpoint
	streamed bool
	reason   string

	json *jsonScanner
	sse  *sseScanner

	model       string
	serviceTier string
	invalid     bool

	anthropicStart *anthropicUsage
	anthropicDelta *anthropicUsage
	anthropicStop  bool

	openAIUsage  *llmCall
	openAIDone   bool
	openAIClosed bool
}

func newLLMMeter(endpoint llmEndpoint, header http.Header) *llmMeter {
	m := &llmMeter{endpoint: endpoint}
	if enc := strings.TrimSpace(header.Get("Content-Encoding")); enc != "" && !strings.EqualFold(enc, "identity") {
		m.reason = llmUnknownCompressed
		return m
	}
	mediaType, _, _ := mime.ParseMediaType(header.Get("Content-Type"))
	switch {
	case mediaType == "text/event-stream":
		m.streamed = true
		m.sse = newSSEScanner(newJSONScanner(m.streamPaths()...), m.onEvent)
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		m.json = newJSONScanner("model", "usage", "service_tier")
	default:
		m.reason = llmUnknownUnrecognized
	}
	return m
}

func (m *llmMeter) streamPaths() []string {
	switch m.endpoint {
	case llmEndpointAnthropicMessages:
		return []string{"type", "message" + llmScanPathSep + "model", "message" + llmScanPathSep + "usage", "usage"}
	case llmEndpointOpenAIResponses:
		return []string{"type", "response" + llmScanPathSep + "model", "response" + llmScanPathSep + "usage",
			"response" + llmScanPathSep + "service_tier"}
	default:
		return []string{"model", "usage", "service_tier"}
	}
}

func (m *llmMeter) feed(p []byte) {
	switch {
	case m.json != nil:
		m.json.feed(p)
	case m.sse != nil:
		m.sse.feed(p)
	}
}

// tee hands the agent exactly the bytes the upstream sent; the meter only looks at them on the way past.
func (m *llmMeter) tee(body io.Reader) io.Reader {
	return &llmTeeReader{r: body, m: m}
}

type llmTeeReader struct {
	r io.Reader
	m *llmMeter
}

func (t *llmTeeReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 {
		t.m.feed(p[:n])
	}
	return n, err
}

func (m *llmMeter) onEvent(name string, data *jsonScanner, dataPrefix string, hasData bool) {
	if !hasData || strings.TrimSpace(dataPrefix) == "" {
		return
	}
	switch m.endpoint {
	case llmEndpointAnthropicMessages:
		m.onAnthropicEvent(name, data)
	case llmEndpointOpenAIChat:
		m.onOpenAIChatEvent(data, dataPrefix)
	case llmEndpointOpenAIResponses:
		m.onOpenAIResponsesEvent(name, data)
	}
}

func eventType(name string, data *jsonScanner) string {
	if name != "" {
		return name
	}
	return jsonStringValue(data.captures["type"])
}

func (m *llmMeter) onAnthropicEvent(name string, data *jsonScanner) {
	switch eventType(name, data) {
	case "message_start":
		if data.failed {
			m.invalid = true
			return
		}
		m.model = jsonStringValue(data.captures["message"+llmScanPathSep+"model"])
		if raw := data.captures["message"+llmScanPathSep+"usage"]; !isJSONNull(raw) {
			u, ok := parseAnthropicUsage(raw)
			if !ok {
				m.invalid = true
				return
			}
			m.anthropicStart = u
		}
	case "message_delta":
		if data.failed {
			m.invalid = true
			return
		}
		if raw := data.captures["usage"]; !isJSONNull(raw) {
			u, ok := parseAnthropicUsage(raw)
			if !ok {
				m.invalid = true
				return
			}
			m.anthropicDelta = u
		}
	case "message_stop":
		m.anthropicStop = true
	}
}

func (m *llmMeter) onOpenAIChatEvent(data *jsonScanner, dataPrefix string) {
	if strings.TrimSpace(dataPrefix) == "[DONE]" {
		m.openAIDone = true
		return
	}
	if data.failed || !data.complete {
		m.invalid = true
		return
	}
	if model := jsonStringValue(data.captures["model"]); model != "" {
		m.model = model
	}
	if tier := jsonStringValue(data.captures["service_tier"]); tier != "" {
		m.serviceTier = tier
	}
	if raw := data.captures["usage"]; !isJSONNull(raw) {
		call, ok := parseOpenAIChatUsage(raw)
		if !ok {
			m.invalid = true
			return
		}
		m.openAIUsage = call
	}
}

func (m *llmMeter) onOpenAIResponsesEvent(name string, data *jsonScanner) {
	typ := eventType(name, data)
	if !strings.HasPrefix(typ, "response.") {
		return
	}
	if model := jsonStringValue(data.captures["response"+llmScanPathSep+"model"]); model != "" {
		m.model = model
	}
	switch typ {
	case "response.completed", "response.incomplete", "response.failed":
	default:
		return
	}
	if data.failed {
		m.invalid = true
		return
	}
	m.openAIClosed = true
	if tier := jsonStringValue(data.captures["response"+llmScanPathSep+"service_tier"]); tier != "" {
		m.serviceTier = tier
	}
	if raw := data.captures["response"+llmScanPathSep+"usage"]; !isJSONNull(raw) {
		call, ok := parseOpenAIResponsesUsage(raw)
		if !ok {
			m.invalid = true
			return
		}
		m.openAIUsage = call
	}
}

// finish turns what the meter saw into the record's detail. bodyComplete is false when the copy to the agent
// stopped early, from either side.
// What the row says if the proxy shuts down before the body is through. Called before the body is read, since
// the meter's later state belongs to the copy.
func (m *llmMeter) cutShort() *llmDetail {
	detail := &llmDetail{Provider: m.endpoint.provider(), Streamed: m.streamed, UnknownReason: llmUnknownIncomplete}
	if m.reason != "" {
		detail.UnknownReason = m.reason
	}
	return detail
}

func (m *llmMeter) finish(bodyComplete bool) *llmDetail {
	detail := &llmDetail{Provider: m.endpoint.provider(), Streamed: m.streamed}
	if m.reason != "" {
		detail.UnknownReason = m.reason
		return detail
	}
	if m.json != nil {
		m.finishJSON(detail, bodyComplete)
	} else {
		m.sse.finish()
		m.finishStream(detail)
	}
	if detail.UnknownReason != "" {
		detail.Calls = nil
	}
	return detail
}

func (m *llmMeter) finishJSON(detail *llmDetail, bodyComplete bool) {
	switch {
	case m.json.failed:
		detail.UnknownReason = llmUnknownUnrecognized
		return
	case !bodyComplete || !m.json.complete:
		detail.UnknownReason = llmUnknownIncomplete
		return
	}
	detail.Model = cleanLLMModel(jsonStringValue(m.json.captures["model"]))
	raw := m.json.captures["usage"]
	if isJSONNull(raw) {
		detail.UnknownReason = llmUnknownUnrecognized
		return
	}
	if m.endpoint == llmEndpointAnthropicMessages {
		u, ok := parseAnthropicUsage(raw)
		if !ok || !u.hasInput || !u.hasOutput {
			detail.UnknownReason = llmUnknownUnrecognized
			return
		}
		calls, ok := u.calls(detail.Model)
		if !ok {
			detail.UnknownReason = llmUnknownUnrecognized
			return
		}
		detail.Calls = calls
		return
	}
	parse := parseOpenAIChatUsage
	if m.endpoint == llmEndpointOpenAIResponses {
		parse = parseOpenAIResponsesUsage
	}
	call, ok := parse(raw)
	if !ok {
		detail.UnknownReason = llmUnknownUnrecognized
		return
	}
	call.Model = detail.Model
	call.ServiceTier = cleanLLMTag(jsonStringValue(m.json.captures["service_tier"]))
	detail.Calls = []llmCall{*call}
}

func (m *llmMeter) finishStream(detail *llmDetail) {
	detail.Model = cleanLLMModel(m.model)
	if m.invalid {
		detail.UnknownReason = llmUnknownUnrecognized
		return
	}
	switch m.endpoint {
	case llmEndpointAnthropicMessages:
		if m.anthropicStart == nil || m.anthropicDelta == nil || !m.anthropicStop {
			detail.UnknownReason = llmUnknownIncomplete
			return
		}
		merged := mergeAnthropicUsage(m.anthropicStart, m.anthropicDelta)
		if !merged.hasInput || !merged.hasOutput {
			detail.UnknownReason = llmUnknownUnrecognized
			return
		}
		calls, ok := merged.calls(detail.Model)
		if !ok {
			detail.UnknownReason = llmUnknownUnrecognized
			return
		}
		detail.Calls = calls
	case llmEndpointOpenAIChat:
		// Usage is the last chunk OpenAI sends, so once it arrives the request is over even if [DONE] was lost.
		switch {
		case m.openAIUsage != nil:
		case m.openAIDone:
			detail.UnknownReason = llmUnknownStreamWithoutUsage
			return
		default:
			detail.UnknownReason = llmUnknownIncomplete
			return
		}
		call := *m.openAIUsage
		call.Model = detail.Model
		call.ServiceTier = cleanLLMTag(m.serviceTier)
		detail.Calls = []llmCall{call}
	case llmEndpointOpenAIResponses:
		if m.openAIUsage == nil {
			detail.UnknownReason = llmUnknownIncomplete
			return
		}
		call := *m.openAIUsage
		call.Model = detail.Model
		call.ServiceTier = cleanLLMTag(m.serviceTier)
		detail.Calls = []llmCall{call}
	}
}

type anthropicUsageJSON struct {
	InputTokens              json.Number `json:"input_tokens"`
	OutputTokens             json.Number `json:"output_tokens"`
	CacheReadInputTokens     json.Number `json:"cache_read_input_tokens"`
	CacheCreationInputTokens json.Number `json:"cache_creation_input_tokens"`
	CacheCreation            *struct {
		Ephemeral5m json.Number `json:"ephemeral_5m_input_tokens"`
		Ephemeral1h json.Number `json:"ephemeral_1h_input_tokens"`
	} `json:"cache_creation"`
	ServerToolUse *struct {
		WebSearchRequests json.Number `json:"web_search_requests"`
	} `json:"server_tool_use"`
	Speed        string               `json:"speed"`
	ServiceTier  string               `json:"service_tier"`
	InferenceGeo string               `json:"inference_geo"`
	Model        string               `json:"model"`
	Iterations   []anthropicUsageJSON `json:"iterations"`
}

type anthropicUsage struct {
	call      llmCall
	hasInput  bool
	hasOutput bool
	hasSearch bool
	// Whether the usage split its cache writes by lifetime, and the total it reported either way.
	hasCacheSplit   bool
	cacheWriteTotal int64
	iterations      []anthropicUsage
}

func parseAnthropicUsage(raw []byte) (*anthropicUsage, bool) {
	var u anthropicUsageJSON
	if err := json.Unmarshal(raw, &u); err != nil {
		return nil, false
	}
	parsed, ok := convertAnthropicUsage(u)
	if !ok {
		return nil, false
	}
	for _, it := range u.Iterations {
		converted, ok := convertAnthropicUsage(it)
		if !ok {
			return nil, false
		}
		parsed.iterations = append(parsed.iterations, *converted)
	}
	return parsed, true
}

func convertAnthropicUsage(u anthropicUsageJSON) (*anthropicUsage, bool) {
	var out anthropicUsage
	var ok [6]bool
	var total int64
	out.call.InputTokens, ok[0] = llmCount(u.InputTokens)
	out.call.OutputTokens, ok[1] = llmCount(u.OutputTokens)
	out.call.CacheReadInputTokens, ok[2] = llmCount(u.CacheReadInputTokens)
	total, ok[3] = llmCount(u.CacheCreationInputTokens)
	ok[4], ok[5] = true, true
	if u.CacheCreation != nil {
		out.hasCacheSplit = true
		out.call.CacheWrite5mInputTokens, ok[4] = llmCount(u.CacheCreation.Ephemeral5m)
		out.call.CacheWrite1hInputTokens, ok[5] = llmCount(u.CacheCreation.Ephemeral1h)
	}
	for _, fine := range ok {
		if !fine {
			return nil, false
		}
	}
	out.cacheWriteTotal = total
	// Older responses carry only the total, which was always the five-minute cache.
	if out.call.CacheWrite5mInputTokens+out.call.CacheWrite1hInputTokens == 0 {
		out.call.CacheWrite5mInputTokens = total
	}
	if u.ServerToolUse != nil {
		searches, fine := llmCount(u.ServerToolUse.WebSearchRequests)
		if !fine {
			return nil, false
		}
		out.call.WebSearchRequests = searches
		out.hasSearch = u.ServerToolUse.WebSearchRequests != ""
	}
	out.hasInput = u.InputTokens != ""
	out.hasOutput = u.OutputTokens != ""
	out.call.Model = cleanLLMModel(u.Model)
	out.call.Speed = cleanLLMTag(u.Speed)
	out.call.ServiceTier = cleanLLMTag(u.ServiceTier)
	out.call.InferenceGeo = cleanLLMTag(u.InferenceGeo)
	return &out, true
}

// A stream reports input and cache counts when it opens and the final output count when it closes; the closing
// usage may repeat the others, and a repeated zero must not erase a count the opening reported.
func mergeAnthropicUsage(start, delta *anthropicUsage) *anthropicUsage {
	merged := *start
	pick := func(dst *int64, v int64) {
		if v > 0 {
			*dst = v
		}
	}
	pick(&merged.call.InputTokens, delta.call.InputTokens)
	merged.call.OutputTokens = delta.call.OutputTokens
	pick(&merged.call.CacheReadInputTokens, delta.call.CacheReadInputTokens)
	if start.hasCacheSplit && !delta.hasCacheSplit {
		// message_delta repeats only the total, which the split in message_start already covers. Reading it as
		// five-minute writes would count a one-hour write twice; only a total past the split adds anything.
		if extra := delta.cacheWriteTotal - start.call.CacheWrite5mInputTokens - start.call.CacheWrite1hInputTokens; extra > 0 {
			merged.call.CacheWrite5mInputTokens += extra
		}
	} else {
		pick(&merged.call.CacheWrite5mInputTokens, delta.call.CacheWrite5mInputTokens)
		pick(&merged.call.CacheWrite1hInputTokens, delta.call.CacheWrite1hInputTokens)
		merged.hasCacheSplit = start.hasCacheSplit || delta.hasCacheSplit
	}
	pick(&merged.call.WebSearchRequests, delta.call.WebSearchRequests)
	if delta.call.Speed != "" {
		merged.call.Speed = delta.call.Speed
	}
	if delta.call.ServiceTier != "" {
		merged.call.ServiceTier = delta.call.ServiceTier
	}
	if delta.call.InferenceGeo != "" {
		merged.call.InferenceGeo = delta.call.InferenceGeo
	}
	merged.hasInput = start.hasInput || delta.hasInput
	merged.hasOutput = delta.hasOutput
	merged.hasSearch = start.hasSearch || delta.hasSearch
	if len(delta.iterations) > 0 {
		merged.iterations = delta.iterations
	}
	return &merged
}

// With a server-side fallback, usage.iterations bills each model that ran and the top-level usage covers only
// the last one, so the iterations are the calls. One without its counts makes the whole request unknown: the
// top-level counts would leave the other attempts out.
func (u *anthropicUsage) calls(topModel string) ([]llmCall, bool) {
	if len(u.iterations) == 0 {
		call := u.call
		call.Model = topModel
		return []llmCall{call}, true
	}
	calls := make([]llmCall, 0, len(u.iterations))
	anySearch := false
	for _, it := range u.iterations {
		if !it.hasInput || !it.hasOutput {
			return nil, false
		}
		anySearch = anySearch || it.hasSearch
		call := it.call
		if call.Model == "" {
			call.Model = topModel
		}
		if call.Speed == "" {
			call.Speed = u.call.Speed
		}
		if call.ServiceTier == "" {
			call.ServiceTier = u.call.ServiceTier
		}
		if call.InferenceGeo == "" {
			call.InferenceGeo = u.call.InferenceGeo
		}
		calls = append(calls, call)
	}
	if len(calls) > maxLLMCallsPerRecord {
		var ok bool
		if calls, ok = mergeLLMCallsByPrice(calls); !ok {
			return nil, false
		}
	}
	if !anySearch && u.call.WebSearchRequests > 0 {
		calls[len(calls)-1].WebSearchRequests = u.call.WebSearchRequests
	}
	return calls, true
}

// Sums iterations that would be priced the same way, keeping each one's prompt band, so a long tool loop fits the
// per-record cap without changing what it costs. More distinct prices than the cap can't be kept faithfully, so the
// request reads as unrecognized rather than mispriced.
func mergeLLMCallsByPrice(calls []llmCall) ([]llmCall, bool) {
	type priceKey struct{ model, speed, serviceTier, inferenceGeo, band string }
	merged := make([]llmCall, 0, maxLLMCallsPerRecord)
	index := map[priceKey]int{}
	for _, call := range calls {
		key := priceKey{call.Model, call.Speed, call.ServiceTier, call.InferenceGeo, call.promptBand()}
		if i, ok := index[key]; ok {
			merged[i].Steps = merged[i].steps() + call.steps()
			merged[i].add(call)
			continue
		}
		if len(merged) == maxLLMCallsPerRecord {
			return nil, false
		}
		call.PromptBand = key.band
		index[key] = len(merged)
		merged = append(merged, call)
	}
	// The last call is the one that answered, which counts the request and takes the top-level web searches, so its
	// group stays last whatever order the groups first appeared in.
	last := calls[len(calls)-1]
	answered := index[priceKey{last.Model, last.Speed, last.ServiceTier, last.InferenceGeo, last.promptBand()}]
	merged = append(append(merged[:answered:answered], merged[answered+1:]...), merged[answered])
	return merged, true
}

func (c *llmCall) add(o llmCall) {
	c.InputTokens += o.InputTokens
	c.OutputTokens += o.OutputTokens
	c.CacheReadInputTokens += o.CacheReadInputTokens
	c.CacheWrite5mInputTokens += o.CacheWrite5mInputTokens
	c.CacheWrite1hInputTokens += o.CacheWrite1hInputTokens
	c.CacheWrite30mInputTokens += o.CacheWrite30mInputTokens
	c.CacheWrite12hInputTokens += o.CacheWrite12hInputTokens
	c.WebSearchRequests += o.WebSearchRequests
}

type openAICachedDetails struct {
	CachedTokens            json.Number `json:"cached_tokens"`
	CacheWriteTokens        json.Number `json:"cache_write_tokens"`
	CacheWriteTokensDetails *struct {
		TTL30m json.Number `json:"ttl_30m_tokens"`
		TTL12h json.Number `json:"ttl_12h_tokens"`
	} `json:"cache_write_tokens_details"`
}

func parseOpenAIChatUsage(raw []byte) (*llmCall, bool) {
	var u struct {
		PromptTokens        json.Number          `json:"prompt_tokens"`
		CompletionTokens    json.Number          `json:"completion_tokens"`
		PromptTokensDetails *openAICachedDetails `json:"prompt_tokens_details"`
	}
	if err := json.Unmarshal(raw, &u); err != nil || u.PromptTokens == "" || u.CompletionTokens == "" {
		return nil, false
	}
	return openAICall(u.PromptTokens, u.CompletionTokens, u.PromptTokensDetails)
}

func parseOpenAIResponsesUsage(raw []byte) (*llmCall, bool) {
	var u struct {
		InputTokens        json.Number          `json:"input_tokens"`
		OutputTokens       json.Number          `json:"output_tokens"`
		InputTokensDetails *openAICachedDetails `json:"input_tokens_details"`
	}
	if err := json.Unmarshal(raw, &u); err != nil || u.InputTokens == "" || u.OutputTokens == "" {
		return nil, false
	}
	return openAICall(u.InputTokens, u.OutputTokens, u.InputTokensDetails)
}

// OpenAI counts cached reads and cache writes inside the prompt count; the record keeps them apart, as Anthropic
// reports them. Writes without a lifetime split are the default 30-minute cache, the only one Chat Completions has.
func openAICall(prompt, output json.Number, details *openAICachedDetails) (*llmCall, bool) {
	in, okIn := llmCount(prompt)
	out, okOut := llmCount(output)
	var cached, writes, writes30m, writes12h int64
	ok := [4]bool{true, true, true, true}
	if details != nil {
		cached, ok[0] = llmCount(details.CachedTokens)
		writes, ok[1] = llmCount(details.CacheWriteTokens)
		if d := details.CacheWriteTokensDetails; d != nil {
			writes30m, ok[2] = llmCount(d.TTL30m)
			writes12h, ok[3] = llmCount(d.TTL12h)
		}
	}
	if !okIn || !okOut || !ok[0] || !ok[1] || !ok[2] || !ok[3] || cached > in || writes30m+writes12h > writes {
		return nil, false
	}
	writes30m += writes - writes30m - writes12h
	uncached := in - cached
	if writes <= uncached {
		uncached -= writes
	}
	return &llmCall{
		InputTokens: uncached, OutputTokens: out, CacheReadInputTokens: cached,
		CacheWrite30mInputTokens: writes30m, CacheWrite12hInputTokens: writes12h,
	}, true
}

type llmCallKey struct {
	provider, model, speed, serviceTier, inferenceGeo, band string
}

type llmUnknownKey struct {
	provider, reason string
}

func aggregateLLMUsage(records []sessionLogRecord) *api.AgentVaultSessionLogLLMUsage {
	var usage *api.AgentVaultSessionLogLLMUsage
	callIndex := map[llmCallKey]int{}
	unknownIndex := map[llmUnknownKey]int{}
	dropped := false

	for _, rec := range records {
		detail := rec.LLM
		if detail == nil {
			continue
		}
		if usage == nil {
			usage = &api.AgentVaultSessionLogLLMUsage{
				Calls:   []api.AgentVaultSessionLogLLMCall{},
				Unknown: []api.AgentVaultSessionLogLLMUnknown{},
			}
		}
		if detail.UnknownReason != "" {
			key := llmUnknownKey{detail.Provider, detail.UnknownReason}
			i, ok := unknownIndex[key]
			if !ok {
				if len(usage.Unknown) >= maxLLMUnknownPerChunk {
					dropped = true
					continue
				}
				i = len(usage.Unknown)
				unknownIndex[key] = i
				usage.Unknown = append(usage.Unknown, api.AgentVaultSessionLogLLMUnknown{
					Provider: detail.Provider, Reason: detail.UnknownReason,
				})
			}
			usage.Unknown[i].Requests++
			continue
		}
		// One per record, under the model that answered, so a request with several iterations counts once and the
		// totals match the session's request count.
		for n, call := range detail.Calls {
			key := llmCallKey{detail.Provider, call.Model, call.Speed, call.ServiceTier, call.InferenceGeo, call.promptBand()}
			i, ok := callIndex[key]
			if !ok {
				if len(usage.Calls) >= maxLLMCallsPerChunk {
					dropped = true
					continue
				}
				i = len(usage.Calls)
				callIndex[key] = i
				usage.Calls = append(usage.Calls, api.AgentVaultSessionLogLLMCall{
					Provider: key.provider, Model: key.model, Speed: key.speed, ServiceTier: key.serviceTier,
					InferenceGeo: key.inferenceGeo, PromptBand: key.band,
				})
			}
			agg := &usage.Calls[i]
			if n == len(detail.Calls)-1 {
				agg.Requests++
			}
			agg.Calls += call.steps()
			agg.InputTokens += call.InputTokens
			agg.OutputTokens += call.OutputTokens
			agg.CacheReadInputTokens += call.CacheReadInputTokens
			agg.CacheWrite5mInputTokens += call.CacheWrite5mInputTokens
			agg.CacheWrite1hInputTokens += call.CacheWrite1hInputTokens
			agg.CacheWrite30mInputTokens += call.CacheWrite30mInputTokens
			agg.CacheWrite12hInputTokens += call.CacheWrite12hInputTokens
			agg.WebSearchRequests += call.WebSearchRequests
		}
	}

	if dropped && llmChunkCapWarned.CompareAndSwap(false, true) {
		log.Warn().Int("maxCalls", maxLLMCallsPerChunk).Int("maxUnknown", maxLLMUnknownPerChunk).
			Msg("agent-vault: a session log chunk had more kinds of LLM usage than Infisical accepts, so some went unreported")
	}
	return usage
}
