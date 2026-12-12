package agentvault

import (
	"strings"
	"testing"
)

func feedInPieces(s interface{ feed([]byte) }, payload string, size int) {
	for start := 0; start < len(payload); start += size {
		end := min(start+size, len(payload))
		s.feed([]byte(payload[start:end]))
	}
}

func TestTheJSONScannerCapturesOnlyTheWantedPaths(t *testing.T) {
	payload := `{"id":"msg_1","content":[{"type":"text","text":"a \"usage\" {not} [this]"}],` +
		`"model":"claude-sonnet-5-5","usage":{"input_tokens":12,"nested":{"usage":1}},` +
		`"weird\"key":true,"n":-1.5e3,"z":null}`

	for _, size := range []int{1, 3, 7, len(payload)} {
		s := newJSONScanner("model", "usage", "message"+llmScanPathSep+"model")
		feedInPieces(s, payload, size)
		if s.failed || !s.complete {
			t.Fatalf("piece size %d: failed=%v complete=%v", size, s.failed, s.complete)
		}
		if got := string(s.captures["model"]); got != `"claude-sonnet-5-5"` {
			t.Errorf("piece size %d: model capture %q", size, got)
		}
		if got := string(s.captures["usage"]); got != `{"input_tokens":12,"nested":{"usage":1}}` {
			t.Errorf("piece size %d: usage capture %q", size, got)
		}
		if _, ok := s.captures["message"+llmScanPathSep+"model"]; ok {
			t.Errorf("piece size %d: captured a path that is not in the document", size)
		}
	}
}

func TestTheJSONScannerFindsNestedPathsButNotInsideArrays(t *testing.T) {
	payload := `{"type":"response.completed","response":{"output":[{"model":"wrong"}],"model":"gpt-5","usage":{"input_tokens":1}}}`
	s := newJSONScanner("type", "response"+llmScanPathSep+"model", "response"+llmScanPathSep+"usage")
	s.feed([]byte(payload))
	if got := jsonStringValue(s.captures["response"+llmScanPathSep+"model"]); got != "gpt-5" {
		t.Fatalf("model = %q", got)
	}
	if got := jsonStringValue(s.captures["type"]); got != "response.completed" {
		t.Fatalf("type = %q", got)
	}
}

func TestTheJSONScannerKeepsItsMemoryWhateverTheBodySize(t *testing.T) {
	big := strings.Repeat("x", 8<<20)
	payload := `{"content":[{"text":"` + big + `"}],"usage":{"output_tokens":3},"model":"` + big + `"}`
	s := newJSONScanner("model", "usage")
	feedInPieces(s, payload, 32<<10)
	if s.failed || !s.complete {
		t.Fatalf("failed=%v complete=%v", s.failed, s.complete)
	}
	if string(s.captures["usage"]) != `{"output_tokens":3}` {
		t.Fatalf("usage capture %q", s.captures["usage"])
	}
	if _, ok := s.captures["model"]; ok {
		t.Fatal("a value over the capture limit was kept")
	}
	if cap(s.capBuf) > 2*llmScanMaxCapture {
		t.Fatalf("the capture buffer grew to %d bytes", cap(s.capBuf))
	}
}

func TestTheJSONScannerFailsOnWhatIsNotJSON(t *testing.T) {
	for _, payload := range []string{`<html>`, `{"a" 1}`, `{"a":1,}x`, `{"a":1}}`, `[1,2]]`, `{"a":tru e}`} {
		s := newJSONScanner("a")
		s.feed([]byte(payload))
		if !s.failed && s.complete {
			t.Errorf("%q scanned as a complete JSON value", payload)
		}
	}
}

func TestTheJSONScannerRefusesUnboundedNesting(t *testing.T) {
	s := newJSONScanner("a")
	s.feed([]byte(strings.Repeat("[", llmScanMaxDepth+10)))
	if !s.failed {
		t.Fatal("nesting past the depth limit was accepted")
	}
}

type seenEvent struct {
	name, prefix string
	usage        string
}

func scanSSE(payload string, size int) []seenEvent {
	var events []seenEvent
	s := newSSEScanner(newJSONScanner("usage"), func(name string, data *jsonScanner, prefix string, hasData bool) {
		if hasData {
			events = append(events, seenEvent{name: name, prefix: prefix, usage: string(data.captures["usage"])})
		}
	})
	feedInPieces(s, payload, size)
	s.finish()
	return events
}

func TestTheSSEScannerSplitsEventsWhateverTheLineEndings(t *testing.T) {
	for _, eol := range []string{"\n", "\r\n", "\r"} {
		payload := strings.Join([]string{
			": keep-alive comment",
			"event: message_delta",
			`data: {"usage":`,
			`data: {"output_tokens":5}}`,
			"",
			"data:[DONE]",
			"",
			"",
		}, eol)
		for _, size := range []int{1, 2, len(payload)} {
			events := scanSSE(payload, size)
			if len(events) != 2 {
				t.Fatalf("eol %q size %d: %d events", eol, size, len(events))
			}
			if events[0].name != "message_delta" || events[0].usage != `{"output_tokens":5}` {
				t.Errorf("eol %q size %d: first event %+v", eol, size, events[0])
			}
			if events[1].prefix != "[DONE]" {
				t.Errorf("eol %q size %d: second event prefix %q", eol, size, events[1].prefix)
			}
		}
	}
}

func TestTheSSEScannerDeliversALastEventWithoutItsBlankLine(t *testing.T) {
	events := scanSSE(`data: {"usage":{"a":1}}`, 4)
	if len(events) != 1 || events[0].usage != `{"a":1}` {
		t.Fatalf("events %+v", events)
	}
}

func FuzzTheLLMMeterNeverPanics(f *testing.F) {
	f.Add(anthropicStream, true, uint8(0))
	f.Add(`{"model":"m","usage":{"input_tokens":1,"output_tokens":2,"iterations":[{"model":"x"}]}}`, false, uint8(0))
	f.Add("data: [DONE]\r\n\r\ndata: {\"usage\":{\"prompt_tokens\":1}}\n\n", true, uint8(1))
	f.Add(`{"type":"response.completed","response":{"usage":{"input_tokens":3}}}`, true, uint8(2))
	f.Fuzz(func(t *testing.T, body string, streamed bool, which uint8) {
		endpoint := []llmEndpoint{llmEndpointAnthropicMessages, llmEndpointOpenAIChat, llmEndpointOpenAIResponses}[which%3]
		ctype := jsonType
		if streamed {
			ctype = sseType
		}
		for _, piece := range []int{1, 7, len(body) + 1} {
			detail := meterBody(endpoint, ctype, "", body, piece, true)
			if detail.UnknownReason != "" && len(detail.Calls) > 0 {
				t.Fatalf("an unknown usage carries calls: %+v", detail)
			}
		}
	})
}
