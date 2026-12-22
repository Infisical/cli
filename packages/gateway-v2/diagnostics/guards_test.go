package diagnostics

import (
	"strings"
	"testing"
)

func TestScrubLogLineRedactsSessionErrors(t *testing.T) {
	out, ok := ScrubLogLine([]byte(`{"level":"debug","sessionID":"s1","error":"invalid input syntax for type integer: \"confidential-value\"","notice":"value confidential-value","message":"→ SERVER ErrorResponse"}`))
	if !ok || strings.Contains(string(out), "confidential-value") {
		t.Fatalf("target data survived scrubbing: %s", out)
	}
	out, ok = ScrubLogLine([]byte(`{"level":"warn","error":"dial tcp 10.0.0.1:2222: connect: connection refused"}`))
	if !ok || !strings.Contains(string(out), "connection refused") {
		t.Fatalf("a gateway error outside a session should be kept: %s", out)
	}
}

func TestDisplayNameHidesUnsafeNames(t *testing.T) {
	if got := displayName("my-gateway"); got != `"my-gateway"` {
		t.Fatalf("displayName(my-gateway) = %s", got)
	}
	for _, name := range []string{"", "pass word", "abc$def", strings.Repeat("a", 65)} {
		if got := displayName(name); got != "" {
			t.Fatalf("displayName(%q) echoed the name: %s", name, got)
		}
	}
}

func TestScrubLogLineStripsURLQueries(t *testing.T) {
	out, ok := ScrubLogLine([]byte(`{"message":"gcp request","url":"https://storage.googleapis.com/b/o?X-Goog-Signature=abcdef&key=xyz"}`))
	if !ok || strings.Contains(string(out), "abcdef") || strings.Contains(string(out), "xyz") || !strings.Contains(string(out), "storage.googleapis.com/b/o") {
		t.Fatalf("the URL query survived scrubbing: %s", out)
	}
}

func TestScrubLogLineRedactsPolicyPatterns(t *testing.T) {
	out, ok := ScrubLogLine([]byte(`{"level":"warn","sessionID":"s1","ruleType":"masking","pattern":"hunter[2","error":"missing closing ]: ` + "`[2`" + `","message":"Failed to compile policy pattern, skipping"}`))
	if !ok || strings.Contains(string(out), "hunter") || strings.Contains(string(out), "[2") {
		t.Fatalf("the rule's text survived scrubbing: %s", out)
	}
	if !strings.Contains(string(out), "masking") {
		t.Fatalf("the rule type should be kept: %s", out)
	}
}
