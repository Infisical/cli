package iac

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSensitiveStringsOf(t *testing.T) {
	cases := []struct {
		name  string
		value string
		isHcl bool
		want  []string
		not   []string
	}{
		{name: "plain value", value: "hunter22", want: []string{"hunter22"}},
		{name: "too short to mask", value: "abc", not: []string{"abc"}},
		{
			name:  "a multi-line value whole, never one line of it",
			value: "-----BEGIN KEY-----\nMIIEsecretbody\n-----END KEY-----",
			want:  []string{"-----BEGIN KEY-----\nMIIEsecretbody\n-----END KEY-----"},
			not:   []string{"-----BEGIN KEY-----"},
		},
		{name: "heredoc", value: "<<EOT\nsecret-canary\nEOT", isHcl: true, want: []string{"secret-canary\n", "secret-canary"}},
		{
			name:  "indented heredoc",
			value: "<<-EOT\n    first-line\n      second-line\n    EOT\n",
			isHcl: true,
			want:  []string{"first-line\n  second-line\n", "first-line\n  second-line"},
		},
		{
			name:  "every heredoc of a collection, CRLF included",
			value: "{\r\n  a = <<A\r\nalpha-one\r\nA\r\n  b = <<B\r\nbravo-two\r\nB\r\n}",
			isHcl: true,
			want:  []string{"alpha-one\n", "bravo-two\n"},
		},
		{name: "template markers in a heredoc", value: "<<EOT\npa$${ss}%%{w}\nEOT", isHcl: true, want: []string{"pa${ss}%{w}\n"}},
		{
			name:  "HCL escapes JSON does not have",
			value: `["café-key", "emoji\U0001F600x", "a$${b}c", "tab\there"]`,
			isHcl: true,
			want:  []string{"café-key", "emoji😀x", "a${b}c", "tab\there"},
		},
		{name: "raw form of a member it cannot decode", value: `["bad\qescape"]`, isHcl: true, want: []string{`bad\qescape`}},
		{
			name:  "Unicode spaces stripped from an indented heredoc, one per character",
			value: "<<-EOT\n\u00a0secret-canary\n  second-line\nEOT",
			isHcl: true,
			want:  []string{"secret-canary\n second-line\n"},
		},
		{
			name:  "a quoted member after a heredoc whose quote never closes",
			value: "{\n  a = <<EOT\n\"\\\nEOT\n  b = \"secret-canary\"\n}",
			isHcl: true,
			want:  []string{"secret-canary"},
		},
		{
			name:  "a quoted member after an unclosed quote on an earlier line",
			value: "{\n  a = <<EOT\nsay \"hi\nEOT\n  b = \"secret-canary\"\n}",
			isHcl: true,
			want:  []string{"secret-canary"},
		},
		{name: "non-HCL value left undecoded", value: "<<EOT\nsecret-canary\nEOT", not: []string{"secret-canary\n"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := sensitiveStringsOf(c.value, c.isHcl)
			for _, want := range c.want {
				if !slices.Contains(got, want) {
					t.Errorf("%q missing from %q", want, got)
				}
			}
			for _, not := range c.not {
				if slices.Contains(got, not) {
					t.Errorf("%q should not be in %q", not, got)
				}
			}
		})
	}
}

func TestMaskingWriterHidesTheValueOfASensitiveHeredoc(t *testing.T) {
	var out bytes.Buffer
	writer := newMaskingWriter(&out, []Variable{
		{Key: "token", Value: "<<-EOT\n  MIIEsecretbody\n  EOT", IsSensitive: true, IsHcl: true},
	})

	_, err := writer.Write([]byte("  + input = \"MIIEsecretbody\"\n  + other = <<-EOT\n        MIIEsecretbody\n    EOT\n"))
	if err != nil {
		t.Fatal(err)
	}
	writer.Flush()

	if got := out.String(); strings.Contains(got, "MIIEsecretbody") {
		t.Fatalf("the value of a sensitive heredoc was printed: %s", got)
	}
}

func TestSensitiveStringsOfStaysLinearOnValuesBuiltToBacktrack(t *testing.T) {
	size := 256 * 1024
	for name, value := range map[string]string{
		"heredocs that never close": strings.Repeat("<<E\n", size/4),
		"a quote that never closes": strings.Repeat(`"\`, size/2),
		"one long heredoc":          "<<-E\n" + strings.Repeat("  x\n", size/4) + "E\n",
	} {
		started := time.Now()
		sensitiveStringsOf(value, true)
		if elapsed := time.Since(started); elapsed > time.Second {
			t.Errorf("%s took %s", name, elapsed)
		}
	}
}
