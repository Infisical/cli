package ssh

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseClientMessage(t *testing.T) {
	tests := []struct {
		name  string
		raw   string
		valid bool
		typ   string
		data  string
	}{
		{"input", `{"type":"input","data":"ls\r"}`, true, "input", "ls\r"},
		{"control", `{"type":"control","data":"quit"}`, true, "control", "quit"},
		{"resize", `{"type":"resize","data":"{\"rows\":30,\"cols\":100}"}`, true, "resize", `{"rows":30,"cols":100}`},
		{"extra fields are ignored", `{"type":"input","data":"x","extra":1}`, true, "input", "x"},
		{"empty data", `{"type":"input","data":""}`, true, "input", ""},
		{"unicode data", `{"type":"input","data":"é😀"}`, true, "input", "é\U0001F600"},
		{"duplicate key takes the last", `{"type":"input","data":"a","data":"b"}`, true, "input", "b"},
		{"not JSON", `not json`, false, "", ""},
		{"null", `null`, false, "", ""},
		{"array", `[]`, false, "", ""},
		{"string", `"input"`, false, "", ""},
		{"unknown type", `{"type":"query","data":"x"}`, false, "", ""},
		{"missing type", `{"data":"x"}`, false, "", ""},
		{"missing data", `{"type":"input"}`, false, "", ""},
		{"numeric data", `{"type":"input","data":5}`, false, "", ""},
		{"null data", `{"type":"input","data":null}`, false, "", ""},
		{"object data", `{"type":"resize","data":{"rows":1,"cols":2}}`, false, "", ""},
		{"numeric type", `{"type":1,"data":"x"}`, false, "", ""},
		{"keys are case sensitive", `{"TYPE":"input","DATA":"x"}`, false, "", ""},
		{"type is case sensitive", `{"type":"Input","data":"x"}`, false, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg, valid := parseClientMessage([]byte(tt.raw))
			if valid != tt.valid {
				t.Fatalf("valid = %v, want %v", valid, tt.valid)
			}
			if valid && (msg.Type != tt.typ || msg.Data != tt.data) {
				t.Fatalf("got %+v, want type %q data %q", msg, tt.typ, tt.data)
			}
		})
	}
}

// The expected values are what JSON.parse, destructuring and ssh2's uint32 writer produced on the platform.
func TestParseResize(t *testing.T) {
	tests := []struct {
		data       string
		ok         bool
		rows, cols uint32
	}{
		{`{"rows":30,"cols":100}`, true, 30, 100},
		{`{"cols":100,"rows":30,"extra":true}`, true, 30, 100},
		{`{}`, true, 0, 0},
		{`5`, true, 0, 0},
		{`[]`, true, 0, 0},
		{`"str"`, true, 0, 0},
		{`true`, true, 0, 0},
		{`{"rows":"40","cols":" 0x10 "}`, true, 40, 16},
		{`{"rows":-1,"cols":30.9}`, true, 4294967295, 30},
		{`{"rows":[7],"cols":[true]}`, true, 7, 0},
		{`{"rows":true,"cols":null}`, true, 1, 0},
		{`{"rows":1e20,"cols":"abc"}`, true, 1661992960, 0},
		{`{"rows":1e400,"cols":"Infinity"}`, true, 0, 0},
		{`{"rows":"","cols":"  "}`, true, 0, 0},
		{`{"rows":"1e2","cols":".5"}`, true, 100, 0},
		{`{"rows":"0b101","cols":"0o17"}`, true, 5, 15},
		{`{"rows":"-0x10","cols":"0x"}`, true, 0, 0},
		{`{"rows":[],"cols":[["12"]]}`, true, 0, 12},
		{`{"rows":[1,2],"cols":{"a":1}}`, true, 0, 0},
		{`{"rows":4294967296,"cols":4294967297}`, true, 0, 1},
		{`null`, false, 0, 0},
		{`not json`, false, 0, 0},
		{``, false, 0, 0},
		{`{"rows":30`, false, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.data, func(t *testing.T) {
			rows, cols, ok := parseResize(tt.data)
			if ok != tt.ok || rows != tt.rows || cols != tt.cols {
				t.Fatalf("parseResize(%q) = %d, %d, %v; want %d, %d, %v", tt.data, rows, cols, ok, tt.rows, tt.cols, tt.ok)
			}
		})
	}
}

// The expected strings are what Node's Buffer.toString("utf-8") returns for each chunk on its own.
func TestUTF8DecoderMatchesNodeForWholeChunks(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  string
	}{
		{"ascii", []byte("hello\r\n"), "hello\r\n"},
		{"control bytes", []byte("\x1b[31mred\x1b[0m\x00"), "\x1b[31mred\x1b[0m\x00"},
		{"two three and four byte characters", []byte("é€\U0001F600"), "é€\U0001F600"},
		{"truncated sequence then ascii", []byte{0xe2, 0x82, 0x41}, "�A"},
		{"surrogate", []byte{0xed, 0xa0, 0x80}, "���"},
		{"overlong four byte", []byte{0xf0, 0x80, 0x80, 0x41}, "���A"},
		{"overlong two byte", []byte{0xc0, 0xaf}, "��"},
		{"above U+10FFFF", []byte{0xf4, 0x90, 0x80, 0x80}, "����"},
		{"overlong three byte", []byte{0xe0, 0x9f, 0x80}, "���"},
		{"invalid lead bytes", []byte{0xff, 0x41, 0xfe}, "�A�"},
		{"lone continuation bytes", []byte{0x80, 0x80}, "��"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var d utf8Decoder
			got := d.Decode(tt.input) + d.Flush()
			if got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestUTF8DecoderIncompleteTailAtEndOfStream(t *testing.T) {
	var d utf8Decoder
	got := d.Decode([]byte{0xf0, 0x9f, 0x98})
	if got != "" {
		t.Fatalf("an incomplete character was emitted early: %q", got)
	}
	if flushed := d.Flush(); flushed != "�" {
		t.Fatalf("flush = %q, want one replacement character as Node gives", flushed)
	}
	if again := d.Flush(); again != "" {
		t.Fatalf("second flush = %q", again)
	}

	d = utf8Decoder{}
	if got := d.Decode([]byte{0xf0, 0x9f, 0x98, 0x80, 0xe2}) + d.Flush(); got != "\U0001F600�" {
		t.Fatalf("got %q", got)
	}
}

func TestUTF8DecoderCarriesSplitCharacters(t *testing.T) {
	text := "aéb€c\U0001F600d世界"
	encoded := []byte(text)
	for split := 0; split <= len(encoded); split++ {
		var d utf8Decoder
		first := d.Decode(encoded[:split])
		second := d.Decode(encoded[split:])
		if strings.ContainsRune(first+second, utf8.RuneError) || first+second+d.Flush() != text {
			t.Fatalf("split at %d: got %q + %q", split, first, second)
		}
		if !utf8.ValidString(first) || !utf8.ValidString(second) {
			t.Fatalf("split at %d produced invalid UTF-8", split)
		}
	}

	var d utf8Decoder
	var out strings.Builder
	for _, b := range encoded {
		out.WriteString(d.Decode([]byte{b}))
	}
	if out.String() != text {
		t.Fatalf("byte by byte: got %q", out.String())
	}
}

func TestUTF8DecoderInvalidByteAfterCarriedLead(t *testing.T) {
	var d utf8Decoder
	first := d.Decode([]byte{'x', 0xe2})
	second := d.Decode([]byte{0x41, 0xe2, 0x82})
	third := d.Decode([]byte{0xac})
	if first != "x" || second != "�A" || third != "€" {
		t.Fatalf("got %q, %q, %q", first, second, third)
	}
}
