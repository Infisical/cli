package diagnostics

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"
	"unicode/utf8"
)

// At most 2000 lines of 4 KiB, so the buffer stays under 8 MiB beside a container memory limit.
const (
	DefaultLogBufferLines = 2000
	maxLogLineBytes       = 4 * 1024
)

type LogBuffer struct {
	mu      sync.Mutex
	lines   [][]byte
	next    int
	full    bool
	file    io.Writer
	fileMu  sync.Mutex
	fileErr string
}

func NewLogBuffer(capacity int) *LogBuffer {
	if capacity <= 0 {
		capacity = DefaultLogBufferLines
	}
	return &LogBuffer{lines: make([][]byte, capacity)}
}

func (b *LogBuffer) Write(p []byte) (int, error) {
	line := bytes.TrimRight(p, "\n")
	if len(line) > maxLogLineBytes {
		line = shortenLogLine(line)
	}
	copied := make([]byte, len(line))
	copy(copied, line)

	// Held for both writes: MergeLiveLogLines needs the buffer and the file in the same order.
	b.fileMu.Lock()
	defer b.fileMu.Unlock()

	b.mu.Lock()
	b.appendLocked(copied)
	file := b.file
	b.mu.Unlock()

	if file != nil {
		b.writeToFileLocked(file, copied)
	}

	return len(p), nil
}

func (b *LogBuffer) appendLocked(line []byte) {
	b.lines[b.next] = line
	b.next = (b.next + 1) % len(b.lines)
	if b.next == 0 {
		b.full = true
	}
}

func (b *LogBuffer) writeToFileLocked(file io.Writer, line []byte) {
	scrubbed, ok := ScrubLogLine(line)
	if !ok {
		return
	}
	entry := append(scrubbed, '\n')
	if b.FileError() != "" {
		// A write that failed on a full disk can leave part of a line behind.
		entry = append([]byte{'\n'}, entry...)
	}
	_, err := file.Write(entry)
	b.recordFileResult(err)
}

// Logging the failure through zerolog would write to the same file again, so the notice goes only into the buffer.
func (b *LogBuffer) recordFileResult(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err == nil {
		b.fileErr = ""
		return
	}
	firstFailure := b.fileErr == ""
	b.fileErr = err.Error()
	if !firstFailure {
		return
	}
	notice, _ := json.Marshal(map[string]string{
		"level":   "warn",
		"time":    time.Now().UTC().Format(time.RFC3339),
		"message": "Unable to write the diagnostics log file",
		"error":   b.fileErr,
	})
	b.appendLocked(notice)
}

// Scrubs before cutting, so a cut can't split a secret into a piece the scrubber no longer recognizes.
func shortenLogLine(line []byte) []byte {
	placeholder := []byte(fmt.Sprintf(`{"level":"warn","message":"a %d-byte log line was left out"}`, len(line)))
	scrubbed, ok := ScrubLogLine(line)
	if !ok {
		return placeholder
	}
	var fields map[string]any
	if json.Unmarshal(scrubbed, &fields) != nil {
		return placeholder
	}
	for _, limit := range []int{3 * 1024, 1024, 256} {
		cut := make(map[string]any, len(fields))
		for key, value := range fields {
			if text, isText := value.(string); isText && len(text) > limit {
				value = cutText(text, limit)
			}
			cut[key] = value
		}
		if out, err := json.Marshal(cut); err == nil && len(out) <= maxLogLineBytes {
			return out
		}
	}
	kept := map[string]any{}
	for _, key := range []string{"level", "time", "message", "error"} {
		if value, present := fields[key]; present {
			if text, isText := value.(string); isText && len(text) > 1024 {
				value = cutText(text, 1024)
			}
			kept[key] = value
		}
	}
	kept["note"] = "other fields were left out of this long log line"
	if out, err := json.Marshal(kept); err == nil && len(out) <= maxLogLineBytes {
		return out
	}
	return placeholder
}

func cutText(text string, limit int) string {
	cut := limit
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return fmt.Sprintf("%s... [%d more bytes cut]", text[:cut], len(text)-cut)
}

func (b *LogBuffer) Lines() [][]byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.linesLocked()
}

func (b *LogBuffer) linesLocked() [][]byte {
	if !b.full {
		out := make([][]byte, b.next)
		copy(out, b.lines[:b.next])
		return out
	}
	out := make([][]byte, 0, len(b.lines))
	out = append(out, b.lines[b.next:]...)
	out = append(out, b.lines[:b.next]...)
	return out
}
