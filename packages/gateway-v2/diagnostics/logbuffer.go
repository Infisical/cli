package diagnostics

import (
	"bytes"
	"fmt"
	"io"
	"sync"
)

// At most 2000 lines of 4 KiB, so the buffer stays under 8 MiB beside a container memory limit.
const (
	DefaultLogBufferLines = 2000
	maxLogLineBytes       = 4 * 1024
)

type LogBuffer struct {
	mu    sync.Mutex
	lines [][]byte
	next  int
	full  bool
	file  io.Writer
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
		line = []byte(fmt.Sprintf(`{"level":"warn","message":"a %d-byte log line was left out of the diagnostics buffer"}`, len(line)))
	}
	copied := make([]byte, len(line))
	copy(copied, line)

	b.mu.Lock()
	b.lines[b.next] = copied
	b.next = (b.next + 1) % len(b.lines)
	if b.next == 0 {
		b.full = true
	}
	file := b.file
	b.mu.Unlock()

	if file != nil {
		writeScrubbedLine(file, copied)
	}

	return len(p), nil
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
