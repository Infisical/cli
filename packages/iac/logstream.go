package iac

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// docker logs --timestamps writes this, always in UTC, then a space, before every message.
	logTimestampLayout = "2006-01-02T15:04:05.000000000Z07:00"
	logTimestampBytes  = len("2006-01-02T15:04:05.000000000Z")
	// Docker splits a longer line into messages of this size, each stamped with the line's timestamp, so a stamp can
	// follow this many bytes of a line instead of a line break.
	partialLogMessageBytes = 16 * 1024
	logsLostNotice         = "[Infisical: some output was lost while the gateway was not running]\n"
	positionTimePrefix     = "@"
)

type logMessage struct {
	text []byte
	// at is the zero time for text the runtime did not stamp.
	at       time.Time
	complete bool
}

type logMessageReader struct {
	r *bufio.Reader
}

func newLogMessageReader(r io.Reader) *logMessageReader {
	return &logMessageReader{r: bufio.NewReaderSize(r, 64*1024)}
}

// next returns the next message with its stamp removed, and the error that ended the stream with the last of it.
func (m *logMessageReader) next() (logMessage, error) {
	var msg logMessage
	if header, err := m.r.Peek(logTimestampBytes + 1); err == nil && header[logTimestampBytes] == ' ' {
		if at, parseErr := time.Parse(logTimestampLayout, string(header[:logTimestampBytes])); parseErr == nil {
			msg.at = at
			_, _ = m.r.Discard(len(header))
		}
	}
	for len(msg.text) < partialLogMessageBytes {
		if m.r.Buffered() == 0 {
			if _, err := m.r.Peek(1); err != nil {
				return msg, err
			}
		}
		buf, _ := m.r.Peek(min(m.r.Buffered(), partialLogMessageBytes-len(msg.text)))
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			msg.text = append(msg.text, buf[:i+1]...)
			_, _ = m.r.Discard(i + 1)
			msg.complete = true
			return msg, nil
		}
		msg.text = append(msg.text, buf...)
		_, _ = m.r.Discard(len(buf))
	}
	return msg, nil
}

func (m *logMessageReader) buffered() int { return m.r.Buffered() }

type logMark struct {
	end int64
	at  time.Time
}

// logChunk is output ready to upload. marks name where each complete line in data ends and when it was written,
// which is where a restarted gateway can resume.
type logChunk struct {
	data  []byte
	marks []logMark
}

// logPosition is where a run's output resumes. With known unset the uploaded part is not known, and only output
// written from now on is relayed. A position file from an older gateway holds a byte count instead of a time.
type logPosition struct {
	known       bool
	after       time.Time
	legacyBytes int64
}

func (w *Worker) savePosition(jobID string, at time.Time) {
	w.writePosition(jobID, positionTimePrefix+at.UTC().Format(time.RFC3339Nano))
}

func (w *Worker) writePosition(jobID, position string) {
	if w.config.StateDir == "" {
		return
	}
	if err := os.MkdirAll(w.config.StateDir, 0o700); err != nil {
		return
	}
	_ = os.WriteFile(w.positionFile(jobID), []byte(position), 0o600)
}

func (w *Worker) resumePosition(jobID string) logPosition {
	if w.config.StateDir == "" {
		return logPosition{}
	}
	data, err := os.ReadFile(w.positionFile(jobID))
	if err != nil {
		return logPosition{}
	}
	text := strings.TrimSpace(string(data))
	if stamp, ok := strings.CutPrefix(text, positionTimePrefix); ok {
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			return logPosition{}
		}
		return logPosition{known: true, after: at}
	}
	uploaded, err := strconv.ParseInt(text, 10, 64)
	if err != nil || uploaded < 0 {
		return logPosition{}
	}
	return logPosition{known: true, legacyBytes: uploaded}
}
