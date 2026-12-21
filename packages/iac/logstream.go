package iac

import (
	"bufio"
	"bytes"
	"errors"
	"hash/fnv"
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
	// Only the last complete line at or before what was uploaded is ever needed, so lines closer together than this
	// share one checkpoint. A restart may send up to this much again, but a backlog of short lines cannot hold a
	// checkpoint per line outside the backlog's own limit.
	logMarkSpacing     = 16 * 1024
	positionTimePrefix = "@"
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

func appendMark(marks []logMark, mark logMark) []logMark {
	if n := len(marks); n > 0 && marks[n-1].end/logMarkSpacing == mark.end/logMarkSpacing {
		marks[n-1] = mark
		return marks
	}
	return append(marks, mark)
}

// logBacklog is output waiting to be uploaded. held is how much output pending has ahead of any notice. marks are the
// complete lines in it, counted from queued, and droppedAt is the last complete line discarded after the notice: once
// everything before it is uploaded or given up on, a restarted gateway resumes after it.
type logBacklog struct {
	pending          []byte
	held             int
	queued, uploaded int64
	marks            []logMark
	droppedAt        time.Time
	dropping         bool
}

func (b *logBacklog) hold(chunk logChunk) {
	if !b.dropping && len(b.pending)+len(chunk.data) > maxPendingLogBytes {
		b.dropping = true
		b.pending = append(b.pending, logsDroppedNotice...)
	}
	if b.dropping {
		if len(chunk.marks) > 0 {
			b.droppedAt = chunk.marks[len(chunk.marks)-1].at
		}
		return
	}
	for _, mark := range chunk.marks {
		b.marks = appendMark(b.marks, logMark{end: b.queued + mark.end, at: mark.at})
	}
	b.pending = append(b.pending, chunk.data...)
	b.held += len(chunk.data)
	b.queued += int64(len(chunk.data))
}

// sent takes size uploaded bytes off the front of pending and returns where a restart resumes now, or the zero time
// when that did not move.
func (b *logBacklog) sent(size int) time.Time {
	b.pending = b.pending[size:]
	output := min(size, b.held)
	b.held -= output
	b.uploaded += int64(output)
	var resumeAfter time.Time
	done := 0
	for done < len(b.marks) && b.marks[done].end <= b.uploaded {
		resumeAfter = b.marks[done].at
		done++
	}
	b.marks = b.marks[done:]
	if b.held == 0 && !b.droppedAt.IsZero() {
		resumeAfter, b.droppedAt = b.droppedAt, time.Time{}
	}
	if len(b.pending) == 0 {
		b.dropping = false
	}
	return resumeAfter
}

// logRecord identifies a record of a run's output, so two reads of it can be checked to start at the same record.
type logRecord struct {
	seen     bool
	at       time.Time
	complete bool
	sum      uint64
}

func recordOf(msg logMessage) logRecord {
	h := fnv.New64a()
	_, _ = h.Write(msg.text)
	return logRecord{seen: true, at: msg.at, complete: msg.complete, sum: h.Sum64()}
}

func (r logRecord) same(other logRecord) bool {
	return r.seen == other.seen && r.at.Equal(other.at) && r.complete == other.complete && r.sum == other.sum
}

// logCheckpoint is where the saved line sits in one read of a run's output. index counts records from first, so it
// only applies to a read that starts at that same record.
type logCheckpoint struct {
	index   int64
	found   bool
	scanned bool
	first   logRecord
}

// scanForCheckpoint finds the first complete line stamped at in a run's output, counted in the records Logs gives.
func scanForCheckpoint(r io.Reader, at time.Time) (logCheckpoint, error) {
	messages := newLogMessageReader(r)
	var checkpoint logCheckpoint
	var lastAt time.Time
	for {
		msg, readErr := messages.next()
		if msg.at.IsZero() {
			msg.at = lastAt
		}
		lastAt = msg.at
		if len(msg.text) > 0 {
			if !checkpoint.first.seen {
				checkpoint.first = recordOf(msg)
			}
			if msg.complete && msg.at.Equal(at) {
				checkpoint.found = true
				return checkpoint, nil
			}
			checkpoint.index++
		}
		if errors.Is(readErr, io.EOF) {
			checkpoint.index = 0
			return checkpoint, nil
		}
		if readErr != nil {
			return logCheckpoint{}, readErr
		}
	}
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
