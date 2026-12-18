package webaccess

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

// Each websocket message travels over the tunnel as one frame: a 4-byte big-endian length, then the message.
const (
	// The platform's websocket accepts 64 KB per message, so anything larger did not come from a browser.
	MaxInboundFrameBytes = 1 << 20
	// A query result is capped at MaxResultBytes of row JSON, and the envelope around it is small.
	MaxOutboundFrameBytes = 64 << 20
)

var ErrFrameTooLarge = errors.New("web access frame exceeds the size limit")

func ReadFrame(r io.Reader, maxBytes int) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if int64(length) > int64(maxBytes) {
		return nil, fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func WriteFrame(w io.Writer, payload []byte, maxBytes int) error {
	if len(payload) > maxBytes {
		return fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, len(payload))
	}
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame, uint32(len(payload)))
	copy(frame[4:], payload)
	_, err := w.Write(frame)
	return err
}

// FrameWriter serialises frames from the goroutines of one session onto the tunnel.
type FrameWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func NewFrameWriter(w io.Writer) *FrameWriter {
	return &FrameWriter{w: w}
}

func (fw *FrameWriter) Write(payload []byte) error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	return WriteFrame(fw.w, payload, MaxOutboundFrameBytes)
}
