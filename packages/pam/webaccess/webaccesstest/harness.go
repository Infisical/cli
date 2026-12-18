// Package webaccesstest drives a web access session the way the platform does: frames over a tunnel, with the
// browser's JSON messages inside them.
package webaccesstest

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
)

type Message map[string]any

func (m Message) Type() string {
	value, _ := m["type"].(string)
	return value
}

func (m Message) String(key string) string {
	value, _ := m[key].(string)
	return value
}

type Config struct {
	ResourceType string
	Init         webaccess.Init
	Credentials  *session.PAMCredentials
	ExpiresAt    time.Time
	// The account's Max Rows Returned, which the test's Dial stands in for enforcing
	MaxRowsReturned int
	Dial            func(ctx context.Context) (net.Conn, error)
	// Proxy serves each connection the handler opens, as the session's resource proxy does. Dial reaches it over
	// an in-memory pipe when unset, and a Gateway hands it connections itself, as the gateway does.
	Proxy   func(ctx context.Context, conn net.Conn) error
	Handler webaccess.Handler
	// Gateway serves the tunnel in place of running Handler in-process, to test a session end to end through
	// another implementation of the gateway's side, such as the sandboxed worker
	Gateway func(ctx context.Context, tunnel net.Conn) error
}

type Harness struct {
	t        testing.TB
	platform net.Conn
	messages chan Message
	done     chan struct{}
	err      error
	cancel   context.CancelFunc
	once     sync.Once
}

// Start runs the handler behind an in-memory tunnel and sends the init frame.
func Start(t testing.TB, cfg Config) *Harness {
	t.Helper()
	gatewaySide, platformSide := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())

	if cfg.ExpiresAt.IsZero() {
		cfg.ExpiresAt = time.Now().Add(time.Hour)
	}
	if cfg.Credentials == nil {
		cfg.Credentials = &session.PAMCredentials{}
	}
	if cfg.Dial == nil && cfg.Proxy != nil {
		cfg.Dial = DialVia(cfg.Proxy)
	}

	h := &Harness{
		t:        t,
		platform: platformSide,
		messages: make(chan Message, 1024),
		done:     make(chan struct{}),
		cancel:   cancel,
	}

	go func() {
		defer close(h.done)
		if cfg.Gateway != nil {
			h.err = cfg.Gateway(ctx, gatewaySide)
			return
		}
		h.err = webaccess.Serve(ctx, gatewaySide, webaccess.ServeConfig{
			ResourceType:    cfg.ResourceType,
			SessionID:       "00000000-0000-4000-8000-000000000001",
			Credentials:     cfg.Credentials,
			ExpiresAt:       cfg.ExpiresAt,
			MaxRowsReturned: cfg.MaxRowsReturned,
			Dial:            cfg.Dial,
			SelectHandler: func(string, webaccess.Init) (webaccess.Handler, error) {
				return cfg.Handler, nil
			},
		})
	}()

	go func() {
		defer close(h.messages)
		for {
			frame, err := webaccess.ReadFrame(platformSide, webaccess.MaxOutboundFrameBytes)
			if err != nil {
				return
			}
			var msg Message
			if err := json.Unmarshal(frame, &msg); err != nil {
				t.Errorf("gateway sent a frame that is not JSON: %q", string(frame))
				return
			}
			h.messages <- msg
		}
	}()

	h.SendRaw(mustJSON(t, cfg.Init))
	t.Cleanup(h.Close)
	return h
}

func mustJSON(t testing.TB, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return encoded
}

// Send writes one browser message.
func (h *Harness) Send(msg any) {
	h.t.Helper()
	h.SendRaw(mustJSON(h.t, msg))
}

func (h *Harness) SendRaw(payload []byte) {
	h.t.Helper()
	if err := webaccess.WriteFrame(h.platform, payload, webaccess.MaxInboundFrameBytes); err != nil && !errors.Is(err, net.ErrClosed) {
		h.t.Fatalf("write frame: %v", err)
	}
}

// SendUnchecked writes a frame of any size, to test the gateway's own limit.
func (h *Harness) SendUnchecked(payload []byte) {
	h.t.Helper()
	_ = webaccess.WriteFrame(h.platform, payload, len(payload))
}

// Next returns the next message the gateway sent, failing the test if none arrives in time.
func (h *Harness) Next(timeout time.Duration) Message {
	h.t.Helper()
	select {
	case msg, ok := <-h.messages:
		if !ok {
			h.t.Fatalf("the gateway closed the tunnel while a message was expected (handler error: %v)", h.Err())
		}
		return msg
	case <-time.After(timeout):
		h.t.Fatalf("no message from the gateway within %s", timeout)
		return nil
	}
}

// Expect returns the next message whose type is msgType, failing on any other message first.
func (h *Harness) Expect(msgType string, timeout time.Duration) Message {
	h.t.Helper()
	msg := h.Next(timeout)
	if msg.Type() != msgType {
		h.t.Fatalf("expected a %q message, got %v", msgType, msg)
	}
	return msg
}

// WaitFor skips messages until one matches, failing if none does in time.
func (h *Harness) WaitFor(match func(Message) bool, timeout time.Duration) Message {
	h.t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case msg, ok := <-h.messages:
			if !ok {
				h.t.Fatalf("the gateway closed the tunnel before the expected message (handler error: %v)", h.Err())
			}
			if match(msg) {
				return msg
			}
		case <-deadline:
			h.t.Fatalf("no matching message from the gateway within %s", timeout)
			return nil
		}
	}
}

// NoMessage fails if the gateway sends anything within the window.
func (h *Harness) NoMessage(window time.Duration) {
	h.t.Helper()
	select {
	case msg, ok := <-h.messages:
		if ok {
			h.t.Fatalf("unexpected message from the gateway: %v", msg)
		}
	case <-time.After(window):
	}
}

// WaitClosed waits for the gateway to end the session and returns the handler's error.
func (h *Harness) WaitClosed(timeout time.Duration) error {
	h.t.Helper()
	select {
	case <-h.done:
		return h.err
	case <-time.After(timeout):
		h.t.Fatalf("the gateway did not end the session within %s", timeout)
		return nil
	}
}

// Drain returns every message sent until the gateway closed the tunnel.
func (h *Harness) Drain(timeout time.Duration) []Message {
	h.t.Helper()
	var out []Message
	deadline := time.After(timeout)
	for {
		select {
		case msg, ok := <-h.messages:
			if !ok {
				return out
			}
			out = append(out, msg)
		case <-deadline:
			h.t.Fatalf("the gateway did not close the tunnel within %s", timeout)
			return out
		}
	}
}

func (h *Harness) Err() error {
	select {
	case <-h.done:
		return h.err
	default:
		return nil
	}
}

// Close is the platform closing the tunnel, as it does when the browser leaves.
func (h *Harness) Close() {
	h.once.Do(func() {
		h.platform.Close()
		select {
		case <-h.done:
		case <-time.After(10 * time.Second):
			h.t.Errorf("the handler did not return within 10s of the tunnel closing")
		}
		h.cancel()
	})
}

// Closed reports whether the gateway has ended the session.
func (h *Harness) Closed() bool {
	select {
	case <-h.done:
		return true
	default:
		return false
	}
}

// DialVia returns a Dial that hands each connection to serve, the way the gateway hands it to a resource proxy.
func DialVia(serve func(ctx context.Context, conn net.Conn) error) func(ctx context.Context) (net.Conn, error) {
	return webaccess.PipeDial(context.Background(), serve, nil)
}

// DialTCP returns a Dial straight to addr, for a test that runs without the gateway's proxy.
func DialTCP(addr string) func(ctx context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", addr)
	}
}

// RecordingLogger keeps what a proxy records, so a test can check the session recording.
type RecordingLogger struct {
	mu      sync.Mutex
	Entries []session.SessionLogEntry
	Events  []session.SessionEvent
	HTTP    []session.HttpEvent
}

func (l *RecordingLogger) LogEntry(entry session.SessionLogEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Entries = append(l.Entries, entry)
	return nil
}

func (l *RecordingLogger) LogSessionEvent(event session.SessionEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Events = append(l.Events, event)
	return nil
}

func (l *RecordingLogger) LogHttpEvent(event session.HttpEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.HTTP = append(l.HTTP, event)
	return nil
}

func (l *RecordingLogger) Close() error { return nil }

// Inputs returns every recorded statement or command, in order.
func (l *RecordingLogger) Inputs() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.Entries))
	for _, entry := range l.Entries {
		out = append(out, entry.Input)
	}
	return out
}
