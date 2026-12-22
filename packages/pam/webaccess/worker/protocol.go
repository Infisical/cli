// Package worker runs browser sessions in a separate, sandboxed process. The gateway and the worker talk over the
// worker's stdin and stdout, multiplexed with yamux: the gateway opens a stream per browser session and relays the
// session's frames over it, and the worker opens a stream per database connection a driver makes, which the gateway
// hands to the session's resource proxy. The worker has no network, files or credentials of its own.
package worker

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/hashicorp/yamux"
)

// Subcommand is the hidden command the gateway starts the worker with.
const Subcommand = "pam-web-access-worker"

// Bump when either side changes what it sends, so a worker from another build is refused instead of misread.
const protocolVersion = 1

const (
	maxHeaderBytes = 64 << 10
	headerTimeout  = 10 * time.Second
)

const (
	kindHello   = "hello"
	kindSession = "session"
	kindDial    = "dial"
	// The gateway's liveness check, answered with an empty frame
	kindPing = "ping"
)

// Every stream starts with one header frame that says what the stream is for.
type header struct {
	Kind    string          `json:"kind"`
	Hello   *helloRequest   `json:"hello,omitempty"`
	Session *sessionRequest `json:"session,omitempty"`
	Dial    *dialRequest    `json:"dial,omitempty"`
}

// The gateway checks the sandbox each time it starts a worker: the worker must not be able to reach a loopback
// port or read a file that the gateway itself can.
type helloRequest struct {
	ProtocolVersion int    `json:"protocolVersion"`
	ProbeAddr       string `json:"probeAddr"`
	ProbeFile       string `json:"probeFile"`
}

type helloResponse struct {
	ProtocolVersion int    `json:"protocolVersion"`
	NetworkError    string `json:"networkError,omitempty"`
	FileError       string `json:"fileError,omitempty"`
}

type sessionRequest struct {
	// Names the session's dial streams. Random per browser session, so a stream for one session can never be
	// served by another session's proxy.
	ChannelID    string    `json:"channelId"`
	SessionID    string    `json:"sessionId"`
	ResourceType string    `json:"resourceType"`
	ExpiresAt    time.Time `json:"expiresAt"`
	Account      Account   `json:"account"`
	// The account's Max Rows Returned, which the session's proxy enforces
	MaxRowsReturned int `json:"maxRowsReturned,omitempty"`
}

// Account is what a driver may know about the account it connects as. Secrets stay in the gateway, whose proxy
// injects them.
type Account struct {
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	Username string `json:"username,omitempty"`
	Database string `json:"database,omitempty"`
	Schema   string `json:"schema,omitempty"`
	// The Snowflake account identifier
	Account string `json:"account,omitempty"`
}

type dialRequest struct {
	ChannelID string `json:"channelId"`
}

func writeJSONFrame(w io.Writer, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return webaccess.WriteFrame(w, payload, maxHeaderBytes)
}

func readJSONFrame(r io.Reader, v any) error {
	payload, err := webaccess.ReadFrame(r, maxHeaderBytes)
	if err != nil {
		return err
	}
	return json.Unmarshal(payload, v)
}

func readHeader(stream *yamux.Stream) (header, error) {
	var h header
	_ = stream.SetReadDeadline(time.Now().Add(headerTimeout))
	err := readJSONFrame(stream, &h)
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		return h, fmt.Errorf("failed to read the stream header: %w", err)
	}
	return h, nil
}

// resourceConn is a connection a driver opened to the session's resource proxy. yamux reports a passed deadline
// with its own error, and the proxies and drivers check for the one net.Conn promises, which wraps
// os.ErrDeadlineExceeded. The Redis proxy otherwise ends every connection left idle for its 5 second read deadline.
type resourceConn struct {
	*yamux.Stream
}

func (c resourceConn) Read(b []byte) (int, error) {
	n, err := c.Stream.Read(b)
	return n, netDeadlineError(err)
}

func (c resourceConn) Write(b []byte) (int, error) {
	n, err := c.Stream.Write(b)
	return n, netDeadlineError(err)
}

func netDeadlineError(err error) error {
	if errors.Is(err, yamux.ErrTimeout) {
		return os.ErrDeadlineExceeded
	}
	return err
}

func muxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	// A driver's read-ahead and a socket's buffer are about this size, so a proxy writing a result to a busy
	// driver keeps going as it would over TCP.
	cfg.MaxStreamWindowSize = 2 << 20
	cfg.LogOutput = io.Discard
	// Both ends are processes on one machine, so a keepalive could only show the worker is stuck. The gateway's
	// liveness check does that through the path a new session takes, which a keepalive doesn't.
	cfg.EnableKeepAlive = false
	return cfg
}
