package webaccess

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/rs/zerolog/log"
)

// The platform sends this as the first frame, before anything the browser typed.
type Init struct {
	ResourceName string `json:"resourceName"`
	// The account type the platform knows, which can be narrower than the gateway's resource type
	// (a CockroachDB account is served by the Postgres proxy).
	AccountType string `json:"accountType"`
}

// Session is one browser session. Every connection a handler opens to the resource goes through Dial,
// which hands it to the same proxy a CLI client reaches, so credential injection, policies and the
// session recording apply to web access exactly as they do to the CLI.
type Session struct {
	Init
	ResourceType string
	SessionID    string
	Credentials  *session.PAMCredentials
	ExpiresAt    time.Time
	// The account's Max Rows Returned, or zero. The proxy enforces it; a driver only pages by it.
	MaxRowsReturned int
	Dial            func(ctx context.Context) (net.Conn, error)

	// Frames from the browser, closed when the platform closes the tunnel
	Inbound <-chan []byte

	out    *FrameWriter
	cancel context.CancelFunc
}

type Handler func(ctx context.Context, s *Session) error

const initTimeout = 30 * time.Second

type ServeConfig struct {
	ResourceType    string
	SessionID       string
	Credentials     *session.PAMCredentials
	ExpiresAt       time.Time
	MaxRowsReturned int
	Dial            func(ctx context.Context) (net.Conn, error)
	// Picks the handler once the platform has said which account this session is for
	SelectHandler func(resourceType string, init Init) (Handler, error)
}

// Serve runs one web access session over the tunnel and returns when it ends. Closing the tunnel is how
// either side ends the session.
func Serve(ctx context.Context, conn net.Conn, cfg ServeConfig) error {
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(initTimeout))
	rawInit, err := ReadFrame(conn, MaxInboundFrameBytes)
	if err != nil {
		return fmt.Errorf("failed to read the web access init frame: %w", err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	var init Init
	if err := json.Unmarshal(rawInit, &init); err != nil {
		return fmt.Errorf("invalid web access init frame: %w", err)
	}

	handler, err := cfg.SelectHandler(cfg.ResourceType, init)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	inbound := make(chan []byte, 64)
	Go(cancel, func() {
		defer close(inbound)
		// The platform closing the tunnel ends the session, so everything the handler started stops with it
		defer cancel()
		for {
			frame, err := ReadFrame(conn, MaxInboundFrameBytes)
			if err != nil {
				if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && ctx.Err() == nil {
					log.Debug().Err(err).Str("sessionId", cfg.SessionID).Msg("Web access tunnel read ended")
				}
				return
			}
			select {
			case inbound <- frame:
			case <-ctx.Done():
				return
			}
		}
	})

	s := &Session{
		Init:            init,
		ResourceType:    cfg.ResourceType,
		SessionID:       cfg.SessionID,
		Credentials:     cfg.Credentials,
		ExpiresAt:       cfg.ExpiresAt,
		MaxRowsReturned: cfg.MaxRowsReturned,
		Dial:            cfg.Dial,
		Inbound:         inbound,
		out:             NewFrameWriter(conn),
		cancel:          cancel,
	}

	// Closing the tunnel unblocks a handler stuck writing to a platform that stopped reading
	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	defer Recover(cancel)
	return handler(ctx, s)
}

// Go runs fn on a goroutine of its own that ends this session, rather than the worker, if a driver panics in it.
func (s *Session) Go(fn func()) {
	Go(s.cancel, fn)
}

// Send writes one message to the browser.
func (s *Session) Send(msg any) error {
	payload, err := marshalNoEscape(msg)
	if err != nil {
		return err
	}
	return s.out.Write(payload)
}

func (s *Session) SendReady(data, prompt string) error {
	return s.Send(TerminalMessage{Type: TerminalReady, Data: data, Prompt: prompt})
}

func (s *Session) SendOutput(data, prompt string) error {
	return s.Send(TerminalMessage{Type: TerminalOutput, Data: data, Prompt: prompt})
}

// SendSessionEnd tells the browser why the session ended. The handler then returns, which closes the tunnel.
func (s *Session) SendSessionEnd(reason SessionEndReason) error {
	return s.Send(SessionEndMessage{Type: TerminalSessionEnd, Reason: reason})
}

// SendSetupFailure tells the browser why the session could not start, since the platform only knows that it didn't.
func (s *Session) SendSetupFailure(err error) {
	if sendErr := s.Send(setupFailure(err)); sendErr != nil {
		log.Debug().Err(sendErr).Str("sessionId", s.SessionID).Msg("Failed to send the web access setup failure")
	}
}

// WriteSetupFailure is SendSetupFailure for a session that failed before it had a handler.
func WriteSetupFailure(w io.Writer, err error) error {
	payload, marshalErr := marshalNoEscape(setupFailure(err))
	if marshalErr != nil {
		return marshalErr
	}
	return WriteFrame(w, payload, MaxOutboundFrameBytes)
}

func setupFailure(err error) TerminalMessage {
	return TerminalMessage{Type: TerminalOutput, Data: fmt.Sprintf("Failed to connect: %s\n", err.Error())}
}
