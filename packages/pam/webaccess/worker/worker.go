package worker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
	_ "time/tzdata" // The sandbox hides the system's zoneinfo, and Snowflake sessions name their time zone

	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/hashicorp/yamux"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

const logLevelEnv = "INFISICAL_PAM_WORKER_LOG_LEVEL"

// Main runs the worker until the gateway closes its stdin, and returns the exit code. It locks the process down
// before it reads anything from the gateway.
func Main() int {
	level, err := zerolog.ParseLevel(os.Getenv(logLevelEnv))
	if err != nil || level == zerolog.NoLevel {
		level = zerolog.InfoLevel
	}
	// The gateway reads these lines from stderr and logs them as its own
	zerolog.SetGlobalLevel(level)
	log.Logger = zerolog.New(os.Stderr).With().Timestamp().Logger()

	if err := enterSandbox(); err != nil {
		log.Error().Err(err).Msg("Failed to sandbox the PAM web access worker")
		return 1
	}

	err = serve(stdio{in: os.Stdin, out: os.Stdout})
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, yamux.ErrSessionShutdown) {
		log.Error().Err(err).Msg("PAM web access worker stopped")
		return 1
	}
	return 0
}

type stdio struct {
	in  io.ReadCloser
	out io.WriteCloser
}

func (s stdio) Read(p []byte) (int, error)  { return s.in.Read(p) }
func (s stdio) Write(p []byte) (int, error) { return s.out.Write(p) }
func (s stdio) Close() error {
	inErr := s.in.Close()
	outErr := s.out.Close()
	return errors.Join(inErr, outErr)
}

func serve(conn io.ReadWriteCloser) error {
	mux, err := yamux.Server(conn, muxConfig())
	if err != nil {
		return err
	}
	defer mux.Close()

	for {
		stream, err := mux.AcceptStream()
		if err != nil {
			return err
		}
		webaccess.Go(func() { _ = stream.Close() }, func() { handleStream(mux, stream) })
	}
}

func handleStream(mux *yamux.Session, stream *yamux.Stream) {
	defer stream.Close()

	h, err := readHeader(stream)
	if err != nil {
		log.Debug().Err(err).Msg("Ignoring a PAM web access stream without a header")
		return
	}

	switch {
	case h.Kind == kindHello && h.Hello != nil:
		if err := writeJSONFrame(stream, hello(*h.Hello)); err != nil {
			log.Debug().Err(err).Msg("Failed to answer the gateway's hello")
		}
	case h.Kind == kindSession && h.Session != nil:
		runSession(mux, stream, *h.Session)
	case h.Kind == kindPing:
		if err := writeJSONFrame(stream, struct{}{}); err != nil {
			log.Debug().Err(err).Msg("Failed to answer the gateway's liveness check")
		}
	default:
		log.Debug().Str("kind", h.Kind).Msg("Ignoring a PAM web access stream of an unknown kind")
	}
}

const probeTimeout = 3 * time.Second

func hello(req helloRequest) helloResponse {
	resp := helloResponse{ProtocolVersion: protocolVersion}

	conn, err := net.DialTimeout("tcp", req.ProbeAddr, probeTimeout)
	if err == nil {
		_ = conn.Close()
	} else {
		resp.NetworkError = err.Error()
	}

	if _, err := os.ReadFile(req.ProbeFile); err != nil {
		resp.FileError = err.Error()
	}
	return resp
}

func runSession(mux *yamux.Session, stream *yamux.Stream, req sessionRequest) {
	dial := func(ctx context.Context) (net.Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, err := mux.OpenStream()
		if err != nil {
			return nil, fmt.Errorf("failed to reach the gateway: %w", err)
		}
		if err := writeJSONFrame(conn, header{Kind: kindDial, Dial: &dialRequest{ChannelID: req.ChannelID}}); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("failed to reach the gateway: %w", err)
		}
		return webaccess.NewServedConn(resourceConn{conn}), nil
	}

	credentials := &session.PAMCredentials{
		Host:     req.Account.Host,
		Port:     req.Account.Port,
		Username: req.Account.Username,
		Database: req.Account.Database,
		Schema:   req.Account.Schema,
		Account:  req.Account.Account,
	}

	err := webaccess.Serve(context.Background(), stream, webaccess.ServeConfig{
		ResourceType:    req.ResourceType,
		SessionID:       req.SessionID,
		Credentials:     credentials,
		ExpiresAt:       req.ExpiresAt,
		MaxRowsReturned: req.MaxRowsReturned,
		Dial:            dial,
		SelectHandler:   selectHandler,
	})
	if err != nil {
		log.Debug().Err(err).Str("sessionId", req.SessionID).Msg("PAM web access session ended")
	}
}
