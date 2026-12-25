// Package ssh serves the browser's SSH web terminal: a shell on the target, opened through the gateway's SSH proxy.
package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/ssh"
)

const (
	terminalType = "xterm-256color"
	initialRows  = 24
	initialCols  = 80
	// ssh2's defaults, which the platform sent
	initialWidthPx  = 640
	initialHeightPx = 480
	setupTimeout    = 30 * time.Second
	readBufBytes    = 32 * 1024
)

func Serve(ctx context.Context, s *webaccess.Session) error {
	username := ""
	if s.Credentials != nil {
		username = s.Credentials.Username
	}

	shell, err := openShell(ctx, s, username)
	if err != nil {
		log.Error().Err(err).Str("sessionId", s.SessionID).Msg("Failed to open the SSH web access shell")
		s.SendSetupFailure(err)
		return err
	}
	defer shell.close()

	if err := s.SendReady(fmt.Sprintf("Connected to %s as %s\r\n", s.ResourceName, username), ""); err != nil {
		return nil
	}
	log.Info().Str("sessionId", s.SessionID).Msg("SSH web access session shell opened")

	ended := make(chan struct{})
	s.Go(func() {
		var pumps sync.WaitGroup
		pumps.Add(2)
		s.Go(func() { pumpOutput(s, shell.stdout, &pumps) })
		s.Go(func() { pumpOutput(s, shell.stderr, &pumps) })
		pumps.Wait()
		_ = shell.session.Wait()
		close(ended)
	})

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ended:
			return nil
		case raw, ok := <-s.Inbound:
			if !ok {
				return nil
			}
			msg, valid := parseClientMessage(raw)
			if !valid {
				continue
			}
			switch msg.Type {
			case webaccess.TerminalClientInput:
				if _, err := shell.stdin.Write([]byte(msg.Data)); err != nil {
					log.Debug().Err(err).Str("sessionId", s.SessionID).Msg("Failed to write SSH web access input")
				}
			case webaccess.TerminalClientResize:
				rows, cols, ok := parseResize(msg.Data)
				if !ok {
					log.Debug().Str("sessionId", s.SessionID).Msg("Invalid resize data received")
					continue
				}
				_, _ = shell.session.SendRequest("window-change", false, ssh.Marshal(&windowChangeRequest{Columns: cols, Rows: rows}))
			case webaccess.TerminalClientControl:
				// The shell closing would end the session anyway, and the platform then says why, so quit sends nothing.
				if msg.Data == webaccess.ControlQuit {
					return nil
				}
			}
		}
	}
}

// The requests are written here rather than with Session.RequestPty and WindowChange, which derive pixel sizes
// from the character cells; the platform sent 640x480 with the PTY and 0x0 with each resize.
type ptyRequest struct {
	Term     string
	Columns  uint32
	Rows     uint32
	Width    uint32
	Height   uint32
	Modelist string
}

type windowChangeRequest struct {
	Columns uint32
	Rows    uint32
	Width   uint32
	Height  uint32
}

type shellConn struct {
	conn    net.Conn
	client  *ssh.Client
	session *ssh.Session
	stdin   io.Writer
	stdout  io.Reader
	stderr  io.Reader
}

func (c *shellConn) close() {
	if c.session != nil {
		_ = c.session.Close()
	}
	if c.client != nil {
		_ = c.client.Close()
	}
	_ = c.conn.Close()
}

func openShell(ctx context.Context, s *webaccess.Session, username string) (_ *shellConn, err error) {
	dialCtx, cancelDial := context.WithTimeout(ctx, setupTimeout)
	defer cancelDial()
	conn, err := s.Dial(dialCtx)
	if err != nil {
		return nil, err
	}
	shell := &shellConn{conn: conn}
	defer func() {
		if err != nil {
			shell.close()
		}
	}()

	stopOnCancel := context.AfterFunc(ctx, func() { conn.Close() })
	defer stopOnCancel()
	_ = conn.SetDeadline(time.Now().Add(setupTimeout))

	clientConn, channels, requests, err := ssh.NewClientConn(conn, "localhost", &ssh.ClientConfig{
		User: username,
		// The proxy accepts "none" and injects the real credentials towards the target, as it does for a CLI client
		Auth: nil,
		// The connection is an in-memory pipe to the gateway's own proxy, whose host key is generated per connection
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		return nil, setupError(ctx, err)
	}
	shell.client = ssh.NewClient(clientConn, channels, requests)

	if shell.session, err = shell.client.NewSession(); err != nil {
		return nil, setupError(ctx, err)
	}
	if shell.stdin, err = shell.session.StdinPipe(); err != nil {
		return nil, err
	}
	if shell.stdout, err = shell.session.StdoutPipe(); err != nil {
		return nil, err
	}
	if shell.stderr, err = shell.session.StderrPipe(); err != nil {
		return nil, err
	}
	ptyGranted, err := shell.session.SendRequest("pty-req", true, ssh.Marshal(&ptyRequest{
		Term:     terminalType,
		Columns:  initialCols,
		Rows:     initialRows,
		Width:    initialWidthPx,
		Height:   initialHeightPx,
		Modelist: string([]byte{0}),
	}))
	if err != nil {
		return nil, setupError(ctx, err)
	}
	if !ptyGranted {
		return nil, errors.New("unable to request a pseudo-terminal")
	}
	if err = shell.session.Shell(); err != nil {
		return nil, setupError(ctx, err)
	}

	_ = conn.SetDeadline(time.Time{})
	return shell, nil
}

func setupError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, io.EOF) {
		return errors.New("the SSH connection closed during setup")
	}
	return err
}

// Each stream keeps its own decoder, so a character split across reads reaches the browser whole.
func pumpOutput(s *webaccess.Session, r io.Reader, done *sync.WaitGroup) {
	defer done.Done()
	var decoder utf8Decoder
	buf := make([]byte, readBufBytes)
	sending := true
	for {
		n, err := r.Read(buf)
		if n > 0 && sending {
			if text := decoder.Decode(buf[:n]); text != "" {
				sending = s.SendOutput(text, "") == nil
			}
		}
		if err != nil {
			if sending {
				if text := decoder.Flush(); text != "" {
					_ = s.SendOutput(text, "")
				}
			}
			return
		}
	}
}
