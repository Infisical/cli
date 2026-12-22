package redis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/rs/zerolog/log"
)

var (
	commandTimeout     = 30 * time.Second
	connectTimeout     = 15 * time.Second
	cleanupQuitTimeout = 2 * time.Second
)

// These put the connection into a mode a request/reply terminal cannot follow, or change state the proxy set up.
var blockedCommands = map[string]bool{
	"subscribe":    true,
	"unsubscribe":  true,
	"psubscribe":   true,
	"punsubscribe": true,
	"ssubscribe":   true,
	"sunsubscribe": true,
	"monitor":      true,
	"hello":        true,
	"reset":        true,
	"select":       true,
	"client":       true,
}

const (
	maxReplyBytes = 256 * 1024
	// A reply costs a few times its size to receive, and one user may hold several sessions
	maxWireBytes = 8 * 1024 * 1024
)

func seconds(d time.Duration) string {
	return jsNumberString(d.Seconds())
}

func Serve(ctx context.Context, s *webaccess.Session) error {
	conn, err := connect(ctx, s)
	if err != nil {
		s.SendSetupFailure(err)
		return err
	}

	host, port, username := "", 0, ""
	if s.Credentials != nil {
		host, port, username = s.Credentials.Host, s.Credentials.Port, s.Credentials.Username
	}
	if username == "" {
		username = "default"
	}
	prompt := fmt.Sprintf("%s:%d> ", host, port)

	if err := s.SendReady(fmt.Sprintf("Connected to %s as %s\n\n", s.ResourceName, username), prompt); err != nil {
		conn.Close()
		return err
	}
	log.Info().Str("sessionId", s.SessionID).Msg("Redis web access session established")

	return runSession(ctx, s, conn, prompt)
}

func connect(ctx context.Context, s *webaccess.Session) (*redisConn, error) {
	connectCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	timeoutErr := fmt.Errorf("Redis connection timed out after %ss", seconds(connectTimeout))

	netConn, err := s.Dial(connectCtx)
	if err != nil {
		if connectCtx.Err() != nil && ctx.Err() == nil {
			return nil, timeoutErr
		}
		return nil, err
	}
	conn := newRedisConn(netConn, maxWireBytes)

	if err := readyCheck(connectCtx, conn); err != nil {
		conn.Close()
		switch {
		case errors.Is(err, errConnectionClosed):
			return nil, errors.New("Redis connection closed before ready")
		case (connectCtx.Err() != nil || errors.Is(err, context.DeadlineExceeded)) && ctx.Err() == nil:
			return nil, timeoutErr
		}
		return nil, err
	}
	// The handshake must not eat into the first command's budget
	conn.budget.arm()
	return conn, nil
}

// readyCheck waits until the server has loaded its data, as the platform's client did before its first command.
func readyCheck(ctx context.Context, conn *redisConn) error {
	for {
		reply, err := conn.do(ctx, []string{"info"}, connectTimeout)
		if err != nil {
			if errors.Is(err, errCommandTimeout) {
				return context.DeadlineExceeded
			}
			return err
		}
		var info string
		switch v := reply.(type) {
		case replyError:
			if strings.Contains(v.message, "NOPERM") {
				return nil
			}
			return fmt.Errorf("Ready check failed: %s", escapeTerminalControlBytes(v.message))
		case []byte:
			info = decodeUTF8(v)
		default:
			return nil
		}

		fields := map[string]string{}
		for _, line := range strings.Split(info, "\r\n") {
			name, value, found := strings.Cut(line, ":")
			if found && value != "" {
				fields[name] = value
			}
		}
		if loading := fields["loading"]; loading == "" || loading == "0" {
			return nil
		}

		wait := time.Second
		if eta, err := strconv.ParseFloat(fields["loading_eta_seconds"], 64); err == nil && eta > 0 {
			wait = time.Duration(eta * float64(time.Second))
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

type sessionStep int

const (
	stepContinue sessionStep = iota
	stepQuit
	stepConnectionEnded
)

func runSession(ctx context.Context, s *webaccess.Session, conn *redisConn, prompt string) error {
	quitOnExit := true
	defer func() {
		if quitOnExit {
			conn.quit(cleanupQuitTimeout)
		} else {
			conn.Close()
		}
	}()

	// The platform reports a lost connection itself; only a reply over the budget is a reason it cannot know
	connectionEnded := func() error {
		quitOnExit = false
		if conn.budget.Exceeded() {
			return s.SendSessionEnd(webaccess.SessionEndReplyTooLarge)
		}
		log.Debug().Err(conn.ReadErr()).Str("sessionId", s.SessionID).Msg("Redis web access connection ended")
		return nil
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-conn.Closed():
			return connectionEnded()
		case frame, ok := <-s.Inbound:
			if !ok {
				return nil
			}
			msgType, data, valid := parseClientMessage(frame)
			if !valid {
				if err := s.SendOutput("Invalid message format\n", prompt); err != nil {
					return err
				}
				continue
			}

			if msgType == webaccess.TerminalClientControl {
				if data == webaccess.ControlQuit {
					return s.SendSessionEnd(webaccess.SessionEndUserQuit)
				}
				continue
			}

			output, step := executeCommand(ctx, conn, data)
			switch step {
			case stepQuit:
				return s.SendSessionEnd(webaccess.SessionEndUserQuit)
			case stepConnectionEnded:
				return connectionEnded()
			}
			if ctx.Err() != nil {
				return nil
			}
			if err := s.SendOutput(output, prompt); err != nil {
				return err
			}
		}
	}
}

// parseClientMessage accepts {type: "input" | "control", data: string}, ignoring other fields as the platform did.
func parseClientMessage(raw []byte) (string, string, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return "", "", false
	}
	var msgType, data *string
	if err := json.Unmarshal(fields["type"], &msgType); err != nil || msgType == nil {
		return "", "", false
	}
	if *msgType != webaccess.TerminalClientInput && *msgType != webaccess.TerminalClientControl {
		return "", "", false
	}
	rawData, ok := fields["data"]
	if !ok || bytes.Equal(bytes.TrimSpace(rawData), []byte("null")) {
		return "", "", false
	}
	if err := json.Unmarshal(rawData, &data); err != nil || data == nil {
		return "", "", false
	}
	return *msgType, *data, true
}

func executeCommand(ctx context.Context, conn *redisConn, input string) (string, sessionStep) {
	trimmed := jsTrim(input)
	if trimmed == "" {
		return "", stepContinue
	}

	lower := strings.ToLower(trimmed)
	if lower == "quit" || lower == "exit" {
		return "", stepQuit
	}

	tokens := tokenizeRedisInput(trimmed)
	if len(tokens) == 0 {
		return "", stepContinue
	}

	command := tokens[0]
	if blockedCommands[strings.ToLower(command)] {
		return fmt.Sprintf("(error) %s is not supported in web access, use the Infisical CLI for this\n", strings.ToUpper(command)), stepContinue
	}

	conn.budget.arm()
	reply, err := conn.do(ctx, tokens, commandTimeout)
	if err != nil {
		switch {
		case conn.budget.Exceeded(), errors.Is(err, errConnectionClosed):
			return "", stepConnectionEnded
		case errors.Is(err, errCommandTimeout):
			err = fmt.Errorf("command timed out after %ss", seconds(commandTimeout))
		}
		return fmt.Sprintf("(error) %s\n", escapeTerminalControlBytes(err.Error())), stepContinue
	}

	if replyErr, ok := reply.(replyError); ok {
		return fmt.Sprintf("(error) %s\n", escapeTerminalControlBytes(replyErr.message)), stepContinue
	}

	// A UTF-16 unit takes at most three bytes of UTF-8, so this holds more units than are shown
	formatted := formatRedisReply(reply, 3*maxReplyBytes)
	if truncated, cut := truncateUTF16(formatted, maxReplyBytes); cut {
		return fmt.Sprintf("%s\n(reply truncated at %dKB)\n", truncated, maxReplyBytes/1024), stepContinue
	}
	return formatted + "\n", stepContinue
}
