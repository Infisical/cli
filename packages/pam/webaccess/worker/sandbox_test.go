package worker

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These start the real worker from a built CLI, inside the operating system's sandbox:
//
//	go build -o /tmp/infisical . && INFISICAL_CLI_EXECUTABLE=/tmp/infisical go test ./packages/pam/webaccess/worker/
func cliExecutable(t *testing.T) string {
	t.Helper()
	exe := os.Getenv("INFISICAL_CLI_EXECUTABLE")
	if exe == "" {
		t.Skip("INFISICAL_CLI_EXECUTABLE is not set")
	}
	return exe
}

func TestSandboxedWorkerRunsARedisSession(t *testing.T) {
	s := NewSupervisor(Options{Executable: cliExecutable(t)})
	t.Cleanup(s.Close)
	require.True(t, s.Available(), "the worker failed its sandbox check; see the log above")

	h := webaccesstest.Start(t, webaccesstest.Config{
		Init: webaccess.Init{ResourceName: "prod-cache", AccountType: "redis"},
		Gateway: func(ctx context.Context, tunnel net.Conn) error {
			return s.Serve(ctx, tunnel, SessionConfig{
				SessionID:    "00000000-0000-4000-8000-000000000001",
				ResourceType: session.ResourceTypeRedis,
				ExpiresAt:    time.Now().Add(time.Hour),
				Account:      Account{Host: "cache.internal", Port: 6379, Username: "app"},
				ServeConn:    serveFakeRedis,
			})
		},
	})

	ready := h.Expect(webaccess.TerminalReady, 15*time.Second)
	assert.Equal(t, "cache.internal:6379> ", ready.String("prompt"))
	h.Send(webaccess.TerminalClientMessage{Type: webaccess.TerminalClientInput, Data: "ping"})
	assert.Contains(t, h.Expect(webaccess.TerminalOutput, wait).String("data"), "PONG")
	h.Send(webaccess.TerminalClientMessage{Type: webaccess.TerminalClientControl, Data: webaccess.ControlQuit})
	assert.Equal(t, string(webaccess.SessionEndUserQuit), h.Expect(webaccess.TerminalSessionEnd, wait).String("reason"))
}

func TestSandboxedWorkerAnswersTheLivenessCheck(t *testing.T) {
	s := NewSupervisor(Options{Executable: cliExecutable(t)})
	t.Cleanup(s.Close)
	s.mu.Lock()
	p, err := s.ensureLocked()
	s.mu.Unlock()
	require.NoError(t, err)
	require.NoError(t, p.ping(wait))
}

// As gateways sharing a host do, each with its own worker
func TestSandboxedWorkersStartSideBySide(t *testing.T) {
	exe := cliExecutable(t)
	errs := make([]error, 8)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := NewSupervisor(Options{Executable: exe})
			defer s.Close()
			s.mu.Lock()
			p, err := s.ensureLocked()
			s.mu.Unlock()
			if err == nil {
				err = p.ping(wait)
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	for i, err := range errs {
		assert.NoError(t, err, "worker %d", i)
	}
}

func TestSandboxedWorkerOverItsMemoryLimitIsRestarted(t *testing.T) {
	s := NewSupervisor(Options{Executable: cliExecutable(t), MemoryLimit: 4 << 20})
	t.Cleanup(s.Close)
	s.mu.Lock()
	p, err := s.ensureLocked()
	s.mu.Unlock()
	if runtime.GOOS == "windows" {
		// Windows enforces the limit as the worker takes memory, so this one can't even start
		require.ErrorContains(t, err, "the PAM web access worker exited")
		return
	}
	require.NoError(t, err)

	select {
	case <-p.exited:
	case <-time.After(10 * time.Second):
		t.Fatal("the watchdog didn't stop a worker over its memory limit")
	}
}

// serveFakeRedis answers the commands the Redis handler sends, as the gateway's Redis proxy would.
func serveFakeRedis(_ context.Context, conn net.Conn) error {
	reader := bufio.NewReader(conn)
	for {
		args, err := readCommand(reader)
		if err != nil {
			return nil
		}
		var reply string
		switch strings.ToLower(args[0]) {
		case "info":
			reply = "$9\r\nloading:0\r\n"
		case "ping":
			reply = "+PONG\r\n"
		case "quit":
			_, _ = io.WriteString(conn, "+OK\r\n")
			return nil
		default:
			reply = fmt.Sprintf("-ERR unknown command '%s'\r\n", args[0])
		}
		if _, err := io.WriteString(conn, reply); err != nil {
			return err
		}
	}
}

func readCommand(reader *bufio.Reader) ([]string, error) {
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil, err
	}
	count, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "*")))
	if err != nil || count < 1 {
		return nil, fmt.Errorf("unexpected command %q", line)
	}
	args := make([]string, 0, count)
	for range count {
		if _, err := reader.ReadString('\n'); err != nil {
			return nil, err
		}
		value, err := reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		args = append(args, strings.TrimSuffix(value, "\r\n"))
	}
	return args, nil
}
