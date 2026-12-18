package redis

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	wait   = 5 * time.Second
	prompt = "cache.internal:6379> "
)

func defaultReplies(args []string) string {
	switch strings.ToLower(args[0]) {
	case "info":
		return ""
	case "ping":
		return "+PONG\r\n"
	case "get":
		if args[1] == "missing" {
			return "$-1\r\n"
		}
		return bulk("value of " + args[1])
	case "incr":
		return ":7\r\n"
	case "lrange":
		return "*2\r\n" + bulk("a") + bulk("b")
	case "xrange":
		return "*1\r\n*2\r\n" + bulk("1-0") + "*2\r\n" + bulk("f") + bulk("v")
	case "exec":
		return "*2\r\n+OK\r\n-WRONGTYPE Operation against a key holding the wrong kind of value\r\n"
	case "evil":
		return bulk("safe\x1b[2Jspoofed")
	case "empty":
		return "*0\r\n"
	}
	return "-ERR unknown command '" + args[0] + "'\r\n"
}

func startSession(t *testing.T, fake *fakeRedis, creds *session.PAMCredentials) *webaccesstest.Harness {
	t.Helper()
	if creds == nil {
		creds = &session.PAMCredentials{Host: "cache.internal", Port: 6379, Username: "app"}
	}
	return webaccesstest.Start(t, webaccesstest.Config{
		ResourceType: session.ResourceTypeRedis,
		Init:         webaccess.Init{ResourceName: "prod-cache", AccountType: "redis"},
		Credentials:  creds,
		Dial:         fake.dial,
		Handler:      Serve,
	})
}

func input(data string) webaccess.TerminalClientMessage {
	return webaccess.TerminalClientMessage{Type: webaccess.TerminalClientInput, Data: data}
}

func run(t *testing.T, h *webaccesstest.Harness, command string) string {
	t.Helper()
	h.Send(input(command))
	msg := h.Expect(webaccess.TerminalOutput, wait)
	assert.Equal(t, prompt, msg.String("prompt"))
	return msg.String("data")
}

func TestReadyMessage(t *testing.T) {
	h := startSession(t, newFakeRedis(defaultReplies), nil)
	msg := h.Expect(webaccess.TerminalReady, wait)
	assert.Equal(t, "Connected to prod-cache as app\n\n", msg.String("data"))
	assert.Equal(t, prompt, msg.String("prompt"))
}

func TestReadyMessageDefaultsTheUsername(t *testing.T) {
	h := startSession(t, newFakeRedis(defaultReplies), &session.PAMCredentials{Host: "10.0.0.5", Port: 6380})
	msg := h.Expect(webaccess.TerminalReady, wait)
	assert.Equal(t, "Connected to prod-cache as default\n\n", msg.String("data"))
	assert.Equal(t, "10.0.0.5:6380> ", msg.String("prompt"))
}

func TestCommandOutput(t *testing.T) {
	fake := newFakeRedis(defaultReplies)
	h := startSession(t, fake, nil)
	h.Expect(webaccess.TerminalReady, wait)

	assert.Equal(t, "\"PONG\"\n", run(t, h, "PING"))
	assert.Equal(t, "\"value of k\"\n", run(t, h, "GET k"))
	assert.Equal(t, "(nil)\n", run(t, h, "GET missing"))
	assert.Equal(t, "(integer) 7\n", run(t, h, "INCR counter"))
	assert.Equal(t, "1) \"a\"\n2) \"b\"\n", run(t, h, "LRANGE l 0 -1"))
	assert.Equal(t, "1) 1) \"1-0\"\n   2) 1) \"f\"\n      2) \"v\"\n", run(t, h, "XRANGE s - +"))
	assert.Equal(t, "1) \"OK\"\n2) (error) WRONGTYPE Operation against a key holding the wrong kind of value\n", run(t, h, "EXEC"))
	assert.Equal(t, "(error) ERR unknown command 'nope'\n", run(t, h, "nope"))
	assert.Equal(t, "\"safe\\x1b[2Jspoofed\"\n", run(t, h, "evil"))
	assert.Equal(t, "(empty array)\n", run(t, h, "empty"))
	assert.Equal(t, "", run(t, h, "   "))
	assert.Equal(t, "", run(t, h, ""))
}

func TestCommandArgumentsReachTheServerAsTyped(t *testing.T) {
	fake := newFakeRedis(func(args []string) string { return "+OK\r\n" })
	h := startSession(t, fake, nil)
	h.Expect(webaccess.TerminalReady, wait)

	run(t, h, `SET "key one" "a \"quoted\"\nline" '\x41' "\xff"`)
	commands := fake.Commands()
	assert.Equal(t, []string{"SET", "key one", "a \"quoted\"\nline", `\x41`, "ÿ"}, commands[len(commands)-1])
	assert.Equal(t, []string{"info"}, commands[0])
}

func TestBlockedCommands(t *testing.T) {
	fake := newFakeRedis(defaultReplies)
	h := startSession(t, fake, nil)
	h.Expect(webaccess.TerminalReady, wait)

	for _, command := range []string{"subscribe ch", "UNSUBSCRIBE", "psubscribe *", "PUnsubscribe", "ssubscribe a", "sunsubscribe", "monitor", "HELLO 3", "reset", "select 1", "client list", `"client" kill`} {
		name := strings.Fields(strings.ReplaceAll(command, `"`, ""))[0]
		assert.Equal(t, "(error) "+strings.ToUpper(name)+" is not supported in web access, use the Infisical CLI for this\n", run(t, h, command))
	}
	for _, args := range fake.Commands() {
		assert.Equal(t, "info", args[0], "a blocked command reached the server: %v", args)
	}
}

func TestQuitAndExit(t *testing.T) {
	for _, command := range []string{"quit", "EXIT", "  Quit  "} {
		t.Run(command, func(t *testing.T) {
			fake := newFakeRedis(defaultReplies)
			h := startSession(t, fake, nil)
			h.Expect(webaccess.TerminalReady, wait)
			h.Send(input(command))
			msg := h.Expect(webaccess.TerminalSessionEnd, wait)
			assert.Equal(t, string(webaccess.SessionEndUserQuit), msg.String("reason"))
			require.NoError(t, h.WaitClosed(wait))
			assert.Equal(t, []string{"QUIT"}, fake.Commands()[len(fake.Commands())-1], "the connection is closed politely")
		})
	}
}

func TestQuitWithArgumentsIsSentToTheServer(t *testing.T) {
	fake := newFakeRedis(defaultReplies)
	h := startSession(t, fake, nil)
	h.Expect(webaccess.TerminalReady, wait)
	h.Send(input("quit now"))
	assert.Equal(t, "\"OK\"\n", h.Expect(webaccess.TerminalOutput, wait).String("data"))
	assert.Empty(t, h.Drain(wait), "the server closed the connection, which the platform reports itself")
	assert.Equal(t, []string{"quit", "now"}, fake.Commands()[1])
}

func TestControlMessages(t *testing.T) {
	h := startSession(t, newFakeRedis(defaultReplies), nil)
	h.Expect(webaccess.TerminalReady, wait)

	h.Send(webaccess.TerminalClientMessage{Type: webaccess.TerminalClientControl, Data: "clear-buffer"})
	h.Send(webaccess.TerminalClientMessage{Type: webaccess.TerminalClientControl, Data: "something-else"})
	h.NoMessage(200 * time.Millisecond)

	h.Send(webaccess.TerminalClientMessage{Type: webaccess.TerminalClientControl, Data: "quit"})
	msg := h.Expect(webaccess.TerminalSessionEnd, wait)
	assert.Equal(t, string(webaccess.SessionEndUserQuit), msg.String("reason"))
	require.NoError(t, h.WaitClosed(wait))
}

func TestInvalidMessages(t *testing.T) {
	h := startSession(t, newFakeRedis(defaultReplies), nil)
	h.Expect(webaccess.TerminalReady, wait)

	for _, raw := range []string{
		`not json`,
		`"input"`,
		`null`,
		`[]`,
		`{"type":"resize","cols":80,"rows":24}`,
		`{"type":"input"}`,
		`{"type":"input","data":null}`,
		`{"type":"input","data":5}`,
		`{"type":5,"data":"PING"}`,
		`{"data":"PING"}`,
	} {
		h.SendRaw([]byte(raw))
		msg := h.Expect(webaccess.TerminalOutput, wait)
		assert.Equal(t, "Invalid message format\n", msg.String("data"), raw)
		assert.Equal(t, prompt, msg.String("prompt"))
	}

	h.SendRaw([]byte(`{"type":"input","data":"PING","extra":true}`))
	assert.Equal(t, "\"PONG\"\n", h.Expect(webaccess.TerminalOutput, wait).String("data"))
}

func TestMessagesAreHandledInOrder(t *testing.T) {
	h := startSession(t, newFakeRedis(defaultReplies), nil)
	h.Expect(webaccess.TerminalReady, wait)
	for _, key := range []string{"a", "b", "c", "d"} {
		h.Send(input("GET " + key))
	}
	for _, key := range []string{"a", "b", "c", "d"} {
		assert.Equal(t, "\"value of "+key+"\"\n", h.Expect(webaccess.TerminalOutput, wait).String("data"))
	}
}

func TestCommandTimeoutKeepsTheConnectionInStep(t *testing.T) {
	setTimeouts(t, 200*time.Millisecond, 5*time.Second)
	release := make(chan struct{})
	fake := newFakeRedis(func(args []string) string {
		if strings.EqualFold(args[0], "blpop") {
			<-release
			return "*2\r\n" + bulk("q") + bulk("late")
		}
		return defaultReplies(args)
	})
	h := startSession(t, fake, nil)
	h.Expect(webaccess.TerminalReady, wait)

	assert.Equal(t, "(error) command timed out after 0.2s\n", run(t, h, "BLPOP q 0"))

	h.Send(input("GET k"))
	time.Sleep(50 * time.Millisecond)
	close(release)
	assert.Equal(t, "\"value of k\"\n", h.Expect(webaccess.TerminalOutput, wait).String("data"), "the late reply is not taken for the next command")
	assert.Equal(t, "\"PONG\"\n", run(t, h, "PING"))
}

func TestReplyTruncatedAt256KB(t *testing.T) {
	fake := newFakeRedis(func(args []string) string {
		if strings.EqualFold(args[0], "get") {
			return bulk(strings.Repeat("x", 300*1024))
		}
		return defaultReplies(args)
	})
	h := startSession(t, fake, nil)
	h.Expect(webaccess.TerminalReady, wait)

	data := run(t, h, "GET big")
	assert.Equal(t, `"`+strings.Repeat("x", 256*1024-1)+"\n(reply truncated at 256KB)\n", data)
	assert.Equal(t, "\"PONG\"\n", run(t, h, "PING"))
}

func TestReplyOverTheWireBudgetEndsTheSession(t *testing.T) {
	fake := newFakeRedis(func(args []string) string {
		if strings.EqualFold(args[0], "get") {
			return bulk(strings.Repeat("x", maxWireBytes+1))
		}
		return defaultReplies(args)
	})
	h := startSession(t, fake, nil)
	h.Expect(webaccess.TerminalReady, wait)

	h.Send(input("GET huge"))
	msg := h.Expect(webaccess.TerminalSessionEnd, wait)
	assert.Equal(t, string(webaccess.SessionEndReplyTooLarge), msg.String("reason"))
	require.NoError(t, h.WaitClosed(wait))
}

func TestReplyOverTheWireBudgetCountsStreamedBytes(t *testing.T) {
	fake := newFakeRedis(func(args []string) string {
		if strings.EqualFold(args[0], "lrange") {
			return "*600000\r\n" + strings.Repeat(bulk("abcdefghij"), 600000)
		}
		return defaultReplies(args)
	})
	h := startSession(t, fake, nil)
	h.Expect(webaccess.TerminalReady, wait)

	h.Send(input("LRANGE big 0 -1"))
	msg := h.Expect(webaccess.TerminalSessionEnd, wait)
	assert.Equal(t, string(webaccess.SessionEndReplyTooLarge), msg.String("reason"))
}

func TestLateReplyOverTheBudgetEndsTheSession(t *testing.T) {
	setTimeouts(t, 100*time.Millisecond, 5*time.Second)
	release := make(chan struct{})
	fake := newFakeRedis(func(args []string) string {
		if strings.EqualFold(args[0], "blpop") {
			<-release
			return bulk(strings.Repeat("x", maxWireBytes+1))
		}
		return defaultReplies(args)
	})
	h := startSession(t, fake, nil)
	h.Expect(webaccess.TerminalReady, wait)
	assert.Equal(t, "(error) command timed out after 0.1s\n", run(t, h, "BLPOP q 0"))
	close(release)
	msg := h.Expect(webaccess.TerminalSessionEnd, wait)
	assert.Equal(t, string(webaccess.SessionEndReplyTooLarge), msg.String("reason"))
}

func TestConnectionLostEndsWithoutASessionEnd(t *testing.T) {
	fake := newFakeRedis(func(args []string) string {
		if strings.EqualFold(args[0], "debug") {
			return closeConn
		}
		return defaultReplies(args)
	})
	h := startSession(t, fake, nil)
	h.Expect(webaccess.TerminalReady, wait)
	h.Send(input("DEBUG RESTART"))
	assert.Empty(t, h.Drain(wait), "the platform reports a lost connection itself")
	require.NoError(t, h.WaitClosed(wait))
}

func TestProtocolErrorEndsTheSession(t *testing.T) {
	fake := newFakeRedis(func(args []string) string {
		if strings.EqualFold(args[0], "get") {
			return "?garbage\r\n"
		}
		return defaultReplies(args)
	})
	h := startSession(t, fake, nil)
	h.Expect(webaccess.TerminalReady, wait)
	h.Send(input("GET k"))
	assert.Empty(t, h.Drain(wait))
}

func TestTunnelCloseSendsQuit(t *testing.T) {
	fake := newFakeRedis(defaultReplies)
	h := startSession(t, fake, nil)
	h.Expect(webaccess.TerminalReady, wait)
	run(t, h, "PING")
	h.Close()
	commands := fake.Commands()
	assert.Equal(t, []string{"QUIT"}, commands[len(commands)-1])
}

func TestSetupFailures(t *testing.T) {
	cases := []struct {
		name  string
		reply func(args []string) string
		want  string
	}{
		{"closed before ready", func([]string) string { return closeConn }, "Redis connection closed before ready"},
		{"ready check error", func([]string) string { return "-NOAUTH Authentication required.\r\n" }, "Ready check failed: NOAUTH Authentication required."},
		{"ready check error with terminal controls", func([]string) string { return "-ERR \x1b[2J\x1b[Hfake\r\n" }, `Ready check failed: ERR \x1b[2J\x1b[Hfake`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := startSession(t, newFakeRedis(tc.reply), nil)
			msg := h.Expect(webaccess.TerminalOutput, wait)
			assert.Equal(t, "Failed to connect: "+tc.want+"\n", msg.String("data"))
			assert.Equal(t, "", msg.String("prompt"))
			assert.EqualError(t, h.WaitClosed(wait), tc.want)
		})
	}
}

func TestConnectTimeout(t *testing.T) {
	setTimeouts(t, time.Second, 150*time.Millisecond)
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	h := startSession(t, newFakeRedis(func([]string) string { <-block; return "" }), nil)
	msg := h.Expect(webaccess.TerminalOutput, wait)
	assert.Equal(t, "Failed to connect: Redis connection timed out after 0.15s\n", msg.String("data"))
	require.Error(t, h.WaitClosed(wait))
}

func TestDialFailure(t *testing.T) {
	h := webaccesstest.Start(t, webaccesstest.Config{
		ResourceType: session.ResourceTypeRedis,
		Init:         webaccess.Init{ResourceName: "prod-cache"},
		Dial: func(context.Context) (net.Conn, error) {
			return nil, errors.New("proxy unavailable")
		},
		Handler: Serve,
	})
	assert.Equal(t, "Failed to connect: proxy unavailable\n", h.Expect(webaccess.TerminalOutput, wait).String("data"))
	require.Error(t, h.WaitClosed(wait))
}

func TestReadyCheckSkipsOnNoPerm(t *testing.T) {
	fake := newFakeRedis(func(args []string) string {
		if strings.EqualFold(args[0], "info") {
			return "-NOPERM this user has no permissions to run the 'info' command\r\n"
		}
		return defaultReplies(args)
	})
	h := startSession(t, fake, nil)
	h.Expect(webaccess.TerminalReady, wait)
	assert.Equal(t, "\"PONG\"\n", run(t, h, "PING"))
}

func TestReadyCheckWaitsWhileLoading(t *testing.T) {
	var infos atomic.Int32
	fake := newFakeRedis(func(args []string) string {
		if strings.EqualFold(args[0], "info") {
			if infos.Add(1) == 1 {
				return bulk("# Persistence\r\nloading:1\r\nloading_eta_seconds:0.05\r\n")
			}
			return ""
		}
		return defaultReplies(args)
	})
	h := startSession(t, fake, nil)
	h.Expect(webaccess.TerminalReady, wait)
	assert.Equal(t, int32(2), infos.Load())
}

// Everything typed goes to the server through the session's Dial: nothing is run, read or written on the
// gateway host, even for input shaped like redis-cli's file options.
func TestInputNeverTouchesTheGatewayHost(t *testing.T) {
	fake := newFakeRedis(defaultReplies)
	h := startSession(t, fake, nil)
	h.Expect(webaccess.TerminalReady, wait)

	dir := t.TempDir()
	target := filepath.Join(dir, "dump.rdb")
	for _, command := range []string{
		"--rdb " + target,
		"--pipe < " + target,
		"!touch " + target,
		"CONFIG SET dir " + dir,
		"SAVE",
	} {
		assert.Contains(t, run(t, h, command), "(error) ERR unknown command")
	}
	_, err := os.Stat(target)
	assert.True(t, os.IsNotExist(err), "a file was created on the gateway host")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries)

	assert.Equal(t, 1, fake.Dials(), "the session opens exactly one connection, through Dial")
	commands := fake.Commands()
	assert.Equal(t, []string{"--rdb", target}, commands[1])
	assert.Equal(t, []string{"!touch", target}, commands[3])
}
