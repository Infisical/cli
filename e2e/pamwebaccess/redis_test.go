package pamwebaccess

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	redisproxy "github.com/Infisical/infisical-merge/packages/pam/handlers/redis"
	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	rediswebaccess "github.com/Infisical/infisical-merge/packages/pam/webaccess/redis"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/worker/workertest"
)

const redisWAPassword = "e2e-redis-secret"

type redisWAServer struct {
	host  string
	port  int
	admin *goredis.Client
}

func (r redisWAServer) addr() string {
	return fmt.Sprintf("%s:%d", r.host, r.port)
}

func startRedisWAServer(t *testing.T) redisWAServer {
	t.Helper()
	ctr := startContainer(t, testcontainers.ContainerRequest{
		Image:        "redis:7-alpine",
		ExposedPorts: []string{"6379/tcp"},
		Cmd:          []string{"redis-server", "--requirepass", redisWAPassword, "--save", "", "--appendonly", "no"},
		WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(startupTimeout),
	})
	server := redisWAServer{host: ctr.Host, port: ctr.Port("6379/tcp")}
	server.admin = goredis.NewClient(&goredis.Options{Addr: server.addr(), Password: redisWAPassword})
	t.Cleanup(func() { _ = server.admin.Close() })
	require.NoError(t, server.admin.Ping(context.Background()).Err())
	return server
}

type redisWASession struct {
	*webaccesstest.Harness
	recording *webaccesstest.RecordingLogger
	prompt    string
}

func startRedisWASession(t *testing.T, server redisWAServer, username, password string) *redisWASession {
	t.Helper()
	recording := &webaccesstest.RecordingLogger{}
	proxy := redisproxy.NewRedisProxy(redisproxy.RedisProxyConfig{
		TargetAddr:     server.addr(),
		InjectUsername: username,
		InjectPassword: password,
		SessionID:      "00000000-0000-4000-8000-000000000001",
		SessionLogger:  recording,
	})
	h := workertest.Start(t, webaccesstest.Config{
		ResourceType: session.ResourceTypeRedis,
		Init:         webaccess.Init{ResourceName: "e2e-redis", AccountType: "redis"},
		Credentials: &session.PAMCredentials{
			Host:     server.host,
			Port:     server.port,
			Username: username,
			Password: password,
		},
		Proxy:   proxy.HandleConnection,
		Handler: rediswebaccess.Serve,
	})
	return &redisWASession{Harness: h, recording: recording, prompt: fmt.Sprintf("%s:%d> ", server.host, server.port)}
}

func (s *redisWASession) run(t *testing.T, command string) string {
	t.Helper()
	s.Send(webaccess.TerminalClientMessage{Type: webaccess.TerminalClientInput, Data: command})
	msg := s.Expect(webaccess.TerminalOutput, stepTimeout)
	assert.Equal(t, s.prompt, msg.String("prompt"))
	return msg.String("data")
}

func TestRedisWebAccessCommands(t *testing.T) {
	server := startRedisWAServer(t)
	ctx := context.Background()
	require.NoError(t, server.admin.Set(ctx, "big", strings.Repeat("y", 300*1024), 0).Err())

	s := startRedisWASession(t, server, "", redisWAPassword)
	ready := s.Expect(webaccess.TerminalReady, stepTimeout)
	assert.Equal(t, "Connected to e2e-redis as default\n\n", ready.String("data"))
	assert.Equal(t, s.prompt, ready.String("prompt"))

	steps := []struct{ command, want string }{
		{"PING", "\"PONG\"\n"},
		{`SET greeting "hello world"`, "\"OK\"\n"},
		{"GET greeting", "\"hello world\"\n"},
		{"get missing", "(nil)\n"},
		{`SET quoted "say \"hi\"\tnow\\done"`, "\"OK\"\n"},
		{"GET quoted", "\"say \\\"hi\\\"\tnow\\\\done\"\n"},
		{`SET 'single key' 'it\'s \n raw'`, "\"OK\"\n"},
		{"GET 'single key'", "\"it's \\\\n raw\"\n"},
		{`SET multi "line1\nline2\r\nline3"`, "\"OK\"\n"},
		{"GET multi", "\"line1\nline2\nline3\"\n"},
		{`SET hex "\x41\x1b[2J"`, "\"OK\"\n"},
		{"GET hex", "\"A\\x1b[2J\"\n"},
		{`SET unicode "héllo 世界 😀"`, "\"OK\"\n"},
		{"GET unicode", "\"héllo 世界 😀\"\n"},
		{"STRLEN unicode", "(integer) 18\n"},
		{"INCR counter", "(integer) 1\n"},
		{"INCRBY counter -5", "(integer) -4\n"},
		{"SET huge 9223372036854775806", "\"OK\"\n"},
		{"INCR huge", "(integer) 9223372036854778000\n"},
		{"RPUSH list a b c", "(integer) 3\n"},
		{"LRANGE list 0 -1", "1) \"a\"\n2) \"b\"\n3) \"c\"\n"},
		{"LRANGE nothing 0 -1", "(empty array)\n"},
		{"HSET hash f1 v1 f2 v2", "(integer) 2\n"},
		{"HGETALL hash", "1) \"f1\"\n2) \"v1\"\n3) \"f2\"\n4) \"v2\"\n"},
		{"HGET hash f2", "\"v2\"\n"},
		{"SADD set only", "(integer) 1\n"},
		{"SMEMBERS set", "1) \"only\"\n"},
		{"SCARD set", "(integer) 1\n"},
		{"ZADD zset 1 one 2.5 two", "(integer) 2\n"},
		{"ZRANGE zset 0 -1 WITHSCORES", "1) \"one\"\n2) \"1\"\n3) \"two\"\n4) \"2.5\"\n"},
		{"ZSCORE zset nobody", "(nil)\n"},
		{"MGET greeting missing counter", "1) \"hello world\"\n2) (nil)\n3) \"-4\"\n"},
		{"LPUSH greeting x", "(error) WRONGTYPE Operation against a key holding the wrong kind of value\n"},
		{"NOTACOMMAND a", "(error) ERR unknown command 'NOTACOMMAND', with args beginning with: 'a' \n"},
		{"XADD stream 1-1 field value", "\"1-1\"\n"},
		{"XADD stream 2-1 a 1 b 2", "\"2-1\"\n"},
		{"XRANGE stream - +", "1) 1) \"1-1\"\n   2) 1) \"field\"\n      2) \"value\"\n2) 1) \"2-1\"\n   2) 1) \"a\"\n      2) \"1\"\n      3) \"b\"\n      4) \"2\"\n"},
		{"MULTI", "\"OK\"\n"},
		{"SET txkey 1", "\"QUEUED\"\n"},
		{"LPUSH txkey x", "\"QUEUED\"\n"},
		{"EXEC", "1) \"OK\"\n2) (error) WRONGTYPE Operation against a key holding the wrong kind of value\n"},
		{`EVAL "return {1, {'a', {2}}, redis.error_reply('bad')}" 0`, "1) (integer) 1\n2) 1) \"a\"\n   2) 1) (integer) 2\n3) (error) ERR bad\n"},
		{"AUTH whatever", "\"OK\"\n"},
		{"", ""},
		{"   ", ""},
	}
	for _, step := range steps {
		assert.Equal(t, step.want, s.run(t, step.command), step.command)
	}

	info := s.run(t, "COMMAND INFO get")
	assert.True(t, strings.HasPrefix(info, "1) 1) \"get\"\n"), info)
	assert.Contains(t, info, "   2) (integer) 2\n")

	for _, command := range []string{"SUBSCRIBE ch", "psubscribe *", "MONITOR", "hello 3", "RESET", "SELECT 1", "CLIENT LIST", "ssubscribe x", "sunsubscribe", "unsubscribe", "punsubscribe"} {
		name := strings.ToUpper(strings.Fields(command)[0])
		assert.Equal(t, "(error) "+name+" is not supported in web access, use the Infisical CLI for this\n", s.run(t, command))
	}

	big := s.run(t, "GET big")
	assert.Equal(t, `"`+strings.Repeat("y", 256*1024-1)+"\n(reply truncated at 256KB)\n", big)
	assert.Equal(t, "\"PONG\"\n", s.run(t, "PING"), "the connection stays usable after a truncated reply")

	s.Send(webaccess.TerminalClientMessage{Type: webaccess.TerminalClientInput, Data: "quit"})
	end := s.Expect(webaccess.TerminalSessionEnd, stepTimeout)
	assert.Equal(t, string(webaccess.SessionEndUserQuit), end.String("reason"))
	require.NoError(t, s.WaitClosed(stepTimeout))

	inputs := strings.Join(s.recording.Inputs(), "\n")
	for _, recorded := range []string{
		`"cmd":["SET","greeting","hello world"]`,
		`"cmd":["HGETALL","hash"]`,
		`"cmd":["XRANGE","stream","-","+"]`,
		`"cmd":["EXEC"]`,
		`"cmd":["GET","big"]`,
	} {
		assert.Contains(t, inputs, recorded)
	}
	assert.NotContains(t, inputs, "SUBSCRIBE", "blocked commands never reach the proxy")
	assert.NotContains(t, inputs, "MONITOR")
}

func TestRedisWebAccessACLUser(t *testing.T) {
	server := startRedisWAServer(t)
	require.NoError(t, server.admin.Do(context.Background(), "ACL", "SETUSER", "app", "on", ">app-pass", "~app:*", "+@all", "-info").Err())

	s := startRedisWASession(t, server, "app", "app-pass")
	assert.Equal(t, "Connected to e2e-redis as app\n\n", s.Expect(webaccess.TerminalReady, stepTimeout).String("data"))
	assert.Equal(t, "\"OK\"\n", s.run(t, "SET app:key v"))
	assert.Contains(t, s.run(t, "GET other"), "(error) NOPERM")
	assert.Equal(t, "\"app\"\n", s.run(t, "ACL WHOAMI"))
}

func TestRedisWebAccessIdleSessionStaysOpen(t *testing.T) {
	server := startRedisWAServer(t)
	s := startRedisWASession(t, server, "", redisWAPassword)
	s.Expect(webaccess.TerminalReady, stepTimeout)

	// Longer than the proxy's read deadline, which it renews each time one passes
	time.Sleep(6 * time.Second)
	assert.Equal(t, "\"PONG\"\n", s.run(t, "PING"))
}

func TestRedisWebAccessReplyTooLarge(t *testing.T) {
	server := startRedisWAServer(t)
	require.NoError(t, server.admin.Set(context.Background(), "huge", strings.Repeat("z", 9*1024*1024), 0).Err())

	s := startRedisWASession(t, server, "", redisWAPassword)
	s.Expect(webaccess.TerminalReady, stepTimeout)
	assert.Equal(t, "(integer) 9437184\n", s.run(t, "STRLEN huge"))

	s.Send(webaccess.TerminalClientMessage{Type: webaccess.TerminalClientInput, Data: "GET huge"})
	end := s.Expect(webaccess.TerminalSessionEnd, stepTimeout)
	assert.Equal(t, string(webaccess.SessionEndReplyTooLarge), end.String("reason"))
	require.NoError(t, s.WaitClosed(stepTimeout))
}

func TestRedisWebAccessCommandTimeout(t *testing.T) {
	server := startRedisWAServer(t)
	s := startRedisWASession(t, server, "", redisWAPassword)
	s.Expect(webaccess.TerminalReady, stepTimeout)

	started := time.Now()
	s.Send(webaccess.TerminalClientMessage{Type: webaccess.TerminalClientInput, Data: "BLPOP nothing 33"})
	msg := s.Expect(webaccess.TerminalOutput, 40*time.Second)
	assert.Equal(t, "(error) command timed out after 30s\n", msg.String("data"))
	assert.GreaterOrEqual(t, time.Since(started), 30*time.Second)

	s.Send(webaccess.TerminalClientMessage{Type: webaccess.TerminalClientInput, Data: "ECHO after"})
	msg = s.Expect(webaccess.TerminalOutput, stepTimeout)
	assert.Equal(t, "\"after\"\n", msg.String("data"), "the late BLPOP reply is dropped, not shown for the next command")
	assert.Equal(t, "\"PONG\"\n", s.run(t, "PING"))
}

func TestRedisWebAccessConnectionKilled(t *testing.T) {
	server := startRedisWAServer(t)
	s := startRedisWASession(t, server, "", redisWAPassword)
	s.Expect(webaccess.TerminalReady, stepTimeout)
	assert.Equal(t, "\"PONG\"\n", s.run(t, "PING"))

	killed, err := server.admin.Do(context.Background(), "CLIENT", "KILL", "TYPE", "normal", "SKIPME", "yes").Int()
	require.NoError(t, err)
	require.GreaterOrEqual(t, killed, 1)

	// The proxy notices the dead server connection when it next relays a command
	s.Send(webaccess.TerminalClientMessage{Type: webaccess.TerminalClientInput, Data: "PING"})
	assert.Empty(t, s.Drain(stepTimeout), "the platform reports a lost connection itself")
	require.NoError(t, s.WaitClosed(stepTimeout))
}

func TestRedisWebAccessSetupFailures(t *testing.T) {
	server := startRedisWAServer(t)

	t.Run("wrong password", func(t *testing.T) {
		s := startRedisWASession(t, server, "", "not-the-password")
		msg := s.Expect(webaccess.TerminalOutput, stepTimeout)
		assert.Equal(t, "Failed to connect: Redis connection closed before ready\n", msg.String("data"))
		requireSetupFailed(t, s.Harness)
	})

	t.Run("no password injected", func(t *testing.T) {
		s := startRedisWASession(t, server, "", "")
		msg := s.Expect(webaccess.TerminalOutput, stepTimeout)
		assert.Equal(t, "Failed to connect: Ready check failed: NOAUTH Authentication required.\n", msg.String("data"))
		requireSetupFailed(t, s.Harness)
	})
}

func TestRedisWebAccessControlQuit(t *testing.T) {
	server := startRedisWAServer(t)
	s := startRedisWASession(t, server, "", redisWAPassword)
	s.Expect(webaccess.TerminalReady, stepTimeout)

	s.SendRaw([]byte(`{"type":"resize","cols":80,"rows":24}`))
	assert.Equal(t, "Invalid message format\n", s.Expect(webaccess.TerminalOutput, stepTimeout).String("data"))

	s.Send(webaccess.TerminalClientMessage{Type: webaccess.TerminalClientControl, Data: "clear-buffer"})
	s.Send(webaccess.TerminalClientMessage{Type: webaccess.TerminalClientControl, Data: "quit"})
	end := s.Expect(webaccess.TerminalSessionEnd, stepTimeout)
	assert.Equal(t, string(webaccess.SessionEndUserQuit), end.String("reason"))
	require.NoError(t, s.WaitClosed(stepTimeout))
}

// Commands that would make redis-cli read or write local files are just commands to the server here.
func TestRedisWebAccessInputStaysOnTheServer(t *testing.T) {
	server := startRedisWAServer(t)
	s := startRedisWASession(t, server, "", redisWAPassword)
	s.Expect(webaccess.TerminalReady, stepTimeout)

	dir := t.TempDir()
	assert.Contains(t, s.run(t, "--rdb "+dir+"/dump.rdb"), "(error) ERR unknown command '--rdb'")
	assert.Contains(t, s.run(t, "CONFIG SET dir "+dir), "(error) ")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries)
}
