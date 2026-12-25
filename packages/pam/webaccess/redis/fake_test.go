package redis

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

const fakeInfo = "# Server\r\nloading:0\r\n"

// fakeRedis answers each command with whatever reply returns, in order, the way a real server does. A reply of
// "" sends nothing, and a closeConn reply drops the connection.
type fakeRedis struct {
	mu       sync.Mutex
	commands [][]string
	dials    int
	reply    func(args []string) string
}

const closeConn = "\x00close"

func bulk(s string) string {
	return fmt.Sprintf("$%d\r\n%s\r\n", len(s), s)
}

func newFakeRedis(reply func(args []string) string) *fakeRedis {
	return &fakeRedis{reply: reply}
}

func (f *fakeRedis) dial(ctx context.Context) (net.Conn, error) {
	f.mu.Lock()
	f.dials++
	f.mu.Unlock()
	client, server := net.Pipe()
	go f.serve(server)
	return client, nil
}

func (f *fakeRedis) serve(conn net.Conn) {
	defer conn.Close()
	reader := newRESPReader(conn, newReplyBudget(1<<40))
	for {
		value, err := reader.readReply(0)
		if err != nil {
			return
		}
		elems, _ := value.([]any)
		args := make([]string, len(elems))
		for i, elem := range elems {
			b, _ := elem.([]byte)
			args[i] = string(b)
		}
		f.mu.Lock()
		f.commands = append(f.commands, args)
		f.mu.Unlock()

		if len(args) > 0 && strings.EqualFold(args[0], "quit") {
			_, _ = conn.Write([]byte("+OK\r\n"))
			return
		}
		var out string
		if f.reply != nil {
			out = f.reply(args)
		}
		if out == "" && len(args) > 0 && strings.EqualFold(args[0], "info") {
			out = bulk(fakeInfo)
		}
		if out == closeConn {
			return
		}
		if out != "" {
			if _, err := conn.Write([]byte(out)); err != nil {
				return
			}
		}
	}
}

func (f *fakeRedis) Commands() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]string(nil), f.commands...)
}

func (f *fakeRedis) Dials() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dials
}

func setTimeouts(t *testing.T, command, connect time.Duration) {
	t.Helper()
	prevCommand, prevConnect := commandTimeout, connectTimeout
	commandTimeout, connectTimeout = command, connect
	t.Cleanup(func() { commandTimeout, connectTimeout = prevCommand, prevConnect })
}
