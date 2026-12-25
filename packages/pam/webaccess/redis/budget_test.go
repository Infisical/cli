package redis

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func connectFake(t *testing.T, maxBytes int64, reply func(args []string) string) *redisConn {
	t.Helper()
	fake := newFakeRedis(reply)
	netConn, err := fake.dial(context.Background())
	require.NoError(t, err)
	conn := newRedisConn(netConn, maxBytes)
	t.Cleanup(conn.Close)
	require.NoError(t, readyCheck(context.Background(), conn))
	conn.budget.arm()
	return conn
}

func sized(n int) func(args []string) string {
	return func(args []string) string {
		if strings.EqualFold(args[0], "info") {
			return ""
		}
		return bulk(strings.Repeat("x", n))
	}
}

func get(t *testing.T, conn *redisConn, key string) (any, error) {
	t.Helper()
	conn.budget.arm()
	return conn.do(context.Background(), []string{"get", key}, 5*time.Second)
}

func TestReplyBudget(t *testing.T) {
	t.Run("lets a reply inside the budget through", func(t *testing.T) {
		conn := connectFake(t, 64*1024, sized(1024))
		reply, err := get(t, conn, "k")
		require.NoError(t, err)
		assert.Len(t, reply, 1024)
		assert.False(t, conn.budget.Exceeded())
	})

	t.Run("drops the connection when one reply passes the budget", func(t *testing.T) {
		conn := connectFake(t, 16*1024, sized(512*1024))
		_, err := get(t, conn, "big")
		require.Error(t, err)
		assert.True(t, conn.budget.Exceeded())
		select {
		case <-conn.Closed():
		case <-time.After(5 * time.Second):
			t.Fatal("the connection stayed open after the budget ran out")
		}
	})

	t.Run("stays exceeded after arming again, so the session end can report the reason", func(t *testing.T) {
		conn := connectFake(t, 16*1024, sized(512*1024))
		_, err := get(t, conn, "big")
		require.Error(t, err)
		conn.budget.arm()
		assert.True(t, conn.budget.Exceeded())
	})

	t.Run("applies per reply, so many replies never add up to a trip", func(t *testing.T) {
		conn := connectFake(t, 8*1024, sized(4*1024))
		for i := 0; i < 20; i++ {
			reply, err := get(t, conn, "k")
			require.NoError(t, err)
			assert.Len(t, reply, 4*1024)
		}
		assert.False(t, conn.budget.Exceeded())
	})

	t.Run("does not let the handshake eat the first command's budget", func(t *testing.T) {
		info := "# Server\r\nloading:0\r\n" + strings.Repeat("x", 4*1024) + "\r\n"
		conn := connectFake(t, 8*1024, func(args []string) string {
			if strings.EqualFold(args[0], "info") {
				return bulk(info)
			}
			return bulk(strings.Repeat("x", 6*1024))
		})
		reply, err := get(t, conn, "k")
		require.NoError(t, err)
		assert.Len(t, reply, 6*1024)
		assert.False(t, conn.budget.Exceeded())
	})

	t.Run("gives each session its own counter", func(t *testing.T) {
		first := connectFake(t, 16*1024, sized(512*1024))
		_, err := get(t, first, "big")
		require.Error(t, err)
		assert.True(t, first.budget.Exceeded())
		assert.False(t, newReplyBudget(16*1024).Exceeded())
	})

	t.Run("refuses a bulk length past the budget before reading or allocating it", func(t *testing.T) {
		conn := connectFake(t, 16*1024, func(args []string) string {
			if strings.EqualFold(args[0], "info") {
				return ""
			}
			return "$1073741824\r\n"
		})
		_, err := get(t, conn, "big")
		require.Error(t, err)
		assert.True(t, conn.budget.Exceeded())
	})

	t.Run("refuses an array count past the budget before allocating it", func(t *testing.T) {
		conn := connectFake(t, 16*1024, func(args []string) string {
			if strings.EqualFold(args[0], "info") {
				return ""
			}
			return "*1000000000\r\n"
		})
		_, err := get(t, conn, "big")
		require.Error(t, err)
		assert.True(t, conn.budget.Exceeded())
	})

	t.Run("counts an array of many small elements", func(t *testing.T) {
		conn := connectFake(t, 16*1024, func(args []string) string {
			if strings.EqualFold(args[0], "info") {
				return ""
			}
			return "*10000\r\n" + strings.Repeat(":1\r\n", 10000)
		})
		_, err := get(t, conn, "big")
		require.Error(t, err)
		assert.True(t, conn.budget.Exceeded())
	})
}

func TestRESPReaderRejectsMalformedReplies(t *testing.T) {
	cases := map[string]string{
		"unknown type byte":      "?what\r\n",
		"bare newline":           "+OK\n",
		"bad bulk length":        "$abc\r\n",
		"bulk without CRLF":      "$2\r\nabcd",
		"nesting past the limit": strings.Repeat("*1\r\n", maxReplyDepth+2) + ":1\r\n",
	}
	for name, wire := range cases {
		t.Run(name, func(t *testing.T) {
			reader := newRESPReader(strings.NewReader(wire), newReplyBudget(1<<20))
			_, err := reader.readReply(0)
			require.Error(t, err)
			assert.False(t, reader.budget.Exceeded())
		})
	}
}

func TestRESPReaderReadsLongSimpleLines(t *testing.T) {
	long := strings.Repeat("a", 100*1024)
	reader := newRESPReader(strings.NewReader("-"+long+"\r\n+"+long+"\r\n"), newReplyBudget(1<<20))
	got, err := reader.readReply(0)
	require.NoError(t, err)
	assert.Equal(t, replyError{message: long}, got)
	got, err = reader.readReply(0)
	require.NoError(t, err)
	assert.Equal(t, []byte(long), got)

	reader = newRESPReader(strings.NewReader("+"+long+"\r\n"), newReplyBudget(16*1024))
	_, err = reader.readReply(0)
	require.Error(t, err)
	assert.True(t, reader.budget.Exceeded())
}

func TestRESPReaderParsesRESP2(t *testing.T) {
	wire := "+OK\r\n-ERR bad\r\n:-7\r\n$-1\r\n*-1\r\n$0\r\n\r\n*2\r\n*1\r\n$1\r\na\r\n:2\r\n"
	reader := newRESPReader(strings.NewReader(wire), newReplyBudget(1<<20))
	want := []any{
		[]byte("OK"),
		replyError{message: "ERR bad"},
		float64(-7),
		nil,
		nil,
		[]byte{},
		[]any{[]any{[]byte("a")}, float64(2)},
	}
	for _, expected := range want {
		got, err := reader.readReply(0)
		require.NoError(t, err)
		assert.Equal(t, expected, got)
	}
}
