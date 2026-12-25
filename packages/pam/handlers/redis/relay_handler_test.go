package redis

import (
	"bufio"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/stretchr/testify/require"
)

func TestRelayEndsWhenCancelledWhileACommandAwaitsItsReply(t *testing.T) {
	client, clientSide := net.Pipe()
	server, serverSide := net.Pipe()
	defer client.Close()
	defer server.Close()

	ctx, cancel := context.WithCancel(context.Background())
	handled := make(chan error, 1)
	go func() {
		handled <- NewRelayHandler(NewRedisConn(clientSide), NewRedisConn(serverSide), &webaccesstest.RecordingLogger{}).Handle(ctx)
	}()

	// A driver closing its connection sends QUIT, and the session ends before the server answers
	_, err := io.WriteString(client, "*1\r\n$4\r\nQUIT\r\n")
	require.NoError(t, err)
	forwarded := make([]byte, len("*1\r\n$4\r\nQUIT\r\n"))
	_, err = io.ReadFull(bufio.NewReader(server), forwarded)
	require.NoError(t, err)
	require.Equal(t, "*1\r\n$4\r\nQUIT\r\n", string(forwarded))
	cancel()

	select {
	case err := <-handled:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(10 * time.Second):
		t.Fatal("the relay kept waiting for a reply after its context ended")
	}
}

type relayEnds struct {
	client, server *bufio.ReadWriter
	clientConn     net.Conn
	handled        chan error
}

// startRelay runs the relay between a client and a server the test plays.
func startRelay(t *testing.T) *relayEnds {
	t.Helper()
	client, clientSide := net.Pipe()
	server, serverSide := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		client.Close()
		server.Close()
	})
	for _, conn := range []net.Conn{client, server} {
		require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	}
	ends := &relayEnds{
		client:     bufio.NewReadWriter(bufio.NewReader(client), bufio.NewWriter(client)),
		server:     bufio.NewReadWriter(bufio.NewReader(server), bufio.NewWriter(server)),
		clientConn: client,
		handled:    make(chan error, 1),
	}
	go func() {
		ends.handled <- NewRelayHandler(NewRedisConn(clientSide), NewRedisConn(serverSide), &webaccesstest.RecordingLogger{}).Handle(ctx)
	}()
	return ends
}

func send(t *testing.T, w *bufio.ReadWriter, data string) {
	t.Helper()
	_, err := w.WriteString(data)
	require.NoError(t, err)
	require.NoError(t, w.Flush())
}

func expect(t *testing.T, r *bufio.ReadWriter, data string) {
	t.Helper()
	got := make([]byte, len(data))
	_, err := io.ReadFull(r, got)
	require.NoError(t, err)
	require.Equal(t, data, string(got))
}

func (e *relayEnds) command(t *testing.T, command, reply string) {
	t.Helper()
	send(t, e.client, command)
	expect(t, e.server, command)
	send(t, e.server, reply)
	expect(t, e.client, reply)
}

func (e *relayEnds) ended(t *testing.T) error {
	t.Helper()
	select {
	case err := <-e.handled:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the relay is still running")
		return nil
	}
}

func TestRelayEndsOnAValueTooLongToHold(t *testing.T) {
	t.Run("from the server", func(t *testing.T) {
		e := startRelay(t)
		send(t, e.client, "*2\r\n$3\r\nGET\r\n$1\r\nk\r\n")
		expect(t, e.server, "*2\r\n$3\r\nGET\r\n$1\r\nk\r\n")
		send(t, e.server, "$9223372036854775807\r\n")
		require.ErrorIs(t, e.ended(t), errValueTooLarge)
	})
	t.Run("from the client", func(t *testing.T) {
		e := startRelay(t)
		send(t, e.client, "*1\r\n$9223372036854775807\r\n")
		require.ErrorIs(t, e.ended(t), errValueTooLarge)
	})
}

// The relay writes a reply and a push that follows it from two goroutines
func TestRelayWritesRepliesAndPushesWhole(t *testing.T) {
	e := startRelay(t)
	push := ">3\r\n$7\r\nmessage\r\n$4\r\nnews\r\n$2\r\nhi\r\n"
	for range 200 {
		send(t, e.client, "*1\r\n$4\r\nPING\r\n")
		expect(t, e.server, "*1\r\n$4\r\nPING\r\n")
		send(t, e.server, "+PONG\r\n"+push)
		var got []string
		for range 2 {
			v, err := readValue(e.client.Reader)
			require.NoError(t, err)
			got = append(got, v.ToRESP3String())
		}
		require.ElementsMatch(t, []string{"+PONG\r\n", push}, got)
	}
}

// A RESP2 pubsub message is an array that starts with "message", and so is a list that holds that word first
func TestRelayTellsPubSubMessagesFromReplies(t *testing.T) {
	e := startRelay(t)
	lrange := "*4\r\n$6\r\nLRANGE\r\n$1\r\nk\r\n$1\r\n0\r\n$2\r\n-1\r\n"
	list := "*2\r\n$7\r\nmessage\r\n$5\r\nhello\r\n"
	e.command(t, lrange, list)
	e.command(t, "*1\r\n$4\r\nPING\r\n", "+PONG\r\n")

	e.command(t, "*2\r\n$9\r\nSUBSCRIBE\r\n$4\r\nnews\r\n", "*3\r\n$9\r\nsubscribe\r\n$4\r\nnews\r\n:1\r\n")
	message := "*3\r\n$7\r\nmessage\r\n$4\r\nnews\r\n$2\r\nhi\r\n"
	send(t, e.server, message)
	expect(t, e.client, message)
	e.command(t, "*2\r\n$11\r\nUNSUBSCRIBE\r\n$4\r\nnews\r\n", "*3\r\n$11\r\nunsubscribe\r\n$4\r\nnews\r\n:0\r\n")

	e.command(t, lrange, list)
}

// Only the server's answer to a subscribe or unsubscribe command says a RESP2 connection is subscribed
func TestRelayTellsSubscriptionsFromRepliesThatLookLikeThem(t *testing.T) {
	lrange := "*4\r\n$6\r\nLRANGE\r\n$1\r\nk\r\n$1\r\n0\r\n$2\r\n-1\r\n"
	list := "*2\r\n$7\r\nmessage\r\n$5\r\nhello\r\n"
	t.Run("a script's reply", func(t *testing.T) {
		e := startRelay(t)
		e.command(t, "*3\r\n$4\r\nEVAL\r\n$1\r\nx\r\n$1\r\n0\r\n", "*3\r\n$9\r\nsubscribe\r\n$4\r\nnews\r\n:1\r\n")
		e.command(t, lrange, list)
		e.command(t, "*1\r\n$4\r\nPING\r\n", "+PONG\r\n")
	})
	// RESP3 sends pubsub messages as pushes, so a subscribed connection still gets its arrays as replies
	t.Run("a RESP3 subscription", func(t *testing.T) {
		e := startRelay(t)
		e.command(t, "*2\r\n$9\r\nSUBSCRIBE\r\n$4\r\nnews\r\n", ">3\r\n$9\r\nsubscribe\r\n$4\r\nnews\r\n:1\r\n")
		e.command(t, lrange, list)
		e.command(t, "*1\r\n$4\r\nPING\r\n", "+PONG\r\n")
	})
}
