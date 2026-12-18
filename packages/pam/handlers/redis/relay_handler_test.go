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
