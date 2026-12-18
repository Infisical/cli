package webaccess

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestServedConnClosedWithUnreadDataEndsItsReads(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	conn := NewServedConn(client)

	// More than the read-ahead holds, so it is left waiting to queue a chunk when the connection closes
	go func() {
		chunk := make([]byte, pipeChunkBytes)
		for {
			if _, err := server.Write(chunk); err != nil {
				return
			}
		}
	}()
	require.Eventually(t, func() bool { return len(conn.chunks) == pipeBufferedChunks }, time.Second, time.Millisecond)

	require.NoError(t, conn.Close())

	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, pipeChunkBytes)
		for {
			if _, err := conn.Read(buf); err != nil {
				readErr <- err
				return
			}
		}
	}()
	select {
	case err := <-readErr:
		require.ErrorIs(t, err, io.EOF)
	case <-time.After(time.Second):
		t.Fatal("a read after Close never returned")
	}
	select {
	case <-conn.Done():
	case <-time.After(time.Second):
		t.Fatal("Done never closed")
	}
}
