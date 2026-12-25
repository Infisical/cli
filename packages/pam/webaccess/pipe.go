package webaccess

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

const (
	pipeChunkBytes = 32 * 1024
	// Up to 2 MB the proxy sent waits here for the driver. Proxies expect a socket, whose kernel buffer lets
	// them write while the driver is busy elsewhere; an unbuffered pipe would stall a proxy writing, say, the
	// server's goodbye to an idle driver, and the proxy would never notice the server had gone.
	pipeBufferedChunks = 64
)

// ServedConn is the client end of a connection to a resource proxy. Done closes once the proxy has stopped
// serving it, which is how a dialect learns that the database dropped an idle connection: the driver itself
// only notices on its next read.
type ServedConn struct {
	net.Conn
	done     chan struct{}
	doneOnce sync.Once

	chunks  chan []byte
	pending []byte
	readErr error

	mu               sync.Mutex
	readDeadline     time.Time
	deadlineChanged  chan struct{}
	closeOnce        sync.Once
	closed           chan struct{}
	closedByOwnerErr error
}

// NewServedConn wraps the client end of a connection that a resource proxy serves and closes when it stops.
// It keeps reading ahead, so Done closes as soon as the proxy closes its end even while the driver is idle.
func NewServedConn(client net.Conn) *ServedConn {
	c := &ServedConn{
		Conn:            client,
		done:            make(chan struct{}),
		chunks:          make(chan []byte, pipeBufferedChunks),
		deadlineChanged: make(chan struct{}),
		closed:          make(chan struct{}),
	}
	Go(func() { _ = c.Close() }, c.fill)
	return c
}

func (c *ServedConn) fill() {
	defer c.markDone()
	defer close(c.chunks)
	for {
		buf := make([]byte, pipeChunkBytes)
		n, err := c.Conn.Read(buf)
		if n > 0 {
			select {
			case c.chunks <- buf[:n]:
			case <-c.closed:
				return
			}
		}
		if err != nil {
			c.mu.Lock()
			c.readErr = err
			c.mu.Unlock()
			return
		}
	}
}

func (c *ServedConn) Done() <-chan struct{} {
	return c.done
}

func (c *ServedConn) markDone() {
	c.doneOnce.Do(func() { close(c.done) })
}

func (c *ServedConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	select {
	case <-c.closed:
		return 0, io.EOF
	default:
	}
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	for {
		c.mu.Lock()
		deadline, changed := c.readDeadline, c.deadlineChanged
		c.mu.Unlock()

		var timeout <-chan time.Time
		var timer *time.Timer
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(remaining)
			timeout = timer.C
		}
		stop := func() {
			if timer != nil {
				timer.Stop()
			}
		}

		select {
		case <-c.closed:
			stop()
			return 0, io.EOF
		case chunk, ok := <-c.chunks:
			stop()
			if !ok {
				c.mu.Lock()
				err := c.readErr
				c.mu.Unlock()
				if err == nil || err == io.ErrClosedPipe || errors.Is(err, net.ErrClosed) {
					err = io.EOF
				}
				return 0, err
			}
			n := copy(p, chunk)
			c.pending = chunk[n:]
			return n, nil
		case <-timeout:
			return 0, os.ErrDeadlineExceeded
		case <-changed:
			stop()
		}
	}
}

func (c *ServedConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	close(c.deadlineChanged)
	c.deadlineChanged = make(chan struct{})
	c.mu.Unlock()
	return nil
}

func (c *ServedConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.Conn.SetWriteDeadline(t)
}

func (c *ServedConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.closedByOwnerErr = c.Conn.Close()
	})
	return c.closedByOwnerErr
}

// PipeDial returns a Dial that hands each connection to serve on its own goroutine. A connection lives until
// either end closes it or sessionCtx ends: the context passed to Dial only bounds connecting, and a driver
// usually cancels it once connected.
func PipeDial(sessionCtx context.Context, serve func(ctx context.Context, conn net.Conn) error, onServeError func(error)) func(ctx context.Context) (net.Conn, error) {
	return func(dialCtx context.Context) (net.Conn, error) {
		if err := dialCtx.Err(); err != nil {
			return nil, err
		}
		client, server := net.Pipe()
		conn := NewServedConn(client)
		Go(func() { _ = server.Close() }, func() {
			defer conn.markDone()
			defer server.Close()
			if err := serve(sessionCtx, server); err != nil && onServeError != nil {
				onServeError(err)
			}
		})
		return conn, nil
	}
}

// ConnDone returns the channel that closes when the proxy stops serving conn, or nil for a connection that
// does not say.
func ConnDone(conn net.Conn) <-chan struct{} {
	if served, ok := conn.(interface{ Done() <-chan struct{} }); ok {
		return served.Done()
	}
	return nil
}
