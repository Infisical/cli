package redis

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
)

// Replies are read here rather than with go-redis so they come out as the platform's ioredis gave them (RESP2,
// integers as JavaScript numbers), and so a reply past the read budget is cut off as it arrives, where go-redis reads
// every reply whole and speaks RESP3 by default.

var (
	errReplyTooLarge = errors.New("reply exceeds the read budget")
	errProtocol      = errors.New("protocol error")
)

// A reply's nesting is bounded so a hostile server cannot exhaust the stack while it is parsed or printed.
const maxReplyDepth = 1000

// Only the first maxKeptElements elements of a reply are kept, and the rest read and dropped. Every element after
// the first prints at least three characters, so those kept always print past what the browser is shown, and
// keeping every element of a reply made of tiny ones would take many times the reply's size.
const maxKeptElements = maxReplyBytes

// droppedReply stands in for an element past maxKeptElements.
type droppedReply struct{}

// replyBudget caps the bytes read from the server for one command. It counts everything received after the
// command was sent, the way the platform counted socket chunks, and drops the connection once it runs out, so
// a reply is never held in full however large the server makes it.
type replyBudget struct {
	max       int64
	remaining atomic.Int64
	exceeded  atomic.Bool
}

func newReplyBudget(max int64) *replyBudget {
	b := &replyBudget{max: max}
	b.remaining.Store(max)
	return b
}

func (b *replyBudget) arm() {
	b.remaining.Store(b.max)
}

func (b *replyBudget) Exceeded() bool {
	return b.exceeded.Load()
}

// spend reports false once the budget is gone, and stays false.
func (b *replyBudget) spend(n int64) bool {
	if b.exceeded.Load() {
		return false
	}
	if b.remaining.Add(-n) < 0 {
		b.exceeded.Store(true)
		return false
	}
	return true
}

type budgetReader struct {
	r      io.Reader
	budget *replyBudget
}

func (br *budgetReader) Read(p []byte) (int, error) {
	if br.budget.Exceeded() {
		return 0, errReplyTooLarge
	}
	n, err := br.r.Read(p)
	if n > 0 && !br.budget.spend(int64(n)) {
		return 0, errReplyTooLarge
	}
	return n, err
}

type respReader struct {
	r      *bufio.Reader
	budget *replyBudget
	// The elements of the reply being read so far
	elements int
}

func newRESPReader(r io.Reader, budget *replyBudget) *respReader {
	return &respReader{r: bufio.NewReaderSize(&budgetReader{r: r, budget: budget}, 32*1024), budget: budget}
}

func (rr *respReader) readLine() ([]byte, error) {
	line, err := rr.r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		// A long simple string or error is held in full; the budget reader bounds how long it can get
		long := append([]byte(nil), line...)
		for errors.Is(err, bufio.ErrBufferFull) {
			line, err = rr.r.ReadSlice('\n')
			long = append(long, line...)
		}
		line = long
	}
	if err != nil {
		return nil, err
	}
	if len(line) < 2 || line[len(line)-2] != '\r' {
		return nil, fmt.Errorf("%w: line not terminated by CRLF", errProtocol)
	}
	return line[:len(line)-2], nil
}

// parseRESPNumber accumulates digits in a float, as the platform's parser did, so integers past 2^53 lose
// precision exactly as they did there.
func parseRESPNumber(digits []byte) float64 {
	sign := 1.0
	if len(digits) > 0 && digits[0] == '-' {
		sign = -1
		digits = digits[1:]
	}
	number := 0.0
	for _, c := range digits {
		number = number*10 + float64(int(c)-'0')
	}
	return sign * number
}

func parseLength(digits []byte) (int64, error) {
	n, err := strconv.ParseInt(string(digits), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid length %q", errProtocol, digits)
	}
	return n, nil
}

// readReply reads one RESP2 reply: nil, float64 integers, []byte bulk and simple strings, replyError and []any.
func (rr *respReader) readReply(depth int) (any, error) {
	if depth > maxReplyDepth {
		return nil, fmt.Errorf("%w: reply nested too deeply", errProtocol)
	}
	if depth == 0 {
		rr.elements = 0
	}
	rr.elements++
	keep := rr.elements <= maxKeptElements
	reply, err := rr.readElement(depth, keep)
	if err != nil || keep {
		return reply, err
	}
	return droppedReply{}, nil
}

// readElement reads the element readReply is at, allocating for it only if it is kept.
func (rr *respReader) readElement(depth int, keep bool) (any, error) {
	line, err := rr.readLine()
	if err != nil {
		return nil, err
	}
	if len(line) == 0 {
		return nil, fmt.Errorf("%w: empty reply line", errProtocol)
	}

	body := line[1:]
	switch line[0] {
	case '+':
		return append([]byte(nil), body...), nil
	case '-':
		return replyError{message: decodeUTF8(body)}, nil
	case ':':
		return parseRESPNumber(body), nil
	case '$':
		length, err := parseLength(body)
		if err != nil {
			return nil, err
		}
		if length < 0 {
			return nil, nil
		}
		// Refuse before allocating: a reply this size could never fit the budget
		if length+2 > rr.budget.max {
			rr.budget.exceeded.Store(true)
			return nil, errReplyTooLarge
		}
		if !keep {
			if _, err := rr.r.Discard(int(length)); err != nil {
				return nil, err
			}
			return nil, rr.readCRLF()
		}
		buf := make([]byte, length+2)
		if _, err := io.ReadFull(rr.r, buf); err != nil {
			return nil, err
		}
		if buf[length] != '\r' || buf[length+1] != '\n' {
			return nil, fmt.Errorf("%w: bulk string not terminated by CRLF", errProtocol)
		}
		return buf[:length], nil
	case '*':
		count, err := parseLength(body)
		if err != nil {
			return nil, err
		}
		if count < 0 {
			return nil, nil
		}
		// Each element takes at least three bytes on the wire
		if count*3 > rr.budget.max {
			rr.budget.exceeded.Store(true)
			return nil, errReplyTooLarge
		}
		var elems []any
		if keep {
			elems = make([]any, 0, min(count, 1024))
		}
		for i := int64(0); i < count; i++ {
			elem, err := rr.readReply(depth + 1)
			if err != nil {
				return nil, err
			}
			if _, dropped := elem.(droppedReply); !dropped {
				elems = append(elems, elem)
			}
		}
		return elems, nil
	}
	return nil, fmt.Errorf("%w: got %q as reply type byte", errProtocol, line[0])
}

func (rr *respReader) readCRLF() error {
	cr, err := rr.r.ReadByte()
	if err != nil {
		return err
	}
	lf, err := rr.r.ReadByte()
	if err != nil {
		return err
	}
	if cr != '\r' || lf != '\n' {
		return fmt.Errorf("%w: bulk string not terminated by CRLF", errProtocol)
	}
	return nil
}

func writeCommand(w io.Writer, args []string) error {
	buf := make([]byte, 0, 64)
	buf = append(buf, '*')
	buf = strconv.AppendInt(buf, int64(len(args)), 10)
	buf = append(buf, '\r', '\n')
	for _, arg := range args {
		buf = append(buf, '$')
		buf = strconv.AppendInt(buf, int64(len(arg)), 10)
		buf = append(buf, '\r', '\n')
		buf = append(buf, arg...)
		buf = append(buf, '\r', '\n')
	}
	_, err := w.Write(buf)
	return err
}

// redisConn pipelines commands over one connection. A reader goroutine parses replies in order, so a command
// that timed out keeps its place and its late reply is dropped instead of being taken for the next command's.
// Writes go through their own goroutine because the gateway's proxy reads the next command only after the
// previous reply, so a write behind a blocked command would otherwise stall the session.
type redisConn struct {
	conn    net.Conn
	budget  *replyBudget
	replies chan any
	writes  chan *pendingWrite
	done    chan struct{}
	stop    chan struct{}
	stopped sync.Once
	readErr error

	// replies still owed to commands that stopped waiting; only the session goroutine touches it
	abandoned int
}

const (
	writeQueued int32 = iota
	writeStarted
	writeCancelled
)

type pendingWrite struct {
	args  []string
	state atomic.Int32
}

var (
	errConnectionClosed = errors.New("connection is closed")
	errWriteQueueFull   = errors.New("too many commands are waiting for a reply")
)

func newRedisConn(conn net.Conn, maxWireBytes int64) *redisConn {
	c := &redisConn{
		conn:    conn,
		budget:  newReplyBudget(maxWireBytes),
		replies: make(chan any),
		writes:  make(chan *pendingWrite, 256),
		done:    make(chan struct{}),
		stop:    make(chan struct{}),
	}
	webaccess.Go(c.Close, c.readLoop)
	webaccess.Go(c.Close, c.writeLoop)
	return c
}

func (c *redisConn) readLoop() {
	defer close(c.done)
	defer c.Close()
	reader := newRESPReader(c.conn, c.budget)
	for {
		reply, err := reader.readReply(0)
		if err != nil {
			c.readErr = err
			return
		}
		select {
		case c.replies <- reply:
		case <-c.stop:
			return
		}
	}
}

func (c *redisConn) writeLoop() {
	for {
		select {
		case <-c.stop:
			return
		case w := <-c.writes:
			if !w.state.CompareAndSwap(writeQueued, writeStarted) {
				continue
			}
			if err := writeCommand(c.conn, w.args); err != nil {
				c.Close()
				return
			}
		}
	}
}

// do sends one command and waits up to timeout for its reply.
func (c *redisConn) do(ctx context.Context, args []string, timeout time.Duration) (any, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	w := &pendingWrite{args: args}
	select {
	case c.writes <- w:
	case <-c.done:
		return nil, errConnectionClosed
	default:
		return nil, errWriteQueueFull
	}

	abandon := func() {
		if !w.state.CompareAndSwap(writeQueued, writeCancelled) {
			c.abandoned++
		}
	}

	for {
		select {
		case reply := <-c.replies:
			if c.abandoned > 0 {
				c.abandoned--
				continue
			}
			return reply, nil
		case <-c.done:
			return nil, errConnectionClosed
		case <-timer.C:
			abandon()
			return nil, errCommandTimeout
		case <-ctx.Done():
			abandon()
			return nil, ctx.Err()
		}
	}
}

var errCommandTimeout = errors.New("command timed out")

// quit asks the server to close the connection and waits up to timeout for it, then closes it regardless.
func (c *redisConn) quit(timeout time.Duration) {
	defer c.Close()
	select {
	case c.writes <- &pendingWrite{args: []string{"QUIT"}}:
	default:
		return
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-c.replies:
		case <-c.done:
			return
		case <-timer.C:
			return
		}
	}
}

// Closed is closed once the connection can no longer deliver replies.
func (c *redisConn) Closed() <-chan struct{} {
	return c.done
}

// ReadErr is why the connection stopped, valid once Closed is closed.
func (c *redisConn) ReadErr() error {
	<-c.done
	return c.readErr
}

func (c *redisConn) Close() {
	c.stopped.Do(func() {
		close(c.stop)
		_ = c.conn.Close()
	})
}
