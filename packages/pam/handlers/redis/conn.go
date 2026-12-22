package redis

import (
	"bufio"
	"net"

	"github.com/smallnest/resp3"
)

type RedisConn struct {
	conn   net.Conn
	reader *bufio.Reader
	writer *resp3.Writer
}

func NewRedisConn(conn net.Conn) *RedisConn {
	return &RedisConn{
		conn:   conn,
		reader: bufio.NewReaderSize(conn, 32*1024),
		writer: resp3.NewWriter(conn),
	}
}

func (c *RedisConn) Close() error {
	defer func() { _ = c.conn.Close() }()
	if err := c.writer.Flush(); err != nil {
		return err
	}
	return nil
}

func (c *RedisConn) ReadValue() (*resp3.Value, error) {
	return readValue(c.reader)
}

func (c *RedisConn) Writer() *resp3.Writer {
	return c.writer
}

func (c *RedisConn) WriteValue(value *resp3.Value, flush bool) error {
	_, err := c.writer.WriteString(value.ToRESP3String())
	if err != nil {
		return err
	}
	if !flush {
		return nil
	}
	return c.writer.Flush()
}
