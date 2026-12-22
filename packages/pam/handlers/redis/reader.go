package redis

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"

	"github.com/emirpasic/gods/maps/linkedhashmap"
	"github.com/smallnest/resp3"
)

// The longest value a client or server may send, Redis's own default proto-max-bulk-len. resp3.Reader allocates
// whatever length a value announces before reading it, so one past what fits in memory panics or exits the gateway.
const maxValueBytes = 512 << 20

// Far deeper than any reply Redis sends, and shallow enough that a value nested to it can't overflow the stack
const maxValueDepth = 128

var (
	errValueTooLarge  = fmt.Errorf("the value is longer than %d bytes", maxValueBytes)
	errValueTooDeep   = fmt.Errorf("the value nests deeper than %d levels", maxValueDepth)
	errStreamedString = errors.New("streamed strings aren't supported")
)

// readValue reads one RESP2 or RESP3 value into what resp3.Reader would have read, within maxValueBytes and
// maxValueDepth. A string grows only as its bytes arrive.
func readValue(r *bufio.Reader) (*resp3.Value, error) {
	return readValueAt(r, 0)
}

func readValueAt(r *bufio.Reader, depth int) (*resp3.Value, error) {
	if depth > maxValueDepth {
		return nil, errValueTooDeep
	}
	line, err := readLine(r)
	if err != nil {
		return nil, err
	}
	var attrs *linkedhashmap.Map
	if line[0] == resp3.TypeAttribute {
		if attrs, err = readPairs(r, line, depth); err != nil {
			return nil, err
		}
		if line, err = readLine(r); err != nil {
			return nil, err
		}
	}
	if len(line) == len("$EOF:")+40+2 && bytes.HasPrefix(line, resp3.StreamMarkerPrefix) {
		return nil, errStreamedString
	}

	v := &resp3.Value{Type: line[0], Attrs: attrs}
	text := string(line[1 : len(line)-2])
	switch v.Type {
	case resp3.TypeSimpleString:
		v.Str = text
	case resp3.TypeSimpleError:
		v.Err = text
	case resp3.TypeBlobString:
		v.Str, v.NullBulkString, err = readBlob(r, line)
	case resp3.TypeVerbatimString:
		var s string
		var null bool
		s, null, err = readBlob(r, line)
		if err == nil && (null || len(s) < 4) {
			err = resp3.ErrInvalidSyntax
		}
		if err == nil {
			v.Str, v.StrFmt = s[4:], s[:3]
		}
	case resp3.TypeBlobError:
		var null bool
		v.Err, null, err = readBlob(r, line)
		if err == nil && null {
			err = resp3.ErrInvalidSyntax
		}
	case resp3.TypeNumber:
		v.Integer, err = strconv.ParseInt(text, 10, 64)
	case resp3.TypeDouble:
		v.Double, err = strconv.ParseFloat(text, 64)
	case resp3.TypeBigNumber:
		var ok bool
		if v.BigInt, ok = new(big.Int).SetString(text, 10); !ok {
			err = resp3.ErrInvalidSyntax
		}
	case resp3.TypeNull:
		if text != "" {
			err = resp3.ErrInvalidSyntax
		}
	case resp3.TypeBoolean:
		switch text {
		case "t":
			v.Boolean = true
		case "f":
		default:
			err = resp3.ErrInvalidSyntax
		}
	case resp3.TypeArray, resp3.TypeSet, resp3.TypePush:
		v.Elems, err = readElems(r, line, depth)
	case resp3.TypeMap:
		v.KV, err = readPairs(r, line, depth)
	}
	if err != nil {
		return nil, err
	}
	return v, nil
}

// readLine reads through the next CRLF, which ends a line holding at least the type byte.
func readLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(line)+len(chunk) > maxValueBytes {
			return nil, errValueTooLarge
		}
		line = append(line, chunk...)
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
	if len(line) < 3 || line[len(line)-2] != '\r' {
		return nil, resp3.ErrInvalidSyntax
	}
	return line, nil
}

func readCount(line []byte) (int, error) {
	return strconv.Atoi(string(line[1 : len(line)-2]))
}

// readBlob reads the string a blob's header announces, or reports the null bulk string, a length of -1.
func readBlob(r *bufio.Reader, header []byte) (string, bool, error) {
	n, err := readCount(header)
	switch {
	case err != nil:
		return "", false, err
	case n == -1:
		return "", true, nil
	case n < 0:
		return "", false, resp3.ErrInvalidSyntax
	case n > maxValueBytes:
		return "", false, errValueTooLarge
	}
	var data bytes.Buffer
	if _, err := io.CopyN(&data, r, int64(n)+2); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return "", false, err
	}
	b := data.Bytes()
	if b[n] != '\r' || b[n+1] != '\n' {
		return "", false, resp3.ErrInvalidSyntax
	}
	return string(b[:n]), false, nil
}

func readElems(r *bufio.Reader, header []byte, depth int) ([]*resp3.Value, error) {
	n, err := readCount(header)
	if err != nil {
		return nil, err
	}
	var elems []*resp3.Value
	for range n {
		v, err := readValueAt(r, depth+1)
		if err != nil {
			return nil, err
		}
		elems = append(elems, v)
	}
	return elems, nil
}

func readPairs(r *bufio.Reader, header []byte, depth int) (*linkedhashmap.Map, error) {
	n, err := readCount(header)
	if err != nil {
		return nil, err
	}
	pairs := linkedhashmap.New()
	for range n {
		k, err := readValueAt(r, depth+1)
		if err != nil {
			return nil, err
		}
		v, err := readValueAt(r, depth+1)
		if err != nil {
			return nil, err
		}
		pairs.Put(k, v)
	}
	return pairs, nil
}
