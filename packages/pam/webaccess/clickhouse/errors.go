package clickhouse

import (
	"errors"
	"net/url"
	"strings"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
)

const unreachableMessage = "Could not reach ClickHouse through the gateway. Check that the account's host and port are correct and that the gateway can reach them."

// serverError is ClickHouse answering a request with a failure, as opposed to the request not getting through.
type serverError struct {
	message string
	code    string
	errType string
	parsed  bool
}

func (e *serverError) Error() string {
	return e.message
}

func (e *serverError) detail() string {
	if !e.parsed {
		return ""
	}
	if e.errType != "" {
		return e.errType + " (code " + e.code + ")"
	}
	return "Code " + e.code
}

// transportError is a request that did not get an answer through the gateway's proxy.
type transportError struct {
	err error
}

func (e *transportError) Error() string {
	return e.err.Error()
}

func (e *transportError) Unwrap() error {
	return e.err
}

func newTransportError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	return &transportError{err: err}
}

func isTransportError(err error) bool {
	var te *transportError
	return errors.As(err, &te)
}

func isUpper(c byte) bool {
	return c >= 'A' && c <= 'Z'
}

func isTypeChar(c byte) bool {
	return isUpper(c) || isDigit(c) || c == '_'
}

// parseServerError reads an error body the way the platform's ClickHouse client did, with the regular expression
// /(Code|Error): (?<code>\d+).*Exception: (?<message>.+)\((?<type>(?=.+[A-Z]{3})[A-Z0-9_]+?)\)/s, whose lookahead
// RE2 cannot express. A body it does not match becomes the message whole.
//
// Backtracking would try every "Exception: " after every code against every "(", which takes seconds on a body that
// repeats them. Where the "(TYPE)" can sit depends on neither, so it is found once: the greedy message ends at the last
// one, the greedy ".*" takes the last "Exception: " before it, and the first code is the only one that can reach that.
func parseServerError(body string) *serverError {
	lastUpperRun := -1
	for r := len(body) - 3; r >= 0; r-- {
		if isUpper(body[r]) && isUpper(body[r+1]) && isUpper(body[r+2]) {
			lastUpperRun = r
			break
		}
	}

	typeAt := func(p int) (string, bool) {
		if lastUpperRun < p+1 {
			return "", false
		}
		q := p
		for q < len(body) && isTypeChar(body[q]) {
			q++
		}
		if q == p || q >= len(body) || body[q] != ')' {
			return "", false
		}
		return body[p:q], true
	}

	typeOpen, errType := -1, ""
	for k := len(body) - 1; k >= 1; k-- {
		if body[k] != '(' {
			continue
		}
		if t, ok := typeAt(k + 1); ok {
			typeOpen, errType = k, t
			break
		}
	}
	if typeOpen == -1 {
		return &serverError{message: body}
	}

	const exception = "Exception: "
	exceptionAt := strings.LastIndex(body[:typeOpen-1], exception)
	if exceptionAt == -1 {
		return &serverError{message: body}
	}

	for i := 0; i < exceptionAt; i++ {
		var after int
		switch {
		case strings.HasPrefix(body[i:], "Code: "):
			after = i + len("Code: ")
		case strings.HasPrefix(body[i:], "Error: "):
			after = i + len("Error: ")
		default:
			continue
		}
		digitsEnd := after
		for digitsEnd < len(body) && isDigit(body[digitsEnd]) {
			digitsEnd++
		}
		if digitsEnd == after {
			continue
		}
		if digitsEnd > exceptionAt {
			break
		}
		return &serverError{message: body[exceptionAt+len(exception) : typeOpen], code: body[after:digitsEnd], errType: errType, parsed: true}
	}
	return &serverError{message: body}
}

// errorFields is what the platform's clickhouseErrorFields made of a failure.
func errorFields(err error) (message, detail string) {
	var se *serverError
	if errors.As(err, &se) {
		return se.message, se.detail()
	}
	return err.Error(), ""
}

func metadataError(err error) *webaccess.QueryError {
	message, detail := errorFields(err)
	return &webaccess.QueryError{Message: message, Detail: detail}
}
