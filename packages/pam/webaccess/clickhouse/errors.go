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

	const exception = "Exception: "
	for i := 0; i < len(body); i++ {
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
		code := body[after:digitsEnd]

		// Both quantifiers are greedy, so the last "Exception: " and then the last "(TYPE)" that fit win
		for searchEnd := len(body); searchEnd > digitsEnd; {
			e := strings.LastIndex(body[digitsEnd:searchEnd], exception)
			if e == -1 {
				break
			}
			e += digitsEnd
			messageStart := e + len(exception)
			for k := len(body) - 1; k >= messageStart+1; k-- {
				if body[k] != '(' {
					continue
				}
				if errType, ok := typeAt(k + 1); ok {
					return &serverError{message: body[messageStart:k], code: code, errType: errType, parsed: true}
				}
			}
			searchEnd = e + len(exception) - 1
		}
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
