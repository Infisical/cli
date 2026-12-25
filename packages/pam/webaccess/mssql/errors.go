package mssql

import (
	"errors"
	"fmt"
	"strings"
)

// serverMessage is an ERROR or INFO token.
type serverMessage struct {
	Message    string
	Number     int32
	State      uint8
	Class      uint8
	ServerName string
	ProcName   string
	LineNumber int32
}

const (
	codeRequest = "EREQUEST"
	codeCancel  = "ECANCEL"
	codeTimeout = "ETIMEOUT"
	codeUnknown = "UNKNOWN"
	codeSocket  = "ESOCKET"
	codeLogin   = "ELOGIN"
)

// requestError is what tedious raised for a request: a server error carries its number, class and state, anything
// else a code.
type requestError struct {
	message string
	code    string
	server  *serverMessage
}

func (e *requestError) Error() string {
	return e.message
}

func newServerError(token serverMessage) *requestError {
	return &requestError{message: token.Message, code: codeRequest, server: &token}
}

// aggregateError is what tedious raised when a request drew more than one server error. Its own message is empty.
type aggregateError struct {
	errs []*requestError
}

func (e *aggregateError) Error() string {
	return ""
}

var (
	errCanceled = &requestError{message: "Canceled.", code: codeCancel}
	errUnknown  = &requestError{message: "An unknown error has occurred.", code: codeUnknown}
)

// errorFields words an error the way extractMssqlErrorFields did: every server error's message, and the first one's
// number, class and state as the detail.
func errorFields(err error) (message, detail string) {
	var list []error
	var agg *aggregateError
	if errors.As(err, &agg) {
		for _, e := range agg.errs {
			list = append(list, e)
		}
	} else {
		list = []error{err}
	}

	var messages []string
	for _, e := range list {
		if e != nil && e.Error() != "" {
			messages = append(messages, e.Error())
		}
	}

	var first *requestError
	for _, e := range list {
		var re *requestError
		if errors.As(e, &re) && re.server != nil {
			first = re
			break
		}
	}
	if first == nil && len(list) > 0 {
		errors.As(list[0], &first)
	}
	if first != nil {
		if first.server != nil {
			detail = fmt.Sprintf("Msg %d, Level %d, State %d", first.server.Number, first.server.Class, first.server.State)
		} else {
			detail = first.code
		}
	}
	return strings.Join(messages, "\n"), detail
}
