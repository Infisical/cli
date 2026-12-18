package mysql

import (
	"context"
	"errors"
	"net"
	"os"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	gomysql "github.com/go-mysql-org/go-mysql/mysql"
)

// The messages mysql2 gave for failures that are not the server's, which the platform showed as they were.
const (
	connectionLostMessage   = "Connection lost: The server closed the connection."
	connectionLostCode      = "PROTOCOL_CONNECTION_LOST"
	connectTimeoutMessage   = "connect ETIMEDOUT"
	connectTimeoutCode      = "ETIMEDOUT"
	closedConnectionMessage = "Can't add new command when connection is in closed state"
)

var errConnectionClosed = errors.New(closedConnectionMessage)

// asServerError finds the server's error packet behind err, which the driver may have wrapped without Unwrap.
func asServerError(err error) *gomysql.MyError {
	for err != nil {
		var myErr *gomysql.MyError
		if errors.As(err, &myErr) {
			return myErr
		}
		causer, ok := err.(interface{ Cause() error })
		if !ok {
			return nil
		}
		next := causer.Cause()
		if next == err {
			return nil
		}
		err = next
	}
	return nil
}

// describeError returns the message and code mysql2 would have reported for err: a server error's own message
// and the symbolic name of its number, or the driver's wording for a connection that failed.
func describeError(err error) (message, code string) {
	if myErr := asServerError(err); myErr != nil {
		return myErr.Message, errorCodeNames[myErr.Code]
	}
	if errors.Is(err, errConnectionClosed) {
		return closedConnectionMessage, ""
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) ||
		(errors.As(err, &netErr) && netErr.Timeout()) {
		return connectTimeoutMessage, connectTimeoutCode
	}
	return connectionLostMessage, connectionLostCode
}

// isFatal reports whether err left the connection unusable: anything but an error the server answered with.
func isFatal(err error) bool {
	return asServerError(err) == nil
}

func queryError(err error, transactionOpen bool) *webaccess.QueryError {
	message, code := describeError(err)
	return &webaccess.QueryError{Message: message, Detail: code, TransactionOpen: transactionOpen}
}

type describedError struct {
	message string
	cause   error
}

func (e *describedError) Error() string { return e.message }
func (e *describedError) Unwrap() error { return e.cause }

func wrapDescribed(err error) error {
	message, _ := describeError(err)
	return &describedError{message: message, cause: err}
}
