package snowflake

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/google/uuid"
)

// A small client of Snowflake's REST API rather than gosnowflake: the explorer needs the values the platform's Node
// driver produced (values.go) and keeps only the rows a browser is shown as a response arrives, and gosnowflake's file
// transfers, keyring and on-disk OCSP and credential caches have no place in the worker's sandbox.

const (
	statementTimeout = 30 * time.Minute
	loginTimeout     = 30 * time.Second

	// The gateway's proxy answers on the dialed connection whatever the host, and the client never uses TLS
	proxyBaseURL = "http://snowflake.webaccess.invalid"

	networkErrorMessage = "Network error. Could not reach Snowflake."
)

var errSecondConnection = errors.New("the connection to the Snowflake proxy was lost")

// sfError is a failure Snowflake or the gateway's proxy reported for a request.
type sfError struct {
	message  string
	code     string
	sqlState string
}

func (e *sfError) Error() string { return e.message }

// networkError is a request that never got an answer, worded as the Node driver worded it.
type networkError struct{ cause error }

func (e *networkError) Error() string { return networkErrorMessage }
func (e *networkError) Unwrap() error { return e.cause }

type envelope struct {
	Data    json.RawMessage `json:"data"`
	Message *string         `json:"message"`
	Code    *string         `json:"code"`
	Success bool            `json:"success"`
}

type statementResult struct {
	columns  []column
	rows     []*webaccess.Row
	returned *int64
	// The response held rows past the query's rowLimit, which were read and let go
	truncated bool
}

// rowLimit bounds the rows a query keeps while its response arrives, measuring each as the browser is sent it, where
// zero keeps them all. The gateway sends up to 10,000 rows, far more than a browser is shown, and holding every one
// could take the worker past its memory limit.
type rowLimit struct {
	rows  int
	bytes int
}

var errUnreadableQueryResponse = errors.New("the gateway returned an unreadable query response")

// restClient speaks to the gateway's Snowflake proxy the REST API the Node driver spoke. Each Dial is a new proxy,
// which logs in to Snowflake again, so a client holds exactly one connection and never opens another: a lost
// connection fails its requests instead of quietly starting a new Snowflake session.
type restClient struct {
	dial      func(ctx context.Context) (net.Conn, error)
	http      *http.Client
	transport *http.Transport
	values    valueConverter

	connMu sync.Mutex
	conn   net.Conn
	dialed bool

	token string

	runningMu sync.Mutex
	runningID string
}

func newRestClient(dial func(ctx context.Context) (net.Conn, error)) *restClient {
	c := &restClient{dial: dial}
	c.transport = &http.Transport{
		Proxy:               nil,
		DialContext:         c.dialOnce,
		DisableCompression:  true,
		MaxConnsPerHost:     1,
		MaxIdleConns:        1,
		MaxIdleConnsPerHost: 1,
		IdleConnTimeout:     0,
		ForceAttemptHTTP2:   false,
	}
	c.http = &http.Client{
		Transport: c.transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c
}

func (c *restClient) dialOnce(ctx context.Context, _, _ string) (net.Conn, error) {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	if c.dialed {
		return nil, errSecondConnection
	}
	c.dialed = true
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	c.conn = conn
	return conn, nil
}

func (c *restClient) connection() net.Conn {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	return c.conn
}

// connectThroughProxy logs in. The proxy has already authenticated to Snowflake for the session, so the
// credentials sent are placeholders, as they were from the platform.
func connectThroughProxy(ctx context.Context, dial func(ctx context.Context) (net.Conn, error), account string) (*restClient, error) {
	c := newRestClient(dial)
	if err := c.login(ctx, account); err != nil {
		c.close()
		return nil, fmt.Errorf("Unable to reach Snowflake through the gateway: %s", err.Error())
	}
	return c, nil
}

func (c *restClient) login(ctx context.Context, account string) error {
	loginCtx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()

	body := map[string]any{"data": map[string]any{
		"ACCOUNT_NAME":       account,
		"LOGIN_NAME":         "pam",
		"PASSWORD":           "pam",
		"CLIENT_APP_ID":      "Infisical",
		"CLIENT_ENVIRONMENT": map[string]any{"APPLICATION": "Infisical"},
	}}
	env, err := c.post(loginCtx, "/session/v1/login-request", nil, body)
	if err != nil {
		if loginCtx.Err() != nil && ctx.Err() == nil {
			return errors.New("timed out")
		}
		return err
	}

	var data struct {
		Token      string `json:"token"`
		Parameters []struct {
			Name  string `json:"name"`
			Value any    `json:"value"`
		} `json:"parameters"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil || data.Token == "" {
		return errors.New("the gateway returned an unreadable login response")
	}
	c.token = data.Token
	for _, parameter := range data.Parameters {
		if timezone, ok := parameter.Value.(string); ok && parameter.Name == "TIMEZONE" && timezone != "" {
			if location, err := time.LoadLocation(timezone); err == nil {
				c.values.ltzLocation = location
			}
		}
	}
	return nil
}

type binding struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

func (c *restClient) query(ctx context.Context, sql string, binds ...string) (*statementResult, error) {
	return c.queryWithin(ctx, rowLimit{}, sql, binds...)
}

// queryWithin runs one statement, keeping the rows limit allows. The proxy runs it upstream on the session it
// already opened, so the binds and the statement text are all that is sent.
func (c *restClient) queryWithin(ctx context.Context, limit rowLimit, sql string, binds ...string) (*statementResult, error) {
	// The platform refused file transfers before the driver saw them, and this client cannot perform one anyway
	if isFileTransferStatement(sql) {
		return nil, &sfError{message: fileTransferRefusal}
	}

	requestID := uuid.NewString()
	c.runningMu.Lock()
	c.runningID = requestID
	c.runningMu.Unlock()
	defer func() {
		c.runningMu.Lock()
		c.runningID = ""
		c.runningMu.Unlock()
	}()

	body := map[string]any{"sqlText": sql, "disableOfflineChunks": false}
	if len(binds) > 0 {
		bindings := map[string]binding{}
		for i, value := range binds {
			bindings[fmt.Sprint(i+1)] = binding{Type: "TEXT", Value: value}
		}
		body["bindings"] = bindings
	}

	queryCtx, cancel := context.WithTimeout(ctx, statementTimeout)
	defer cancel()

	resp, err := c.send(queryCtx, "/queries/v1/query-request", url.Values{"requestId": {requestID}}, body)
	if err != nil {
		return nil, err
	}
	defer drain(resp)
	return readQueryResponse(queryCtx, resp.Body, c.values, limit)
}

// readQueryResponse reads a query's response as it arrives, so rows past limit are never all held at once.
func readQueryResponse(ctx context.Context, body io.Reader, values valueConverter, limit rowLimit) (*statementResult, error) {
	dec := json.NewDecoder(body)
	var env envelope
	result := &statementResult{}
	rows := &rowSink{values: values, limit: limit, kept: []*webaccess.Row{}}
	sqlState := ""

	err := readObject(dec, func(key string) error {
		switch key {
		case "data":
			return readObject(dec, func(key string) error {
				switch key {
				case "rowtype":
					return dec.Decode(&rows.columns)
				case "rowset":
					return readArray(dec, func() error { return dec.Decode(rows) })
				case "returned":
					return dec.Decode(&result.returned)
				case "sqlState":
					return dec.Decode(&sqlState)
				}
				return skipValue(dec)
			})
		case "success":
			return dec.Decode(&env.Success)
		case "message":
			return dec.Decode(&env.Message)
		case "code":
			return dec.Decode(&env.Code)
		}
		return skipValue(dec)
	})
	if err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) || errors.Is(err, errUnreadableQueryResponse) {
			return nil, errUnreadableQueryResponse
		}
		return nil, lostResponse(ctx, err)
	}
	if !env.Success {
		return nil, env.failure(sqlState)
	}
	result.columns, result.rows, result.truncated = rows.columns, rows.kept, rows.truncated
	return result, nil
}

// rowSink converts a rowset's rows as they arrive and keeps them while they fit its limit, as the platform's stream
// reader did. A row's size depends on its columns, so the gateway sends rowtype first.
type rowSink struct {
	values    valueConverter
	limit     rowLimit
	columns   []column
	shape     *webaccess.RowShape
	kept      []*webaccess.Row
	held      int
	truncated bool
}

func (s *rowSink) UnmarshalJSON(raw []byte) error {
	if s.columns == nil {
		return errUnreadableQueryResponse
	}
	if s.truncated || (s.limit.rows > 0 && len(s.kept) >= s.limit.rows) {
		s.truncated = true
		return nil
	}
	if s.shape == nil {
		s.shape = rowShape(s.columns)
	}
	row, extra, err := s.values.buildRow(s.shape, s.columns, raw)
	if err != nil {
		return err
	}
	if s.limit.bytes > 0 {
		size := webaccess.RowBytes(row) + extra
		if s.held+size > s.limit.bytes {
			s.truncated = true
			return nil
		}
		s.held += size
	}
	s.kept = append(s.kept, row)
	return nil
}

// readObject reads the object dec is at, calling field to read the value of each key. A null reads as no keys.
func readObject(dec *json.Decoder, field func(key string) error) error {
	start, err := dec.Token()
	if err != nil || start == nil {
		return err
	}
	if start != json.Delim('{') {
		return errUnreadableQueryResponse
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		name, _ := key.(string)
		if err := field(name); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

// readArray reads the array dec is at, calling element to read each of its values. A null reads as empty.
func readArray(dec *json.Decoder, element func() error) error {
	start, err := dec.Token()
	if err != nil || start == nil {
		return err
	}
	if start != json.Delim('[') {
		return errUnreadableQueryResponse
	}
	for dec.More() {
		if err := element(); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

func skipValue(dec *json.Decoder) error {
	var skipped json.RawMessage
	return dec.Decode(&skipped)
}

// cancel asks the proxy to abort the running statement. The tab's own connection is busy with that statement, so
// the request goes over a second connection, as the Node driver's did; the proxy finds the statement by the
// request id it was sent with.
func (c *restClient) cancel(ctx context.Context) error {
	c.runningMu.Lock()
	requestID := c.runningID
	c.runningMu.Unlock()
	if requestID == "" {
		return nil
	}

	abortCtx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()

	aborter := newRestClient(c.dial)
	aborter.token = c.token
	defer aborter.close()

	_, err := aborter.post(abortCtx, "/queries/v1/abort-request", nil, map[string]string{"requestId": requestID})
	return err
}

func (c *restClient) close() {
	c.connMu.Lock()
	c.dialed = true
	conn := c.conn
	c.connMu.Unlock()
	c.transport.CloseIdleConnections()
	if conn != nil {
		_ = conn.Close()
	}
}

func (c *restClient) post(ctx context.Context, path string, params url.Values, body any) (*envelope, error) {
	resp, err := c.send(ctx, path, params, body)
	if err != nil {
		return nil, err
	}
	defer drain(resp)

	var env envelope
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return nil, lostResponse(ctx, err)
	}
	if !env.Success {
		var detail struct {
			SQLState string `json:"sqlState"`
		}
		_ = json.Unmarshal(env.Data, &detail)
		return nil, env.failure(detail.SQLState)
	}
	return &env, nil
}

// send posts body to the proxy. The caller reads the response and hands it to drain.
func (c *restClient) send(ctx context.Context, path string, params url.Values, body any) (*http.Response, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	if params == nil {
		params = url.Values{}
	}
	if params.Get("requestId") == "" {
		params.Set("requestId", uuid.NewString())
	}
	params.Set("request_guid", uuid.NewString())

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, proxyBaseURL+path+"?"+params.Encode(), bytes.NewReader(encoded))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/snowflake")
	if c.token != "" {
		req.Header.Set("Authorization", fmt.Sprintf(`Snowflake Token="%s"`, c.token))
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, &networkError{cause: err}
	}
	return resp, nil
}

// drain reads the rest of a response, which is what lets the one connection carry the next request.
func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func lostResponse(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return &networkError{cause: ctx.Err()}
	}
	return &networkError{cause: err}
}

func (e *envelope) failure(sqlState string) *sfError {
	failure := &sfError{sqlState: sqlState}
	if e.Message != nil {
		failure.message = *e.Message
	}
	if e.Code != nil {
		failure.code = *e.Code
	}
	return failure
}
