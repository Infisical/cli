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

	"github.com/google/uuid"
)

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
	rows     []json.RawMessage
	returned *int64
}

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

// query runs one statement. The proxy runs it upstream on the session it already opened, so the binds and the
// statement text are all that is sent.
func (c *restClient) query(ctx context.Context, sql string, binds ...string) (*statementResult, error) {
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

	env, err := c.post(queryCtx, "/queries/v1/query-request", url.Values{"requestId": {requestID}}, body)
	if err != nil {
		return nil, err
	}

	var data struct {
		RowType  []column          `json:"rowtype"`
		RowSet   []json.RawMessage `json:"rowset"`
		Returned *int64            `json:"returned"`
	}
	if len(env.Data) > 0 && string(env.Data) != "null" {
		if err := json.Unmarshal(env.Data, &data); err != nil {
			return nil, errors.New("the gateway returned an unreadable query response")
		}
	}
	return &statementResult{columns: data.RowType, rows: data.RowSet, returned: data.Returned}, nil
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
	// Draining the body is what lets the one connection carry the next request
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}()

	var env envelope
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		if ctx.Err() != nil {
			return nil, &networkError{cause: ctx.Err()}
		}
		return nil, &networkError{cause: err}
	}
	if !env.Success {
		failure := &sfError{}
		if env.Message != nil {
			failure.message = *env.Message
		}
		if env.Code != nil {
			failure.code = *env.Code
		}
		var detail struct {
			SQLState string `json:"sqlState"`
		}
		_ = json.Unmarshal(env.Data, &detail)
		failure.sqlState = detail.SQLState
		return nil, failure
	}
	return &env, nil
}
