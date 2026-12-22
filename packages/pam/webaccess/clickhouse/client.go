package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Written with net/http rather than clickhouse-go: a statement is one POST, and the explorer has to send what the
// platform's @clickhouse/client sent and read the answer the way it did, down to the JSON (jsjson.go) and the error
// text (errors.go), so a driver would add a layer to work around rather than save code.

const (
	requestTimeout = 30 * time.Minute
	connectTimeout = 30 * time.Second
	killTimeout    = 30 * time.Second

	maxErrorBodyBytes    = 1 << 20
	maxJSONResponseBytes = 64 << 20
	userAgent            = "Infisical"
)

type param struct {
	name  string
	value string
}

// queryParam is a statement parameter: a string, an int or a []string
type queryParam struct {
	name  string
	value any
}

// client speaks ClickHouse's HTTP interface the way the platform's @clickhouse/client did: one POST per statement,
// settings and parameters in the query string, the statement in the body. Every connection comes from dial, which
// hands it to the gateway's ClickHouse proxy, and the proxy supplies the account's credentials and database.
type client struct {
	http      *http.Client
	transport *http.Transport
	database  string
	sessionID string
}

func newClient(dial func(ctx context.Context) (net.Conn, error), database, sessionID string) *client {
	if database == "" {
		database = "default"
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dial(ctx)
		},
		// A tab's statements share one connection, and one left idle past @clickhouse/client's idle_socket_ttl is
		// dropped, as that client did
		IdleConnTimeout:        2500 * time.Millisecond,
		DisableCompression:     true,
		MaxConnsPerHost:        2,
		MaxResponseHeaderBytes: 1 << 20,
	}
	return &client{
		http: &http.Client{
			Transport: transport,
			Timeout:   requestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		transport: transport,
		database:  database,
		sessionID: sessionID,
	}
}

func (c *client) close() {
	c.transport.CloseIdleConnections()
}

// The value formatting @clickhouse/client applies to a string query parameter
func formatParam(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\'':
			b.WriteString(`\'`)
		case '\\':
			b.WriteString(`\\`)
		default:
			b.WriteByte(value[i])
		}
	}
	return b.String()
}

// formatQueryParam formats a value as @clickhouse/client's formatQueryParams does
func formatQueryParam(value any) string {
	switch v := value.(type) {
	case int:
		return strconv.Itoa(v)
	case []string:
		quoted := make([]string, len(v))
		for i, item := range v {
			quoted[i] = "'" + formatParam(item) + "'"
		}
		return "[" + strings.Join(quoted, ",") + "]"
	default:
		return formatParam(fmt.Sprint(v))
	}
}

func (c *client) searchParams(queryID string, queryParams []queryParam, settings []param) string {
	entries := []param{{"query_id", queryID}}
	for _, p := range queryParams {
		entries = append(entries, param{"param_" + p.name, formatQueryParam(p.value)})
	}
	entries = append(entries, settings...)
	if c.database != "default" {
		entries = append(entries, param{"database", c.database})
	}
	if c.sessionID != "" {
		entries = append(entries, param{"session_id", c.sessionID})
	}
	parts := make([]string, len(entries))
	for i, entry := range entries {
		parts[i] = url.QueryEscape(entry.name) + "=" + url.QueryEscape(entry.value)
	}
	return strings.Join(parts, "&")
}

// post sends one statement and returns the response of a successful one. A failure ClickHouse answered is a
// *serverError; one that got no answer is a *transportError.
func (c *client) post(ctx context.Context, body, queryID string, queryParams []queryParam, settings []param) (*http.Response, error) {
	target := "http://localhost/?" + c.searchParams(queryID, queryParams, settings)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, newTransportError(err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer resp.Body.Close()
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		if readErr != nil {
			return nil, newTransportError(readErr)
		}
		return nil, parseServerError(decodeUTF8(raw))
	}
	return resp, nil
}

// readBody reads one byte past maxBytes, so a body that lands exactly on the ceiling is not called truncated.
func readBody(body io.Reader, maxBytes int) ([]byte, bool, error) {
	raw, err := io.ReadAll(io.LimitReader(body, int64(maxBytes)+1))
	if err != nil {
		return nil, false, newTransportError(err)
	}
	if len(raw) > maxBytes {
		return raw[:maxBytes], true, nil
	}
	return raw, false, nil
}

func removeTrailingSemicolons(query string) string {
	return strings.TrimRight(query, ";")
}

var (
	errUnexpectedJSON       = errors.New("ClickHouse returned a response that is not valid JSON")
	errJSONResponseTooLarge = errors.New("ClickHouse returned more metadata than a browser session can hold")
)

// queryJSON is @clickhouse/client's query() with format JSON: the statement gets a FORMAT clause and the rows
// come back as objects.
func (c *client) queryJSON(ctx context.Context, query string, queryParams []queryParam) ([]*jsObject, error) {
	body := removeTrailingSemicolons(jsTrim(query)) + " \nFORMAT JSON"
	resp, err := c.post(ctx, body, uuid.NewString(), queryParams, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, truncated, err := readBody(resp.Body, maxJSONResponseBytes)
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, errJSONResponseTooLarge
	}
	parsed, err := parseJS(decodeUTF8(raw))
	if err != nil {
		return nil, errUnexpectedJSON
	}
	obj, _ := parsed.(*jsObject)
	if obj == nil {
		return nil, errUnexpectedJSON
	}
	items, _ := obj.values["data"].([]any)
	rows := make([]*jsObject, 0, len(items))
	for _, item := range items {
		if row, ok := item.(*jsObject); ok {
			rows = append(rows, row)
		}
	}
	return rows, nil
}

// command is @clickhouse/client's command(): the statement as sent, the response drained and dropped.
func (c *client) command(ctx context.Context, query string, queryParams []queryParam) error {
	resp, err := c.post(ctx, query, uuid.NewString(), queryParams, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	return err
}

func (c *client) probe(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	_, err := c.queryJSON(ctx, "SELECT 1", nil)
	return err
}
