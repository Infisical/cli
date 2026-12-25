package pamwebaccess

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/handlers"
	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/session/masking"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/postgres"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/worker/workertest"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	pgUser     = "infisical"
	pgPassword = "pg-secret-pass"
	pgDatabase = "orders"
)

type pgTarget struct {
	addr     string
	username string
	password string
	database string
}

func startPostgresTarget(t *testing.T) pgTarget {
	t.Helper()
	ctr := startContainer(t, testcontainers.ContainerRequest{
		Image:        "postgres:16-alpine",
		ExposedPorts: []string{"5432/tcp"},
		Env: map[string]string{
			"POSTGRES_USER":     pgUser,
			"POSTGRES_PASSWORD": pgPassword,
			"POSTGRES_DB":       pgDatabase,
		},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(startupTimeout),
	})
	return pgTarget{
		addr:     net.JoinHostPort(ctr.Host, strconv.Itoa(ctr.Port("5432/tcp"))),
		username: pgUser,
		password: pgPassword,
		database: pgDatabase,
	}
}

type pgSession struct {
	*webaccesstest.Harness
	recording *webaccesstest.RecordingLogger
}

// startPostgresSession starts a session behind the gateway's Postgres proxy. policies sets the proxy's result
// policies, such as Max Rows Returned, as the gateway does from the account's template.
func startPostgresSession(t *testing.T, target pgTarget, accountType, schema string, policies ...func(*handlers.PostgresProxyConfig)) *pgSession {
	t.Helper()
	recording := &webaccesstest.RecordingLogger{}
	config := handlers.PostgresProxyConfig{
		TargetAddr:     target.addr,
		InjectUsername: target.username,
		InjectPassword: target.password,
		InjectDatabase: target.database,
		TLSConfig:      &tls.Config{},
		SessionID:      "pg-web-access-test",
		SessionLogger:  recording,
	}
	for _, policy := range policies {
		policy(&config)
	}
	h := workertest.Start(t, webaccesstest.Config{
		ResourceType:    session.ResourceTypePostgres,
		Init:            webaccess.Init{ResourceName: "orders-db", AccountType: accountType},
		Credentials:     &session.PAMCredentials{Username: target.username, Database: target.database, Schema: schema},
		MaxRowsReturned: config.MaxRows,
		Handler:         postgres.Serve,
		Proxy: func(ctx context.Context, conn net.Conn) error {
			return handlers.NewPostgresProxy(config).HandleConnection(ctx, conn)
		},
	})
	h.Expect("ready", stepTimeout)
	return &pgSession{Harness: h, recording: recording}
}

func (s *pgSession) open(t *testing.T) (string, int64) {
	t.Helper()
	s.Send(map[string]any{"type": "open-connection", "id": uuid.NewString()})
	msg := s.Expect("connection-opened", stepTimeout)
	native, ok := msg["nativeConnectionId"].(float64)
	require.True(t, ok, "nativeConnectionId should be the backend PID")
	return msg.String("connectionId"), int64(native)
}

func (s *pgSession) query(t *testing.T, connectionID, sql string) webaccesstest.Message {
	t.Helper()
	id := uuid.NewString()
	s.Send(map[string]any{"type": "query", "id": id, "connectionId": connectionID, "sql": sql})
	msg := s.Next(stepTimeout)
	require.Equal(t, id, msg.String("id"), "unexpected message %v", msg)
	return msg
}

func (s *pgSession) mustQuery(t *testing.T, connectionID, sql string) webaccesstest.Message {
	t.Helper()
	msg := s.query(t, connectionID, sql)
	require.Equal(t, "query-result", msg.Type(), "query %q failed: %v", sql, msg)
	return msg
}

func pgRowsOf(msg webaccesstest.Message) []map[string]any {
	raw, _ := msg["rows"].([]any)
	out := make([]map[string]any, len(raw))
	for i, row := range raw {
		out[i] = row.(map[string]any)
	}
	return out
}

func pgFieldNames(msg webaccesstest.Message) []string {
	raw, _ := msg["fields"].([]any)
	out := make([]string, len(raw))
	for i, field := range raw {
		out[i] = field.(map[string]any)["name"].(string)
	}
	return out
}

func TestPostgresWebAccess(t *testing.T) {
	target := startPostgresTarget(t)

	t.Run("ready message names the resource, database and user", func(t *testing.T) {
		recording := &webaccesstest.RecordingLogger{}
		h := workertest.Start(t, webaccesstest.Config{
			Init:         webaccess.Init{ResourceName: "orders-db", AccountType: "postgres"},
			Credentials:  &session.PAMCredentials{Username: target.username, Database: target.database},
			ResourceType: session.ResourceTypePostgres,
			Handler:      postgres.Serve,
			Proxy: func(ctx context.Context, conn net.Conn) error {
				return handlers.NewPostgresProxy(handlers.PostgresProxyConfig{
					TargetAddr: target.addr, InjectUsername: target.username, InjectPassword: target.password,
					InjectDatabase: target.database, TLSConfig: &tls.Config{}, SessionLogger: recording,
				}).HandleConnection(ctx, conn)
			},
		})
		require.Equal(t, "Connected to orders-db (orders) as infisical\n\n", h.Expect("ready", stepTimeout).String("data"))
	})

	t.Run("a failed login shows the server's message", func(t *testing.T) {
		h := workertest.Start(t, webaccesstest.Config{
			Init: webaccess.Init{ResourceName: "orders-db", AccountType: "postgres"},
			Credentials: &session.PAMCredentials{
				Username: target.username, Database: target.database, Host: "orders.internal", Port: 6543,
			},
			ResourceType: session.ResourceTypePostgres,
			Handler:      postgres.Serve,
			Proxy: func(ctx context.Context, conn net.Conn) error {
				return handlers.NewPostgresProxy(handlers.PostgresProxyConfig{
					TargetAddr: target.addr, InjectUsername: target.username, InjectPassword: "not-the-password",
					InjectDatabase: target.database, TLSConfig: &tls.Config{}, SessionLogger: &webaccesstest.RecordingLogger{},
				}).HandleConnection(ctx, conn)
			},
		})
		msg := h.Expect(webaccess.TerminalOutput, stepTimeout)
		require.Equal(t, "Failed to connect: password authentication failed for user \"infisical\"\n", msg.String("data"))
		requireSetupFailed(t, h)
	})

	t.Run("a login the gateway ends names the account's host", func(t *testing.T) {
		h := workertest.Start(t, webaccesstest.Config{
			Init: webaccess.Init{ResourceName: "orders-db", AccountType: "postgres"},
			Credentials: &session.PAMCredentials{
				Username: target.username, Database: target.database, Host: "orders.internal", Port: 6543,
			},
			ResourceType: session.ResourceTypePostgres,
			Handler:      postgres.Serve,
			Proxy: func(_ context.Context, conn net.Conn) error {
				return conn.Close()
			},
		})
		msg := h.Expect(webaccess.TerminalOutput, stepTimeout)
		require.Contains(t, msg.String("data"), "orders.internal:6543")
		require.NotContains(t, msg.String("data"), "localhost")
		requireSetupFailed(t, h)
	})

	t.Run("values keep the server's text, booleans spelled out", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		msg := s.mustQuery(t, conn, `SELECT
			1::int AS i, 9223372036854775807::bigint AS big, 1.50::numeric(5,2) AS num, 1.5::float8 AS f,
			true AS yes, false AS no, NULL::text AS nothing, 'hé "q"'::text AS txt,
			'\xdeadbeef'::bytea AS bin, '2024-01-02'::date AS d, '2024-01-02 03:04:05.678+00'::timestamptz AS ts,
			'{"a": [1, 2]}'::jsonb AS doc, ARRAY[1,2,3] AS arr, '1 day'::interval AS iv,
			'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'::uuid AS id, 'x' AS dup, 'y' AS dup`)
		require.Equal(t, []string{"i", "big", "num", "f", "yes", "no", "nothing", "txt", "bin", "d", "ts", "doc", "arr", "iv", "id", "dup", "dup"}, pgFieldNames(msg))
		row := pgRowsOf(msg)[0]
		require.Equal(t, map[string]any{
			"i": "1", "big": "9223372036854775807", "num": "1.50", "f": "1.5", "yes": "true", "no": "false",
			"nothing": nil, "txt": `hé "q"`, "bin": `\xdeadbeef`, "d": "2024-01-02", "ts": "2024-01-02 03:04:05.678+00",
			"doc": `{"a": [1, 2]}`, "arr": "{1,2,3}", "iv": "1 day", "id": "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11", "dup": "y",
		}, row)
		require.Equal(t, float64(1), msg["rowCount"])
		require.Equal(t, "SELECT", msg["command"])
		require.Equal(t, false, msg["isTruncated"])
		require.Equal(t, false, msg["transactionOpen"])
	})

	t.Run("a script runs statement by statement and returns the last result", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		msg := s.mustQuery(t, conn, "CREATE TABLE script_t (id serial PRIMARY KEY, v text); INSERT INTO script_t (v) VALUES ('a;b'), ('c'); UPDATE script_t SET v = v || '!'")
		require.Equal(t, "UPDATE", msg["command"])
		require.Equal(t, float64(2), msg["rowCount"])
		require.Empty(t, pgRowsOf(msg))

		msg = s.mustQuery(t, conn, "INSERT INTO script_t (v) VALUES ('d') RETURNING id, v")
		require.Equal(t, "INSERT", msg["command"])
		require.Equal(t, float64(1), msg["rowCount"])
		require.Equal(t, "d", pgRowsOf(msg)[0]["v"])

		msg = s.mustQuery(t, conn, "CREATE TABLE script_u (x int)")
		require.Equal(t, "CREATE", msg["command"])
		require.Nil(t, msg["rowCount"])
	})

	t.Run("a script with a syntax error anywhere runs none of it", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		s.mustQuery(t, conn, "CREATE TABLE syntax_t (id int); INSERT INTO syntax_t VALUES (1)")
		msg := s.query(t, conn, "DELETE FROM syntax_t; SELEC 1")
		require.Equal(t, "error", msg.Type())
		require.Contains(t, msg.String("error"), "syntax error")
		require.Equal(t, false, msg["transactionOpen"])
		require.Equal(t, []map[string]any{{"count": "1"}}, pgRowsOf(s.mustQuery(t, conn, "SELECT count(*) FROM syntax_t")))
	})

	t.Run("a statement that fails stops the script after the statements before it ran", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		s.mustQuery(t, conn, "CREATE TABLE partial_t (id int PRIMARY KEY)")
		msg := s.query(t, conn, "INSERT INTO partial_t VALUES (1); INSERT INTO partial_t VALUES (1); INSERT INTO partial_t VALUES (2)")
		require.Equal(t, "error", msg.Type())
		require.Contains(t, msg.String("error"), "duplicate key")
		require.Contains(t, msg.String("detail"), "already exists")
		require.Equal(t, []map[string]any{{"id": "1"}}, pgRowsOf(s.mustQuery(t, conn, "SELECT id FROM partial_t ORDER BY id")))
	})

	t.Run("statements that cannot run in a transaction block still run in a script", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		s.mustQuery(t, conn, "CREATE TABLE vacuum_t (id int); VACUUM vacuum_t; CREATE INDEX CONCURRENTLY vacuum_idx ON vacuum_t (id)")
	})

	t.Run("a SQL-standard function body is not split", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		msg := s.mustQuery(t, conn, "CREATE FUNCTION atomic_add(a int, b int) RETURNS int LANGUAGE SQL BEGIN ATOMIC SELECT a + b; END; SELECT atomic_add(2, 3) AS total")
		require.Equal(t, []map[string]any{{"total": "5"}}, pgRowsOf(msg))
	})

	t.Run("a script runs for a role allowed one connection", func(t *testing.T) {
		setup := startPostgresSession(t, target, "postgres", "")
		setupConn, _ := setup.open(t)
		password := uuid.NewString()
		setup.mustQuery(t, setupConn, `CREATE ROLE single_conn LOGIN CONNECTION LIMIT 1 PASSWORD '`+password+`'`)

		s := startPostgresSession(t, pgTarget{addr: target.addr, username: "single_conn", password: password, database: target.database}, "postgres", "")
		// The login that checked the account may not have ended yet
		require.Eventually(t, func() bool {
			msg := setup.mustQuery(t, setupConn, "SELECT count(*) AS n FROM pg_stat_activity WHERE usename = 'single_conn'")
			return pgRowsOf(msg)[0]["n"] == "0"
		}, stepTimeout, 100*time.Millisecond)
		conn, _ := s.open(t)
		require.Equal(t, []map[string]any{{"b": "2"}}, pgRowsOf(s.mustQuery(t, conn, "SELECT 1 AS a; SELECT 2 AS b")))
		msg := s.query(t, conn, "SELECT 1; SELEC 2")
		require.Equal(t, "error", msg.Type())
		require.Contains(t, msg.String("error"), "syntax error")
	})

	t.Run("a semicolon inside parentheses doesn't end the statement", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		s.mustQuery(t, conn, "CREATE TABLE rule_src (v int); CREATE TABLE rule_log (v int)")
		s.mustQuery(t, conn, "INSERT INTO rule_src VALUES (1); "+
			"CREATE RULE rule_copy AS ON INSERT TO rule_src DO ALSO (INSERT INTO rule_log VALUES (NEW.v); INSERT INTO rule_log VALUES (NEW.v * 10))")
		s.mustQuery(t, conn, "INSERT INTO rule_src VALUES (2)")
		require.Equal(t, []map[string]any{{"v": "2"}, {"v": "20"}}, pgRowsOf(s.mustQuery(t, conn, "SELECT v FROM rule_log ORDER BY v")))
	})

	t.Run("an error reports the server's detail and hint", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		msg := s.query(t, conn, "SELECT * FROM no_such_table")
		require.Equal(t, "error", msg.Type())
		require.Equal(t, `relation "no_such_table" does not exist`, msg.String("error"))
		msg = s.query(t, conn, "SELECT nonexistent_fn()")
		require.Contains(t, msg.String("hint"), "No function matches")
	})

	t.Run("transactions are tracked and a failure rolls back", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		s.mustQuery(t, conn, "CREATE TABLE tx_t (id int)")
		require.Equal(t, true, s.mustQuery(t, conn, "BEGIN")["transactionOpen"])
		require.Equal(t, true, s.mustQuery(t, conn, "INSERT INTO tx_t VALUES (1)")["transactionOpen"])
		// A script inside the transaction must not disturb it
		require.Equal(t, true, s.mustQuery(t, conn, "INSERT INTO tx_t VALUES (2); INSERT INTO tx_t VALUES (3)")["transactionOpen"])
		msg := s.query(t, conn, "SELECT 1/0")
		require.Equal(t, "error", msg.Type())
		require.Equal(t, false, msg["transactionOpen"])
		require.Equal(t, []map[string]any{{"count": "0"}}, pgRowsOf(s.mustQuery(t, conn, "SELECT count(*) FROM tx_t")))

		s.mustQuery(t, conn, "START TRANSACTION")
		s.mustQuery(t, conn, "INSERT INTO tx_t VALUES (4)")
		require.Equal(t, false, s.mustQuery(t, conn, "COMMIT")["transactionOpen"])
		require.Equal(t, []map[string]any{{"count": "1"}}, pgRowsOf(s.mustQuery(t, conn, "SELECT count(*) FROM tx_t")))
	})

	t.Run("results are capped at 1000 rows", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		msg := s.mustQuery(t, conn, "SELECT g FROM generate_series(1, 5000) AS g")
		require.Len(t, pgRowsOf(msg), 1000)
		require.Equal(t, true, msg["isTruncated"])
		require.Equal(t, float64(1000), msg["rowCount"])

		msg = s.mustQuery(t, conn, "SELECT g FROM generate_series(1, 1000) AS g")
		require.Len(t, pgRowsOf(msg), 1000)
		require.Equal(t, false, msg["isTruncated"])
	})

	t.Run("a huge result returns its first rows without running the statement to its end", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		started := time.Now()
		msg := s.mustQuery(t, conn, "SELECT generate_series(1, 20000000) AS g, repeat('x', 1000) AS pad")
		require.Len(t, pgRowsOf(msg), 1000)
		require.Equal(t, true, msg["isTruncated"])
		require.Equal(t, float64(1000), msg["rowCount"])
		require.Less(t, time.Since(started), 10*time.Second)
		require.Equal(t, false, s.mustQuery(t, conn, "SELECT 1")["transactionOpen"])
	})

	t.Run("results are capped at 16 MB", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		msg := s.mustQuery(t, conn, "SELECT repeat('x', 1024 * 1024) AS big FROM generate_series(1, 40)")
		rows := pgRowsOf(msg)
		require.Equal(t, true, msg["isTruncated"])
		require.Less(t, len(rows), 16)
		require.Greater(t, len(rows), 10)
	})

	t.Run("cancel stops a running statement", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		id := uuid.NewString()
		s.Send(map[string]any{"type": "query", "id": id, "connectionId": conn, "sql": "SELECT pg_sleep(25)"})
		time.Sleep(500 * time.Millisecond)
		started := time.Now()
		s.Send(map[string]any{"type": "cancel", "connectionId": conn})
		msg := s.Expect("error", stepTimeout)
		require.Equal(t, id, msg.String("id"))
		require.Equal(t, "canceling statement due to user request", msg.String("error"))
		require.Less(t, time.Since(started), 10*time.Second)
		s.mustQuery(t, conn, "SELECT 1")
	})

	t.Run("sessions use a 30 second statement timeout", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		require.Equal(t, []map[string]any{{"statement_timeout": "30s"}}, pgRowsOf(s.mustQuery(t, conn, "SHOW statement_timeout")))
	})

	t.Run("the account's schema comes first on the search path without a recorded SET", func(t *testing.T) {
		admin := startPostgresSession(t, target, "postgres", "")
		adminConn, _ := admin.open(t)
		admin.mustQuery(t, adminConn, `CREATE SCHEMA "My Schema"; CREATE TABLE "My Schema".only_here (v int)`)

		s := startPostgresSession(t, target, "postgres", "My Schema")
		conn, _ := s.open(t)
		require.Equal(t, []map[string]any{{"search_path": `"My Schema","$user",public`}}, pgRowsOf(s.mustQuery(t, conn, "SHOW search_path")))
		s.mustQuery(t, conn, "SELECT * FROM only_here")
		for _, input := range s.recording.Inputs() {
			require.NotContains(t, strings.ToLower(input), "set search_path")
		}
	})

	t.Run("table detail, schemas and tables", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		s.mustQuery(t, conn, `CREATE SCHEMA shop;
			CREATE TABLE shop.customers (id int GENERATED ALWAYS AS IDENTITY PRIMARY KEY, email text NOT NULL, tags text[]);
			CREATE TABLE shop.orders (id bigserial, customer_id int REFERENCES shop.customers (id), note varchar(20), PRIMARY KEY (id));
			CREATE VIEW shop.recent AS SELECT * FROM shop.orders`)

		id := uuid.NewString()
		s.Send(map[string]any{"type": "get-table-detail", "id": id, "connectionId": conn, "schema": "shop", "table": "orders"})
		msg := s.Expect("table-detail", stepTimeout)
		require.Equal(t, id, msg.String("id"))
		require.Equal(t, map[string]any{
			"columns": []any{
				map[string]any{"name": "id", "type": "int8", "nullable": false, "identityGeneration": nil},
				map[string]any{"name": "customer_id", "type": "int4", "nullable": true, "identityGeneration": nil},
				map[string]any{"name": "note", "type": "varchar", "nullable": true, "identityGeneration": nil},
			},
			"primaryKeys": []any{"id"},
			"foreignKeys": []any{map[string]any{
				"constraintName": "orders_customer_id_fkey", "columns": []any{"customer_id"},
				"targetSchema": "shop", "targetTable": "customers", "targetColumns": []any{"id"},
			}},
		}, msg["data"])

		s.Send(map[string]any{"type": "get-table-detail", "id": id, "connectionId": conn, "schema": "shop", "table": "customers"})
		columns := s.Expect("table-detail", stepTimeout)["data"].(map[string]any)["columns"].([]any)
		require.Equal(t, "ALWAYS", columns[0].(map[string]any)["identityGeneration"])
		require.Equal(t, "text[]", columns[2].(map[string]any)["type"])

		s.Send(map[string]any{"type": "get-table-detail", "id": id, "connectionId": conn, "schema": "shop", "table": "nope"})
		require.Equal(t, map[string]any{"columns": []any{}, "primaryKeys": []any{}, "foreignKeys": []any{}}, s.Expect("table-detail", stepTimeout)["data"])

		s.Send(map[string]any{"type": "get-schemas", "id": id})
		schemas := s.Expect("schemas", stepTimeout)["data"].([]any)
		require.Contains(t, schemas, map[string]any{"name": "shop"})
		require.Contains(t, schemas, map[string]any{"name": "public"})
		require.NotContains(t, schemas, map[string]any{"name": "pg_catalog"})

		s.Send(map[string]any{"type": "get-tables", "id": id, "schema": "shop"})
		require.Equal(t, []any{
			map[string]any{"name": "customers", "tableType": "table"},
			map[string]any{"name": "orders", "tableType": "table"},
			map[string]any{"name": "recent", "tableType": "view"},
		}, s.Expect("tables", stepTimeout)["data"])
	})

	t.Run("under Max Rows Returned the explorer still lists every schema, table, column and key", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "", func(c *handlers.PostgresProxyConfig) { c.MaxRows = 2 })
		conn, _ := s.open(t)
		s.mustQuery(t, conn, `CREATE SCHEMA capped; CREATE SCHEMA capped_extra;
			CREATE TABLE capped.parent_a (id int PRIMARY KEY);
			CREATE TABLE capped.parent_b (id int PRIMARY KEY);
			CREATE TABLE capped.parent_c (id int PRIMARY KEY);
			CREATE TABLE capped.wide (a int REFERENCES capped.parent_a, b int REFERENCES capped.parent_b,
				c int REFERENCES capped.parent_c, d int, e int, PRIMARY KEY (d, e))`)

		id := uuid.NewString()
		s.Send(map[string]any{"type": "get-schemas", "id": id})
		schemas := s.Expect("schemas", stepTimeout)["data"].([]any)
		require.Contains(t, schemas, map[string]any{"name": "public"})
		require.Contains(t, schemas, map[string]any{"name": "capped"})
		require.Contains(t, schemas, map[string]any{"name": "capped_extra"})

		s.Send(map[string]any{"type": "get-tables", "id": id, "schema": "capped"})
		require.Equal(t, []any{
			map[string]any{"name": "parent_a", "tableType": "table"},
			map[string]any{"name": "parent_b", "tableType": "table"},
			map[string]any{"name": "parent_c", "tableType": "table"},
			map[string]any{"name": "wide", "tableType": "table"},
		}, s.Expect("tables", stepTimeout)["data"])

		s.Send(map[string]any{"type": "get-table-detail", "id": id, "connectionId": conn, "schema": "capped", "table": "wide"})
		detail := s.Expect("table-detail", stepTimeout)["data"].(map[string]any)
		var columns []string
		for _, column := range detail["columns"].([]any) {
			columns = append(columns, column.(map[string]any)["name"].(string))
		}
		require.Equal(t, []string{"a", "b", "c", "d", "e"}, columns)
		require.Equal(t, []any{"d", "e"}, detail["primaryKeys"])
		require.Len(t, detail["foreignKeys"], 3)
		for i, table := range []string{"parent_a", "parent_b", "parent_c"} {
			key := detail["foreignKeys"].([]any)[i].(map[string]any)
			require.Equal(t, table, key["targetTable"])
			require.Equal(t, []any{"id"}, key["targetColumns"])
		}
	})

	t.Run("a result shows the gateway's row limit notice but no notice the database raised", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "", func(c *handlers.PostgresProxyConfig) { c.MaxRows = 2 })
		conn, _ := s.open(t)
		msg := s.mustQuery(t, conn, "SELECT generate_series(1, 5) AS n")
		require.Len(t, pgRowsOf(msg), 2)
		require.Equal(t, []any{"Infisical: returned 2 of 5 rows (Max Rows Returned)"}, msg["messages"])

		msg = s.mustQuery(t, conn, "SELECT generate_series(1, 20000000) AS n")
		require.Len(t, pgRowsOf(msg), 2)
		require.Equal(t, []any{"Infisical: returned 2 rows and held back the rest (Max Rows Returned)"}, msg["messages"])

		msg = s.mustQuery(t, conn, `DO $$ BEGIN RAISE NOTICE 'Infisical: returned 2 of 5 rows (Max Rows Returned) and a value'; END $$`)
		_, hasMessages := msg["messages"]
		require.False(t, hasMessages, "a notice the database raised reached the browser: %v", msg["messages"])
	})

	t.Run("an account that shows only listed columns still gets table detail", func(t *testing.T) {
		rules, err := masking.NewColumnRules(masking.ColumnModeShowOnlyListed, nil)
		require.NoError(t, err)
		setup := startPostgresSession(t, target, "postgres", "")
		setupConn, _ := setup.open(t)
		setup.mustQuery(t, setupConn, `CREATE SCHEMA listed;
			CREATE TABLE listed.accounts (id int GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, email text NOT NULL);
			CREATE TABLE listed.logins (id int PRIMARY KEY, account_id int REFERENCES listed.accounts (id), codes int[]);
			INSERT INTO listed.accounts (email) VALUES ('someone@example.com');
			CREATE ROLE listed_reader LOGIN PASSWORD 'listed-reader-pass';
			GRANT USAGE ON SCHEMA listed TO listed_reader;
			GRANT SELECT ON ALL TABLES IN SCHEMA listed TO listed_reader`)

		// The proxy refuses a superuser when columns are masked, since one could read around the masking
		reader := pgTarget{addr: target.addr, username: "listed_reader", password: "listed-reader-pass", database: target.database}
		s := startPostgresSession(t, reader, "postgres", "", func(c *handlers.PostgresProxyConfig) { c.ColumnRules = rules })
		conn, _ := s.open(t)
		id := uuid.NewString()
		s.Send(map[string]any{"type": "get-table-detail", "id": id, "connectionId": conn, "schema": "listed", "table": "logins"})
		require.Equal(t, map[string]any{
			"columns": []any{
				map[string]any{"name": "id", "type": "int4", "nullable": false, "identityGeneration": nil},
				map[string]any{"name": "account_id", "type": "int4", "nullable": true, "identityGeneration": nil},
				map[string]any{"name": "codes", "type": "int4[]", "nullable": true, "identityGeneration": nil},
			},
			"primaryKeys": []any{"id"},
			"foreignKeys": []any{map[string]any{
				"constraintName": "logins_account_id_fkey", "columns": []any{"account_id"},
				"targetSchema": "listed", "targetTable": "accounts", "targetColumns": []any{"id"},
			}},
		}, s.Expect("table-detail", stepTimeout)["data"])

		s.Send(map[string]any{"type": "get-table-detail", "id": id, "connectionId": conn, "schema": "listed", "table": "accounts"})
		columns := s.Expect("table-detail", stepTimeout)["data"].(map[string]any)["columns"].([]any)
		require.Equal(t, "BY DEFAULT", columns[0].(map[string]any)["identityGeneration"])

		s.Send(map[string]any{"type": "get-tables", "id": id, "schema": "listed"})
		require.Equal(t, []any{
			map[string]any{"name": "accounts", "tableType": "table"},
			map[string]any{"name": "logins", "tableType": "table"},
		}, s.Expect("tables", stepTimeout)["data"])

		row := pgRowsOf(s.mustQuery(t, conn, "SELECT email FROM listed.accounts"))[0]
		require.NotEqual(t, "someone@example.com", row["email"])
	})

	t.Run("the platform's AI reads every schema's tables, the browsed one first, and their columns", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		s.mustQuery(t, conn, `CREATE SCHEMA ai_a; CREATE SCHEMA ai_b;
			CREATE TABLE ai_a.accounts (id int PRIMARY KEY, email text);
			CREATE TABLE ai_b.invoices (id bigint, "total ""due""" numeric(10,2), account_id int);
			CREATE TABLE ai_b."we""ird\name" (flag boolean);
			CREATE VIEW ai_b.big_invoices AS SELECT id FROM ai_b.invoices`)

		tables := listTables(t, s.Harness, "ai_b", 10_000)
		require.Equal(t, []any{tableRef("ai_b", "big_invoices"), tableRef("ai_b", "invoices"), tableRef("ai_b", `we"ird\name`)}, tables[:3])
		require.Contains(t, tables, tableRef("ai_a", "accounts"))
		schemas := schemasOf(tables)
		require.Equal(t, "ai_b", schemas[0])
		require.IsIncreasing(t, schemas[1:])
		require.NotContains(t, schemas, "pg_catalog")
		require.NotContains(t, schemas, "information_schema")
		require.Equal(t, []any{tableRef("ai_b", "big_invoices")}, listTables(t, s.Harness, "ai_b", 1))

		require.Equal(t, []any{
			columnRef("ai_a", "accounts", "id", "int4"),
			columnRef("ai_a", "accounts", "email", "text"),
			columnRef("ai_b", "invoices", "id", "int8"),
			columnRef("ai_b", "invoices", `total "due"`, "numeric"),
			columnRef("ai_b", "invoices", "account_id", "int4"),
			columnRef("ai_b", `we"ird\name`, "flag", "bool"),
		}, listColumns(t, s.Harness, 10_000, [2]string{"ai_b", "invoices"}, [2]string{"ai_b", `we"ird\name`},
			[2]string{"ai_a", "accounts"}, [2]string{"ai_a", "missing"}))
		require.Equal(t, []any{columnRef("ai_a", "accounts", "id", "int4")}, listColumns(t, s.Harness, 1, [2]string{"ai_a", "accounts"}))
	})

	t.Run("under Max Rows Returned the platform's AI still reads every table and column", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "", func(c *handlers.PostgresProxyConfig) { c.MaxRows = 2 })
		conn, _ := s.open(t)
		s.mustQuery(t, conn, `CREATE SCHEMA ai_capped;
			CREATE TABLE ai_capped.t1 (id int); CREATE TABLE ai_capped.t2 (id int); CREATE TABLE ai_capped.t3 (id int);
			CREATE TABLE ai_capped.wide (a int, b int, c int, d int, e int)`)

		require.Equal(t, []any{
			tableRef("ai_capped", "t1"), tableRef("ai_capped", "t2"), tableRef("ai_capped", "t3"), tableRef("ai_capped", "wide"),
		}, listTables(t, s.Harness, "ai_capped", 10_000)[:4])
		var names []string
		for _, column := range listColumns(t, s.Harness, 10_000, [2]string{"ai_capped", "wide"}) {
			names = append(names, column.(map[string]any)["name"].(string))
		}
		require.Equal(t, []string{"a", "b", "c", "d", "e"}, names)
	})

	t.Run("an account that shows only listed columns still gives the platform's AI table and column names", func(t *testing.T) {
		rules, err := masking.NewColumnRules(masking.ColumnModeShowOnlyListed, nil)
		require.NoError(t, err)
		setup := startPostgresSession(t, target, "postgres", "")
		setupConn, _ := setup.open(t)
		password := uuid.NewString()
		setup.mustQuery(t, setupConn, `CREATE SCHEMA ai_listed;
			CREATE TABLE ai_listed.people (id int PRIMARY KEY, ssn text);
			CREATE ROLE ai_listed_reader LOGIN PASSWORD '`+password+`';
			GRANT USAGE ON SCHEMA ai_listed TO ai_listed_reader;
			GRANT SELECT ON ALL TABLES IN SCHEMA ai_listed TO ai_listed_reader`)

		reader := pgTarget{addr: target.addr, username: "ai_listed_reader", password: password, database: target.database}
		s := startPostgresSession(t, reader, "postgres", "", func(c *handlers.PostgresProxyConfig) { c.ColumnRules = rules })
		require.Contains(t, listTables(t, s.Harness, "ai_listed", 10_000), tableRef("ai_listed", "people"))
		require.Equal(t, []any{
			columnRef("ai_listed", "people", "id", "int4"),
			columnRef("ai_listed", "people", "ssn", "text"),
		}, listColumns(t, s.Harness, 10_000, [2]string{"ai_listed", "people"}))
	})

	t.Run("a backend terminated on the server closes the tab", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		victim, pid := s.open(t)
		killer, _ := s.open(t)
		s.mustQuery(t, killer, fmt.Sprintf("SELECT pg_terminate_backend(%d)", pid))
		msg := s.WaitFor(func(m webaccesstest.Message) bool { return m.Type() == "connection-closed" }, stepTimeout)
		require.Equal(t, victim, msg.String("connectionId"))
		require.Equal(t, "Database connection ended", msg.String("reason"))

		id := uuid.NewString()
		s.Send(map[string]any{"type": "query", "id": id, "connectionId": victim, "sql": "SELECT 1"})
		require.Equal(t, "Connection not found", s.Expect("error", stepTimeout).String("error"))
	})

	t.Run("close-connection ends the backend", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		watcher, _ := s.open(t)
		conn, pid := s.open(t)
		s.Send(map[string]any{"type": "close-connection", "connectionId": conn})
		require.Eventually(t, func() bool {
			msg := s.mustQuery(t, watcher, fmt.Sprintf("SELECT count(*) AS n FROM pg_stat_activity WHERE pid = %d", pid))
			return pgRowsOf(msg)[0]["n"] == "0"
		}, stepTimeout, 200*time.Millisecond)
	})

	t.Run("close-connection during a statement ends the backend", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		watcher, _ := s.open(t)
		conn, pid := s.open(t)
		s.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": conn, "sql": "SELECT pg_sleep(5)"})
		require.Eventually(t, func() bool {
			msg := s.mustQuery(t, watcher, fmt.Sprintf("SELECT count(*) AS n FROM pg_stat_activity WHERE pid = %d AND state = 'active'", pid))
			return pgRowsOf(msg)[0]["n"] == "1"
		}, stepTimeout, 100*time.Millisecond)
		s.Send(map[string]any{"type": "close-connection", "connectionId": conn})
		require.Eventually(t, func() bool {
			msg := s.mustQuery(t, watcher, fmt.Sprintf("SELECT count(*) AS n FROM pg_stat_activity WHERE pid = %d", pid))
			return pgRowsOf(msg)[0]["n"] == "0"
		}, stepTimeout, 200*time.Millisecond)
		s.mustQuery(t, watcher, "SELECT 1")
	})

	t.Run("quitting ends the session and every backend", func(t *testing.T) {
		watcher := startPostgresSession(t, target, "postgres", "")
		watchConn, _ := watcher.open(t)

		s := startPostgresSession(t, target, "postgres", "")
		_, pid := s.open(t)
		s.Send(map[string]any{"type": "control", "data": "quit"})
		require.Equal(t, "Goodbye", s.Expect("session_end", stepTimeout).String("reason"))
		require.NoError(t, s.WaitClosed(stepTimeout))
		require.Eventually(t, func() bool {
			msg := watcher.mustQuery(t, watchConn, fmt.Sprintf("SELECT count(*) AS n FROM pg_stat_activity WHERE pid = %d", pid))
			return pgRowsOf(msg)[0]["n"] == "0"
		}, stepTimeout, 200*time.Millisecond)
	})

	t.Run("COPY through the explorer neither hangs nor touches the gateway's files", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		s.mustQuery(t, conn, "CREATE TABLE copy_t (v text); INSERT INTO copy_t VALUES ('a')")
		msg := s.query(t, conn, "COPY copy_t FROM STDIN")
		require.Equal(t, "error", msg.Type())
		require.Equal(t, "COPY from stdin failed: No source stream defined", msg.String("error"))
		msg = s.query(t, conn, "COPY copy_t TO STDOUT")
		require.NotEqual(t, "", msg.Type())
		s.mustQuery(t, conn, "SELECT 1")
	})

	t.Run("the session recording holds the statements the user ran", func(t *testing.T) {
		s := startPostgresSession(t, target, "postgres", "")
		conn, _ := s.open(t)
		s.mustQuery(t, conn, "SELECT 'recorded-marker' AS m")
		s.mustQuery(t, conn, "SELECT 'first-of-two'; SELECT 'second-of-two'")
		// Its rows are read in batches and the rest left unread, so the statement never completes
		s.mustQuery(t, conn, "SELECT 'truncated-marker' AS m, generate_series(1, 5000) AS g")
		s.mustQuery(t, conn, "SELECT 'after-truncated' AS m")
		require.Eventually(t, func() bool {
			inputs := strings.Join(s.recording.Inputs(), "\n")
			return strings.Contains(inputs, "SELECT 'recorded-marker' AS m") &&
				strings.Contains(inputs, "SELECT 'first-of-two'") && strings.Contains(inputs, "SELECT 'second-of-two'") &&
				strings.Contains(inputs, "SELECT 'truncated-marker' AS m, generate_series(1, 5000) AS g") &&
				strings.Contains(inputs, "SELECT 'after-truncated' AS m")
		}, stepTimeout, 100*time.Millisecond)
	})
}

func TestPostgresWebAccessCockroachDB(t *testing.T) {
	ctr := startContainer(t, testcontainers.ContainerRequest{
		Image:        "cockroachdb/cockroach:v24.3.5",
		Cmd:          []string{"start-single-node", "--insecure", "--cache=128MiB", "--max-sql-memory=128MiB"},
		ExposedPorts: []string{"26257/tcp"},
		WaitingFor:   wait.ForLog("CockroachDB node starting").WithStartupTimeout(startupTimeout),
	})
	target := pgTarget{addr: net.JoinHostPort(ctr.Host, strconv.Itoa(ctr.Port("26257/tcp"))), username: "root", database: "defaultdb"}
	s := startPostgresSession(t, target, "cockroachdb", "")
	conn, _ := s.open(t)

	t.Run("CockroachDB syntax runs as a script", func(t *testing.T) {
		msg := s.mustQuery(t, conn, "CREATE TABLE IF NOT EXISTS kv (id INT PRIMARY KEY, v STRING); UPSERT INTO kv VALUES (1, 'x;y'); UPSERT INTO kv VALUES (1, 'z'); SELECT v FROM kv")
		require.Equal(t, []map[string]any{{"v": "z"}}, pgRowsOf(msg))
	})

	t.Run("a script CockroachDB can't parse runs none of it", func(t *testing.T) {
		msg := s.query(t, conn, "DELETE FROM kv; SELEC 1")
		require.Equal(t, "error", msg.Type())
		require.Contains(t, msg.String("error"), "syntax error")
		require.Equal(t, []map[string]any{{"count": "1"}}, pgRowsOf(s.mustQuery(t, conn, "SELECT count(*) FROM kv")))
	})

	t.Run("rows are read in batches and capped at 1000", func(t *testing.T) {
		msg := s.mustQuery(t, conn, "SELECT generate_series(1, 5000) AS g")
		require.Len(t, pgRowsOf(msg), 1000)
		require.Equal(t, true, msg["isTruncated"])
		msg = s.mustQuery(t, conn, "SELECT generate_series(1, 15) AS g")
		require.Len(t, pgRowsOf(msg), 15)
		require.Equal(t, false, msg["isTruncated"])

		msg = s.mustQuery(t, conn, "CREATE TABLE batch_kv (id INT PRIMARY KEY); INSERT INTO batch_kv SELECT generate_series(1, 30) RETURNING id")
		require.Len(t, pgRowsOf(msg), 30)
		require.Equal(t, "INSERT", msg["command"])
		require.Equal(t, []map[string]any{{"count": "30"}}, pgRowsOf(s.mustQuery(t, conn, "SELECT count(*) FROM batch_kv")))
	})

	t.Run("booleans and transactions", func(t *testing.T) {
		require.Equal(t, []map[string]any{{"b": "true"}}, pgRowsOf(s.mustQuery(t, conn, "SELECT true AS b")))
		require.Equal(t, true, s.mustQuery(t, conn, "BEGIN")["transactionOpen"])
		require.Equal(t, false, s.mustQuery(t, conn, "ROLLBACK")["transactionOpen"])
	})

	t.Run("table detail reads CockroachDB's catalogs", func(t *testing.T) {
		s.mustQuery(t, conn, `CREATE TABLE IF NOT EXISTS parents (id INT PRIMARY KEY);
			CREATE TABLE IF NOT EXISTS children (id INT PRIMARY KEY, parent_id INT REFERENCES parents (id), label STRING NOT NULL)`)
		id := uuid.NewString()
		s.Send(map[string]any{"type": "get-table-detail", "id": id, "connectionId": conn, "schema": "public", "table": "children"})
		require.Equal(t, map[string]any{
			"columns": []any{
				map[string]any{"name": "id", "type": "int8", "nullable": false, "identityGeneration": nil},
				map[string]any{"name": "parent_id", "type": "int8", "nullable": true, "identityGeneration": nil},
				map[string]any{"name": "label", "type": "text", "nullable": false, "identityGeneration": nil},
			},
			"primaryKeys": []any{"id"},
			"foreignKeys": []any{map[string]any{
				"constraintName": "children_parent_id_fkey", "columns": []any{"parent_id"},
				"targetSchema": "public", "targetTable": "parents", "targetColumns": []any{"id"},
			}},
		}, s.Expect("table-detail", stepTimeout)["data"])

		s.Send(map[string]any{"type": "get-tables", "id": id, "schema": "public"})
		require.Contains(t, s.Expect("tables", stepTimeout)["data"], map[string]any{"name": "children", "tableType": "table"})
	})

	t.Run("the platform's AI reads CockroachDB's tables and columns", func(t *testing.T) {
		s.mustQuery(t, conn, `CREATE SCHEMA IF NOT EXISTS ai_crdb;
			CREATE TABLE IF NOT EXISTS ai_crdb.items (id INT PRIMARY KEY, label STRING, price DECIMAL(10,2))`)

		tables := listTables(t, s.Harness, "ai_crdb", 10_000)
		require.Equal(t, tableRef("ai_crdb", "items"), tables[0])
		schemas := schemasOf(tables)
		require.NotContains(t, schemas, "crdb_internal")
		require.NotContains(t, schemas, "pg_extension")
		require.NotContains(t, schemas, "pg_catalog")
		require.NotContains(t, schemas, "information_schema")

		require.Equal(t, []any{
			columnRef("ai_crdb", "items", "id", "int8"),
			columnRef("ai_crdb", "items", "label", "text"),
			columnRef("ai_crdb", "items", "price", "numeric"),
		}, listColumns(t, s.Harness, 10_000, [2]string{"ai_crdb", "items"}))
	})

	t.Run("cancel uses the protocol-level cancel", func(t *testing.T) {
		id := uuid.NewString()
		s.Send(map[string]any{"type": "query", "id": id, "connectionId": conn, "sql": "SELECT pg_sleep(25)"})
		time.Sleep(time.Second)
		s.Send(map[string]any{"type": "cancel", "connectionId": conn})
		msg := s.Expect("error", stepTimeout)
		require.Equal(t, id, msg.String("id"))
		require.Contains(t, msg.String("error"), "cancel")
	})
}
