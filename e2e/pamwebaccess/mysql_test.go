package pamwebaccess

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	pammysql "github.com/Infisical/infisical-merge/packages/pam/handlers/mysql"
	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/mysql"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/worker/workertest"
	"github.com/docker/docker/api/types/container"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	mysqlUser     = "infisical"
	mysqlPassword = "mysql-secret-pass"
	mysqlDatabase = "shop"
)

type mysqlTarget struct {
	addr string
}

func startMySQLTarget(t *testing.T) mysqlTarget {
	t.Helper()
	ctr := startContainer(t, testcontainers.ContainerRequest{
		Image:        "mysql:8.0",
		ExposedPorts: []string{"3306/tcp"},
		Env: map[string]string{
			"MYSQL_ROOT_PASSWORD": "root-secret-pass",
			"MYSQL_DATABASE":      mysqlDatabase,
			"MYSQL_USER":          mysqlUser,
			"MYSQL_PASSWORD":      mysqlPassword,
		},
		Cmd: []string{
			"--performance-schema=OFF",
			"--innodb-buffer-pool-size=64M",
			"--skip-log-bin",
			"--max-connections=80",
		},
		HostConfigModifier: func(hc *container.HostConfig) {
			hc.Memory = 768 * 1024 * 1024
		},
		WaitingFor: wait.ForLog("port: 3306  MySQL Community Server").WithStartupTimeout(startupTimeout),
	})
	return mysqlTarget{addr: net.JoinHostPort(ctr.Host, strconv.Itoa(ctr.Port("3306/tcp")))}
}

type mysqlSession struct {
	*webaccesstest.Harness
	recording *webaccesstest.RecordingLogger
}

func startMySQLSession(t *testing.T, target mysqlTarget) *mysqlSession {
	t.Helper()
	recording := &webaccesstest.RecordingLogger{}
	h := workertest.Start(t, webaccesstest.Config{
		ResourceType: session.ResourceTypeMysql,
		Init:         webaccess.Init{ResourceName: "shop-db", AccountType: "mysql"},
		Credentials:  &session.PAMCredentials{Username: mysqlUser, Database: mysqlDatabase},
		Handler:      mysql.Serve,
		Proxy: func(ctx context.Context, conn net.Conn) error {
			return pammysql.NewMysqlProxy(pammysql.MysqlProxyConfig{
				TargetAddr:     target.addr,
				InjectUsername: mysqlUser,
				InjectPassword: mysqlPassword,
				InjectDatabase: mysqlDatabase,
				SessionID:      "mysql-web-access-test",
				SessionLogger:  recording,
			}).HandleConnection(ctx, conn)
		},
	})
	ready := h.Expect("ready", stepTimeout)
	require.Equal(t, "Connected to shop-db (shop) as infisical\n\n", ready.String("data"))
	return &mysqlSession{Harness: h, recording: recording}
}

func (s *mysqlSession) open(t *testing.T) (string, int64) {
	t.Helper()
	s.Send(map[string]any{"type": "open-connection", "id": uuid.NewString()})
	msg := s.Expect("connection-opened", stepTimeout)
	native, ok := msg["nativeConnectionId"].(float64)
	require.True(t, ok, "nativeConnectionId should be the MySQL connection id: %v", msg)
	return msg.String("connectionId"), int64(native)
}

func (s *mysqlSession) query(t *testing.T, connectionID, sql string) webaccesstest.Message {
	t.Helper()
	id := uuid.NewString()
	s.Send(map[string]any{"type": "query", "id": id, "connectionId": connectionID, "sql": sql})
	msg := s.Next(time.Minute)
	require.Equal(t, id, msg.String("id"), "unexpected message %v", msg)
	return msg
}

func (s *mysqlSession) mustQuery(t *testing.T, connectionID, sql string) webaccesstest.Message {
	t.Helper()
	msg := s.query(t, connectionID, sql)
	require.Equal(t, "query-result", msg.Type(), "query %q failed: %v", sql, msg)
	return msg
}

func (s *mysqlSession) mustFail(t *testing.T, connectionID, sql string) webaccesstest.Message {
	t.Helper()
	msg := s.query(t, connectionID, sql)
	require.Equal(t, "error", msg.Type(), "query %q should fail: %v", sql, msg)
	return msg
}

func mysqlRows(msg webaccesstest.Message) []map[string]any {
	raw, _ := msg["rows"].([]any)
	out := make([]map[string]any, len(raw))
	for i, row := range raw {
		out[i] = row.(map[string]any)
	}
	return out
}

func mysqlFieldNames(msg webaccesstest.Message) []string {
	raw, _ := msg["fields"].([]any)
	out := make([]string, len(raw))
	for i, field := range raw {
		out[i] = field.(map[string]any)["name"].(string)
	}
	return out
}

const mysqlSchemaSQL = `
CREATE TABLE customers (
  id INT AUTO_INCREMENT PRIMARY KEY,
  email VARCHAR(255) NOT NULL
);
CREATE TABLE orders (
  id BIGINT NOT NULL,
  line INT NOT NULL,
  customer_id INT,
  PRIMARY KEY (id, line),
  CONSTRAINT fk_orders_customer FOREIGN KEY (customer_id) REFERENCES customers (id)
);
CREATE VIEW customer_emails AS SELECT email FROM customers;
CREATE TABLE types (
  id INT AUTO_INCREMENT PRIMARY KEY,
  ti TINYINT, tb TINYINT(1), si SMALLINT, mi MEDIUMINT, i INT, iu INT UNSIGNED, bi BIGINT, bu BIGINT UNSIGNED,
  f FLOAT, d DOUBLE, dc DECIMAL(10,3), dt DATE, dtm DATETIME(3), ts TIMESTAMP NULL, tm TIME, y YEAR,
  c CHAR(3), vc VARCHAR(20), tx TEXT, bin BINARY(2), vb VARBINARY(4), bl BLOB, b1 BIT(1), b8 BIT(8),
  j JSON, e ENUM('a','b'), st SET('x','y'), g POINT, ls LINESTRING, n INT NULL
);
INSERT INTO types (ti, tb, si, mi, i, iu, bi, bu, f, d, dc, dt, dtm, ts, tm, y, c, vc, tx, bin, vb, bl, b1, b8, j, e, st, g, ls, n)
VALUES (-5, 1, -300, 8000000, -2000000000, 4000000000, -9007199254740993, 18446744073709551615, 1.5, 3.141592653589793,
  12.345, '2024-02-29', '2024-02-29 13:45:01.123', '2024-03-01 00:00:00', '-12:30:00', 2024, 'ab', 'héllo', 'text',
  0x0102, 0xDEADBEEF, 0x00FF, b'1', b'10100101', '{"b": 1, "a": "é"}', 'b', 'x,y', ST_GeomFromText('POINT(1 2)'),
  ST_GeomFromText('LINESTRING(0 0, 1.5 -2)'), NULL);
INSERT INTO types (b1, tb) VALUES (b'0', 0);
CREATE TABLE loaded (line TEXT);
`

func TestMySQLWebAccess(t *testing.T) {
	target := startMySQLTarget(t)

	setup := startMySQLSession(t, target)
	setupConn, _ := setup.open(t)
	setup.mustQuery(t, setupConn, mysqlSchemaSQL)
	setup.Close()

	t.Run("metadata", func(t *testing.T) {
		s := startMySQLSession(t, target)

		s.Send(map[string]any{"type": "get-schemas", "id": uuid.NewString()})
		schemas := s.Expect("schemas", stepTimeout)
		require.Equal(t, []any{map[string]any{"name": "shop"}}, schemas["data"])

		s.Send(map[string]any{"type": "get-tables", "id": uuid.NewString(), "schema": "shop"})
		tables := s.Expect("tables", stepTimeout)
		require.Equal(t, []any{
			map[string]any{"name": "customer_emails", "tableType": "view"},
			map[string]any{"name": "customers", "tableType": "table"},
			map[string]any{"name": "loaded", "tableType": "table"},
			map[string]any{"name": "orders", "tableType": "table"},
			map[string]any{"name": "types", "tableType": "table"},
		}, tables["data"])

		connectionID, _ := s.open(t)
		id := uuid.NewString()
		s.Send(map[string]any{"type": "get-table-detail", "id": id, "connectionId": connectionID, "schema": "shop", "table": "orders"})
		detail := s.Expect("table-detail", stepTimeout)
		require.Equal(t, id, detail.String("id"))
		require.Equal(t, false, detail["transactionOpen"])
		data := detail["data"].(map[string]any)
		// JSON_ARRAYAGG does not keep the subquery's order, on the platform either
		require.ElementsMatch(t, []any{
			map[string]any{"name": "id", "type": "bigint", "nullable": false, "identityGeneration": nil},
			map[string]any{"name": "line", "type": "int", "nullable": false, "identityGeneration": nil},
			map[string]any{"name": "customer_id", "type": "int", "nullable": true, "identityGeneration": nil},
		}, data["columns"])
		require.ElementsMatch(t, []any{"id", "line"}, data["primaryKeys"])
		require.Equal(t, []any{map[string]any{
			"constraintName": "fk_orders_customer",
			"columns":        []any{"customer_id"},
			"targetSchema":   "shop",
			"targetTable":    "customers",
			"targetColumns":  []any{"id"},
		}}, data["foreignKeys"])

		s.Send(map[string]any{"type": "get-table-detail", "id": uuid.NewString(), "connectionId": connectionID, "schema": "shop", "table": "customers"})
		customers := s.Expect("table-detail", stepTimeout)
		columns := customers["data"].(map[string]any)["columns"].([]any)
		identities := map[string]any{}
		for _, column := range columns {
			identities[column.(map[string]any)["name"].(string)] = column.(map[string]any)["identityGeneration"]
		}
		require.Equal(t, map[string]any{"id": "AUTO_INCREMENT", "email": nil}, identities)

		s.Send(map[string]any{"type": "get-table-detail", "id": uuid.NewString(), "connectionId": connectionID, "schema": "shop", "table": "missing"})
		missing := s.Expect("table-detail", stepTimeout)
		require.Equal(t, map[string]any{"columns": []any{}, "primaryKeys": []any{}, "foreignKeys": []any{}}, missing["data"])
	})

	t.Run("the platform's AI reads tables and their columns", func(t *testing.T) {
		s := startMySQLSession(t, target)
		require.Equal(t, []any{
			tableRef("shop", "customer_emails"), tableRef("shop", "customers"), tableRef("shop", "loaded"),
			tableRef("shop", "orders"), tableRef("shop", "types"),
		}, listTables(t, s.Harness, "shop", 10_000))
		require.Equal(t, []any{tableRef("shop", "customer_emails"), tableRef("shop", "customers")}, listTables(t, s.Harness, "elsewhere", 2))

		require.Equal(t, []any{
			columnRef("shop", "customers", "id", "int"),
			columnRef("shop", "customers", "email", "varchar(255)"),
			columnRef("shop", "orders", "id", "bigint"),
			columnRef("shop", "orders", "line", "int"),
			columnRef("shop", "orders", "customer_id", "int"),
		}, listColumns(t, s.Harness, 10_000, [2]string{"shop", "orders"}, [2]string{"shop", "customers"}, [2]string{"shop", "x' OR '1'='1"}))
		require.Equal(t, []any{columnRef("shop", "orders", "id", "bigint")}, listColumns(t, s.Harness, 1, [2]string{"shop", "orders"}))
	})

	t.Run("value encodings", func(t *testing.T) {
		s := startMySQLSession(t, target)
		connectionID, _ := s.open(t)

		result := s.mustQuery(t, connectionID, "SELECT * FROM types ORDER BY id")
		require.Equal(t, "SELECT", result["command"])
		require.Equal(t, float64(2), result["rowCount"])
		require.Equal(t, []string{"id", "ti", "tb", "si", "mi", "i", "iu", "bi", "bu", "f", "d", "dc", "dt", "dtm", "ts", "tm",
			"y", "c", "vc", "tx", "bin", "vb", "bl", "b1", "b8", "j", "e", "st", "g", "ls", "n"}, mysqlFieldNames(result))
		rows := mysqlRows(result)
		require.Equal(t, map[string]any{
			"id": float64(1), "ti": float64(-5), "tb": "1", "si": float64(-300), "mi": float64(8000000),
			"i": float64(-2000000000), "iu": float64(4000000000), "bi": "-9007199254740993", "bu": "18446744073709551615",
			"f": 1.5, "d": 3.141592653589793, "dc": "12.345", "dt": "2024-02-29", "dtm": "2024-02-29 13:45:01.123",
			"ts": "2024-03-01 00:00:00", "tm": "-12:30:00", "y": float64(2024), "c": "ab", "vc": "héllo", "tx": "text",
			"bin": `\x0102`, "vb": `\xdeadbeef`, "bl": `\x00ff`, "b1": "true", "b8": `\xa5`,
			"j": `{"a": "é", "b": 1}`, "e": "b", "st": "x,y",
			"g":  map[string]any{"x": float64(1), "y": float64(2)},
			"ls": []any{map[string]any{"x": float64(0), "y": float64(0)}, map[string]any{"x": 1.5, "y": float64(-2)}},
			"n":  nil,
		}, rows[0])
		require.Equal(t, "false", rows[1]["b1"])
		require.Equal(t, "0", rows[1]["tb"])
		require.Nil(t, rows[1]["ti"])

		literals := s.mustQuery(t, connectionID, "SELECT 1 AS one, 1.5 AS dec_lit, NULL AS nothing, 'x' AS s, 2.5e0 AS dbl, COUNT(*) AS cnt, SUM(id) AS total, NOW() IS NOT NULL AS flag FROM types")
		require.Equal(t, map[string]any{
			"one": "1", "dec_lit": "1.5", "nothing": nil, "s": "x", "dbl": 2.5, "cnt": "2", "total": "3", "flag": "1",
		}, mysqlRows(literals)[0])

		duplicate := s.mustQuery(t, connectionID, "SELECT 1 AS a, 2 AS a")
		require.Equal(t, []string{"a", "a"}, mysqlFieldNames(duplicate))
		require.Equal(t, map[string]any{"a": "2"}, mysqlRows(duplicate)[0])
	})

	t.Run("statements, commands and errors", func(t *testing.T) {
		s := startMySQLSession(t, target)
		connectionID, _ := s.open(t)

		insert := s.mustQuery(t, connectionID, "INSERT INTO customers (email) VALUES ('a@x.io'), ('b@x.io'), ('c;d@x.io')")
		require.Equal(t, "INSERT", insert["command"])
		require.Equal(t, float64(3), insert["rowCount"])
		require.Equal(t, []any{}, insert["rows"])
		require.Equal(t, []any{}, insert["fields"])
		require.Equal(t, false, insert["isTruncated"])
		require.Contains(t, insert, "executionTimeMs")

		script := s.mustQuery(t, connectionID, "SELECT 1; -- a ; comment\n UPDATE customers SET email = CONCAT(email, ';') WHERE email LIKE '%;%' # trailing ;")
		require.Equal(t, "UPDATE", script["command"])
		require.Equal(t, float64(1), script["rowCount"])

		commentOnly := s.mustQuery(t, connectionID, "SELECT 1; # only a comment")
		require.Equal(t, "", commentOnly["command"])
		require.Equal(t, float64(0), commentOnly["rowCount"])

		last := s.mustQuery(t, connectionID, "UPDATE customers SET email = email; SELECT email FROM customers WHERE email LIKE 'c%' ORDER BY id")
		require.Equal(t, "SELECT", last["command"])
		require.Equal(t, []map[string]any{{"email": "c;d@x.io;"}}, mysqlRows(last))

		empty := s.mustQuery(t, connectionID, " ; ")
		require.Equal(t, "", empty["command"])
		require.Nil(t, empty["rowCount"])

		missing := s.mustFail(t, connectionID, "SELECT * FROM nope")
		require.Equal(t, "Table 'shop.nope' doesn't exist", missing["error"])
		require.Equal(t, "ER_NO_SUCH_TABLE", missing["detail"])
		require.Equal(t, connectionID, missing.String("connectionId"))
		require.Equal(t, false, missing["transactionOpen"])

		syntax := s.mustFail(t, connectionID, "SELEC 1")
		require.Equal(t, "ER_PARSE_ERROR", syntax["detail"])
		require.Contains(t, syntax["error"], "You have an error in your SQL syntax")

		partial := s.mustFail(t, connectionID, "INSERT INTO customers (email) VALUES ('kept@x.io'); SELECT * FROM nope; INSERT INTO customers (email) VALUES ('never@x.io')")
		require.Equal(t, "ER_NO_SUCH_TABLE", partial["detail"])
		check := s.mustQuery(t, connectionID, "SELECT email FROM customers WHERE email IN ('kept@x.io', 'never@x.io')")
		require.Equal(t, []map[string]any{{"email": "kept@x.io"}}, mysqlRows(check))

		session := s.mustQuery(t, connectionID, "SET @tab_value = 42")
		require.Equal(t, "SET", session["command"])
		require.Equal(t, map[string]any{"v": "42"}, mysqlRows(s.mustQuery(t, connectionID, "SELECT @tab_value AS v"))[0])
		s.mustQuery(t, connectionID, "USE information_schema")
		require.Equal(t, "information_schema", mysqlRows(s.mustQuery(t, connectionID, "SELECT DATABASE() AS db"))[0]["db"])
	})

	t.Run("transactions", func(t *testing.T) {
		s := startMySQLSession(t, target)
		connectionID, _ := s.open(t)

		begin := s.mustQuery(t, connectionID, "BEGIN")
		require.Equal(t, true, begin["transactionOpen"])
		require.Equal(t, "BEGIN", begin["command"])
		require.Equal(t, float64(0), begin["rowCount"])

		insert := s.mustQuery(t, connectionID, "INSERT INTO customers (email) VALUES ('tx@x.io')")
		require.Equal(t, true, insert["transactionOpen"])

		s.Send(map[string]any{"type": "get-table-detail", "id": uuid.NewString(), "connectionId": connectionID, "schema": "shop", "table": "customers"})
		require.Equal(t, true, s.Expect("table-detail", stepTimeout)["transactionOpen"])

		failed := s.mustFail(t, connectionID, "SELECT * FROM nope")
		require.Equal(t, false, failed["transactionOpen"], "an error rolls the transaction back, as on the platform")
		gone := s.mustQuery(t, connectionID, "SELECT COUNT(*) AS n FROM customers WHERE email = 'tx@x.io'")
		require.Equal(t, "0", mysqlRows(gone)[0]["n"])

		committed := s.mustQuery(t, connectionID, "START TRANSACTION; INSERT INTO customers (email) VALUES ('kept-tx@x.io'); COMMIT")
		require.Equal(t, false, committed["transactionOpen"])
		require.Equal(t, "COMMIT", committed["command"])

		other, _ := s.open(t)
		require.Equal(t, false, s.mustQuery(t, other, "SELECT 1")["transactionOpen"], "transactions are per tab")
	})

	t.Run("truncation", func(t *testing.T) {
		s := startMySQLSession(t, target)
		connectionID, _ := s.open(t)

		byRows := s.mustQuery(t, connectionID, "SET SESSION cte_max_recursion_depth = 5000; WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 1500) SELECT n FROM seq")
		require.Equal(t, true, byRows["isTruncated"])
		require.Equal(t, float64(webaccess.MaxRows), byRows["rowCount"])
		require.Len(t, mysqlRows(byRows), webaccess.MaxRows)

		exact := s.mustQuery(t, connectionID, "WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 1000) SELECT n FROM seq")
		require.Equal(t, false, exact["isTruncated"])
		require.Equal(t, float64(1000), exact["rowCount"])

		byBytes := s.mustQuery(t, connectionID, "WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 40) SELECT n, REPEAT('x', 1000000) AS payload FROM seq")
		require.Equal(t, true, byBytes["isTruncated"])
		kept := len(mysqlRows(byBytes))
		require.Less(t, kept, 40)
		require.Greater(t, kept, 10)
	})

	t.Run("cancel", func(t *testing.T) {
		s := startMySQLSession(t, target)
		connectionID, _ := s.open(t)

		cancelled := func(sql string) (webaccesstest.Message, time.Duration) {
			id := uuid.NewString()
			start := time.Now()
			s.Send(map[string]any{"type": "query", "id": id, "connectionId": connectionID, "sql": sql})
			time.Sleep(time.Second)
			s.Send(map[string]any{"type": "cancel", "connectionId": connectionID})
			msg := s.Next(stepTimeout)
			require.Equal(t, id, msg.String("id"))
			return msg, time.Since(start)
		}

		interrupted, elapsed := cancelled("SELECT SLEEP(30) AS s FROM types")
		require.Less(t, elapsed, 10*time.Second)
		require.Equal(t, "error", interrupted.Type(), "%v", interrupted)
		// The proxy rewraps an error raised while reading rows, so its code arrives as ER_UNKNOWN_ERROR, as it did
		// on the platform behind the same proxy
		require.Equal(t, "ERROR 1317 (70100): Query execution was interrupted", interrupted["error"])
		require.Equal(t, "ER_UNKNOWN_ERROR", interrupted["detail"])

		// BENCHMARK reports an interruption as its result rather than an error
		benchmark, elapsed := cancelled("SELECT BENCHMARK(100000000000, MD5('x')) AS b")
		require.Less(t, elapsed, 10*time.Second)
		require.Equal(t, "query-result", benchmark.Type(), "%v", benchmark)

		require.Equal(t, "1", mysqlRows(s.mustQuery(t, connectionID, "SELECT 1 AS ok"))[0]["ok"])
	})

	t.Run("a statement left running by a closed tab still stops at the time limit", func(t *testing.T) {
		s := startMySQLSession(t, target)
		connectionID, _ := s.open(t)
		checker, _ := s.open(t)
		s.mustQuery(t, checker, "CREATE TABLE slow_update (id INT PRIMARY KEY, v INT); INSERT INTO slow_update VALUES (1, 0)")

		start := time.Now()
		s.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": connectionID, "sql": "UPDATE slow_update SET v = 1 + SLEEP(45)"})
		time.Sleep(time.Second)
		s.Send(map[string]any{"type": "close-connection", "connectionId": connectionID})

		running := func() bool {
			rows := mysqlRows(s.mustQuery(t, checker, "SELECT COUNT(*) AS n FROM information_schema.processlist WHERE info LIKE 'UPDATE slow_update%'"))
			return rows[0]["n"] != "0"
		}
		require.True(t, running())
		for running() {
			require.Less(t, time.Since(start), 40*time.Second, "the UPDATE ran past the time limit")
			time.Sleep(500 * time.Millisecond)
		}
		require.Equal(t, float64(0), mysqlRows(s.mustQuery(t, checker, "SELECT v FROM slow_update"))[0]["v"])
	})

	t.Run("termination and connection limits", func(t *testing.T) {
		s := startMySQLSession(t, target)
		killer, _ := s.open(t)
		victim, victimPID := s.open(t)

		s.mustQuery(t, killer, fmt.Sprintf("KILL %d", victimPID))
		id := uuid.NewString()
		s.Send(map[string]any{"type": "query", "id": id, "connectionId": victim, "sql": "SELECT 1"})
		closed := s.WaitFor(func(m webaccesstest.Message) bool { return m.Type() == "connection-closed" }, stepTimeout)
		require.Equal(t, victim, closed.String("connectionId"))
		require.Equal(t, "Database connection ended", closed["reason"])

		s.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": victim, "sql": "SELECT 1"})
		require.Equal(t, "Connection not found", s.WaitFor(func(m webaccesstest.Message) bool {
			return m.Type() == "error" && m.String("connectionId") == victim && m["error"] == "Connection not found"
		}, stepTimeout)["error"])

		s.Send(map[string]any{"type": "close-connection", "connectionId": killer})
		s.NoMessage(500 * time.Millisecond)
		s.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": killer, "sql": "SELECT 1"})
		require.Equal(t, "Connection not found", s.Expect("error", stepTimeout)["error"])

		for i := 0; i < 20; i++ {
			s.open(t)
		}
		s.Send(map[string]any{"type": "open-connection", "id": uuid.NewString()})
		failed := s.Expect("connection-open-failed", stepTimeout)
		require.Equal(t, "Maximum 20 connections per session reached", failed["error"])
	})

	t.Run("local infile is refused", func(t *testing.T) {
		s := startMySQLSession(t, target)
		connectionID, _ := s.open(t)

		refused := s.mustFail(t, connectionID, "LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE loaded")
		require.Contains(t, refused["error"], "Loading local data is disabled")
		require.Equal(t, "ER_CLIENT_LOCAL_FILES_DISABLED", refused["detail"])
		require.Equal(t, "0", mysqlRows(s.mustQuery(t, connectionID, "SELECT COUNT(*) AS n FROM loaded"))[0]["n"])

		multi := s.mustFail(t, connectionID, "SELECT 1 /* no */ ; LOAD DATA LOCAL INFILE '/etc/hosts' INTO TABLE loaded")
		require.Equal(t, "ER_CLIENT_LOCAL_FILES_DISABLED", multi["detail"])
	})

	t.Run("quit and recording", func(t *testing.T) {
		s := startMySQLSession(t, target)
		connectionID, _ := s.open(t)
		s.mustQuery(t, connectionID, "SELECT 'recorded-marker' AS m; UPDATE customers SET email = email WHERE id = -1")

		s.Send(map[string]any{"type": "control", "data": "quit"})
		end := s.Expect("session_end", stepTimeout)
		require.Equal(t, "Goodbye", end["reason"])
		require.NoError(t, s.WaitClosed(stepTimeout))

		inputs := strings.Join(s.recording.Inputs(), "\n")
		for _, want := range []string{
			"SELECT 1",
			"SELECT CONNECTION_ID() AS pid",
			"SET SESSION max_execution_time = 30000, sql_select_limit = 1001",
			"SET SESSION sql_select_limit = 1001",
			"SELECT 'recorded-marker' AS m",
			"UPDATE customers SET email = email WHERE id = -1",
			"DO 0",
		} {
			require.Contains(t, inputs, want)
		}
	})
}
