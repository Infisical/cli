package pamwebaccess

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pammssql "github.com/Infisical/infisical-merge/packages/pam/handlers/mssql"
	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/mssql"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/worker/workertest"
	"github.com/docker/docker/api/types/container"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	mssqlImage    = "mcr.microsoft.com/mssql/server:2022-CU16-ubuntu-22.04"
	mssqlUser     = "sa"
	mssqlPassword = "Web-Access-Str0ng!"
	mssqlDatabase = "shop"
)

type mssqlTarget struct {
	addr string
}

func startMSSQLTarget(t *testing.T) mssqlTarget {
	t.Helper()
	ctr := startContainer(t, testcontainers.ContainerRequest{
		Image:         mssqlImage,
		ImagePlatform: "linux/amd64",
		ExposedPorts:  []string{"1433/tcp"},
		Env: map[string]string{
			"ACCEPT_EULA":           "Y",
			"MSSQL_SA_PASSWORD":     mssqlPassword,
			"MSSQL_MEMORY_LIMIT_MB": "2048",
		},
		HostConfigModifier: func(hc *container.HostConfig) {
			hc.Memory = 2560 * 1024 * 1024
		},
		WaitingFor: wait.ForLog("SQL Server is now ready for client connections").WithStartupTimeout(startupTimeout),
	})
	target := mssqlTarget{addr: net.JoinHostPort(ctr.Host, strconv.Itoa(ctr.Port("1433/tcp")))}
	// SQL Server logs that it is ready before it accepts logins, while its startup scripts still run
	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return pammssql.VerifyCredential(ctx, pammssql.MssqlProxyConfig{
			TargetAddr:     target.addr,
			InjectUsername: mssqlUser,
			InjectPassword: mssqlPassword,
			AuthMethod:     "sql-login",
		}) == nil
	}, startupTimeout, time.Second)
	return target
}

type mssqlSession struct {
	*webaccesstest.Harness
	recording *webaccesstest.RecordingLogger
	dials     *atomic.Int32
}

func startMSSQLSession(t *testing.T, target mssqlTarget, database string) *mssqlSession {
	t.Helper()
	recording := &webaccesstest.RecordingLogger{}
	dials := &atomic.Int32{}
	h := workertest.Start(t, webaccesstest.Config{
		ResourceType: session.ResourceTypeMssql,
		Init:         webaccess.Init{ResourceName: "shop-db", AccountType: "mssql"},
		Credentials:  &session.PAMCredentials{Username: mssqlUser, Database: database},
		Handler:      mssql.Serve,
		Proxy: func(ctx context.Context, conn net.Conn) error {
			dials.Add(1)
			return pammssql.NewMssqlProxy(pammssql.MssqlProxyConfig{
				TargetAddr:     target.addr,
				InjectUsername: mssqlUser,
				InjectPassword: mssqlPassword,
				InjectDatabase: database,
				AuthMethod:     "sql-login",
				SessionID:      "mssql-web-access-test",
				SessionLogger:  recording,
			}).HandleConnection(ctx, conn)
		},
	})
	ready := h.Expect("ready", stepTimeout)
	label := ""
	if database != "" {
		label = " (" + database + ")"
	}
	require.Equal(t, fmt.Sprintf("Connected to shop-db%s as sa\n\n", label), ready.String("data"))
	return &mssqlSession{Harness: h, recording: recording, dials: dials}
}

func (s *mssqlSession) open(t *testing.T) string {
	t.Helper()
	id := uuid.NewString()
	s.Send(map[string]any{"type": "open-connection", "id": id})
	opened := s.WaitFor(func(m webaccesstest.Message) bool {
		return m.String("id") == id
	}, stepTimeout)
	require.Equal(t, "connection-opened", opened.Type(), "%v", opened)
	require.Contains(t, opened, "nativeConnectionId")
	require.Nil(t, opened["nativeConnectionId"])
	return opened.String("connectionId")
}

func (s *mssqlSession) request(t *testing.T, msg map[string]any, timeout time.Duration) webaccesstest.Message {
	t.Helper()
	id := uuid.NewString()
	msg["id"] = id
	s.Send(msg)
	return s.WaitFor(func(m webaccesstest.Message) bool { return m.String("id") == id }, timeout)
}

func (s *mssqlSession) query(t *testing.T, connectionID, sql string) webaccesstest.Message {
	t.Helper()
	return s.request(t, map[string]any{"type": "query", "connectionId": connectionID, "sql": sql}, stepTimeout)
}

func (s *mssqlSession) ok(t *testing.T, connectionID, sql string) webaccesstest.Message {
	t.Helper()
	result := s.query(t, connectionID, sql)
	require.Equal(t, "query-result", result.Type(), "%s: %v", sql, result)
	return result
}

func firstRow(t *testing.T, result webaccesstest.Message) map[string]any {
	t.Helper()
	rows, _ := result["rows"].([]any)
	require.NotEmpty(t, rows, "%v", result)
	return rows[0].(map[string]any)
}

func TestMSSQLWebAccess(t *testing.T) {
	target := startMSSQLTarget(t)

	setup := startMSSQLSession(t, target, "")
	conn := setup.open(t)
	setup.ok(t, conn, "CREATE DATABASE shop")
	setup.Close()

	t.Run("values", func(t *testing.T) {
		s := startMSSQLSession(t, target, mssqlDatabase)
		conn := s.open(t)

		// Every expected value is what tedious produced for the same statement on the platform
		numbers := firstRow(t, s.ok(t, conn, "SELECT CAST(255 AS tinyint) AS ti, CAST(-32768 AS smallint) AS si, "+
			"CAST(-2147483648 AS int) AS i, CAST(-9223372036854775808 AS bigint) AS bi, CAST(1.1 AS real) AS r, "+
			"CAST(0.1 AS float) AS f, CAST(1e21 AS float) AS fbig, CAST(-0.0 AS float) AS fneg0, "+
			"CAST(1 AS bit) AS b1, CAST(0 AS bit) AS b0, CAST(NULL AS int) AS n"))
		assert.Equal(t, map[string]any{
			"ti": float64(255), "si": float64(-32768), "i": float64(-2147483648), "bi": "-9223372036854775808",
			"r": 1.100000023841858, "f": 0.1, "fbig": 1e21, "fneg0": float64(0), "b1": "true", "b0": "false", "n": nil,
		}, numbers)

		decimals := firstRow(t, s.ok(t, conn, "SELECT CAST(1.50 AS decimal(10,2)) AS d1, CAST(-123.456 AS numeric(9,3)) AS d2, "+
			"CAST(12345678901234567890.1234567890 AS decimal(38,10)) AS dbig, CAST(99999999999999999999999999999999999999 AS decimal(38,0)) AS dmax, "+
			"CAST(922337203685477.5807 AS money) AS mmax, CAST(12.34 AS money) AS m1, CAST(-214748.3648 AS smallmoney) AS smmin"))
		assert.Equal(t, map[string]any{
			"d1": "1.50", "d2": "-123.456", "dbig": "12345678901234567168.0000000000", "dmax": "1e+38",
			"mmax": "922337203685477.6250", "m1": "12.3400", "smmin": "-214748.3648",
		}, decimals)

		dates := firstRow(t, s.ok(t, conn, "SELECT CAST('0001-01-01' AS date) AS dmin, CAST('2024-01-02 03:04:05.997' AS datetime) AS dt, "+
			"CAST('2024-01-02 03:04:29' AS smalldatetime) AS sdt, CAST('2024-01-02 03:04:05.1234567' AS datetime2) AS dt27, "+
			"CAST('2024-01-02 03:04:05.12' AS datetime2(2)) AS dt22, CAST('23:59:59.999' AS time(3)) AS t3, "+
			"CAST('2024-01-02 03:04:05.1234567 +05:30' AS datetimeoffset) AS dto"))
		assert.Equal(t, map[string]any{
			"dmin": "0001-01-01", "dt": "2024-01-02 03:04:05.997", "sdt": "2024-01-02 03:04:00",
			"dt27": "2024-01-02 03:04:05.1234567", "dt22": "2024-01-02 03:04:05.12", "t3": "23:59:59.999",
			"dto": "2024-01-01 21:34:05.1234567 +00:00",
		}, dates)

		others := firstRow(t, s.ok(t, conn, "SELECT CAST('6F9619FF-8B86-D011-B42D-00C04FC964FF' AS uniqueidentifier) AS g, "+
			"CAST(0xABCDEF AS varbinary(10)) AS vb, CAST(0x01 AS binary(4)) AS b4, CAST('abc' AS char(5)) AS c5, "+
			"CAST('café €' AS varchar(20)) AS v1252, N'日本語 😀' AS nv, CAST('<a b=\"1\">x</a>' AS xml) AS x, "+
			"CAST(N'ünï' AS ntext) AS ntx, CAST(CAST(1.50 AS decimal(10,2)) AS sql_variant) AS vd, "+
			"hierarchyid::Parse('/1/2/') AS h, 3, 4"))
		assert.Equal(t, map[string]any{
			"g": "6F9619FF-8B86-D011-B42D-00C04FC964FF", "vb": "0xABCDEF", "b4": "0x01000000", "c5": "abc  ",
			"v1252": "café €", "nv": "日本語 😀", "x": `<a b="1">x</a>`, "ntx": "ünï", "vd": 1.5, "h": "0x5B40",
			"(No column name)": float64(3), "(No column name) (2)": float64(4),
		}, others)

		big := firstRow(t, s.ok(t, conn, "SELECT REPLICATE(CAST(N'é' AS nvarchar(max)), 5000) AS nvmax"))
		assert.Equal(t, strings.Repeat("é", 5000), big["nvmax"])
	})

	t.Run("scripts", func(t *testing.T) {
		s := startMSSQLSession(t, target, mssqlDatabase)
		conn := s.open(t)
		s.ok(t, conn, "CREATE TABLE dbo.items (id int PRIMARY KEY, name nvarchar(50))")
		s.ok(t, conn, "CREATE PROCEDURE dbo.two_sets AS BEGIN SELECT 1 AS first; SELECT 2 AS second; END")

		inserted := s.ok(t, conn, "INSERT dbo.items VALUES (1, N'a'), (2, N'b'), (3, N'c')")
		assert.Equal(t, float64(3), inserted["rowCount"])
		assert.Equal(t, "INSERT", inserted["command"])

		multi := s.ok(t, conn, "PRINT 'starting'; SELECT 1 AS a; SELECT id FROM dbo.items ORDER BY id")
		assert.Equal(t, []any{map[string]any{"name": "id"}}, multi["fields"])
		assert.Equal(t, float64(3), multi["rowCount"])
		assert.Equal(t, []any{"starting", "1 other result set is not shown. The SQL editor shows one result set per run."}, multi["messages"])

		proc := s.ok(t, conn, "EXEC dbo.two_sets")
		assert.Equal(t, []any{map[string]any{"name": "first"}}, proc["fields"])

		batches := s.ok(t, conn, "INSERT dbo.items VALUES (10, N'x')\nGO\nUPDATE dbo.items SET name = N'y' WHERE id >= 10\nGO")
		assert.Equal(t, float64(1), batches["rowCount"])
		assert.Equal(t, "", batches["command"])

		repeated := s.ok(t, conn, "DELETE TOP (1) FROM dbo.items WHERE id >= 10\nGO 2\nSELECT COUNT(*) AS n FROM dbo.items")
		assert.Equal(t, float64(3), firstRow(t, repeated)["n"])

		failed := s.query(t, conn, "SELECT 1\nGO\nSELECT * FROM dbo.nope\nGO\nSELECT 3")
		require.Equal(t, "error", failed.Type())
		assert.Equal(t, "Invalid object name 'dbo.nope'.\n\nBatch 2 of 3 failed. Batch 1 completed; batch 3 did not run.", failed.String("error"))
		assert.Equal(t, "Msg 208, Level 16, State 1", failed.String("detail"))
		assert.Equal(t, false, failed["transactionOpen"])

		dup := s.query(t, conn, "PRINT 'before'; INSERT dbo.items VALUES (1, N'dup')")
		require.Equal(t, "error", dup.Type())
		assert.Contains(t, dup.String("error"), "Violation of PRIMARY KEY constraint")
		assert.Equal(t, "Msg 2627, Level 14, State 1", dup.String("detail"))
		assert.Equal(t, []any{"before", "The statement has been terminated."}, dup["messages"])

		repeat := s.query(t, conn, "SELECT 1\nGO 101")
		assert.Equal(t, "GO repeat count must be between 1 and 100, got 101", repeat.String("error"))

		flood := s.query(t, conn, "DECLARE @i int = 0; WHILE @i < 70 BEGIN RAISERROR('err %d', 16, 1, @i); SET @i += 1; END")
		require.Equal(t, "error", flood.Type())
		assert.Equal(t, "err 0\n\nStopped after 50 errors.", flood.String("error"))
		assert.Len(t, flood["messages"], 50)

		lossy := s.ok(t, conn, "SELECT CAST(12345678901234567890.1234567890 AS decimal(38,10)) AS d")
		assert.Equal(t, []any{"Some values in d are too large to show exactly. Select CONVERT(varchar(64), <column>, 2) to see every digit."}, lossy["messages"])

		db := s.ok(t, conn, "USE master; SELECT DB_NAME() AS db")
		assert.Equal(t, "master", firstRow(t, db)["db"])
		assert.Equal(t, []any{"Changed database context to 'master'."}, db["messages"])
	})

	t.Run("transactions", func(t *testing.T) {
		s := startMSSQLSession(t, target, mssqlDatabase)
		conn := s.open(t)
		s.ok(t, conn, "CREATE TABLE dbo.accounts (id int PRIMARY KEY, balance int)")

		begun := s.ok(t, conn, "BEGIN TRAN; INSERT dbo.accounts VALUES (1, 100)")
		assert.Equal(t, true, begun["transactionOpen"])

		detail := s.request(t, map[string]any{"type": "get-table-detail", "connectionId": conn, "schema": "dbo", "table": "accounts"}, stepTimeout)
		require.Equal(t, "table-detail", detail.Type())
		assert.Equal(t, true, detail["transactionOpen"])

		failed := s.query(t, conn, "INSERT dbo.accounts VALUES (1, 5)")
		require.Equal(t, "error", failed.Type())
		assert.Equal(t, true, failed["transactionOpen"])

		rolled := s.ok(t, conn, "ROLLBACK")
		assert.Equal(t, false, rolled["transactionOpen"])
		assert.Equal(t, "ROLLBACK", rolled["command"])

		aborted := s.query(t, conn, "SET XACT_ABORT ON; BEGIN TRAN; INSERT dbo.accounts VALUES (2, 1); INSERT dbo.accounts VALUES (2, 1)")
		require.Equal(t, "error", aborted.Type())
		assert.Equal(t, false, aborted["transactionOpen"])
		count := s.ok(t, conn, "SET XACT_ABORT OFF; SELECT COUNT(*) AS n FROM dbo.accounts")
		assert.Equal(t, float64(0), firstRow(t, count)["n"])
	})

	t.Run("truncation", func(t *testing.T) {
		s := startMSSQLSession(t, target, mssqlDatabase)
		conn := s.open(t)

		rows := s.ok(t, conn, "SELECT TOP 1500 ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS n FROM sys.all_objects a CROSS JOIN sys.all_objects b\nGO\nSELECT 1")
		assert.Equal(t, float64(webaccess.MaxRows), rows["rowCount"])
		assert.Equal(t, true, rows["isTruncated"])
		assert.Equal(t, []any{"Stopped after the first 1,000 rows. Statements after this query in the same batch may still have run. Later GO batches did not run."}, rows["messages"])

		bytes := s.ok(t, conn, "SELECT TOP 40 REPLICATE(CAST(N'x' AS nvarchar(max)), 1000000) AS big FROM sys.all_objects")
		assert.Equal(t, true, bytes["isTruncated"])
		assert.Equal(t, float64(16), bytes["rowCount"])
		assert.Equal(t, []any{"Stopped after 16 rows because the result reached the 16 MB limit. Statements after this query in the same batch may still have run."}, bytes["messages"])

		after := s.ok(t, conn, "SELECT 'still usable' AS v")
		assert.Equal(t, "still usable", firstRow(t, after)["v"])
	})

	t.Run("cancel and timeout", func(t *testing.T) {
		s := startMSSQLSession(t, target, mssqlDatabase)
		conn := s.open(t)

		id := uuid.NewString()
		s.Send(map[string]any{"type": "query", "id": id, "connectionId": conn, "sql": "PRINT 'waiting'; WAITFOR DELAY '00:01:00'"})
		time.Sleep(500 * time.Millisecond)
		s.Send(map[string]any{"type": "cancel", "connectionId": conn})
		cancelled := s.WaitFor(func(m webaccesstest.Message) bool { return m.String("id") == id }, stepTimeout)
		require.Equal(t, "error", cancelled.Type())
		assert.Equal(t, "Canceled.", cancelled.String("error"))
		assert.Equal(t, "ECANCEL", cancelled.String("detail"))
		assert.Equal(t, []any{"waiting"}, cancelled["messages"])

		after := s.ok(t, conn, "SELECT 1 AS v")
		assert.Equal(t, float64(1), firstRow(t, after)["v"])

		timedOut := s.request(t, map[string]any{"type": "query", "connectionId": conn, "sql": "SELECT 1\nGO\nWAITFOR DELAY '00:01:00'"}, 45*time.Second)
		require.Equal(t, "error", timedOut.Type())
		assert.Equal(t, "Query exceeded the 30 second limit and was cancelled\n\nBatch 2 of 2 was cancelled. Batch 1 completed.", timedOut.String("error"))
		assert.NotContains(t, timedOut, "detail")
	})

	t.Run("metadata", func(t *testing.T) {
		s := startMSSQLSession(t, target, mssqlDatabase)
		conn := s.open(t)
		s.ok(t, conn, "CREATE SCHEMA sales")
		s.ok(t, conn, "CREATE TABLE sales.customers (id int IDENTITY PRIMARY KEY, region char(2) NOT NULL, code nvarchar(10), "+
			"CONSTRAINT uq_customers UNIQUE (id, region))")
		s.ok(t, conn, "CREATE TABLE sales.orders (id bigint NOT NULL, line int NOT NULL, customer_id int, region char(2), "+
			"amount decimal(12,2), total AS amount * 2, placed datetime2(3), note varchar(max), "+
			"CONSTRAINT pk_orders PRIMARY KEY (id, line), "+
			"CONSTRAINT fk_orders_customer FOREIGN KEY (customer_id, region) REFERENCES sales.customers (id, region))")
		s.ok(t, conn, "CREATE VIEW sales.big_orders AS SELECT id FROM sales.orders WHERE amount > 100")

		schemas := s.request(t, map[string]any{"type": "get-schemas"}, stepTimeout)
		require.Equal(t, "schemas", schemas.Type())
		assert.Contains(t, schemas["data"], map[string]any{"name": "sales"})
		assert.Contains(t, schemas["data"], map[string]any{"name": "dbo"})
		assert.NotContains(t, schemas["data"], map[string]any{"name": "sys"})

		tables := s.request(t, map[string]any{"type": "get-tables", "schema": "sales"}, stepTimeout)
		require.Equal(t, "tables", tables.Type())
		assert.Equal(t, []any{
			map[string]any{"name": "big_orders", "tableType": "view"},
			map[string]any{"name": "customers", "tableType": "table"},
			map[string]any{"name": "orders", "tableType": "table"},
		}, tables["data"])

		detail := s.request(t, map[string]any{"type": "get-table-detail", "connectionId": conn, "schema": "sales", "table": "orders"}, stepTimeout)
		require.Equal(t, "table-detail", detail.Type(), "%v", detail)
		data := detail["data"].(map[string]any)
		assert.Equal(t, []any{
			map[string]any{"name": "id", "type": "bigint", "nullable": false, "identityGeneration": nil},
			map[string]any{"name": "line", "type": "int", "nullable": false, "identityGeneration": nil},
			map[string]any{"name": "customer_id", "type": "int", "nullable": true, "identityGeneration": nil},
			map[string]any{"name": "region", "type": "char(2)", "nullable": true, "identityGeneration": nil},
			map[string]any{"name": "amount", "type": "decimal(12,2)", "nullable": true, "identityGeneration": nil},
			map[string]any{"name": "total", "type": "decimal(14,2)", "nullable": true, "identityGeneration": "ALWAYS"},
			map[string]any{"name": "placed", "type": "datetime2(3)", "nullable": true, "identityGeneration": nil},
			map[string]any{"name": "note", "type": "varchar(max)", "nullable": true, "identityGeneration": nil},
		}, data["columns"])
		assert.Equal(t, []any{"id", "line"}, data["primaryKeys"])
		assert.Equal(t, []any{map[string]any{
			"constraintName": "fk_orders_customer", "columns": []any{"customer_id", "region"},
			"targetSchema": "sales", "targetTable": "customers", "targetColumns": []any{"id", "region"},
		}}, data["foreignKeys"])

		customers := s.request(t, map[string]any{"type": "get-table-detail", "connectionId": conn, "schema": "sales", "table": "customers"}, stepTimeout)
		columns := customers["data"].(map[string]any)["columns"].([]any)
		assert.Equal(t, "ALWAYS", columns[0].(map[string]any)["identityGeneration"])

		missing := s.request(t, map[string]any{"type": "get-table-detail", "connectionId": conn, "schema": "sales", "table": "nope"}, stepTimeout)
		require.Equal(t, "error", missing.Type())
		assert.Equal(t, "Table not found or no metadata available", missing.String("error"))
		assert.Equal(t, false, missing["transactionOpen"])

		quoted := s.request(t, map[string]any{"type": "get-tables", "schema": "x'; DROP TABLE sales.orders; --"}, stepTimeout)
		assert.Equal(t, []any{}, quoted["data"])
		still := s.request(t, map[string]any{"type": "get-tables", "schema": "sales"}, stepTimeout)
		assert.Len(t, still["data"], 3)
	})

	t.Run("the platform's AI reads every schema's tables, the browsed one first, and their columns", func(t *testing.T) {
		s := startMSSQLSession(t, target, mssqlDatabase)
		conn := s.open(t)
		s.ok(t, conn, "CREATE SCHEMA ai_a")
		s.ok(t, conn, "CREATE SCHEMA ai_b")
		s.ok(t, conn, "CREATE TABLE ai_a.accounts (id int PRIMARY KEY, email nvarchar(100))")
		s.ok(t, conn, "CREATE TABLE ai_b.invoices (id bigint, total decimal(10,2), [it's] bit)")
		s.ok(t, conn, "CREATE VIEW ai_b.big_invoices AS SELECT id FROM ai_b.invoices")

		tables := listTables(t, s.Harness, "ai_b", 10_000)
		require.Equal(t, []any{tableRef("ai_b", "big_invoices"), tableRef("ai_b", "invoices")}, tables[:2])
		require.Contains(t, tables, tableRef("ai_a", "accounts"))
		schemas := schemasOf(tables)
		require.NotContains(t, schemas, "sys")
		require.NotContains(t, schemas, "INFORMATION_SCHEMA")
		require.Equal(t, []any{tableRef("ai_b", "big_invoices")}, listTables(t, s.Harness, "ai_b", 1))

		require.Equal(t, []any{
			columnRef("ai_a", "accounts", "id", "int"),
			columnRef("ai_a", "accounts", "email", "nvarchar"),
			columnRef("ai_b", "invoices", "id", "bigint"),
			columnRef("ai_b", "invoices", "total", "decimal"),
			columnRef("ai_b", "invoices", "it's", "bit"),
		}, listColumns(t, s.Harness, 10_000, [2]string{"ai_b", "invoices"}, [2]string{"ai_a", "accounts"},
			[2]string{"ai_a", "x'; DROP TABLE ai_a.accounts; --"}))
		require.Equal(t, []any{columnRef("ai_a", "accounts", "id", "int")}, listColumns(t, s.Harness, 1, [2]string{"ai_a", "accounts"}))
	})

	t.Run("connections", func(t *testing.T) {
		s := startMSSQLSession(t, target, mssqlDatabase)
		victim := s.open(t)
		killer := s.open(t)

		spid := firstRow(t, s.ok(t, victim, "SELECT @@SPID AS spid"))["spid"].(float64)
		killID := uuid.NewString()
		s.Send(map[string]any{"type": "query", "id": killID, "connectionId": killer, "sql": fmt.Sprintf("KILL %d", int(spid))})
		// The kill's result and the victim's closing can arrive in either order
		var closed webaccesstest.Message
		killed := false
		for closed == nil || !killed {
			msg := s.Next(stepTimeout)
			switch {
			case msg.Type() == "connection-closed":
				closed = msg
			case msg.String("id") == killID:
				require.Equal(t, "query-result", msg.Type(), "%v", msg)
				killed = true
			}
		}
		assert.Equal(t, victim, closed.String("connectionId"))
		assert.Equal(t, "Database connection ended", closed.String("reason"))

		gone := s.query(t, victim, "SELECT 1")
		require.Equal(t, "error", gone.Type())
		assert.Equal(t, "Connection not found", gone.String("error"))

		s.Send(map[string]any{"type": "close-connection", "connectionId": killer})
		closedByUser := s.query(t, killer, "SELECT 1")
		assert.Equal(t, "Connection not found", closedByUser.String("error"))

		for i := 0; i < 20; i++ {
			s.open(t)
		}
		id := uuid.NewString()
		s.Send(map[string]any{"type": "open-connection", "id": id})
		refused := s.WaitFor(func(m webaccesstest.Message) bool { return m.String("id") == id }, stepTimeout)
		assert.Equal(t, "connection-open-failed", refused.Type())
		assert.Equal(t, "Maximum 20 connections per session reached", refused.String("error"))

		// The setup check, two tabs and twenty more: every connection went through the session's proxy
		assert.Equal(t, int32(23), s.dials.Load())

		s.Send(map[string]any{"type": "control", "data": "quit"})
		end := s.WaitFor(func(m webaccesstest.Message) bool { return m.Type() == "session_end" }, stepTimeout)
		assert.Equal(t, "Goodbye", end.String("reason"))
	})

	t.Run("recording", func(t *testing.T) {
		s := startMSSQLSession(t, target, mssqlDatabase)
		conn := s.open(t)
		s.ok(t, conn, "SELECT 'recorded statement' AS v")
		s.request(t, map[string]any{"type": "get-tables", "schema": "dbo"}, stepTimeout)
		require.Eventually(t, func() bool {
			inputs := strings.Join(s.recording.Inputs(), "\n")
			return strings.Contains(inputs, "SELECT 'recorded statement' AS v") && strings.Contains(inputs, "sys.objects")
		}, stepTimeout, 50*time.Millisecond)
		assert.Contains(t, s.recording.Inputs(), "SELECT 1 AS ok")
	})
}
