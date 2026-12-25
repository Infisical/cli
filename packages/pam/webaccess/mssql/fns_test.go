package mssql

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustSplit(t *testing.T, sql string) []string {
	t.Helper()
	batches, err := splitBatches(sql)
	require.NoError(t, err)
	return batches
}

func TestSplitBatches(t *testing.T) {
	t.Run("no GO keeps one batch", func(t *testing.T) {
		assert.Equal(t, []string{"SELECT 1;\nSELECT 2"}, mustSplit(t, "SELECT 1;\nSELECT 2"))
	})
	t.Run("splits on GO lines in any case", func(t *testing.T) {
		assert.Equal(t, []string{"CREATE TABLE t (a int)", "INSERT t VALUES (1)"},
			mustSplit(t, "CREATE TABLE t (a int)\ngo\nINSERT t VALUES (1)\n  GO  \n"))
	})
	t.Run("does not split on GO inside a line", func(t *testing.T) {
		assert.Equal(t, []string{"SELECT 'GO' AS go"}, mustSplit(t, "SELECT 'GO' AS go"))
	})
	t.Run("drops empty batches", func(t *testing.T) {
		assert.Empty(t, mustSplit(t, "GO\n\nGO"))
	})
	t.Run("ignores GO lines inside strings and block comments", func(t *testing.T) {
		assert.Equal(t, []string{"SELECT 'a\nGO\nb' AS s"}, mustSplit(t, "SELECT 'a\nGO\nb' AS s"))
		assert.Equal(t, []string{"/* x\nGO\n*/ SELECT 1", "SELECT 2"}, mustSplit(t, "/* x\nGO\n*/ SELECT 1\nGO\nSELECT 2"))
	})
	t.Run("repeats the batch for GO n and accepts a trailing comment", func(t *testing.T) {
		assert.Equal(t, []string{"INSERT t VALUES (1)", "INSERT t VALUES (1)", "INSERT t VALUES (1)", "SELECT 1"},
			mustSplit(t, "INSERT t VALUES (1)\nGO 3\nSELECT 1\nGO -- done"))
	})
	t.Run("does not treat GOTO or a GO-prefixed identifier as a separator", func(t *testing.T) {
		assert.Equal(t, []string{"GOTO done\ngoal"}, mustSplit(t, "GOTO done\ngoal"))
	})
	t.Run("rejects out-of-range repeat counts", func(t *testing.T) {
		_, err := splitBatches("SELECT 1\nGO 101")
		require.ErrorContains(t, err, "GO repeat count")
		assert.Equal(t, "GO repeat count must be between 1 and 100, got 101", err.Error())
		_, err = splitBatches("SELECT 1\nGO 0")
		require.ErrorContains(t, err, "GO repeat count")
	})
	t.Run("accepts GO with a semicolon and a CRLF line end", func(t *testing.T) {
		assert.Equal(t, []string{"SELECT 1", "SELECT 2"}, mustSplit(t, "SELECT 1\r\nGO;\r\nSELECT 2"))
	})
}

func TestSplitStatements(t *testing.T) {
	t.Run("splits on semicolons", func(t *testing.T) {
		assert.Equal(t, []string{"SELECT 1", "SELECT 2"}, splitStatements("SELECT 1; SELECT 2;"))
	})
	t.Run("ignores semicolons in strings, identifiers and comments", func(t *testing.T) {
		assert.Equal(t,
			[]string{"SELECT 'a;''b', [c;]]d], \"e;f\" -- x;y\n/* p; /* q; */ r; */ FROM t", "DELETE t"},
			splitStatements("SELECT 'a;''b', [c;]]d], \"e;f\" -- x;y\n/* p; /* q; */ r; */ FROM t; DELETE t"))
	})
}

func TestExtractCommand(t *testing.T) {
	t.Run("skips comments and whitespace", func(t *testing.T) {
		assert.Equal(t, "UPDATE", extractCommand("  -- note\n/* a /* b */ c */ update t set a = 1"))
	})
	t.Run("stops at parenthesis", func(t *testing.T) {
		assert.Equal(t, "INSERT", extractCommand("insert(a) values (1)"))
	})
	t.Run("BEGIN only counts as a transaction with TRAN, TRANSACTION or DISTRIBUTED", func(t *testing.T) {
		assert.Equal(t, "BEGIN", extractCommand("begin tran"))
		assert.Equal(t, "BEGIN", extractCommand("BEGIN TRANSACTION t1"))
		assert.Equal(t, "BEGIN", extractCommand("BEGIN DISTRIBUTED TRANSACTION"))
		assert.Equal(t, "", extractCommand("BEGIN TRY SELECT 1 END TRY BEGIN CATCH END CATCH"))
		assert.Equal(t, "", extractCommand("BEGIN SELECT 1 END"))
		assert.Equal(t, "COMMIT", extractCommand("COMMIT"))
	})
}

func TestExtractSingleStatementCommand(t *testing.T) {
	t.Run("names the verb only for a single statement", func(t *testing.T) {
		assert.Equal(t, "UPDATE", extractSingleStatementCommand("UPDATE t SET a = 1;"))
		assert.Equal(t, "", extractSingleStatementCommand("BEGIN TRAN; DELETE FROM t"))
	})
	t.Run("leaves wrapped verbs unnamed", func(t *testing.T) {
		assert.Equal(t, "", extractSingleStatementCommand("IF 1 = 1 UPDATE t SET a = 1"))
		assert.Equal(t, "", extractSingleStatementCommand("EXEC sp_executesql N'UPDATE t SET a = 1'"))
		assert.Equal(t, "", extractSingleStatementCommand("WITH x AS (SELECT 1 AS v) DELETE FROM t"))
		assert.Equal(t, "", extractSingleStatementCommand("BEGIN TRY INSERT t VALUES (1) END TRY BEGIN CATCH END CATCH"))
	})
}

func TestExtractLastCommand(t *testing.T) {
	t.Run("uses the last statement across batches", func(t *testing.T) {
		assert.Equal(t, "DELETE", extractLastCommand("SELECT 1\nGO\nBEGIN TRANSACTION; DELETE FROM t;"))
	})
	t.Run("empty input", func(t *testing.T) {
		assert.Equal(t, "", extractLastCommand("  "))
	})
	t.Run("a script ending in a block has no command", func(t *testing.T) {
		assert.Equal(t, "", extractLastCommand("IF NOT EXISTS (SELECT 1) BEGIN CREATE TABLE t (a int); END"))
		assert.Equal(t, "", extractCommand("END TRY"))
		assert.Equal(t, "END", extractCommand("END CONVERSATION @h"))
	})
}

func utcDate(year int, month time.Month, day, hour, minute, second, ms int) jsDate {
	return jsDate{ms: time.Date(year, month, day, hour, minute, second, ms*1e6, time.UTC).UnixMilli()}
}

// withNanos is tedious's nanosecondsDelta, a fraction of a second below the millisecond.
func withNanos(d jsDate, delta float64) jsDate {
	d.ticks = int64(jsRound(delta * 1e7))
	return d
}

func TestFormatValue(t *testing.T) {
	d := utcDate(2026, time.January, 2, 3, 4, 5, 6)

	t.Run("dates", func(t *testing.T) {
		assert.Equal(t, "2026-01-02", formatValue(d, "Date", -1))
		assert.Equal(t, "2026-01-02 03:04:05.006", formatValue(d, "DateTime", -1))
		assert.Equal(t, "2026-01-02 03:04:05", formatValue(d, "SmallDateTime", -1))
		assert.Equal(t, "2026-01-02 03:04:05", formatValue(d, resolveTypeName("DateTimeN", 4), -1))
		assert.Equal(t, "2026-01-02 03:04:05.006", formatValue(d, resolveTypeName("DateTimeN", 8), -1))
	})

	t.Run("keeps sub-millisecond precision up to the column scale", func(t *testing.T) {
		precise := withNanos(utcDate(2024, time.January, 2, 3, 4, 5, 123), 0.0004567)
		assert.Equal(t, "2024-01-02 03:04:05.1234567", formatValue(precise, "DateTime2", 7))
		assert.Equal(t, "03:04:05.1234", formatValue(precise, "Time", 4))
		assert.Equal(t, "2024-01-02 03:04:05.1234567 +00:00", formatValue(precise, "DateTimeOffset", 7))
		assert.Equal(t, "2024-01-02 03:04:05", formatValue(precise, "DateTime2", 0))
	})

	t.Run("pads years before 1000", func(t *testing.T) {
		assert.Equal(t, "0999-12-31", formatValue(utcDate(999, time.December, 31, 0, 0, 0, 0), "Date", -1))
	})

	t.Run("binary as T-SQL hex literal", func(t *testing.T) {
		assert.Equal(t, "0xAB01", formatValue([]byte{0xab, 0x01}, "VarBinary", -1))
		assert.Equal(t, "0x", formatValue([]byte{}, "VarBinary", -1))
	})

	t.Run("passes other values through", func(t *testing.T) {
		assert.Nil(t, formatValue(nil, "Int", -1))
		assert.Equal(t, "true", formatValue(true, "Bit", -1))
		assert.Equal(t, "false", formatValue(false, "Bit", -1))
		assert.Equal(t, "9223372036854775807", formatValue("9223372036854775807", "BigInt", -1))
		assert.Equal(t, float64(42), formatValue(float64(42), "IntN", -1))
	})

	t.Run("decimal and money as toFixed", func(t *testing.T) {
		assert.Equal(t, "1.50", formatValue(1.5, "DecimalN", 2))
		assert.Equal(t, "12.3400", formatValue(12.34, "MoneyN", -1))
		assert.Equal(t, "-0.0001", formatValue(-0.0001, "SmallMoney", -1))
		assert.Equal(t, "0", formatValue(0.0, "NumericN", 0))
		assert.Equal(t, "1e+21", formatValue(1e21, "DecimalN", 2))
		assert.Equal(t, 1.5, formatValue(1.5, "Variant", -1))
	})
}

func TestJSNumberFormatting(t *testing.T) {
	cases := []struct {
		value  float64
		digits int
		want   string
	}{
		{0.5, 0, "1"},
		{1.005, 2, "1.00"},
		{0.1, 20, "0.10000000000000000555"},
		{-1.5, 0, "-2"},
		{-0.0, 2, "0.00"},
		{123.456, 1, "123.5"},
		{1234567890123456789, 2, "1234567890123456768.00"},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, jsToFixed(c.value, c.digits), "%v.toFixed(%d)", c.value, c.digits)
	}
	assert.Equal(t, "1e-7", jsNumberString(1e-7))
	assert.Equal(t, "1.2345e+22", jsNumberString(1.2345e22))
	assert.Equal(t, "123.25", jsNumberString(123.25))
}

func TestErrorFields(t *testing.T) {
	t.Run("joins every error of an aggregate", func(t *testing.T) {
		first := newServerError(serverMessage{Message: "Permission denied.", Number: 300, Class: 14, State: 1})
		second := newServerError(serverMessage{Message: "The user does not have permission.", Number: 297, Class: 16, State: 1})
		message, detail := errorFields(&aggregateError{errs: []*requestError{first, second}})
		assert.Equal(t, "Permission denied.\nThe user does not have permission.", message)
		assert.Equal(t, "Msg 300, Level 14, State 1", detail)
	})
	t.Run("returns an empty message for an empty error", func(t *testing.T) {
		message, detail := errorFields(errors.New(""))
		assert.Equal(t, "", message)
		assert.Equal(t, "", detail)
	})
	t.Run("uses the code when there is no server number", func(t *testing.T) {
		message, detail := errorFields(errCanceled)
		assert.Equal(t, "Canceled.", message)
		assert.Equal(t, "ECANCEL", detail)
	})
}

func TestUniqueColumnNames(t *testing.T) {
	t.Run("names unnamed columns and de-duplicates", func(t *testing.T) {
		assert.Equal(t, []string{"(No column name)", "(No column name) (2)", "id", "id (2)"}, uniqueColumnNames([]string{"", "", "id", "id"}))
	})
	t.Run("never reuses a name a later column already has", func(t *testing.T) {
		assert.Equal(t, []string{"id", "id (2)", "id (2) (2)"}, uniqueColumnNames([]string{"id", "id", "id (2)"}))
		assert.Equal(t, []string{"a (2)", "a", "a (3)"}, uniqueColumnNames([]string{"a (2)", "a", "a"}))
	})
	t.Run("names 4,096 unnamed columns without rescanning used suffixes", func(t *testing.T) {
		names := uniqueColumnNames(make([]string, 4096))
		seen := map[string]bool{}
		for _, n := range names {
			seen[n] = true
		}
		assert.Len(t, seen, 4096)
		assert.Equal(t, "(No column name) (4096)", names[4095])
	})
}

func TestIsLossyDecimal(t *testing.T) {
	assert.True(t, isLossyDecimal(float64(5675238186068714)/10_000, "MoneyN", -1))
	assert.False(t, isLossyDecimal(12345.6789, "MoneyN", -1))
	assert.False(t, isLossyDecimal("1", "MoneyN", -1))
	assert.False(t, isLossyDecimal(1e20, "Float", -1))
}

func TestGroupForeignKeys(t *testing.T) {
	got := groupForeignKeys([]foreignKeyColumnRow{
		{constraintName: "fk1", columnName: "a", targetSchema: "dbo", targetTable: "p", targetColumn: "x"},
		{constraintName: "fk1", columnName: "b", targetSchema: "dbo", targetTable: "p", targetColumn: "y"},
		{constraintName: "fk2", columnName: "c", targetSchema: "s", targetTable: "q", targetColumn: "z"},
	})
	require.Len(t, got, 2)
	assert.Equal(t, "fk1", got[0].ConstraintName)
	assert.Equal(t, []string{"a", "b"}, got[0].Columns)
	assert.Equal(t, []string{"x", "y"}, got[0].TargetColumns)
	assert.Equal(t, "dbo", got[0].TargetSchema)
	assert.Equal(t, "p", got[0].TargetTable)
	assert.Equal(t, []string{"c"}, got[1].Columns)
	assert.Equal(t, "s", got[1].TargetSchema)
}

func TestDescribeBatchStop(t *testing.T) {
	assert.Equal(t, "", describeBatchStop(0, 1, "failed"))
	assert.Equal(t, "Batch 1 of 3 failed. Batches 2-3 did not run.", describeBatchStop(0, 3, "failed"))
	assert.Equal(t, "Batch 4 of 4 was cancelled. Batches 1-3 completed.", describeBatchStop(3, 4, "was cancelled"))
	assert.Equal(t, "Batch 2 of 3 failed. Batch 1 completed; batch 3 did not run.", describeBatchStop(1, 3, "failed"))
}

func TestJSStrings(t *testing.T) {
	assert.Equal(t, 2, jsLength("\U0001F600"))
	assert.Equal(t, "a", jsSlice("a\U0001F600", 2))
	assert.Equal(t, strings.Repeat("x", 1000), jsSlice(strings.Repeat("x", 1500), 1000))
	assert.Equal(t, "x", jsTrim("\uFEFF x \u2028"))
	assert.Equal(t, "\u0085x", jsTrim("\u0085x"))
	assert.Equal(t, "1,000", formatThousands(1000))
	assert.Equal(t, "3", formatThousands(3))
	assert.Equal(t, "1,234,567", formatThousands(1234567))
	assert.Equal(t, fmt.Sprint(16), fmt.Sprint(textSize/(2*1024*1024)))
}
