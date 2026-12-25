package snowflake

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
)

// Unqualified, so it resolves against the database the session already opened
const schemasQuery = `SELECT SCHEMA_NAME AS "name"
  FROM INFORMATION_SCHEMA.SCHEMATA
  WHERE SCHEMA_NAME <> 'INFORMATION_SCHEMA'
  ORDER BY SCHEMA_NAME`

const tablesQuery = `SELECT TABLE_NAME AS "name", TABLE_TYPE AS "tableType"
  FROM INFORMATION_SCHEMA.TABLES
  WHERE TABLE_SCHEMA = ?
  ORDER BY TABLE_NAME`

const columnsQuery = `SELECT
    COLUMN_NAME AS "name",
    DATA_TYPE AS "type",
    IS_NULLABLE AS "isNullable",
    IDENTITY_GENERATION AS "identityGeneration",
    ORDINAL_POSITION AS "position"
  FROM INFORMATION_SCHEMA.COLUMNS
  WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?
  ORDER BY ORDINAL_POSITION`

const tableListOrder = `"rank", "schemaName", "tableName"`

func tableListQuery(limit int) string {
	return fmt.Sprintf(`SELECT
    TABLE_SCHEMA AS "schemaName",
    TABLE_NAME AS "tableName",
    IFF(TABLE_SCHEMA = ?, 0, 1) AS "rank"
  FROM INFORMATION_SCHEMA.TABLES
  WHERE TABLE_SCHEMA <> 'INFORMATION_SCHEMA'
  ORDER BY %s
  LIMIT %d`, tableListOrder, limit)
}

const columnsForTablesOrder = `"schemaName", "tableName", "position"`

func columnsForTablesQuery(limit int) string {
	return fmt.Sprintf(`SELECT
    TABLE_SCHEMA AS "schemaName",
    TABLE_NAME AS "tableName",
    COLUMN_NAME AS "name",
    DATA_TYPE AS "type",
    ORDINAL_POSITION AS "position"
  FROM INFORMATION_SCHEMA.COLUMNS
  WHERE ARRAY_CONTAINS(ARRAY_CONSTRUCT(TABLE_SCHEMA, TABLE_NAME)::VARIANT, PARSE_JSON(?))
  ORDER BY %s
  LIMIT %d`, columnsForTablesOrder, limit)
}

// tablePairsBind is the tables as the JSON array of [schema, table] pairs the query parses
func tablePairsBind(tables []webaccess.TableRef) (string, error) {
	pairs := make([][2]string, len(tables))
	for i, table := range tables {
		pairs[i] = [2]string{table.SchemaName, table.TableName}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(pairs); err != nil {
		return "", err
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

const maxMetadataRows = 10_000

// executeAll reads a metadata query in full. Max Rows Returned caps these queries too, which would drop a schema's
// last tables or a wide table's last columns. A result doesn't say whether the gateway held rows back, so one as
// long as the cap is read on in pages of that size.
func executeAll(ctx context.Context, c *restClient, sql string, binds []string, orderBy string, maxRows int) ([]*webaccess.Row, error) {
	rows, err := c.execute(ctx, sql, binds...)
	if err != nil || maxRows <= 0 || len(rows) < maxRows {
		return rows, err
	}
	for offset := maxRows; offset < maxMetadataRows; offset += maxRows {
		page, err := c.execute(ctx, fmt.Sprintf("SELECT * FROM (%s) ORDER BY %s LIMIT %d OFFSET %d", sql, orderBy, maxRows, offset), binds...)
		if err != nil {
			return nil, err
		}
		rows = append(rows, page...)
		if len(page) < maxRows {
			break
		}
	}
	return rows, nil
}

func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// Snowflake has no KEY_COLUMN_USAGE view, so keys come from SHOW, which takes an identifier not a bind
func showPrimaryKeysQuery(schema, table string) string {
	return fmt.Sprintf("SHOW PRIMARY KEYS IN TABLE %s.%s", quoteIdent(schema), quoteIdent(table))
}

func showImportedKeysQuery(schema, table string) string {
	return fmt.Sprintf("SHOW IMPORTED KEYS IN TABLE %s.%s", quoteIdent(schema), quoteIdent(table))
}

// metaRow is a result row read by column name, as the platform read SHOW output.
type metaRow interface {
	Get(key string) (any, bool)
}

type mapRow map[string]any

func (m mapRow) Get(key string) (any, bool) {
	value, ok := m[key]
	return value, ok
}

func lookup(row metaRow, key string) any {
	if value, ok := row.Get(key); ok && value != nil {
		return value
	}
	value, _ := row.Get(strings.ToUpper(key))
	return value
}

// readCell is String(value ?? "")
func readCell(row metaRow, key string) string {
	return jsString(lookup(row, key))
}

func jsString(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	default:
		return fmt.Sprint(v)
	}
}

// readSequence is Number(value ?? 0)
func readSequence(row metaRow) float64 {
	switch v := lookup(row, "key_sequence").(type) {
	case nil:
		return 0
	case float64:
		return v
	case int:
		return float64(v)
	case int64:
		return float64(v)
	case string:
		trimmed := jsTrim(v)
		if trimmed == "" {
			return 0
		}
		parsed, err := strconv.ParseFloat(trimmed, 64)
		if err != nil {
			return math.NaN()
		}
		return parsed
	default:
		return math.NaN()
	}
}

func bySequence[T metaRow](rows []T) []T {
	sorted := append([]T(nil), rows...)
	sort.SliceStable(sorted, func(i, j int) bool { return readSequence(sorted[i]) < readSequence(sorted[j]) })
	return sorted
}

// SHOW can't be paged, so a key with as many columns as Max Rows Returned may be missing some, and editing a row by
// part of its key would change others too. Such a table is treated as having no key, which makes it read-only.
func toPrimaryKeys[T metaRow](rows []T, maxRows int) []string {
	keys := []string{}
	if maxRows > 0 && len(rows) >= maxRows {
		return keys
	}
	for _, row := range bySequence(rows) {
		if name := readCell(row, "column_name"); name != "" {
			keys = append(keys, name)
		}
	}
	return keys
}

func toForeignKeys[T metaRow](rows []T) []webaccess.ForeignKey {
	foreignKeys := []webaccess.ForeignKey{}
	index := map[string]int{}
	for _, row := range bySequence(rows) {
		name := readCell(row, "fk_name")
		position, exists := index[name]
		if !exists {
			position = len(foreignKeys)
			index[name] = position
			foreignKeys = append(foreignKeys, webaccess.ForeignKey{
				ConstraintName: name,
				Columns:        []string{},
				TargetSchema:   readCell(row, "pk_schema_name"),
				TargetTable:    readCell(row, "pk_table_name"),
				TargetColumns:  []string{},
			})
		}
		foreignKeys[position].Columns = append(foreignKeys[position].Columns, readCell(row, "fk_column_name"))
		foreignKeys[position].TargetColumns = append(foreignKeys[position].TargetColumns, readCell(row, "pk_column_name"))
	}
	return foreignKeys
}

func toColumns[T metaRow](rows []T) []webaccess.Column {
	columns := make([]webaccess.Column, 0, len(rows))
	for _, row := range rows {
		name, _ := row.Get("name")
		dataType, _ := row.Get("type")
		isNullable, _ := row.Get("isNullable")
		nullable, _ := isNullable.(string)
		column := webaccess.Column{
			Name:     jsString(name),
			Type:     jsString(dataType),
			Nullable: strings.ToUpper(nullable) == "YES",
		}
		if identity, _ := row.Get("identityGeneration"); identity != nil {
			if text := jsString(identity); text != "" {
				column.IdentityGeneration = &text
			}
		}
		columns = append(columns, column)
	}
	return columns
}
