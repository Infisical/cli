package clickhouse

import (
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
)

// ClickHouse has no schema layer under a database, so the explorer's "schemas" are databases.
const schemasQuery = `SELECT name AS name
  FROM system.databases
  WHERE name NOT IN ('INFORMATION_SCHEMA', 'information_schema')
  ORDER BY name`

const tablesQuery = `SELECT
    name AS name,
    multiIf(engine = 'View', 'view', engine = 'MaterializedView', 'materialized_view', 'table') AS tableType
  FROM system.tables
  WHERE database = {schema:String}
  ORDER BY name`

const tableListQuery = `SELECT database AS schemaName, name AS tableName
  FROM system.tables
  WHERE database NOT IN ('system', 'INFORMATION_SCHEMA', 'information_schema')
  ORDER BY database != {schema:String}, database, name
  LIMIT {limit:UInt32}`

const columnsForTablesQuery = `SELECT database AS schemaName, table AS tableName, name AS name, type AS type
  FROM system.columns
  WHERE has(arrayZip({schemas:Array(String)}, {tables:Array(String)}), (database, table))
  ORDER BY database, table, position
  LIMIT {limit:UInt32}`

// Nullability lives in the type itself (Nullable(T)), and the sorting key columns are what ClickHouse
// calls the primary key: an index, not a unique constraint, which is why the grid stays read-only.
const columnsQuery = `SELECT
    name AS name,
    type AS type,
    startsWith(type, 'Nullable(') AS nullable,
    is_in_primary_key AS isInPrimaryKey
  FROM system.columns
  WHERE database = {schema:String} AND table = {table:String}
  ORDER BY position`

type columnRow struct {
	Name           string
	Type           string
	Nullable       any
	IsInPrimaryKey any
}

// UInt8 comes back as a number in JSON and as a string in some driver paths
func asBool(value any) bool {
	switch v := value.(type) {
	case bool:
		return v
	case float64:
		return v == 1
	case string:
		return v == "1"
	}
	return false
}

func toColumns(rows []columnRow) []webaccess.Column {
	columns := make([]webaccess.Column, 0, len(rows))
	for _, row := range rows {
		columns = append(columns, webaccess.Column{Name: row.Name, Type: row.Type, Nullable: asBool(row.Nullable)})
	}
	return columns
}

func toPrimaryKeys(rows []columnRow) []string {
	keys := []string{}
	for _, row := range rows {
		if asBool(row.IsInPrimaryKey) {
			keys = append(keys, row.Name)
		}
	}
	return keys
}

func stringField(row *jsObject, key string) string {
	value, _ := row.values[key].(string)
	return value
}

func toColumnRows(data []*jsObject) []columnRow {
	rows := make([]columnRow, 0, len(data))
	for _, row := range data {
		rows = append(rows, columnRow{
			Name:           stringField(row, "name"),
			Type:           stringField(row, "type"),
			Nullable:       row.values["nullable"],
			IsInPrimaryKey: row.values["isInPrimaryKey"],
		})
	}
	return rows
}
