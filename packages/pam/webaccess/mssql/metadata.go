package mssql

import (
	"fmt"
	"strings"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
)

const objectIDExpr = "OBJECT_ID(QUOTENAME(@schema) + '.' + QUOTENAME(@table))"

const schemasQuery = `
    SELECT s.name AS name
    FROM sys.schemas s
    WHERE s.name NOT IN ('sys', 'INFORMATION_SCHEMA', 'guest')
      AND s.schema_id NOT BETWEEN 16384 AND 16399
    ORDER BY s.name
  `

const tablesQuery = `
    SELECT
      o.name AS name,
      CASE o.type WHEN 'U' THEN 'table' ELSE 'view' END AS tableType
    FROM sys.objects o
    WHERE o.schema_id = SCHEMA_ID(@schema)
      AND o.type IN ('U', 'V')
      AND o.is_ms_shipped = 0
    ORDER BY o.name
  `

func tableListQuery(limit int) string {
	return fmt.Sprintf(`
    SELECT TOP (%d) TABLE_SCHEMA AS schemaName, TABLE_NAME AS tableName
    FROM INFORMATION_SCHEMA.TABLES
    WHERE TABLE_SCHEMA NOT IN ('sys', 'INFORMATION_SCHEMA')
    ORDER BY CASE WHEN TABLE_SCHEMA = @schema THEN 0 ELSE 1 END, TABLE_SCHEMA, TABLE_NAME
  `, limit)
}

// columnsForTablesQuery names each table's schema and name @s<i> and @t<i>, in the order the platform declared them.
func columnsForTablesQuery(tables []webaccess.TableRef, limit int) (string, [][2]string) {
	conditions := make([]string, len(tables))
	params := make([][2]string, 0, 2*len(tables))
	for i, table := range tables {
		conditions[i] = fmt.Sprintf("(TABLE_SCHEMA = @s%d AND TABLE_NAME = @t%d)", i, i)
		params = append(params, [2]string{fmt.Sprintf("s%d", i), table.SchemaName}, [2]string{fmt.Sprintf("t%d", i), table.TableName})
	}
	return fmt.Sprintf(`
    SELECT TOP (%d)
      TABLE_SCHEMA AS schemaName, TABLE_NAME AS tableName, COLUMN_NAME AS name, DATA_TYPE AS type
    FROM INFORMATION_SCHEMA.COLUMNS
    WHERE %s
    ORDER BY TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION
  `, limit, strings.Join(conditions, " OR ")), params
}

// Alias types resolve to their base type; identity, computed, rowversion and temporal period columns are ALWAYS;
// hidden and column-set sparse columns are skipped.
const columnsQuery = `
    SELECT
      c.name AS name,
      CASE
        WHEN b.name IN ('varchar', 'char', 'varbinary', 'binary')
          THEN b.name + '(' + CASE WHEN c.max_length = -1 THEN 'max' ELSE CAST(c.max_length AS varchar(10)) END + ')'
        WHEN b.name IN ('nvarchar', 'nchar')
          THEN b.name + '(' + CASE WHEN c.max_length = -1 THEN 'max' ELSE CAST(c.max_length / 2 AS varchar(10)) END + ')'
        WHEN b.name IN ('decimal', 'numeric')
          THEN b.name + '(' + CAST(c.precision AS varchar(10)) + ',' + CAST(c.scale AS varchar(10)) + ')'
        WHEN b.name IN ('datetime2', 'time', 'datetimeoffset')
          THEN b.name + '(' + CAST(c.scale AS varchar(10)) + ')'
        ELSE b.name
      END AS type,
      c.is_nullable AS nullable,
      CASE
        WHEN c.is_identity = 1 OR c.is_computed = 1 OR b.name = 'timestamp'
          OR COALESCE(COLUMNPROPERTY(c.object_id, c.name, 'GeneratedAlwaysType'), 0) <> 0 THEN 'ALWAYS'
        ELSE NULL
      END AS identityGeneration
    FROM sys.columns c
    JOIN sys.types t ON t.user_type_id = c.user_type_id
    LEFT JOIN sys.types bt ON bt.user_type_id = c.system_type_id AND t.is_user_defined = 1 AND t.is_assembly_type = 0
    CROSS APPLY (SELECT COALESCE(bt.name, t.name) AS name) b
    WHERE c.object_id = ` + objectIDExpr + `
      AND c.is_hidden = 0
      AND NOT (
        c.is_sparse = 1
        AND EXISTS (SELECT 1 FROM sys.columns cs WHERE cs.object_id = c.object_id AND cs.is_column_set = 1)
      )
    ORDER BY c.column_id
  `

const primaryKeysQuery = `
    SELECT c.name AS name
    FROM sys.indexes i
    JOIN sys.index_columns ic ON ic.object_id = i.object_id AND ic.index_id = i.index_id
    JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
    WHERE i.is_primary_key = 1 AND i.object_id = ` + objectIDExpr + `
    ORDER BY ic.key_ordinal
  `

const foreignKeysQuery = `
    SELECT
      fk.name AS constraintName,
      pc.name AS columnName,
      SCHEMA_NAME(rt.schema_id) AS targetSchema,
      rt.name AS targetTable,
      rc.name AS targetColumn
    FROM sys.foreign_keys fk
    JOIN sys.foreign_key_columns fkc ON fkc.constraint_object_id = fk.object_id
    JOIN sys.columns pc ON pc.object_id = fkc.parent_object_id AND pc.column_id = fkc.parent_column_id
    JOIN sys.objects rt ON rt.object_id = fk.referenced_object_id
    JOIN sys.columns rc ON rc.object_id = fkc.referenced_object_id AND rc.column_id = fkc.referenced_column_id
    WHERE fk.parent_object_id = ` + objectIDExpr + `
    ORDER BY fk.name, fkc.constraint_column_id
  `

type foreignKeyColumnRow struct {
	constraintName string
	columnName     string
	targetSchema   string
	targetTable    string
	targetColumn   string
}

func groupForeignKeys(rows []foreignKeyColumnRow) []webaccess.ForeignKey {
	var out []webaccess.ForeignKey
	index := map[string]int{}
	for _, row := range rows {
		i, ok := index[row.constraintName]
		if !ok {
			i = len(out)
			index[row.constraintName] = i
			out = append(out, webaccess.ForeignKey{
				ConstraintName: row.constraintName,
				Columns:        []string{},
				TargetSchema:   row.targetSchema,
				TargetTable:    row.targetTable,
				TargetColumns:  []string{},
			})
		}
		out[i].Columns = append(out[i].Columns, row.columnName)
		out[i].TargetColumns = append(out[i].TargetColumns, row.targetColumn)
	}
	return out
}
