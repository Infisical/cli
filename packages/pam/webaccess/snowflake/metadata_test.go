package snowflake

import (
	"encoding/json"
	"testing"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/stretchr/testify/require"
)

func TestToPrimaryKeysOrdersColumnsByKeySequence(t *testing.T) {
	require.Equal(t, []string{"a", "b"}, toPrimaryKeys([]mapRow{
		{"column_name": "b", "key_sequence": 2},
		{"column_name": "a", "key_sequence": 1},
	}, 0))
}

func TestToPrimaryKeysReadsUppercaseColumnNames(t *testing.T) {
	require.Equal(t, []string{"ID"}, toPrimaryKeys([]mapRow{{"COLUMN_NAME": "ID", "KEY_SEQUENCE": 1}}, 0))
}

func TestToPrimaryKeysWithNoPrimaryKey(t *testing.T) {
	require.Equal(t, []string{}, toPrimaryKeys([]mapRow{}, 0))
}

// SHOW output arrives with numbers as strings, since the driver fetched numbers as strings
func TestToPrimaryKeysLeavesOutAKeyMaxRowsReturnedMayHaveCut(t *testing.T) {
	key := []mapRow{{"column_name": "a", "key_sequence": 1}, {"column_name": "b", "key_sequence": 2}}
	require.Equal(t, []string{}, toPrimaryKeys(key, 2))
	require.Equal(t, []string{"a", "b"}, toPrimaryKeys(key, 3))
}

func TestToPrimaryKeysOrdersStringSequencesNumerically(t *testing.T) {
	require.Equal(t, []string{"a", "b", "c"}, toPrimaryKeys([]mapRow{
		{"column_name": "c", "key_sequence": "10"},
		{"column_name": "a", "key_sequence": "1"},
		{"column_name": "b", "key_sequence": "2"},
	}, 0))
}

func TestToForeignKeysGroupsACompositeKeyOrderedByKeySequence(t *testing.T) {
	require.Equal(t, []webaccess.ForeignKey{{
		ConstraintName: "FK_ORDER",
		Columns:        []string{"org_id", "tenant_id"},
		TargetColumns:  []string{"id_org", "id_tenant"},
		TargetSchema:   "PUBLIC",
		TargetTable:    "TENANT",
	}}, toForeignKeys([]mapRow{
		{"fk_name": "FK_ORDER", "fk_column_name": "tenant_id", "pk_column_name": "id_tenant", "pk_schema_name": "PUBLIC", "pk_table_name": "TENANT", "key_sequence": 2},
		{"fk_name": "FK_ORDER", "fk_column_name": "org_id", "pk_column_name": "id_org", "pk_schema_name": "PUBLIC", "pk_table_name": "TENANT", "key_sequence": 1},
	}))
}

func TestToForeignKeysKeepsSeparateConstraintsApart(t *testing.T) {
	result := toForeignKeys([]mapRow{
		{"fk_name": "FK_A", "fk_column_name": "a", "pk_column_name": "x", "pk_schema_name": "S", "pk_table_name": "T"},
		{"fk_name": "FK_B", "fk_column_name": "b", "pk_column_name": "y", "pk_schema_name": "S", "pk_table_name": "U"},
	})
	names := []string{}
	for _, fk := range result {
		names = append(names, fk.ConstraintName)
	}
	require.Equal(t, []string{"FK_A", "FK_B"}, names)
}

func TestToColumnsMapsNullabilityAndIdentityGeneration(t *testing.T) {
	byDefault := "BY DEFAULT"
	require.Equal(t, []webaccess.Column{
		{Name: "id", Type: "NUMBER", Nullable: false, IdentityGeneration: &byDefault},
		{Name: "note", Type: "TEXT", Nullable: true, IdentityGeneration: nil},
		{Name: "blank", Type: "TEXT", Nullable: true, IdentityGeneration: nil},
	}, toColumns([]mapRow{
		{"name": "id", "type": "NUMBER", "isNullable": "NO", "identityGeneration": "BY DEFAULT"},
		{"name": "note", "type": "TEXT", "isNullable": "YES", "identityGeneration": nil},
		{"name": "blank", "type": "TEXT", "isNullable": "yes", "identityGeneration": ""},
	}))
}

// The rows come through the same conversion as query results, as executeSnowflakeSql's did
func TestMetadataReadsConvertedRows(t *testing.T) {
	columns := mustColumns(t, `[{"name":"column_name","type":"text"},{"name":"key_sequence","type":"fixed","scale":0}]`)
	var rows []*webaccess.Row
	for _, raw := range []string{`["b","2"]`, `["a","1"]`} {
		row, _, err := valueConverter{}.buildRow(rowShape(columns), columns, json.RawMessage(raw))
		require.NoError(t, err)
		rows = append(rows, row)
	}
	require.Equal(t, []string{"a", "b"}, toPrimaryKeys(rows, 0))
}

func TestShowQueriesQuoteIdentifiers(t *testing.T) {
	require.Equal(t, `SHOW PRIMARY KEYS IN TABLE "PUB""LIC"."my table"`, showPrimaryKeysQuery(`PUB"LIC`, "my table"))
	require.Equal(t, `SHOW IMPORTED KEYS IN TABLE "S"."T"`, showImportedKeysQuery("S", "T"))
}
