package postgres

import (
	"testing"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/stretchr/testify/require"
)

func TestColumnsForTablesParamsAreWhatNodePostgresSent(t *testing.T) {
	tables := []webaccess.TableRef{{SchemaName: "public", TableName: `we"ird\name`}, {SchemaName: "audit", TableName: "events"}}
	params := columnsForTablesParams(tables, 5000)
	require.Equal(t, `{"public","audit"}`, string(params[0]))
	require.Equal(t, `{"we\"ird\\name","events"}`, string(params[1]))
	require.Equal(t, "5000", string(params[2]))
	require.Equal(t, `{}`, string(textArray(nil)))
}
