package gatewayv2

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSQLTestParamsCarryTheDefaultSchema(t *testing.T) {
	var params sqlTestParams
	payload := `{"mode":"sql","dialect":"postgres","username":"reader","password":"pw","database":"warehouse","schema":"Analytics"}`
	require.NoError(t, json.Unmarshal([]byte(payload), &params))
	require.Equal(t, "Analytics", params.Schema)
}

func TestPostgresSchemaError(t *testing.T) {
	require.NoError(t, postgresSchemaError(true, true))
	require.EqualError(t, postgresSchemaError(false, false), "the default schema doesn't exist in this database. Schema names are case-sensitive")
	require.EqualError(t, postgresSchemaError(true, false), "the user doesn't have USAGE on the default schema")
}

// A missing schema is a setting to fix, not a refused credential or an unreachable target.
func TestPostgresSchemaErrorIsNotClassified(t *testing.T) {
	require.Equal(t, failureKindUnknown, classifyTestConnFailure(postgresSchemaError(false, false)))
}
