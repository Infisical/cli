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
	params := sqlTestParams{Dialect: "postgres", Username: "reader", Database: "warehouse", Schema: "Analytics"}

	require.NoError(t, postgresSchemaError(params, true, true))

	missing := postgresSchemaError(params, false, false)
	require.EqualError(t, missing, `the default schema "Analytics" doesn't exist in database "warehouse". Schema names are case-sensitive`)

	unusable := postgresSchemaError(params, true, false)
	require.EqualError(t, unusable, `user "reader" doesn't have USAGE on the default schema "Analytics"`)
}

// A missing schema is a setting to fix, not a refused credential or an unreachable target.
func TestPostgresSchemaErrorIsNotClassified(t *testing.T) {
	params := sqlTestParams{Dialect: "postgres", Username: "reader", Database: "warehouse", Schema: "Analytics"}
	require.Equal(t, failureKindUnknown, classifyTestConnFailure(postgresSchemaError(params, false, false)))
}
