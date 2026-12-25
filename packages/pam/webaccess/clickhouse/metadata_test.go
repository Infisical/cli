package clickhouse

import (
	"testing"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/stretchr/testify/assert"
)

var sampleColumnRows = []columnRow{
	{Name: "id", Type: "UInt64", Nullable: float64(0), IsInPrimaryKey: float64(1)},
	{Name: "tenant", Type: "String", Nullable: float64(0), IsInPrimaryKey: float64(1)},
	{Name: "note", Type: "Nullable(String)", Nullable: float64(1), IsInPrimaryKey: float64(0)},
}

func TestToColumns(t *testing.T) {
	t.Run("reads nullability off the UInt8 flag and reports no identity columns", func(t *testing.T) {
		assert.Equal(t, []webaccess.Column{
			{Name: "id", Type: "UInt64", Nullable: false},
			{Name: "tenant", Type: "String", Nullable: false},
			{Name: "note", Type: "Nullable(String)", Nullable: true},
		}, toColumns(sampleColumnRows))
	})

	t.Run("accepts the flag as a boolean or a string", func(t *testing.T) {
		assert.True(t, toColumns([]columnRow{{Name: "a", Type: "String", Nullable: true, IsInPrimaryKey: float64(0)}})[0].Nullable)
		assert.True(t, toColumns([]columnRow{{Name: "a", Type: "String", Nullable: "1", IsInPrimaryKey: float64(0)}})[0].Nullable)
		assert.False(t, toColumns([]columnRow{{Name: "a", Type: "String", Nullable: "0", IsInPrimaryKey: float64(0)}})[0].Nullable)
		assert.False(t, toColumns([]columnRow{{Name: "a", Type: "String", Nullable: nil, IsInPrimaryKey: float64(0)}})[0].Nullable)
	})
}

func TestToPrimaryKeys(t *testing.T) {
	t.Run("keeps the sorting key columns in their declared order", func(t *testing.T) {
		assert.Equal(t, []string{"id", "tenant"}, toPrimaryKeys(sampleColumnRows))
	})

	t.Run("a table with no sorting key has none", func(t *testing.T) {
		assert.Equal(t, []string{}, toPrimaryKeys([]columnRow{{Name: "a", Type: "String", Nullable: float64(0), IsInPrimaryKey: float64(0)}}))
	})
}
