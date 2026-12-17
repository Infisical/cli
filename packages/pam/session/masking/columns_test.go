package masking

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func mustRules(t *testing.T, mode string, rules ...string) *ColumnRules {
	t.Helper()
	c, err := NewColumnRules(mode, rules)
	require.NoError(t, err)
	return c
}

func TestColumnRulesMaskListed(t *testing.T) {
	c := mustRules(t, ColumnModeMaskListed, "public.users.ssn", "billing.cards.*", "*.*.password_*")

	require.True(t, c.Hides([]string{"public", "users", "ssn"}))
	require.True(t, c.Hides([]string{"public", "USERS", "SSN"}))
	require.True(t, c.Hides([]string{"billing", "cards", "last4"}))
	require.True(t, c.Hides([]string{"auth", "accounts", "password_hash"}))
	require.False(t, c.Hides([]string{"public", "users", "email"}))
	require.False(t, c.Hides([]string{"public", "users_archive", "ssn"}))
	require.False(t, c.Hides(nil), "a computed value has no source to match")

	require.True(t, c.TargetsRelation([]string{"public", "users"}))
	require.True(t, c.TargetsRelation([]string{"public", "orders"}), "the any-table rule names every relation")
	require.False(t, mustRules(t, ColumnModeMaskListed, "public.users.ssn").TargetsRelation([]string{"public", "orders"}))
}

func TestColumnRulesShowOnlyListed(t *testing.T) {
	c := mustRules(t, ColumnModeShowOnlyListed, "public.users.id", "public.users.country")

	require.False(t, c.Hides([]string{"public", "users", "id"}))
	require.True(t, c.Hides([]string{"public", "users", "ssn"}))
	require.True(t, c.Hides([]string{"public", "orders", "id"}))
	require.True(t, c.Hides(nil), "show-only masks values it can't trace")
}

func TestColumnRulesSegmentCountMustMatch(t *testing.T) {
	c := mustRules(t, ColumnModeMaskListed, "analytics.public.users.ssn")

	require.True(t, c.Hides([]string{"ANALYTICS", "PUBLIC", "USERS", "SSN"}))
	require.False(t, c.Hides([]string{"public", "users", "ssn"}))
}

func TestColumnRulesRejectsBadInput(t *testing.T) {
	_, err := NewColumnRules("block", []string{"a.b.c"})
	require.Error(t, err)
	_, err = NewColumnRules(ColumnModeMaskListed, []string{"a..c"})
	require.Error(t, err)
}

func TestFieldMaskListed(t *testing.T) {
	c := mustRules(t, ColumnModeMaskListed, "crm.customers.ssn", "crm.customers.address.street", "*.*.secret")

	require.Equal(t, FieldHidden, c.Field("crm", "customers", []string{"ssn"}))
	require.Equal(t, FieldDescend, c.Field("crm", "customers", []string{"address"}))
	require.Equal(t, FieldHidden, c.Field("crm", "customers", []string{"address", "street"}))
	require.Equal(t, FieldVisible, c.Field("crm", "customers", []string{"address", "country"}))
	require.Equal(t, FieldHidden, c.Field("other", "things", []string{"secret"}))
	require.Equal(t, FieldVisible, c.Field("crm", "orders", []string{"ssn"}))
}

func TestFieldShowOnlyListed(t *testing.T) {
	c := mustRules(t, ColumnModeShowOnlyListed, "crm.customers._id", "crm.customers.address.country", "crm.orders.*")

	require.Equal(t, FieldVisible, c.Field("crm", "customers", []string{"_id"}))
	require.Equal(t, FieldHidden, c.Field("crm", "customers", []string{"ssn"}))
	require.Equal(t, FieldDescend, c.Field("crm", "customers", []string{"address"}))
	require.Equal(t, FieldVisible, c.Field("crm", "customers", []string{"address", "country"}))
	require.Equal(t, FieldHidden, c.Field("crm", "customers", []string{"address", "street"}))
	require.Equal(t, FieldVisible, c.Field("crm", "orders", []string{"anything", "deep"}))
	require.Equal(t, FieldHidden, c.Field("crm", "invoices", []string{"_id"}))
}

func TestFieldDottedCollection(t *testing.T) {
	c := mustRules(t, ColumnModeMaskListed, "app.events.archive.payload")

	require.Equal(t, FieldHidden, c.Field("app", "events.archive", []string{"payload"}))
	// The same rule also reads as collection "events" with a nested path, which only masks more.
	require.Equal(t, FieldDescend, c.Field("app", "events", []string{"archive"}))
}

func TestSegmentMatches(t *testing.T) {
	require.True(t, segmentMatches("*", ""))
	require.True(t, segmentMatches("pass*", "password"))
	require.True(t, segmentMatches("*_hash", "password_hash"))
	require.True(t, segmentMatches("a*b*c", "axxbyyc"))
	require.False(t, segmentMatches("a*b*c", "axxbyy"))
	require.False(t, segmentMatches("ssn", "ssn2"))
}
