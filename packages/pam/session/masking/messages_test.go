package masking

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

func TestMaskMessage(t *testing.T) {
	cases := []struct {
		name      string
		message   string
		statement string
		want      string
	}{
		{
			name:      "a value a cast read",
			message:   `invalid input syntax for type integer: "123-45-6789"`,
			statement: "SELECT ssn::int FROM users",
			want:      `invalid input syntax for type integer: "[MASKED]"`,
		},
		{
			name:      "a literal from the statement",
			message:   `invalid input syntax for type integer: "abc"`,
			statement: "SELECT 'abc'::int",
			want:      `invalid input syntax for type integer: "abc"`,
		},
		{
			name:      "a mistyped name, which the server folds to lower case",
			message:   `relation "nosuchtable" does not exist`,
			statement: "SELECT * FROM NoSuchTable",
			want:      `relation "nosuchtable" does not exist`,
		},
		{
			name:      "unquoted values, merged with what separates them",
			message:   "Failing row contains (17, Ann Lee, -1, null, x).",
			statement: "INSERT INTO t SELECT * FROM people",
			want:      "Failing row contains ([MASKED], null, [MASKED]).",
		},
		{
			name:      "a name the statement didn't send, kept apart from the quoted value after it",
			message:   `E11000 duplicate key error collection: crm.dupes index: tax_1 dup key: { tax: "123-45-6789" }`,
			statement: `{"aggregate": "people", "pipeline": [{"$merge": {"into": "dupes"}}], "$db": "crm"}`,
			want:      `E11000 duplicate key error collection: crm.dupes index: [MASKED] dup key: { [MASKED]: "[MASKED]" }`,
		},
		{
			name:      "an unquoted value in a server word's place",
			message:   "date field value out of range: 2024-13-01",
			statement: "SELECT make_date(year, month, 1) FROM events",
			want:      "date field value out of range: [MASKED]",
		},
		{
			name:      "letters outside ASCII",
			message:   `invalid input syntax for type uuid: "Zoë"`,
			statement: "SELECT name::uuid FROM people",
			want:      `invalid input syntax for type uuid: "[MASKED]"`,
		},
		{
			name: "a MongoDB error naming the request's namespace",
			message: "Executor error during aggregate command on namespace: app.users :: caused by :: " +
				"Failed to parse number '123-45-6789' in $convert with no onError value: Did not consume whole string.",
			statement: `{"aggregate": "users", "pipeline": [{"$project": {"n": {"$toInt": "$ssn"}}}], "$db": "app"}`,
			want: "Executor error during aggregate command on namespace: app.users :: caused by :: " +
				"Failed to parse number '[MASKED]' in $convert with no onError value: Did not consume whole string.",
		},
		{
			name:      "contractions and possessives",
			message:   "$arrayElemAt's first argument must be an array, but is string. can't $divide by zero",
			statement: `{"$arrayElemAt": ["$tags", 0]}`,
			want:      "$arrayElemAt's first argument must be an array, but is string. can't $divide by zero",
		},
		{
			name:      "a possessive of a value",
			message:   "Ann's record",
			statement: "SELECT 1",
			want:      "[MASKED] record",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			require.Equal(t, c.want, MaskMessage(c.message, NewKnownWords(c.statement)))
		})
	}
}

func TestMaskMessageWithoutKnownWordsKeepsOnlyServerWords(t *testing.T) {
	require.Equal(t, "[MASKED]", MaskMessage("123-45-6789"))
	require.Equal(t, "PL/pgSQL function inline_code_block line [MASKED] at RAISE",
		MaskMessage("PL/pgSQL function inline_code_block line 1 at RAISE"))
	require.Equal(t, "", MaskMessage(""))
}

func TestMessageWordsLeaveOutNumbersAndLetters(t *testing.T) {
	for word := range messageWords {
		require.NotEqual(t, "", strings.Trim(word, "0123456789"), "%q is a number", word)
		if word != "a" {
			require.Greater(t, utf8.RuneCountInString(word), 1, "%q is a single letter", word)
		}
	}
}
