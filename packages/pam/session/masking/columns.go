package masking

import (
	"fmt"
	"strings"
)

const (
	ColumnModeMaskListed     = "deny"
	ColumnModeShowOnlyListed = "allow"
)

// ColumnRules decides which result columns or document fields are masked by where their values come from.
// A rule is a dot-separated path such as schema.table.column, where * inside a segment matches any run of
// characters. Matching ignores case, so a rule written for Postgres's lower case also covers Snowflake's
// upper case.
type ColumnRules struct {
	showOnly bool
	rules    [][]string
}

func NewColumnRules(mode string, rules []string) (*ColumnRules, error) {
	var showOnly bool
	switch mode {
	case ColumnModeMaskListed:
	case ColumnModeShowOnlyListed:
		showOnly = true
	default:
		return nil, fmt.Errorf("column masking mode must be %s or %s", ColumnModeMaskListed, ColumnModeShowOnlyListed)
	}

	parsed := make([][]string, 0, len(rules))
	for i, rule := range rules {
		segments := strings.Split(strings.ToLower(strings.TrimSpace(rule)), ".")
		for _, segment := range segments {
			if segment == "" {
				return nil, fmt.Errorf("column masking rule %d has an empty segment", i+1)
			}
		}
		parsed = append(parsed, segments)
	}
	return &ColumnRules{showOnly: showOnly, rules: parsed}, nil
}

// ShowOnly reports whether everything not listed is masked, including values with no source column.
func (c *ColumnRules) ShowOnly() bool {
	return c != nil && c.showOnly
}

// Hides reports whether values from the source column are masked. A nil source means the value has no
// source column, such as an expression, so only show-only mode masks it.
func (c *ColumnRules) Hides(source []string) bool {
	if c == nil {
		return false
	}
	if source == nil {
		return c.showOnly
	}
	return c.matches(source) != c.showOnly
}

// TargetsRelation reports whether any rule names a column of the relation (schema.table, or
// database.schema.table), for when a value is known to come from it but not from which column.
func (c *ColumnRules) TargetsRelation(relation []string) bool {
	if c == nil {
		return false
	}
	for _, rule := range c.rules {
		if len(rule) == len(relation)+1 && segmentsMatch(rule[:len(relation)], relation) {
			return true
		}
	}
	return false
}

// RelationMatch says whether a name that a statement uses can be a relation with a listed column.
type RelationMatch int

const (
	RelationUnlisted RelationMatch = iota
	// RelationListed means a rule names the relation's table.
	RelationListed
	// RelationMaybeListed means only a rule with a * in its table name covers the relation, so the relation has a
	// listed column only if one of its columns matches that rule.
	RelationMaybeListed
)

// MatchRelation checks a relation name that a statement uses, such as [users] or [public users], against the rules,
// whose relation is their first relationSegments segments. The name's parts line up with the end of the relation,
// and a part the name leaves out matches anything.
func (c *ColumnRules) MatchRelation(name []string, relationSegments int) RelationMatch {
	if c == nil || len(name) == 0 {
		return RelationUnlisted
	}
	if len(name) > relationSegments {
		name = name[len(name)-relationSegments:]
	}
	match := RelationUnlisted
	for _, rule := range c.rules {
		if len(rule) != relationSegments+1 || !segmentsMatch(rule[relationSegments-len(name):relationSegments], name) {
			continue
		}
		if !strings.Contains(rule[relationSegments-1], "*") {
			return RelationListed
		}
		match = RelationMaybeListed
	}
	return match
}

func (c *ColumnRules) matches(source []string) bool {
	for _, rule := range c.rules {
		if len(rule) == len(source) && segmentsMatch(rule, source) {
			return true
		}
	}
	return false
}

type FieldVisibility int

const (
	FieldVisible FieldVisibility = iota
	FieldHidden
	// FieldDescend means a rule names something inside this field, so each subfield is decided on its own.
	FieldDescend
)

// Field decides a document field, where path runs from the document root. Array elements share their
// array's path, as they do in MongoDB queries.
func (c *ColumnRules) Field(database, collection string, path []string) FieldVisibility {
	if c == nil {
		return FieldVisible
	}

	covered, inside := false, false
	for _, rule := range c.rules {
		rulePath, ok := fieldRulePath(rule, database, collection)
		if !ok {
			continue
		}
		switch {
		case len(rulePath) <= len(path) && segmentsMatch(rulePath, path[:len(rulePath)]):
			covered = true
		case len(rulePath) > len(path) && segmentsMatch(rulePath[:len(path)], path):
			inside = true
		}
	}

	switch {
	case covered && c.showOnly:
		return FieldVisible
	case covered:
		return FieldHidden
	case inside:
		return FieldDescend
	case c.showOnly:
		return FieldHidden
	default:
		return FieldVisible
	}
}

// A collection name can hold dots, so a rule matches it either by one segment or by its whole dotted name.
func fieldRulePath(rule []string, database, collection string) ([]string, bool) {
	if len(rule) < 3 || !segmentMatches(rule[0], strings.ToLower(database)) {
		return nil, false
	}
	collection = strings.ToLower(collection)
	if segmentMatches(rule[1], collection) {
		return rule[2:], true
	}
	collectionSegments := strings.Split(collection, ".")
	if len(collectionSegments) > 1 && len(rule) > len(collectionSegments)+1 &&
		segmentsMatch(rule[1:1+len(collectionSegments)], collectionSegments) {
		return rule[1+len(collectionSegments):], true
	}
	return nil, false
}

func segmentsMatch(patterns, values []string) bool {
	for i, pattern := range patterns {
		if !segmentMatches(pattern, strings.ToLower(values[i])) {
			return false
		}
	}
	return true
}

// segmentMatches is a glob where * matches any run of characters, including none.
func segmentMatches(pattern, value string) bool {
	p, v := 0, 0
	star, mark := -1, 0
	for v < len(value) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, v
			p++
		case p < len(pattern) && pattern[p] == value[v]:
			p++
			v++
		case star >= 0:
			p = star + 1
			mark++
			v = mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
