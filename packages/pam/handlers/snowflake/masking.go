package snowflake

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Infisical/infisical-merge/packages/pam/session/masking"
)

func (p *SnowflakeProxy) masksOutput() bool {
	return p.config.OutputMasker != nil || p.config.ColumnRules != nil
}

func (p *SnowflakeProxy) filterResult(ctx context.Context, statement string, result *queryResult) {
	if !p.masksOutput() {
		return
	}

	hidden := make([]bool, len(result.columns))
	if p.config.ColumnRules != nil {
		// Failures aren't cached across statements, but one statement asks about a table only once.
		failed := make(map[string]bool)
		untraced := p.untracedMasked(statement)
		for i, col := range result.columns {
			hidden[i] = p.hidesColumn(ctx, col, failed, untraced)
		}
	}

	masker := p.config.OutputMasker
	for _, row := range result.rows {
		for i, value := range row {
			if value == nil || i >= len(result.columns) {
				continue
			}
			isText := strings.EqualFold(result.columns[i].Type, "text")
			if hidden[i] {
				if isText {
					row[i] = masking.Placeholder
				} else {
					row[i] = nil
				}
				continue
			}
			if masker == nil {
				continue
			}
			text, ok := value.(string)
			if !ok {
				text = fmt.Sprint(value)
			}
			masked := masker.MaskString(text)
			if masked == text {
				continue
			}
			// A placeholder would not parse as a number, date or JSON value.
			if isText {
				row[i] = masked
			} else {
				row[i] = nil
			}
		}
	}

	if masker != nil {
		// A pivot or dynamic SQL can name a column after a value.
		for i := range result.columns {
			result.columns[i].Name = masker.MaskString(result.columns[i].Name)
		}
	}
}

// Snowflake reports the table a column came from but not the column, so a renamed column is told apart
// from a real one by checking the name against the table's own columns. untraced says whether a value without a
// source table is masked.
func (p *SnowflakeProxy) hidesColumn(ctx context.Context, col column, failed map[string]bool, untraced func() bool) bool {
	rules := p.config.ColumnRules
	if col.Table == "" || col.Database == "" || col.Schema == "" {
		return untraced()
	}

	relation := []string{col.Database, col.Schema, col.Table}
	key := relationKey(col.Database, col.Schema, col.Table)
	if failed[key] {
		return true
	}
	columns, err := p.relationColumns(ctx, col.Database, col.Schema, col.Table)
	if err != nil {
		failed[key] = true
		return true
	}
	if columns[strings.ToLower(col.Name)] {
		return rules.Hides(append(relation, col.Name))
	}
	return rules.ShowOnly() || rules.TargetsRelation(relation)
}

func (p *SnowflakeProxy) relationColumns(ctx context.Context, database, schema, table string) (map[string]bool, error) {
	key := relationKey(database, schema, table)

	p.relationMu.Lock()
	cached, ok := p.relations[key]
	p.relationMu.Unlock()
	if ok {
		return cached, nil
	}

	describe := fmt.Sprintf("DESCRIBE TABLE %s.%s.%s", quoteIdent(database), quoteIdent(schema), quoteIdent(table))
	var result *queryResult
	metadata, err := p.metadataSession(ctx)
	if err == nil {
		result, err = metadata.internalQuery(ctx, describe)
	}
	if err != nil {
		// The separate session can't see the user's temporary tables or follow USE ROLE, so fall back to
		// the user's session, at the cost of changing its LAST_QUERY_ID.
		if result, err = p.upstream.internalQuery(ctx, describe); err != nil {
			return nil, err
		}
	}

	nameIndex := -1
	for i, col := range result.columns {
		if strings.EqualFold(col.Name, "name") {
			nameIndex = i
			break
		}
	}
	if nameIndex < 0 {
		return nil, errors.New("DESCRIBE TABLE returned no name column")
	}

	columns := make(map[string]bool, len(result.rows))
	for _, row := range result.rows {
		if nameIndex < len(row) {
			if name, ok := row[nameIndex].(string); ok {
				columns[strings.ToLower(name)] = true
			}
		}
	}

	p.relationMu.Lock()
	if p.relations == nil {
		p.relations = make(map[string]map[string]bool)
	}
	p.relations[key] = columns
	p.relationMu.Unlock()
	return columns, nil
}

// DESCRIBE runs on a session of its own, so it never becomes the user's last query and a following
// RESULT_SCAN(LAST_QUERY_ID()) still reads the user's own result.
func (p *SnowflakeProxy) metadataSession(ctx context.Context) (*upstream, error) {
	p.metadataMu.Lock()
	defer p.metadataMu.Unlock()
	if p.metadata != nil {
		return p.metadata, nil
	}

	client := newUpstream(p.config)
	client.baseURL = p.upstream.baseURL
	loginCtx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()
	if err := client.login(loginCtx); err != nil {
		client.close()
		return nil, err
	}
	p.metadata = client
	return client, nil
}

func relationKey(database, schema, table string) string {
	return strings.ToLower(database + "\x00" + schema + "\x00" + table)
}

func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// Snowflake quotes the offending value in some errors, such as a failed cast.
func (p *SnowflakeProxy) maskError(err error, statement string, bindings json.RawMessage) error {
	masker := p.config.OutputMasker
	var sfErr *snowflakeError
	if !errors.As(err, &sfErr) {
		if masker == nil {
			return err
		}
		return errors.New(masker.MaskString(err.Error()))
	}
	if masker == nil && p.config.ColumnRules == nil {
		return err
	}
	masked := *sfErr
	if p.config.ColumnRules != nil {
		var known []masking.KnownWords
		if aboutTheStatement(masked.message, statement) {
			known = []masking.KnownWords{statementWords(statement, bindings), errorPositions(masked.message)}
		}
		masked.message = masking.MaskMessage(masked.message, known...)
	}
	if masker != nil {
		masked.message = masker.MaskString(masked.message)
	}
	return &masked
}

// aboutTheStatement reports whether an error can quote only the statement and its bindings, so their words can show:
// Snowflake compiles a statement before it reads any rows. Any other error can quote a row, and a client could send
// guesses at the row's values to have them shown. Snowflake also compiles SQL that a statement builds as it runs, in
// a procedure, a scripting block or EXECUTE IMMEDIATE, and fills in session variables, which can hold a row's
// values, so a statement that does either is treated as reading rows.
func aboutTheStatement(message, statement string) bool {
	return strings.HasPrefix(message, "SQL compilation error") && !buildsSQL.MatchString(statement)
}

// Session variables ($name, GETVARIABLE), Snowflake's own functions (SYSTEM$...) and the ways a statement runs
// other SQL.
var buildsSQL = regexp.MustCompile(`(?i)\$[a-z_]|\b(?:execute\s+immediate|call|begin|declare|getvariable)\b`)

// statementWordsLimit bounds how much of a statement and its bindings is read for words, since a statement can bind
// many rows.
const statementWordsLimit = 1 << 20

// statementWords returns the words of a statement and the values bound to it, which an error can quote back.
func statementWords(statement string, bindings json.RawMessage) masking.KnownWords {
	words := masking.KnownWords{}
	budget := statementWordsLimit
	words.AddUpTo(statement, &budget)
	var values any
	if json.Unmarshal(bindings, &values) == nil {
		addBindingWords(words, values, &budget)
	}
	return words
}

func addBindingWords(words masking.KnownWords, value any, budget *int) {
	if *budget <= 0 {
		return
	}
	switch v := value.(type) {
	case map[string]any:
		for key, element := range v {
			words.AddUpTo(key, budget)
			addBindingWords(words, element, budget)
		}
	case []any:
		for _, element := range v {
			addBindingWords(words, element, budget)
		}
	case string:
		words.AddUpTo(v, budget)
	case float64:
		words.AddUpTo(strconv.FormatFloat(v, 'f', -1, 64), budget)
	}
}

var errorPosition = regexp.MustCompile(`(?i)\bline (\d+) at position (\d+)\b`)

// errorPositions returns the line and position numbers a compilation error points at in the statement, as in "syntax
// error line 1 at position 7".
func errorPositions(message string) masking.KnownWords {
	positions := masking.KnownWords{}
	for _, match := range errorPosition.FindAllStringSubmatch(message, -1) {
		positions.Add(match[1] + " " + match[2])
	}
	return positions
}
