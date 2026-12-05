package snowflake

import (
	"context"
	"errors"
	"fmt"
	"regexp"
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
		referenced := statementIdentifiers(statement)
		for i, col := range result.columns {
			hidden[i] = p.hidesColumn(ctx, col, referenced, failed)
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
// from a real one by checking the name against the table's own columns. A name that matches a real column
// can still be another column renamed to it, as in SELECT ssn AS email, so a visible name is trusted only
// when the statement names none of the table's hidden columns.
func (p *SnowflakeProxy) hidesColumn(ctx context.Context, col column, referenced, failed map[string]bool) bool {
	rules := p.config.ColumnRules
	if col.Table == "" || col.Database == "" || col.Schema == "" {
		return rules.Hides(nil)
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
	name := strings.ToLower(col.Name)
	if columns[name] {
		if rules.Hides(append(relation, col.Name)) {
			return true
		}
		for other := range columns {
			if other != name && referenced[other] && rules.Hides(append(relation, other)) {
				return true
			}
		}
		return false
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

	metadata, err := p.metadataSession(ctx)
	if err != nil {
		return nil, err
	}
	describe := fmt.Sprintf("DESCRIBE TABLE %s.%s.%s", quoteIdent(database), quoteIdent(schema), quoteIdent(table))
	result, err := metadata.internalQuery(ctx, describe)
	if err != nil {
		return nil, err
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

var identifierPattern = regexp.MustCompile(`"(?:[^"]|"")*"|[A-Za-z0-9_$]+`)

// statementIdentifiers returns every word and quoted identifier in the statement, lower cased.
func statementIdentifiers(statement string) map[string]bool {
	words := make(map[string]bool)
	for _, token := range identifierPattern.FindAllString(statement, -1) {
		if strings.HasPrefix(token, `"`) {
			token = strings.ReplaceAll(token[1:len(token)-1], `""`, `"`)
		}
		words[strings.ToLower(token)] = true
	}
	return words
}

func relationKey(database, schema, table string) string {
	return strings.ToLower(database + "\x00" + schema + "\x00" + table)
}

func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

const hiddenErrorText = "Snowflake's message is hidden because this account masks columns"

// Statements that run SQL built at run time, whose compilation errors can quote values.
var dynamicSQLPattern = regexp.MustCompile(`(?i)\bEXECUTE\s+IMMEDIATE\b|^\s*(CALL|BEGIN|DECLARE)\b|\bIDENTIFIER\s*\(`)

// Snowflake quotes the offending value in some errors, such as a failed cast. Column rules can't trace a
// value into that text, so under them only compilation and session errors (codes 00xxxx and 39xxxx) on a
// statement that builds no SQL at run time keep their message. The code stays either way.
func (p *SnowflakeProxy) maskError(statement string, err error) error {
	var sfErr *snowflakeError
	isSnowflakeErr := errors.As(err, &sfErr)
	// Errors that aren't Snowflake's come from the gateway itself and hold no values.
	if p.config.ColumnRules != nil && isSnowflakeErr {
		valueFree := strings.HasPrefix(sfErr.code, "00") || strings.HasPrefix(sfErr.code, "39")
		if !valueFree || dynamicSQLPattern.MatchString(statement) {
			hidden := *sfErr
			hidden.message = hiddenErrorText
			return &hidden
		}
	}

	masker := p.config.OutputMasker
	if masker == nil {
		return err
	}
	if isSnowflakeErr {
		masked := *sfErr
		masked.message = masker.MaskString(sfErr.message)
		return &masked
	}
	return errors.New(masker.MaskString(err.Error()))
}
