package clickhouse

import (
	"errors"
	"fmt"
	"math"
	"strconv"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
)

const maxRows = webaccess.MaxRows

// A body is capped at MaxResultBytes as read, but JSON such as [{},{}] takes over thirty times its size once parsed,
// so the parse is capped too, low enough that a few tabs at the cap fit in the shared worker together
const maxParsedResultBytes = 4 * webaccess.MaxResultBytes

var errUndisplayableFormat = errors.New("This statement returned a format the explorer can't display as a grid. Remove the FORMAT clause, or use the CLI to read the output as it is.")

func resultTooLargeError(maxBytes int) error {
	return fmt.Errorf("This statement returned more than the %d MB a browser session can hold. "+
		"Narrow the query, or use the CLI with your own client to read the full result.", int(math.Round(float64(maxBytes)/(1024*1024))))
}

type statementResult struct {
	rows        []*webaccess.Row
	fields      []webaccess.Field
	rowCount    *int64
	isTruncated bool
}

func uniqueFieldNames(names []string) []string {
	used := map[string]bool{}
	out := make([]string, len(names))
	for i, name := range names {
		if !used[name] {
			used[name] = true
			out[i] = name
			continue
		}
		suffix := 1
		for used[name+"_"+strconv.Itoa(suffix)] {
			suffix++
		}
		unique := name + "_" + strconv.Itoa(suffix)
		used[unique] = true
		out[i] = unique
	}
	return out
}

// Map, Array and Tuple arrive as objects, which the grid cannot render, so they go over as text
func toCellValue(value any) any {
	switch value.(type) {
	case nil:
		return nil
	case []any, *jsObject:
		return stringifyJS(value)
	default:
		return value
	}
}

// toRowObjects builds rows as Object.fromEntries would, so array index keys such as "1" lead.
func toRowObjects(fieldNames []string, data []any) []*webaccess.Row {
	ordered := jsKeyOrder(fieldNames)
	columnOf := make(map[string]int, len(fieldNames))
	for index, name := range fieldNames {
		columnOf[name] = index
	}
	shape := webaccess.NewRowShape(ordered)
	rows := make([]*webaccess.Row, 0, len(data))
	for _, item := range data {
		positional, _ := item.([]any)
		cells := make([]any, len(ordered))
		for i, key := range ordered {
			var value any
			if index := columnOf[key]; index < len(positional) {
				value = positional[index]
			}
			cells[i] = toCellValue(value)
		}
		rows = append(rows, shape.Row(cells))
	}
	return rows
}

func writtenRows(summary any) *int64 {
	obj, ok := summary.(*jsObject)
	if !ok {
		return nil
	}
	raw, exists := obj.values["written_rows"]
	if !exists {
		return nil
	}
	value, ok := jsToNumber(raw)
	if !ok {
		return nil
	}
	count := int64(value)
	return &count
}

// jsToNumber is Number(value) for the shapes a summary field can take, reporting false where the result is not finite.
func jsToNumber(value any) (float64, bool) {
	switch v := value.(type) {
	case float64:
		return v, true
	case bool:
		if v {
			return 1, true
		}
		return 0, true
	case nil:
		return 0, true
	case string:
		trimmed := jsTrim(v)
		if trimmed == "" {
			return 0, true
		}
		parsed, err := strconv.ParseFloat(trimmed, 64)
		if err != nil || math.IsInf(parsed, 0) || math.IsNaN(parsed) {
			return 0, false
		}
		return parsed, true
	default:
		return 0, false
	}
}

func parseStatementBody(body string, summary any) (*statementResult, error) {
	if jsTrim(body) == "" {
		return &statementResult{rows: []*webaccess.Row{}, fields: []webaccess.Field{}, rowCount: writtenRows(summary)}, nil
	}

	parsed, err := parseJSWithin(body, maxParsedResultBytes)
	if errors.Is(err, errJSONTooLarge) {
		return nil, resultTooLargeError(webaccess.MaxResultBytes)
	}
	if err != nil {
		return nil, errUndisplayableFormat
	}
	obj, ok := parsed.(*jsObject)
	if !ok {
		return nil, errUndisplayableFormat
	}
	meta, metaOK := obj.values["meta"].([]any)
	data, dataOK := obj.values["data"].([]any)
	if !metaOK || !dataOK {
		return nil, errUndisplayableFormat
	}

	names := make([]string, len(meta))
	for i, column := range meta {
		if columnObj, ok := column.(*jsObject); ok {
			names[i], _ = columnObj.values["name"].(string)
		}
	}
	fieldNames := uniqueFieldNames(names)

	isTruncated := len(data) > maxRows
	kept := data
	if isTruncated {
		kept = data[:maxRows]
	}

	var rows []*webaccess.Row
	if _, positional := firstOf(kept).([]any); len(kept) > 0 && !positional {
		rows = make([]*webaccess.Row, 0, len(kept))
		for _, item := range kept {
			rowObj, _ := item.(*jsObject)
			if rowObj == nil {
				rows = append(rows, webaccess.NewRow(0))
				continue
			}
			ordered := rowObj.orderedKeys()
			cells := make([]any, len(ordered))
			for i, key := range ordered {
				cells[i] = toCellValue(rowObj.values[key])
			}
			rows = append(rows, webaccess.NewRowShape(ordered).Row(cells))
		}
	} else {
		rows = toRowObjects(fieldNames, kept)
	}
	rows, cut := keepWithinResultBytes(rows)

	fields := make([]webaccess.Field, len(fieldNames))
	for i, name := range fieldNames {
		fields[i] = webaccess.Field{Name: name}
	}
	rowCount := int64(len(data))
	return &statementResult{rows: rows, fields: fields, rowCount: &rowCount, isTruncated: isTruncated || cut}, nil
}

// Every row repeats each column's name, so a wide result's rows can grow far past the body they came from. They stop
// at the size the other dialects' results stop at, which a message to the browser can carry.
func keepWithinResultBytes(rows []*webaccess.Row) ([]*webaccess.Row, bool) {
	size := 0
	for i, row := range rows {
		size += webaccess.RowBytes(row)
		if size > webaccess.MaxResultBytes {
			return rows[:i], true
		}
	}
	return rows, false
}

func firstOf(items []any) any {
	if len(items) == 0 {
		return nil
	}
	return items[0]
}
