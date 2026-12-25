package mssql

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
)

const (
	requestTimeout  = 30 * time.Second
	maxInfoMessages = 50
	maxServerErrors = 50
	maxMessageChars = 1000
)

var queryTimeoutMessage = fmt.Sprintf("Query exceeded the %d second limit and was cancelled", int(requestTimeout.Seconds()))

var errQueryTimeout = errors.New(queryTimeoutMessage)

type outcomeKind int

const (
	outcomeNone outcomeKind = iota
	outcomeRows
	outcomeCount
)

type batchOutcome struct {
	kind        outcomeKind
	rows        []*webaccess.Row
	fields      []webaccess.Field
	isTruncated bool
	lossy       []string
	rowCount    int64
}

type resultLimit string

const (
	limitNone  resultLimit = ""
	limitRows  resultLimit = "rows"
	limitBytes resultLimit = "bytes"
)

type batchRun struct {
	outcome          batchOutcome
	stoppedAtLimit   resultLimit
	hiddenResultSets int
}

// batchConn is the part of a connection the batch runner uses.
type batchConn interface {
	execBatch(sql string, h requestHandler, l listeners, timeout time.Duration) error
	Cancel()
}

type resultSet struct {
	names       []string
	shape       *webaccess.RowShape
	typeNames   []string
	scales      []int
	rows        []*webaccess.Row
	bytes       int
	isTruncated bool
	lossy       []string
	lossySeen   map[string]bool
}

func (rs *resultSet) toOutcome() batchOutcome {
	fields := make([]webaccess.Field, len(rs.names))
	for i, name := range rs.names {
		fields[i] = webaccess.Field{Name: name}
	}
	return batchOutcome{kind: outcomeRows, rows: rs.rows, fields: fields, isTruncated: rs.isTruncated, lossy: rs.lossy}
}

type batchState struct {
	conn             batchConn
	outcome          batchOutcome
	current          *resultSet
	procResultKept   bool
	stoppedAtLimit   resultLimit
	hiddenResultSets int
}

func (b *batchState) replaceOutcome(next batchOutcome) {
	if b.outcome.kind == outcomeRows {
		b.hiddenResultSets++
	}
	b.outcome = next
}

func (b *batchState) stopAtLimit(limit resultLimit) {
	if b.current != nil {
		b.current.isTruncated = true
	}
	b.stoppedAtLimit = limit
	b.conn.Cancel()
}

func (b *batchState) columnMetadata(cols []*column) {
	names := make([]string, len(cols))
	rs := &resultSet{typeNames: make([]string, len(cols)), scales: make([]int, len(cols)), lossySeen: map[string]bool{}}
	for i, col := range cols {
		names[i] = col.name
		rs.typeNames[i] = resolveTypeName(col.typeName, col.dataLength)
		rs.scales[i] = col.scale
	}
	rs.names = uniqueColumnNames(names)
	rs.shape = webaccess.NewRowShape(rs.names)
	b.current = rs
}

func (b *batchState) rowBudget() int {
	rs := b.current
	if rs == nil || rs.isTruncated || b.procResultKept {
		return -1
	}
	return max(webaccess.MaxResultBytes-rs.bytes, 0)
}

func (b *batchState) row(values []any, oversized bool) {
	rs := b.current
	if rs == nil || rs.isTruncated || b.procResultKept {
		return
	}
	if len(rs.rows) == webaccess.MaxRows {
		b.stopAtLimit(limitRows)
		return
	}
	// Checked before formatting, since a row of several large cells grows when formatted
	raw := 0
	for _, v := range values {
		raw += rawBytes(v)
	}
	if oversized || rs.bytes+raw > webaccess.MaxResultBytes {
		b.stopAtLimit(limitBytes)
		return
	}
	cells := make([]any, len(rs.names))
	for i, v := range values {
		if i >= len(rs.names) {
			break
		}
		if isLossyDecimal(v, rs.typeNames[i], rs.scales[i]) && !rs.lossySeen[rs.names[i]] {
			rs.lossySeen[rs.names[i]] = true
			rs.lossy = append(rs.lossy, rs.names[i])
		}
		cells[i] = formatValue(v, rs.typeNames[i], rs.scales[i])
	}
	row := rs.shape.Row(cells)
	rs.bytes += webaccess.RowBytes(row)
	if rs.bytes > webaccess.MaxResultBytes {
		b.stopAtLimit(limitBytes)
		return
	}
	rs.rows = append(rs.rows, row)
}

// done ends a top-level statement, which also ends any procedure, since a trigger's result set has no DONEPROC.
func (b *batchState) done(rowCount *int64) {
	b.procResultKept = false
	if b.current != nil {
		b.replaceOutcome(b.current.toOutcome())
		b.current = nil
	} else if rowCount != nil {
		b.replaceOutcome(batchOutcome{kind: outcomeCount, rowCount: *rowCount})
	}
}

// doneInProc keeps a procedure's first result set, like MySQL's CALL.
func (b *batchState) doneInProc(rowCount *int64) {
	if b.current != nil {
		if b.procResultKept {
			b.hiddenResultSets++
		} else {
			b.replaceOutcome(b.current.toOutcome())
		}
		b.procResultKept = true
		b.current = nil
	} else if rowCount != nil && !b.procResultKept {
		b.replaceOutcome(batchOutcome{kind: outcomeCount, rowCount: *rowCount})
	}
}

func (b *batchState) doneProc() {
	b.procResultKept = false
}

// runBatch runs one GO batch. There is no SELECT-only row limit in SQL Server, so reaching a cap cancels the batch.
func runBatch(conn batchConn, sql string, previous batchOutcome, timeout time.Duration, l listeners) (batchRun, error) {
	b := &batchState{conn: conn, outcome: previous}
	var timedOut atomic.Bool
	timer := time.AfterFunc(max(timeout, 0), func() {
		timedOut.Store(true)
		conn.Cancel()
	})
	// The timer bounds the whole batch, where a request's own timeout would stop at the first reply
	err := conn.execBatch(sql, b, l, 0)
	timer.Stop()

	// After the cancel the request reports the cancel or an earlier server error, which runScript has collected
	if b.stoppedAtLimit != limitNone && !timedOut.Load() {
		if b.current != nil {
			b.replaceOutcome(b.current.toOutcome())
		}
		return batchRun{outcome: b.outcome, stoppedAtLimit: b.stoppedAtLimit, hiddenResultSets: b.hiddenResultSets}, nil
	}
	if timedOut.Load() {
		return batchRun{}, errQueryTimeout
	}
	if err != nil {
		return batchRun{}, err
	}
	return batchRun{outcome: b.outcome, hiddenResultSets: b.hiddenResultSets}, nil
}

// scriptError is a script that stopped: the error, which GO batches ran, and the messages gathered until then.
type scriptError struct {
	original     error
	batchContext string
	messages     []string
}

func (e *scriptError) Error() string {
	return e.original.Error()
}

func (e *scriptError) Unwrap() error {
	return e.original
}

func isCancellation(err error) bool {
	var re *requestError
	if errors.As(err, &re) && re.code == codeCancel {
		return true
	}
	return err != nil && err.Error() == queryTimeoutMessage
}

func describeServerError(m serverMessage) string {
	return fmt.Sprintf("Msg %d, Level %d, State %d: %s", m.Number, m.Class, m.State, m.Message)
}

type scriptResult struct {
	outcome  batchOutcome
	messages []string
}

type logEntry struct {
	text    string
	isError bool
}

// runScript runs the GO batches of a script in order, under one time limit.
func runScript(conn batchConn, sql string, timeout time.Duration) (*scriptResult, error) {
	batches, err := splitBatches(sql)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)

	var log []logEntry
	infoMessages := func() []string {
		var out []string
		for _, m := range log {
			if !m.isError {
				out = append(out, m.text)
			}
		}
		return out
	}
	allMessages := func() []string {
		out := make([]string, 0, len(log))
		for _, m := range log {
			out = append(out, m.text)
		}
		return out
	}

	infoCount, errorCount := 0, 0
	tooManyErrors := false
	var firstError *serverMessage
	l := listeners{
		info: func(m serverMessage) {
			if infoCount < maxInfoMessages && m.Message != "" {
				infoCount++
				log = append(log, logEntry{text: jsSlice(m.Message, maxMessageChars)})
			}
		},
		// T-SQL keeps going after most errors, so a loop of them is cut off
		error: func(m serverMessage) {
			if tooManyErrors {
				return
			}
			if errorCount == maxServerErrors {
				tooManyErrors = true
				conn.Cancel()
				return
			}
			m.Message = jsSlice(m.Message, maxMessageChars)
			if firstError == nil {
				first := m
				firstError = &first
			}
			errorCount++
			log = append(log, logEntry{text: describeServerError(m), isError: true})
		},
	}

	outcome := batchOutcome{}
	hiddenResultSets := 0
	stoppedAtLimit := limitNone
	stoppedBeforeBatch := false
	for i, batch := range batches {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, &scriptError{original: errQueryTimeout, batchContext: describeBatchStop(i, len(batches), "was not started"), messages: allMessages()}
		}
		run, err := runBatch(conn, batch, outcome, remaining, l)
		if err != nil {
			if tooManyErrors {
				context := strings.TrimSpace(fmt.Sprintf("Stopped after %d errors. %s", maxServerErrors, describeBatchStop(i, len(batches), "failed")))
				return nil, &scriptError{original: newServerError(*firstError), batchContext: context, messages: allMessages()}
			}
			// A cancel or timeout is reported in place of the server errors, so those are listed with the messages
			if isCancellation(err) {
				return nil, &scriptError{original: err, batchContext: describeBatchStop(i, len(batches), "was cancelled"), messages: allMessages()}
			}
			return nil, &scriptError{original: err, batchContext: describeBatchStop(i, len(batches), "failed"), messages: infoMessages()}
		}
		hiddenResultSets += run.hiddenResultSets
		outcome = run.outcome
		if run.stoppedAtLimit != limitNone {
			stoppedAtLimit = run.stoppedAtLimit
			stoppedBeforeBatch = i < len(batches)-1
			break
		}
	}

	// runBatch ignores the request error once a limit stops a batch, so its server errors are only listed here
	messages := allMessages()
	if hiddenResultSets > 0 {
		noun := "sets are"
		if hiddenResultSets == 1 {
			noun = "set is"
		}
		messages = append(messages, fmt.Sprintf("%d other result %s not shown. The SQL editor shows one result set per run.", hiddenResultSets, noun))
	}
	if stoppedAtLimit != limitNone {
		var reason string
		if stoppedAtLimit == limitRows {
			reason = fmt.Sprintf("Stopped after the first %s rows.", formatThousands(webaccess.MaxRows))
		} else {
			kept := 0
			if outcome.kind == outcomeRows {
				kept = len(outcome.rows)
			}
			noun := "rows"
			if kept == 1 {
				noun = "row"
			}
			reason = fmt.Sprintf("Stopped after %s %s because the result reached the %d MB limit.", formatThousands(kept), noun, webaccess.MaxResultBytes/(1024*1024))
		}
		later := ""
		if stoppedBeforeBatch {
			later = " Later GO batches did not run."
		}
		messages = append(messages, reason+" Statements after this query in the same batch may still have run."+later)
	}
	if outcome.kind == outcomeRows && len(outcome.lossy) > 0 {
		messages = append(messages, fmt.Sprintf("Some values in %s are too large to show exactly. Select CONVERT(varchar(64), <column>, 2) to see every digit.", strings.Join(outcome.lossy, ", ")))
	}
	return &scriptResult{outcome: outcome, messages: messages}, nil
}
