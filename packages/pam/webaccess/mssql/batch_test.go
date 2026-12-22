package mssql

import (
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeConn plays a scripted request per batch, delivering tokens the way the real connection does.
type fakeConn struct {
	mu          sync.Mutex
	scripts     []func(req *fakeRequest)
	executed    []string
	cancelCount int
	active      *fakeRequest
	lastRequest *fakeRequest
	// replaces the default cancel, which ends the active request as cancelled
	onCancel func()
}

type fakeRequest struct {
	conn   *fakeConn
	h      requestHandler
	l      listeners
	result chan error
	once   sync.Once
}

func newFakeConn(scripts ...func(req *fakeRequest)) *fakeConn {
	return &fakeConn{scripts: scripts}
}

func (c *fakeConn) execBatch(sql string, h requestHandler, l listeners, _ time.Duration) error {
	req := &fakeRequest{conn: c, h: h, l: l, result: make(chan error, 1)}
	c.mu.Lock()
	script := func(r *fakeRequest) { r.callback(nil) }
	if len(c.executed) < len(c.scripts) {
		script = c.scripts[len(c.executed)]
	}
	c.executed = append(c.executed, sql)
	c.active = req
	c.lastRequest = req
	c.mu.Unlock()
	script(req)
	return <-req.result
}

func (c *fakeConn) Cancel() {
	c.mu.Lock()
	c.cancelCount++
	onCancel := c.onCancel
	req := c.active
	if onCancel == nil {
		c.active = nil
	}
	c.mu.Unlock()
	if onCancel != nil {
		onCancel()
		return
	}
	if req != nil {
		time.AfterFunc(time.Millisecond, func() { req.callback(errCanceled) })
	}
}

func (c *fakeConn) cancels() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cancelCount
}

func (c *fakeConn) executedSQL() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.executed...)
}

func (r *fakeRequest) isCancelled() bool {
	r.conn.mu.Lock()
	defer r.conn.mu.Unlock()
	return r.conn.active != r
}

func (r *fakeRequest) callback(err error) {
	r.once.Do(func() { r.result <- err })
}

func (r *fakeRequest) columns(typeName string, names ...string) {
	cols := make([]*column, len(names))
	for i, name := range names {
		cols[i] = &column{name: name, typeName: typeName, dataLength: -1, precision: -1, scale: -1}
	}
	r.h.columnMetadata(cols)
}

func (r *fakeRequest) columnsOf(cols ...*column) {
	r.h.columnMetadata(cols)
}

func (r *fakeRequest) row(values ...any) {
	if r.h.rowBudget() >= 0 {
		r.h.row(values, false)
	}
}

func count(n int64) *int64 {
	return &n
}

func selectRows(n int, name string) func(req *fakeRequest) {
	return func(req *fakeRequest) {
		req.columns("Int", name)
		for i := 0; i < n && !req.isCancelled(); i++ {
			req.row(float64(i))
		}
		if req.isCancelled() {
			return
		}
		req.h.done(count(int64(n)))
		req.callback(nil)
	}
}

func serverError(message string, number int32, class uint8) serverMessage {
	return serverMessage{Message: message, Number: number, Class: class, State: 1}
}

func TestRunBatch(t *testing.T) {
	t.Run("cancels once at the row cap and keeps the first rows", func(t *testing.T) {
		conn := newFakeConn(selectRows(webaccess.MaxRows+500, "n"))
		run, err := runBatch(conn, "SELECT", batchOutcome{}, 30*time.Second, listeners{})
		require.NoError(t, err)
		assert.Equal(t, 1, conn.cancels())
		assert.Equal(t, limitRows, run.stoppedAtLimit)
		assert.Equal(t, outcomeRows, run.outcome.kind)
		assert.True(t, run.outcome.isTruncated)
		assert.Len(t, run.outcome.rows, webaccess.MaxRows)
	})

	t.Run("cancels at the byte cap", func(t *testing.T) {
		big := strings.Repeat("x", (webaccess.MaxResultBytes+3)/4)
		conn := newFakeConn(func(req *fakeRequest) {
			req.columns("NVarChar", "v")
			for i := 0; i < 10 && !req.isCancelled(); i++ {
				req.row(big)
			}
		})
		run, err := runBatch(conn, "SELECT", batchOutcome{}, 30*time.Second, listeners{})
		require.NoError(t, err)
		assert.Equal(t, limitBytes, run.stoppedAtLimit)
		assert.Less(t, len(run.outcome.rows), 4)
	})

	t.Run("rejects with the time limit message when the wall clock runs out", func(t *testing.T) {
		conn := newFakeConn(func(req *fakeRequest) { req.columns("Int", "n") })
		_, err := runBatch(conn, "WAITFOR", batchOutcome{}, 10*time.Millisecond, listeners{})
		require.EqualError(t, err, queryTimeoutMessage)
		assert.Equal(t, 1, conn.cancels())
	})

	t.Run("keeps a procedure's first result set and counts the hidden ones", func(t *testing.T) {
		conn := newFakeConn(func(req *fakeRequest) {
			req.columns("Int", "first")
			req.row(float64(1))
			req.h.doneInProc(count(1))
			req.columns("Int", "second")
			req.row(float64(2))
			req.h.doneInProc(count(1))
			req.h.doneProc()
			req.callback(nil)
		})
		run, err := runBatch(conn, "EXEC p", batchOutcome{}, 30*time.Second, listeners{})
		require.NoError(t, err)
		assert.Equal(t, []webaccess.Field{{Name: "first"}}, run.outcome.fields)
		assert.Equal(t, 1, run.hiddenResultSets)
	})

	t.Run("a row count after a SELECT replaces it and counts as hidden", func(t *testing.T) {
		conn := newFakeConn(func(req *fakeRequest) {
			req.columns("Int", "n")
			req.row(float64(1))
			req.h.done(count(1))
			req.h.done(count(3))
			req.callback(nil)
		})
		run, err := runBatch(conn, "SELECT; UPDATE", batchOutcome{}, 30*time.Second, listeners{})
		require.NoError(t, err)
		assert.Equal(t, batchOutcome{kind: outcomeCount, rowCount: 3}, run.outcome)
		assert.Equal(t, 1, run.hiddenResultSets)
	})

	t.Run("shows the rows of a SELECT that follows a trigger's result set", func(t *testing.T) {
		conn := newFakeConn(func(req *fakeRequest) {
			req.columns("Int", "fromTrigger")
			req.row(float64(1))
			req.h.doneInProc(count(1))
			req.h.done(count(1))
			req.columns("Int", "n")
			req.row(float64(7))
			req.h.done(count(1))
			req.callback(nil)
		})
		run, err := runBatch(conn, "INSERT t VALUES (1); SELECT n FROM t", batchOutcome{}, 30*time.Second, listeners{})
		require.NoError(t, err)
		assert.Equal(t, []webaccess.Field{{Name: "n"}}, run.outcome.fields)
		require.Len(t, run.outcome.rows, 1)
		value, _ := run.outcome.rows[0].Get("n")
		assert.Equal(t, float64(7), value)
	})

	t.Run("skips the rows of a procedure's later result sets instead of capping them", func(t *testing.T) {
		conn := newFakeConn(func(req *fakeRequest) {
			req.columns("Int", "first")
			req.row(float64(1))
			req.h.doneInProc(count(1))
			req.columns("Int", "second")
			for i := 0; i < webaccess.MaxRows+10; i++ {
				req.row(float64(i))
			}
			req.h.doneInProc(count(int64(webaccess.MaxRows + 10)))
			req.h.doneProc()
			req.callback(nil)
		})
		run, err := runBatch(conn, "EXEC p", batchOutcome{}, 30*time.Second, listeners{})
		require.NoError(t, err)
		assert.Equal(t, 0, conn.cancels())
		assert.Equal(t, limitNone, run.stoppedAtLimit)
		assert.Equal(t, []webaccess.Field{{Name: "first"}}, run.outcome.fields)
		require.Len(t, run.outcome.rows, 1)
		assert.Equal(t, 1, run.hiddenResultSets)
	})

	t.Run("stops before formatting a row whose cells together pass the byte cap", func(t *testing.T) {
		cell := make([]byte, (webaccess.MaxResultBytes+7)/8)
		conn := newFakeConn(func(req *fakeRequest) {
			req.columns("VarBinary", "a", "b", "c", "d", "e")
			if !req.isCancelled() {
				req.row(cell, cell, cell, cell, cell)
			}
		})
		run, err := runBatch(conn, "SELECT", batchOutcome{}, 30*time.Second, listeners{})
		require.NoError(t, err)
		assert.Equal(t, limitBytes, run.stoppedAtLimit)
		assert.Empty(t, run.outcome.rows)
	})

	t.Run("an oversized row from the decoder stops at the byte cap", func(t *testing.T) {
		conn := newFakeConn(func(req *fakeRequest) {
			req.columns("NVarChar", "v")
			req.h.row([]any{nil}, true)
		})
		run, err := runBatch(conn, "SELECT", batchOutcome{}, 30*time.Second, listeners{})
		require.NoError(t, err)
		assert.Equal(t, limitBytes, run.stoppedAtLimit)
	})
}

func TestRunScript(t *testing.T) {
	t.Run("stops later GO batches after the row cap and says so", func(t *testing.T) {
		conn := newFakeConn(selectRows(webaccess.MaxRows+1, "n"))
		result, err := runScript(conn, "SELECT 1\nGO\nUPDATE t SET a = 1", requestTimeout)
		require.NoError(t, err)
		assert.Equal(t, []string{"SELECT 1"}, conn.executedSQL())
		assert.Contains(t, result.messages, "Stopped after the first 1,000 rows. Statements after this query in the same batch may still have run. Later GO batches did not run.")
	})

	t.Run("reports which batches ran when one fails", func(t *testing.T) {
		failure := newServerError(serverMessage{Message: "Invalid object name 'x'.", Number: 208})
		conn := newFakeConn(func(req *fakeRequest) { req.callback(nil) }, func(req *fakeRequest) { req.callback(failure) })
		_, err := runScript(conn, "SELECT 1\nGO\nSELECT * FROM x\nGO\nSELECT 3", requestTimeout)
		var script *scriptError
		require.ErrorAs(t, err, &script)
		assert.Same(t, failure, script.original)
		assert.Equal(t, "Batch 2 of 3 failed. Batch 1 completed; batch 3 did not run.", script.batchContext)
		assert.Len(t, conn.executedSQL(), 2)
	})

	t.Run("one time limit covers the whole script", func(t *testing.T) {
		// Batch 2 would finish within a limit of its own, but not within what batch 1 leaves of the script's.
		// The margins are wide so a slow runner's late timers can't change the outcome.
		conn := newFakeConn(
			func(req *fakeRequest) { time.AfterFunc(400*time.Millisecond, func() { req.callback(nil) }) },
			func(req *fakeRequest) {
				req.columns("Int", "n")
				time.AfterFunc(800*time.Millisecond, func() { req.callback(nil) })
			},
		)
		_, err := runScript(conn, "WAITFOR\nGO\nWAITFOR", time.Second)
		var script *scriptError
		require.ErrorAs(t, err, &script)
		assert.Equal(t, queryTimeoutMessage, script.Error())
		assert.Equal(t, "Batch 2 of 2 was cancelled. Batch 1 completed.", script.batchContext)
	})

	t.Run("collects PRINT output and notes hidden result sets", func(t *testing.T) {
		conn := newFakeConn(func(req *fakeRequest) {
			req.l.info(serverMessage{Message: "hello"})
			req.columns("Int", "a")
			req.h.done(count(0))
			req.columns("Int", "b")
			req.h.done(count(0))
			req.callback(nil)
		})
		result, err := runScript(conn, "PRINT 'hello'; SELECT 1 AS a; SELECT 2 AS b", requestTimeout)
		require.NoError(t, err)
		assert.Equal(t, []string{"hello", "1 other result set is not shown. The SQL editor shows one result set per run."}, result.messages)
	})

	t.Run("flags decimal columns whose values cannot be shown exactly", func(t *testing.T) {
		conn := newFakeConn(func(req *fakeRequest) {
			req.columnsOf(
				&column{name: "d", typeName: "DecimalN", scale: 10, dataLength: 17},
				&column{name: "m", typeName: "MoneyN", scale: -1, dataLength: 8},
			)
			req.row(12345678901234567000.0, 1.2345)
			req.h.done(count(1))
			req.callback(nil)
		})
		result, err := runScript(conn, "SELECT d, m", requestTimeout)
		require.NoError(t, err)
		require.Len(t, result.outcome.rows, 1)
		m, _ := result.outcome.rows[0].Get("m")
		assert.Equal(t, "1.2345", m)
		assert.Equal(t, []string{"d"}, result.outcome.lossy)
		assert.Contains(t, result.messages[0], "Some values in d are too large to show exactly")
	})

	t.Run("a GO repeat count out of range fails before anything runs", func(t *testing.T) {
		conn := newFakeConn()
		_, err := runScript(conn, "SELECT 1\nGO 500", requestTimeout)
		require.EqualError(t, err, "GO repeat count must be between 1 and 100, got 500")
		assert.Empty(t, conn.executedSQL())
	})

	t.Run("names the byte limit and the rows actually kept", func(t *testing.T) {
		big := strings.Repeat("x", (webaccess.MaxResultBytes+3)/4)
		conn := newFakeConn(func(req *fakeRequest) {
			req.columns("NVarChar", "v")
			for i := 0; i < 10 && !req.isCancelled(); i++ {
				req.row(big)
			}
		})
		result, err := runScript(conn, "SELECT v FROM t", requestTimeout)
		require.NoError(t, err)
		assert.Equal(t, []string{"Stopped after 3 rows because the result reached the 16 MB limit. Statements after this query in the same batch may still have run."}, result.messages)
	})
}

func TestRunScriptServerErrors(t *testing.T) {
	t.Run("reports an earlier error when a batch stops at the row cap", func(t *testing.T) {
		conn := newFakeConn(func(req *fakeRequest) {
			req.l.error(serverError("Divide by zero error encountered.", 8134, 16))
			selectRows(webaccess.MaxRows+1, "n")(req)
		})
		result, err := runScript(conn, "SELECT 1/0; SELECT n FROM nums", requestTimeout)
		require.NoError(t, err)
		assert.Len(t, result.outcome.rows, webaccess.MaxRows)
		assert.Equal(t, "Msg 8134, Level 16, State 1: Divide by zero error encountered.", result.messages[0])
	})

	t.Run("keeps the rows when the request reports the earlier error instead of the cancel", func(t *testing.T) {
		early := newServerError(serverError("early error", 50000, 16))
		conn := newFakeConn(func(req *fakeRequest) {
			req.l.error(serverError("early error", 50000, 16))
			req.columns("Int", "n")
			for i := 0; i <= webaccess.MaxRows; i++ {
				req.row(float64(i))
			}
		})
		conn.onCancel = func() {}
		done := make(chan struct{})
		var result *scriptResult
		var err error
		go func() {
			defer close(done)
			result, err = runScript(conn, "RAISERROR('early error', 16, 1); SELECT n FROM nums", requestTimeout)
		}()
		require.Eventually(t, func() bool { return conn.cancels() == 1 }, time.Second, time.Millisecond)
		conn.mu.Lock()
		last := conn.lastRequest
		conn.mu.Unlock()
		last.callback(early)
		<-done
		require.NoError(t, err)
		assert.Len(t, result.outcome.rows, webaccess.MaxRows)
		assert.Equal(t, "Msg 50000, Level 16, State 1: early error", result.messages[0])
	})

	t.Run("cancels a flood of errors and keeps the first ones", func(t *testing.T) {
		conn := newFakeConn(func(req *fakeRequest) {
			for i := 0; i < 1000 && !req.isCancelled(); i++ {
				req.l.error(serverMessage{Message: "boom " + strconv.Itoa(i), Number: 50000, Class: 16, State: 1})
			}
		})
		_, err := runScript(conn, "WHILE 1=1 RAISERROR('x', 16, 1)", requestTimeout)
		assert.Equal(t, 1, conn.cancels())
		var script *scriptError
		require.ErrorAs(t, err, &script)
		assert.Equal(t, "Stopped after 50 errors.", script.batchContext)
		assert.Equal(t, "boom 0", script.Error())
		var original *requestError
		require.ErrorAs(t, script.original, &original)
		assert.Equal(t, int32(50000), original.server.Number)
		assert.Equal(t, uint8(16), original.server.Class)
		assert.Equal(t, uint8(1), original.server.State)
		assert.Len(t, script.messages, 50)
	})

	t.Run("keeps PRINT output when the script fails", func(t *testing.T) {
		failure := newServerError(serverMessage{Message: "Violation of PRIMARY KEY constraint", Number: 2627})
		conn := newFakeConn(func(req *fakeRequest) {
			req.l.info(serverMessage{Message: "starting"})
			req.l.info(serverMessage{Message: "done"})
			req.callback(failure)
		})
		_, err := runScript(conn, "PRINT 'starting'; INSERT t VALUES (1); PRINT 'done'", requestTimeout)
		var script *scriptError
		require.ErrorAs(t, err, &script)
		assert.Equal(t, []string{"starting", "done"}, script.messages)
	})

	t.Run("a failed batch lists PRINT output but not the server errors", func(t *testing.T) {
		failure := newServerError(serverMessage{Message: "x", Number: 1})
		conn := newFakeConn(func(req *fakeRequest) {
			req.l.info(serverMessage{Message: "before"})
			req.l.error(serverError("x", 1, 16))
			req.callback(failure)
		})
		_, err := runScript(conn, "SELECT 1", requestTimeout)
		var script *scriptError
		require.ErrorAs(t, err, &script)
		assert.Equal(t, []string{"before"}, script.messages)
		assert.Equal(t, "", script.batchContext)
	})
}

func TestRunScriptMessages(t *testing.T) {
	t.Run("lists server errors collected before a timeout", func(t *testing.T) {
		conn := newFakeConn(func(req *fakeRequest) {
			req.l.error(serverError("Violation of PRIMARY KEY constraint", 2627, 14))
		})
		_, err := runScript(conn, "INSERT t VALUES (1); WAITFOR DELAY '00:00:40'", 10*time.Millisecond)
		var script *scriptError
		require.ErrorAs(t, err, &script)
		assert.Equal(t, queryTimeoutMessage, script.Error())
		assert.Equal(t, []string{"Msg 2627, Level 14, State 1: Violation of PRIMARY KEY constraint"}, script.messages)
	})

	t.Run("keeps errors and PRINT output in the order they arrived", func(t *testing.T) {
		conn := newFakeConn(func(req *fakeRequest) {
			req.l.info(serverMessage{Message: "step 1"})
			req.l.error(serverError("step 1 failed", 50000, 16))
			req.l.info(serverMessage{Message: "step 2"})
			selectRows(webaccess.MaxRows+1, "n")(req)
		})
		result, err := runScript(conn, "PRINT 'step 1'; RAISERROR('step 1 failed', 16, 1); PRINT 'step 2'", requestTimeout)
		require.NoError(t, err)
		assert.Equal(t, []string{"step 1", "Msg 50000, Level 16, State 1: step 1 failed", "step 2"}, result.messages[:3])
	})

	t.Run("caps PRINT output at 50 messages of 1,000 characters", func(t *testing.T) {
		conn := newFakeConn(func(req *fakeRequest) {
			for i := 0; i < 60; i++ {
				req.l.info(serverMessage{Message: strings.Repeat("p", 1200)})
			}
			req.callback(nil)
		})
		result, err := runScript(conn, "PRINT 'x'", requestTimeout)
		require.NoError(t, err)
		require.Len(t, result.messages, 50)
		assert.Len(t, result.messages[0], 1000)
	})

	t.Run("a cancel lists the server errors and says which batch stopped", func(t *testing.T) {
		conn := newFakeConn(func(req *fakeRequest) { req.callback(nil) }, func(req *fakeRequest) {
			req.l.error(serverError("bad", 1, 16))
			req.conn.Cancel()
		})
		_, err := runScript(conn, "SELECT 1\nGO\nWAITFOR DELAY '01:00'", requestTimeout)
		var script *scriptError
		require.ErrorAs(t, err, &script)
		assert.Same(t, errCanceled, script.original)
		assert.Equal(t, "Batch 2 of 2 was cancelled. Batch 1 completed.", script.batchContext)
		assert.Equal(t, []string{"Msg 1, Level 16, State 1: bad"}, script.messages)
	})
}
