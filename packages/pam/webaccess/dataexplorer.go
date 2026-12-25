package webaccess

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

const (
	// A result keeps at most this many rows, and at most MaxResultBytes of them: holding a result, its JSON and
	// the send buffer costs a few times its size, on the gateway and again on the platform that relays it.
	MaxRows        = 1000
	MaxResultBytes = 16 * 1024 * 1024

	maxConnectionsPerSession = 20
	maxPendingPerConnection  = 256
	// The most tables or columns the platform is sent for its AI, which asks for 10,000 tables at most
	maxListedRows = 10_000
)

// QueryError is what a dialect returns for a statement that failed, worded for the person who ran it.
type QueryError struct {
	Message string
	Detail  string
	Hint    string
	// Server notices gathered before the failure, such as PRINT output
	Messages        []string
	TransactionOpen bool
}

func (e *QueryError) Error() string {
	return e.Message
}

type TableDetailResult struct {
	TransactionOpen bool
	Data            TableDetail
}

type QueryResult struct {
	Rows            []*Row
	Fields          []Field
	RowCount        *int64
	IsTruncated     bool
	TransactionOpen bool
	Command         string
	ExecutionTimeMs int64
	Messages        []string
}

// Dialect is one database's data explorer. Metadata requests each open their own short-lived connection, so they
// never wait behind a tab's long query; a tab's statements run on the Connection that tab opened.
type Dialect interface {
	Name() string
	// Verify connects and runs a trivial statement, so an unreachable database fails the session's setup
	Verify(ctx context.Context) error
	FetchSchemas(ctx context.Context) ([]SchemaInfo, error)
	FetchTables(ctx context.Context, schema string) ([]TableInfo, error)
	// FetchTableList lists up to limit tables of every schema, schema's first, with the statement the platform ran
	FetchTableList(ctx context.Context, schema string, limit int) ([]TableRef, error)
	// FetchColumnsForTables lists up to limit columns of tables, by schema, table and position
	FetchColumnsForTables(ctx context.Context, tables []TableRef, limit int) ([]SchemaColumn, error)
	// Open connects a tab. onTerminated is called at most once, if the connection ends without Close.
	Open(ctx context.Context, onTerminated func(reason string)) (Connection, error)
	// MetadataError words the failure of a Fetch method
	MetadataError(err error) *QueryError
}

// Connection is one tab's connection. Its methods other than Cancel and Close are called one at a time.
type Connection interface {
	NativeID() *int64
	// TableDetail and Query return a *QueryError for a failure the user should see
	TableDetail(ctx context.Context, schema, table string) (*TableDetailResult, error)
	Query(ctx context.Context, sql string) (*QueryResult, error)
	// Cancel stops the running statement, if any, from another goroutine
	Cancel()
	Close()
}

// ConnectedMessage is the line the browser shows once the session is ready.
func ConnectedMessage(resourceName, database, username string) string {
	label := ""
	if database != "" {
		label = fmt.Sprintf(" (%s)", database)
	}
	return fmt.Sprintf("Connected to %s%s as %s\n\n", resourceName, label, username)
}

type tabJob struct {
	msg *explorerClientMessage
}

type tab struct {
	id       string
	conn     Connection
	ctx      context.Context
	cancel   context.CancelFunc
	jobs     chan tabJob
	mu       sync.Mutex
	disposed bool
}

func (t *tab) isDisposed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.disposed
}

// dispose reports whether this call is the one that disposed the tab.
func (t *tab) dispose() bool {
	t.mu.Lock()
	if t.disposed {
		t.mu.Unlock()
		return false
	}
	t.disposed = true
	t.mu.Unlock()
	t.cancel()
	close(t.jobs)
	t.conn.Close()
	return true
}

type explorer struct {
	s       *Session
	dialect Dialect
	ctx     context.Context

	mu sync.Mutex
	// A nil entry is a tab still connecting
	tabs map[string]*tab

	metadata chan func()
	wg       sync.WaitGroup
}

// ServeDataExplorer runs a data explorer session for one dialect.
func ServeDataExplorer(ctx context.Context, s *Session, dialect Dialect) error {
	if err := dialect.Verify(ctx); err != nil {
		s.SendSetupFailure(err)
		return fmt.Errorf("%s web access setup failed: %w", dialect.Name(), err)
	}

	username, database := "", ""
	if s.Credentials != nil {
		username, database = s.Credentials.Username, s.Credentials.Database
	}
	if err := s.SendReady(ConnectedMessage(s.ResourceName, database, username), ""); err != nil {
		return err
	}
	log.Info().Str("sessionId", s.SessionID).Str("dialect", dialect.Name()).Msg("Web access data explorer session established")

	e := &explorer{
		s:        s,
		dialect:  dialect,
		ctx:      ctx,
		tabs:     map[string]*tab{},
		metadata: make(chan func(), maxPendingPerConnection),
	}

	e.wg.Add(1)
	s.Go(func() {
		defer e.wg.Done()
		for job := range e.metadata {
			job()
		}
	})

	defer e.shutdown()

	for {
		select {
		case <-ctx.Done():
			return nil
		case raw, ok := <-s.Inbound:
			if !ok {
				return nil
			}
			msg, valid := parseExplorerMessage(raw)
			if !valid {
				continue
			}
			if quit := e.handle(msg); quit {
				return s.SendSessionEnd(SessionEndUserQuit)
			}
		}
	}
}

func (e *explorer) shutdown() {
	e.mu.Lock()
	tabs := e.tabs
	e.tabs = map[string]*tab{}
	e.mu.Unlock()
	for _, t := range tabs {
		if t != nil {
			t.dispose()
		}
	}
	close(e.metadata)
	e.wg.Wait()
}

func (e *explorer) send(msg any) {
	if err := e.s.Send(msg); err != nil && e.ctx.Err() == nil {
		log.Debug().Err(err).Str("sessionId", e.s.SessionID).Msg("Failed to send a data explorer message")
	}
}

func (e *explorer) handle(msg *explorerClientMessage) (quit bool) {
	switch msg.Type {
	case ExplorerControl:
		return *msg.Data == ControlQuit
	case ExplorerOpenConnection:
		e.openTab(msg.ID)
	case ExplorerCloseConnection:
		e.mu.Lock()
		t := e.tabs[msg.ConnectionID]
		if t != nil {
			delete(e.tabs, msg.ConnectionID)
		}
		e.mu.Unlock()
		if t != nil {
			t.dispose()
		}
	case ExplorerCancel:
		t := e.findTab(msg.ConnectionID)
		if t == nil || t.isDisposed() {
			return false
		}
		e.s.Go(t.conn.Cancel)
	case ExplorerGetSchemas:
		e.queueMetadata(msg.ID, func(ctx context.Context) (any, error) {
			schemas, err := e.dialect.FetchSchemas(ctx)
			if err != nil {
				return nil, err
			}
			if schemas == nil {
				schemas = []SchemaInfo{}
			}
			return schemasMessage{Type: ExplorerSchemas, ID: msg.ID, Data: schemas}, nil
		}, "Failed to fetch schemas")
	case ExplorerGetTables:
		schema := *msg.Schema
		e.queueMetadata(msg.ID, func(ctx context.Context) (any, error) {
			tables, err := e.dialect.FetchTables(ctx, schema)
			if err != nil {
				return nil, err
			}
			if tables == nil {
				tables = []TableInfo{}
			}
			return tablesMessage{Type: ExplorerTables, ID: msg.ID, Data: tables}, nil
		}, "Failed to fetch tables")
	case ExplorerGetTableList:
		schema, limit := *msg.Schema, min(*msg.Limit, maxListedRows)
		e.queueMetadata(msg.ID, func(ctx context.Context) (any, error) {
			tables, err := e.dialect.FetchTableList(ctx, schema, limit)
			if err != nil {
				return nil, err
			}
			if tables == nil {
				tables = []TableRef{}
			}
			return tableListMessage{Type: ExplorerTableList, ID: msg.ID, Data: tables[:min(len(tables), limit)]}, nil
		}, "Failed to fetch tables")
	case ExplorerGetColumnsForTables:
		tables, limit := msg.Tables, min(*msg.Limit, maxListedRows)
		e.queueMetadata(msg.ID, func(ctx context.Context) (any, error) {
			columns, err := e.dialect.FetchColumnsForTables(ctx, tables, limit)
			if err != nil {
				return nil, err
			}
			if columns == nil {
				columns = []SchemaColumn{}
			}
			return columnsForTablesMessage{Type: ExplorerColumnsForTables, ID: msg.ID, Data: columns[:min(len(columns), limit)]}, nil
		}, "Failed to fetch columns")
	case ExplorerGetTableDetail, ExplorerQuery:
		t := e.findTab(msg.ConnectionID)
		if t == nil || !e.enqueue(t, msg) {
			e.send(errorMessage{Type: ExplorerError, ID: msg.ID, ConnectionID: msg.ConnectionID, Error: "Connection not found"})
		}
	}
	return false
}

func (e *explorer) findTab(connectionID string) *tab {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.tabs[connectionID]
}

func (e *explorer) enqueue(t *tab, msg *explorerClientMessage) bool {
	t.mu.Lock()
	if t.disposed {
		t.mu.Unlock()
		return false
	}
	queued := true
	select {
	case t.jobs <- tabJob{msg: msg}:
	default:
		queued = false
	}
	t.mu.Unlock()
	if !queued {
		e.send(errorMessage{Type: ExplorerError, ID: msg.ID, ConnectionID: msg.ConnectionID, Error: "Too many requests are waiting on this connection"})
	}
	return true
}

func (e *explorer) queueMetadata(id string, fetch func(ctx context.Context) (any, error), fallback string) {
	job := func() {
		if e.ctx.Err() != nil {
			return
		}
		response, err := fetch(e.ctx)
		if err != nil {
			qe := e.dialect.MetadataError(err)
			message := fallback
			if qe != nil && qe.Message != "" {
				message = qe.Message
			}
			out := errorMessage{Type: ExplorerError, ID: id, Error: message}
			if qe != nil {
				out.Detail, out.Hint = qe.Detail, qe.Hint
			}
			e.send(out)
			return
		}
		e.send(response)
	}
	select {
	case e.metadata <- job:
	default:
		e.send(errorMessage{Type: ExplorerError, ID: id, Error: "Too many requests are waiting"})
	}
}

func (e *explorer) openTab(requestID string) {
	e.mu.Lock()
	if len(e.tabs) >= maxConnectionsPerSession {
		e.mu.Unlock()
		e.send(connectionOpenFailedMessage{
			Type:  ExplorerConnectionOpenFailed,
			ID:    requestID,
			Error: fmt.Sprintf("Maximum %d connections per session reached", maxConnectionsPerSession),
		})
		return
	}
	connectionID := uuid.NewString()
	e.tabs[connectionID] = nil
	e.mu.Unlock()

	e.wg.Add(1)
	e.s.Go(func() {
		defer e.wg.Done()
		e.connectTab(requestID, connectionID)
	})
}

func (e *explorer) connectTab(requestID, connectionID string) {
	var opened *tab
	var terminatedMu sync.Mutex
	terminatedEarly := ""

	onTerminated := func(reason string) {
		terminatedMu.Lock()
		t := opened
		if t == nil {
			terminatedEarly = reason
			terminatedMu.Unlock()
			return
		}
		terminatedMu.Unlock()

		e.mu.Lock()
		current, exists := e.tabs[connectionID]
		if exists && current == t {
			delete(e.tabs, connectionID)
		}
		e.mu.Unlock()
		if !exists || current != t {
			return
		}
		if t.dispose() {
			e.send(connectionClosedMessage{Type: ExplorerConnectionClosed, ConnectionID: connectionID, Reason: reason})
		}
	}

	conn, err := e.dialect.Open(e.ctx, onTerminated)
	if err != nil {
		e.mu.Lock()
		delete(e.tabs, connectionID)
		e.mu.Unlock()
		if e.ctx.Err() != nil {
			return
		}
		log.Error().Err(err).Str("sessionId", e.s.SessionID).Str("dialect", e.dialect.Name()).Msg("Failed to open a data explorer tab connection")
		message := err.Error()
		var qe *QueryError
		if errors.As(err, &qe) && qe.Message != "" {
			message = qe.Message
		}
		if message == "" {
			message = "Failed to open connection"
		}
		e.send(connectionOpenFailedMessage{Type: ExplorerConnectionOpenFailed, ID: requestID, Error: message})
		return
	}

	tabCtx, cancel := context.WithCancel(e.ctx)
	t := &tab{id: connectionID, conn: conn, ctx: tabCtx, cancel: cancel, jobs: make(chan tabJob, maxPendingPerConnection)}

	e.mu.Lock()
	_, stillWanted := e.tabs[connectionID]
	if stillWanted {
		e.tabs[connectionID] = t
	}
	e.mu.Unlock()
	if !stillWanted {
		t.dispose()
		return
	}

	// Announced before onTerminated can see the tab, so the browser never hears of its close first
	e.send(connectionOpenedMessage{
		Type:               ExplorerConnectionOpened,
		ID:                 requestID,
		ConnectionID:       connectionID,
		NativeConnectionID: conn.NativeID(),
	})

	terminatedMu.Lock()
	opened = t
	early := terminatedEarly
	terminatedMu.Unlock()

	if early != "" {
		onTerminated(early)
		return
	}

	e.wg.Add(1)
	e.s.Go(func() {
		defer e.wg.Done()
		e.runTab(t)
	})
}

func (e *explorer) runTab(t *tab) {
	for job := range t.jobs {
		if t.isDisposed() {
			continue
		}
		msg := job.msg
		switch msg.Type {
		case ExplorerGetTableDetail:
			result, err := t.conn.TableDetail(t.ctx, *msg.Schema, *msg.Table)
			if t.isDisposed() {
				continue
			}
			if err != nil {
				e.send(tabError(msg, err))
				continue
			}
			e.send(tableDetailMessage{
				Type:            ExplorerTableDetail,
				ID:              msg.ID,
				ConnectionID:    msg.ConnectionID,
				TransactionOpen: result.TransactionOpen,
				Data:            result.Data.normalized(),
			})
		case ExplorerQuery:
			result, err := t.conn.Query(t.ctx, *msg.SQL)
			if t.isDisposed() {
				continue
			}
			if err != nil {
				e.send(tabError(msg, err))
				continue
			}
			rows := result.Rows
			if rows == nil {
				rows = []*Row{}
			}
			fields := result.Fields
			if fields == nil {
				fields = []Field{}
			}
			e.send(queryResultMessage{
				Type:            ExplorerQueryResult,
				ID:              msg.ID,
				ConnectionID:    msg.ConnectionID,
				Rows:            rows,
				Fields:          fields,
				RowCount:        result.RowCount,
				IsTruncated:     result.IsTruncated,
				TransactionOpen: result.TransactionOpen,
				Command:         result.Command,
				ExecutionTimeMs: result.ExecutionTimeMs,
				Messages:        optionalMessages(result.Messages),
			})
		}
	}
}

func tabError(msg *explorerClientMessage, err error) errorMessage {
	var qe *QueryError
	if !errors.As(err, &qe) {
		qe = &QueryError{Message: err.Error()}
	}
	message := qe.Message
	if message == "" {
		message = "Query execution failed"
	}
	transactionOpen := qe.TransactionOpen
	return errorMessage{
		Type:            ExplorerError,
		ID:              msg.ID,
		ConnectionID:    msg.ConnectionID,
		TransactionOpen: &transactionOpen,
		Error:           message,
		Detail:          qe.Detail,
		Hint:            qe.Hint,
		Messages:        optionalMessages(qe.Messages),
	}
}

// optionalMessages leaves the field out for nil and keeps an empty list as [].
func optionalMessages(messages []string) any {
	if messages == nil {
		return nil
	}
	return messages
}
