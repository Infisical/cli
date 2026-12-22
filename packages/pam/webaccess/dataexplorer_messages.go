package webaccess

import (
	"encoding/json"
	"unicode/utf16"

	"github.com/google/uuid"
)

const (
	ExplorerControl         = "control"
	ExplorerGetSchemas      = "get-schemas"
	ExplorerGetTables       = "get-tables"
	ExplorerGetTableDetail  = "get-table-detail"
	ExplorerQuery           = "query"
	ExplorerCancel          = "cancel"
	ExplorerOpenConnection  = "open-connection"
	ExplorerCloseConnection = "close-connection"
	ExplorerActivity        = "activity"
	// The platform writes SQL with the organization's AI model, and reads what it needs about the database with these
	ExplorerGetTableList        = "get-table-list"
	ExplorerGetColumnsForTables = "get-columns-for-tables"

	ExplorerSchemas              = "schemas"
	ExplorerTables               = "tables"
	ExplorerTableDetail          = "table-detail"
	ExplorerQueryResult          = "query-result"
	ExplorerError                = "error"
	ExplorerConnectionOpened     = "connection-opened"
	ExplorerConnectionOpenFailed = "connection-open-failed"
	ExplorerConnectionClosed     = "connection-closed"
	ExplorerTableList            = "table-list"
	ExplorerColumnsForTables     = "columns-for-tables"
)

// The web app limits a statement to 50K characters, counted as JavaScript counts them (UTF-16 code units).
const maxQueryChars = 50 * 1024

// A request for the columns of more tables than this is refused: SQL Server takes at most 2,100 parameters.
const maxColumnTables = 500

type explorerClientMessage struct {
	Type         string     `json:"type"`
	ID           string     `json:"id"`
	ConnectionID string     `json:"connectionId"`
	Schema       *string    `json:"schema"`
	Table        *string    `json:"table"`
	SQL          *string    `json:"sql"`
	Data         *string    `json:"data"`
	Limit        *int       `json:"limit"`
	Tables       []TableRef `json:"tables"`
}

// parseExplorerMessage accepts what the platform's schema accepted and drops everything else, as it did.
func parseExplorerMessage(raw []byte) (*explorerClientMessage, bool) {
	var msg explorerClientMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return nil, false
	}
	isUUID := func(value string) bool {
		_, err := uuid.Parse(value)
		return err == nil && len(value) == 36
	}
	switch msg.Type {
	case ExplorerControl:
		return &msg, msg.Data != nil
	case ExplorerGetSchemas, ExplorerOpenConnection:
		return &msg, isUUID(msg.ID)
	case ExplorerGetTables:
		return &msg, isUUID(msg.ID) && msg.Schema != nil
	case ExplorerGetTableDetail:
		return &msg, isUUID(msg.ID) && isUUID(msg.ConnectionID) && msg.Schema != nil && msg.Table != nil
	case ExplorerQuery:
		return &msg, isUUID(msg.ID) && isUUID(msg.ConnectionID) && msg.SQL != nil &&
			len(utf16.Encode([]rune(*msg.SQL))) <= maxQueryChars
	case ExplorerCancel, ExplorerCloseConnection:
		return &msg, isUUID(msg.ConnectionID)
	case ExplorerActivity:
		return &msg, true
	case ExplorerGetTableList:
		return &msg, isUUID(msg.ID) && msg.Schema != nil && msg.Limit != nil && *msg.Limit > 0
	case ExplorerGetColumnsForTables:
		return &msg, isUUID(msg.ID) && msg.Limit != nil && *msg.Limit > 0 &&
			len(msg.Tables) > 0 && len(msg.Tables) <= maxColumnTables
	default:
		return nil, false
	}
}

type SchemaInfo struct {
	Name string `json:"name"`
}

type TableInfo struct {
	Name      string `json:"name"`
	TableType string `json:"tableType"`
}

type TableRef struct {
	SchemaName string `json:"schemaName"`
	TableName  string `json:"tableName"`
}

type SchemaColumn struct {
	SchemaName string `json:"schemaName"`
	TableName  string `json:"tableName"`
	Name       string `json:"name"`
	Type       string `json:"type"`
}

type Column struct {
	Name               string  `json:"name"`
	Type               string  `json:"type"`
	Nullable           bool    `json:"nullable"`
	IdentityGeneration *string `json:"identityGeneration"`
}

type ForeignKey struct {
	ConstraintName string   `json:"constraintName"`
	Columns        []string `json:"columns"`
	TargetSchema   string   `json:"targetSchema"`
	TargetTable    string   `json:"targetTable"`
	TargetColumns  []string `json:"targetColumns"`
}

type TableDetail struct {
	Columns     []Column     `json:"columns"`
	PrimaryKeys []string     `json:"primaryKeys"`
	ForeignKeys []ForeignKey `json:"foreignKeys"`
}

// normalized replaces nil slices, which encode as null, with empty ones.
func (d TableDetail) normalized() TableDetail {
	if d.Columns == nil {
		d.Columns = []Column{}
	}
	if d.PrimaryKeys == nil {
		d.PrimaryKeys = []string{}
	}
	if d.ForeignKeys == nil {
		d.ForeignKeys = []ForeignKey{}
	}
	for i := range d.ForeignKeys {
		if d.ForeignKeys[i].Columns == nil {
			d.ForeignKeys[i].Columns = []string{}
		}
		if d.ForeignKeys[i].TargetColumns == nil {
			d.ForeignKeys[i].TargetColumns = []string{}
		}
	}
	return d
}

type Field struct {
	Name string `json:"name"`
}

type schemasMessage struct {
	Type string       `json:"type"`
	ID   string       `json:"id"`
	Data []SchemaInfo `json:"data"`
}

type tablesMessage struct {
	Type string      `json:"type"`
	ID   string      `json:"id"`
	Data []TableInfo `json:"data"`
}

type tableListMessage struct {
	Type string     `json:"type"`
	ID   string     `json:"id"`
	Data []TableRef `json:"data"`
}

type columnsForTablesMessage struct {
	Type string         `json:"type"`
	ID   string         `json:"id"`
	Data []SchemaColumn `json:"data"`
}

type tableDetailMessage struct {
	Type            string      `json:"type"`
	ID              string      `json:"id"`
	ConnectionID    string      `json:"connectionId"`
	TransactionOpen bool        `json:"transactionOpen"`
	Data            TableDetail `json:"data"`
}

type queryResultMessage struct {
	Type            string  `json:"type"`
	ID              string  `json:"id"`
	ConnectionID    string  `json:"connectionId"`
	Rows            []*Row  `json:"rows"`
	Fields          []Field `json:"fields"`
	RowCount        *int64  `json:"rowCount"`
	IsTruncated     bool    `json:"isTruncated"`
	TransactionOpen bool    `json:"transactionOpen"`
	Command         string  `json:"command"`
	ExecutionTimeMs int64   `json:"executionTimeMs"`
	// Present whenever the dialect set it, even empty, since the platform's SQL Server explorer always sent it
	Messages any `json:"messages,omitempty"`
}

type errorMessage struct {
	Type            string `json:"type"`
	ID              string `json:"id"`
	ConnectionID    string `json:"connectionId,omitempty"`
	TransactionOpen *bool  `json:"transactionOpen,omitempty"`
	Error           string `json:"error"`
	Detail          string `json:"detail,omitempty"`
	Hint            string `json:"hint,omitempty"`
	Messages        any    `json:"messages,omitempty"`
}

type connectionOpenedMessage struct {
	Type               string `json:"type"`
	ID                 string `json:"id"`
	ConnectionID       string `json:"connectionId"`
	NativeConnectionID *int64 `json:"nativeConnectionId"`
}

type connectionOpenFailedMessage struct {
	Type  string `json:"type"`
	ID    string `json:"id"`
	Error string `json:"error"`
}

type connectionClosedMessage struct {
	Type         string `json:"type"`
	ConnectionID string `json:"connectionId"`
	Reason       string `json:"reason"`
}
