package mssql

import (
	"context"
	"errors"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
)

func Serve(ctx context.Context, s *webaccess.Session) error {
	return webaccess.ServeDataExplorer(ctx, s, newDialect(s))
}

type dialect struct {
	opts connectOptions
}

func newDialect(s *webaccess.Session) *dialect {
	opts := connectOptions{dial: s.Dial}
	if s.Credentials != nil {
		opts.username, opts.database = s.Credentials.Username, s.Credentials.Database
	}
	return &dialect{opts: opts}
}

func (d *dialect) Name() string {
	return "MSSQL"
}

func (d *dialect) withConnection(ctx context.Context, fn func(conn *tdsConn) error) error {
	opts := d.opts
	opts.timeout = metadataConnectTimeout
	conn, err := connect(ctx, opts)
	if err != nil {
		return err
	}
	defer conn.Close()
	return fn(conn)
}

func (d *dialect) Verify(ctx context.Context) error {
	err := d.withConnection(ctx, func(conn *tdsConn) error {
		_, err := queryRows(conn, "SELECT 1 AS ok")
		return err
	})
	if err != nil {
		if message, _ := errorFields(err); message != "" && message != err.Error() {
			return errors.New(message)
		}
	}
	return err
}

func (d *dialect) FetchSchemas(ctx context.Context) ([]webaccess.SchemaInfo, error) {
	var out []webaccess.SchemaInfo
	err := d.withConnection(ctx, func(conn *tdsConn) error {
		rows, err := queryRows(conn, schemasQuery)
		for _, row := range rows {
			out = append(out, webaccess.SchemaInfo{Name: stringValue(row["name"])})
		}
		return err
	})
	return out, err
}

func (d *dialect) FetchTables(ctx context.Context, schema string) ([]webaccess.TableInfo, error) {
	var out []webaccess.TableInfo
	err := d.withConnection(ctx, func(conn *tdsConn) error {
		rows, err := queryRows(conn, tablesQuery, [2]string{"schema", schema})
		for _, row := range rows {
			out = append(out, webaccess.TableInfo{Name: stringValue(row["name"]), TableType: stringValue(row["tableType"])})
		}
		return err
	})
	return out, err
}

func (d *dialect) FetchTableList(ctx context.Context, schema string, limit int) ([]webaccess.TableRef, error) {
	var out []webaccess.TableRef
	err := d.withConnection(ctx, func(conn *tdsConn) error {
		rows, err := queryRows(conn, tableListQuery(limit), [2]string{"schema", schema})
		for _, row := range rows {
			out = append(out, webaccess.TableRef{SchemaName: stringValue(row["schemaName"]), TableName: stringValue(row["tableName"])})
		}
		return err
	})
	return out, err
}

func (d *dialect) FetchColumnsForTables(ctx context.Context, tables []webaccess.TableRef, limit int) ([]webaccess.SchemaColumn, error) {
	var out []webaccess.SchemaColumn
	err := d.withConnection(ctx, func(conn *tdsConn) error {
		query, params := columnsForTablesQuery(tables, limit)
		rows, err := queryRows(conn, query, params...)
		for _, row := range rows {
			out = append(out, webaccess.SchemaColumn{
				SchemaName: stringValue(row["schemaName"]),
				TableName:  stringValue(row["tableName"]),
				Name:       stringValue(row["name"]),
				Type:       stringValue(row["type"]),
			})
		}
		return err
	})
	return out, err
}

func (d *dialect) Open(ctx context.Context, onTerminated func(reason string)) (webaccess.Connection, error) {
	t, err := openTab(ctx, d.opts, onTerminated)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (d *dialect) MetadataError(err error) *webaccess.QueryError {
	message, detail := errorFields(err)
	return &webaccess.QueryError{Message: message, Detail: detail}
}
