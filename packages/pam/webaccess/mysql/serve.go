package mysql

import (
	"context"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/go-mysql-org/go-mysql/client"
)

func Serve(ctx context.Context, s *webaccess.Session) error {
	return webaccess.ServeDataExplorer(ctx, s, &dialect{session: s})
}

type dialect struct {
	session *webaccess.Session
}

func (d *dialect) Name() string {
	return "MySQL"
}

func (d *dialect) Verify(ctx context.Context) error {
	_, err := withOneShot(ctx, d.session, func(conn *client.Conn) (struct{}, error) {
		_, err := executePrepared(conn, "SELECT 1")
		return struct{}{}, err
	})
	if err != nil {
		return wrapDescribed(err)
	}
	return nil
}

func (d *dialect) FetchSchemas(ctx context.Context) ([]webaccess.SchemaInfo, error) {
	return withOneShot(ctx, d.session, func(conn *client.Conn) ([]webaccess.SchemaInfo, error) {
		result, err := executePrepared(conn, schemasSQL)
		if err != nil {
			return nil, err
		}
		schemas := make([]webaccess.SchemaInfo, len(result.Values))
		for i := range result.Values {
			schemas[i] = webaccess.SchemaInfo{Name: stringColumn(result, i, "name")}
		}
		return schemas, nil
	})
}

func (d *dialect) FetchTables(ctx context.Context, schema string) ([]webaccess.TableInfo, error) {
	return withOneShot(ctx, d.session, func(conn *client.Conn) ([]webaccess.TableInfo, error) {
		result, err := executePrepared(conn, tablesSQL, schema)
		if err != nil {
			return nil, err
		}
		tables := make([]webaccess.TableInfo, len(result.Values))
		for i := range result.Values {
			tables[i] = webaccess.TableInfo{Name: stringColumn(result, i, "name"), TableType: stringColumn(result, i, "tableType")}
		}
		return tables, nil
	})
}

func (d *dialect) FetchTableList(ctx context.Context, schema string, limit int) ([]webaccess.TableRef, error) {
	return withOneShot(ctx, d.session, func(conn *client.Conn) ([]webaccess.TableRef, error) {
		result, err := executePrepared(conn, tableListSQL(limit), schema)
		if err != nil {
			return nil, err
		}
		tables := make([]webaccess.TableRef, len(result.Values))
		for i := range result.Values {
			tables[i] = webaccess.TableRef{SchemaName: stringColumn(result, i, "schemaName"), TableName: stringColumn(result, i, "tableName")}
		}
		return tables, nil
	})
}

func (d *dialect) FetchColumnsForTables(ctx context.Context, tables []webaccess.TableRef, limit int) ([]webaccess.SchemaColumn, error) {
	return withOneShot(ctx, d.session, func(conn *client.Conn) ([]webaccess.SchemaColumn, error) {
		args := make([]any, 0, 2*len(tables))
		for _, table := range tables {
			args = append(args, table.SchemaName, table.TableName)
		}
		result, err := executePrepared(conn, columnsForTablesSQL(len(tables), limit), args...)
		if err != nil {
			return nil, err
		}
		columns := make([]webaccess.SchemaColumn, len(result.Values))
		for i := range result.Values {
			columns[i] = webaccess.SchemaColumn{
				SchemaName: stringColumn(result, i, "schemaName"),
				TableName:  stringColumn(result, i, "tableName"),
				Name:       stringColumn(result, i, "name"),
				Type:       stringColumn(result, i, "type"),
			}
		}
		return columns, nil
	})
}

func (d *dialect) Open(ctx context.Context, onTerminated func(reason string)) (webaccess.Connection, error) {
	tc, err := openTab(ctx, d.session, onTerminated)
	if err != nil {
		message, _ := describeError(err)
		return nil, &webaccess.QueryError{Message: message}
	}
	return tc, nil
}

func (d *dialect) MetadataError(err error) *webaccess.QueryError {
	message, code := describeError(err)
	return &webaccess.QueryError{Message: message, Detail: code}
}
