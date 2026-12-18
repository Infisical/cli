package worker

import (
	"fmt"

	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/clickhouse"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/mssql"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/mysql"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/postgres"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/redis"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/snowflake"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/ssh"
)

var handlers = map[string]webaccess.Handler{
	session.ResourceTypePostgres:   postgres.Serve,
	session.ResourceTypeMysql:      mysql.Serve,
	session.ResourceTypeMssql:      mssql.Serve,
	session.ResourceTypeClickhouse: clickhouse.Serve,
	session.ResourceTypeSnowflake:  snowflake.Serve,
	session.ResourceTypeRedis:      redis.Serve,
	session.ResourceTypeSSH:        ssh.Serve,
}

// Supports reports whether browser sessions for the resource type run in the worker.
func Supports(resourceType string) bool {
	_, ok := handlers[resourceType]
	return ok
}

func selectHandler(resourceType string, _ webaccess.Init) (webaccess.Handler, error) {
	handler, ok := handlers[resourceType]
	if !ok {
		return nil, fmt.Errorf("web access is not supported for resource type %s", resourceType)
	}
	return handler, nil
}
