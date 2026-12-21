package mysql

import (
	"github.com/go-mysql-org/go-mysql/mysql"
	"github.com/go-mysql-org/go-mysql/server"
)

type AnyUserCredentialProvider struct{}

func (m *AnyUserCredentialProvider) GetCredential(username string) (credential server.Credential, found bool, err error) {
	return server.Credential{
		Passwords:      []string{""},
		AuthPluginName: mysql.AUTH_NATIVE_PASSWORD,
	}, true, nil
}

func (m *AnyUserCredentialProvider) OnAuthSuccess(conn *server.Conn) error {
	return nil
}

func (m *AnyUserCredentialProvider) OnAuthFailure(conn *server.Conn, err error) {}
