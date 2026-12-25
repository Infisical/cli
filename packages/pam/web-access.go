package pam

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/worker"
	"github.com/rs/zerolog/log"
)

// serveWebAccess runs a browser session in the gateway's sandboxed worker. The platform only relays its messages,
// and the worker reaches the resource only through this session's own proxy, as a CLI client does, so credential
// injection, policies, masking and the recording apply unchanged.
func serveWebAccess(ctx context.Context, tunnel net.Conn, resource *resourceSession) error {
	pamConfig := resource.pamConfig
	var refusal error
	switch {
	case pamConfig.WebAccessWorker == nil:
		refusal = errors.New("this gateway can't run browser sessions")
	case !worker.Supports(pamConfig.ResourceType):
		refusal = fmt.Errorf("browser access isn't available for %s resources", pamConfig.ResourceType)
	}
	if refusal != nil {
		_ = webaccess.WriteSetupFailure(tunnel, refusal)
		return refusal
	}

	// Every proxy closes its session logger when its connection ends, which suits a CLI client's one connection
	// per proxy. A browser session opens many, so they share a logger that only HandlePAMProxy closes, at the end.
	shared := *resource
	shared.sessionLogger = keepOpenLogger{resource.sessionLogger}
	resource = &shared

	var tunnelConn net.Conn = tunnel
	if pamConfig.OnActivity != nil {
		tunnelConn = &activityConn{Conn: tunnel, onActivity: pamConfig.OnActivity}
	}

	log.Info().
		Str("sessionId", pamConfig.SessionId).
		Str("resourceType", pamConfig.ResourceType).
		Msg("Starting PAM web access session")

	credentials := resource.credentials
	return pamConfig.WebAccessWorker.Serve(ctx, tunnelConn, worker.SessionConfig{
		SessionID:    pamConfig.SessionId,
		ResourceType: pamConfig.ResourceType,
		ExpiresAt:    pamConfig.ExpiryTime,
		Account: worker.Account{
			Host:     credentials.Host,
			Port:     credentials.Port,
			Username: credentials.Username,
			Database: credentials.Database,
			Schema:   credentials.Schema,
			Account:  credentials.Account,
		},
		MaxRowsReturned: resource.maxRows,
		ServeConn: func(ctx context.Context, conn net.Conn) error {
			var handlerConn net.Conn = conn
			if pamConfig.OnActivity != nil {
				handlerConn = &activityConn{Conn: conn, onActivity: pamConfig.OnActivity}
			}
			return resource.serve(ctx, conn, handlerConn, false)
		},
	})
}

type keepOpenLogger struct {
	session.SessionLogger
}

func (keepOpenLogger) Close() error { return nil }
