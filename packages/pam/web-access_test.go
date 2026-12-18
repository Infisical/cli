package pam

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/worker"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// Runs serveWebAccess, as HandlePAMProxy does for the infisical-pam-web-access mode, in the sandboxed worker of a
// built CLI (INFISICAL_CLI_EXECUTABLE) against a real Postgres (PAM_WEB_ACCESS_TEST_POSTGRES, host:port of a server
// whose user and password are both "postgres").
func TestServeWebAccessThroughTheResourceProxy(t *testing.T) {
	addr, exe := os.Getenv("PAM_WEB_ACCESS_TEST_POSTGRES"), os.Getenv("INFISICAL_CLI_EXECUTABLE")
	if addr == "" || exe == "" {
		t.Skip("PAM_WEB_ACCESS_TEST_POSTGRES and INFISICAL_CLI_EXECUTABLE are not both set")
	}
	supervisor := worker.NewSupervisor(worker.Options{Executable: exe})
	t.Cleanup(supervisor.Close)
	host, portText, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	port, err := strconv.Atoi(portText)
	require.NoError(t, err)

	var activity atomic.Int32
	recording := &strictLogger{}
	resource := &resourceSession{
		pamConfig: &GatewayPAMConfig{
			SessionId:       "00000000-0000-4000-8000-0000000000aa",
			ResourceType:    session.ResourceTypePostgres,
			ExpiryTime:      time.Now().Add(time.Hour),
			OnActivity:      func() { activity.Add(1) },
			WebAccessWorker: supervisor,
		},
		credentials:   &session.PAMCredentials{Host: host, Port: port, Username: "postgres", Password: "postgres", Database: "postgres"},
		sessionLogger: recording,
		tlsConfig:     &tls.Config{},
	}

	gatewaySide, platformSide := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveWebAccess(ctx, gatewaySide, resource) }()

	send := func(msg string) {
		require.NoError(t, webaccess.WriteFrame(platformSide, []byte(msg), webaccess.MaxInboundFrameBytes))
	}
	next := func() string {
		_ = platformSide.SetReadDeadline(time.Now().Add(30 * time.Second))
		frame, err := webaccess.ReadFrame(platformSide, webaccess.MaxOutboundFrameBytes)
		require.NoError(t, err)
		return string(frame)
	}

	send(`{"resourceName":"pg","accountType":"postgres"}`)
	require.JSONEq(t, `{"type":"ready","data":"Connected to pg (postgres) as postgres\n\n","prompt":""}`, next())

	openID := uuid.NewString()
	send(`{"type":"open-connection","id":"` + openID + `"}`)
	opened := next()
	require.Contains(t, opened, `"type":"connection-opened"`)
	connectionID := opened[len(`{"type":"connection-opened","id":"`+openID+`","connectionId":"`):][:36]

	send(`{"type":"query","id":"` + uuid.NewString() + `","connectionId":"` + connectionID + `","sql":"SELECT 'through-the-proxy' AS v"}`)
	result := next()
	require.Contains(t, result, `"rows":[{"v":"through-the-proxy"}]`)
	// The setup check's connection has already closed, and its proxy closed the logger it was given
	require.Contains(t, recording.Inputs(), "SELECT 'through-the-proxy' AS v")
	require.False(t, recording.closed.Load(), "a proxy closed the session's shared logger")
	require.Positive(t, activity.Load())

	send(`{"type":"control","data":"quit"}`)
	require.JSONEq(t, `{"type":"session_end","reason":"Goodbye"}`, next())
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the session did not end after quit")
	}
}

// strictLogger refuses writes once closed, as the gateway's encrypted session logger does.
type strictLogger struct {
	webaccesstest.RecordingLogger
	closed atomic.Bool
}

func (l *strictLogger) LogEntry(entry session.SessionLogEntry) error {
	if l.closed.Load() {
		return errors.New("session logger not initialized")
	}
	return l.RecordingLogger.LogEntry(entry)
}

func (l *strictLogger) Close() error {
	l.closed.Store(true)
	return nil
}
