package pam

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/config"
	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/worker"
	"github.com/go-resty/resty/v2"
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

// Before the worker has the session, a failure would only close the tunnel, which the browser can't explain
func TestHandlePAMProxyTellsTheBrowserWhyTheSessionCouldNotStart(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer func(w http.ResponseWriter, r *http.Request)
		reason string
	}{
		{
			name: "Infisical refuses the session",
			answer: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"message":"Session not found","statusCode":404}`)
			},
			reason: "Session not found",
		},
		{
			name: "Infisical fails",
			answer: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `{"message":"Something went wrong","statusCode":500}`)
			},
			reason: "the gateway couldn't get the session from Infisical",
		},
		{
			name: "a policy can't be applied",
			answer: func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/pam-session-key") {
					_, _ = io.WriteString(w, "0123456789abcdef0123456789abcdef")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"credentials":{"host":"db.internal","port":5432},"policyRules":{"output-masking":{"patterns":["("]}}}`)
			},
			reason: "output masking pattern 1 does not compile",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			infisical := httptest.NewServer(http.HandlerFunc(tc.answer))
			t.Cleanup(infisical.Close)
			previousURL := config.INFISICAL_URL
			config.INFISICAL_URL = infisical.URL
			t.Cleanup(func() { config.INFISICAL_URL = previousURL })
			credentials := session.NewCredentialsManager(resty.New())
			t.Cleanup(credentials.Shutdown)

			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			gatewaySide, platformSide := tlsPipe(t)
			done := make(chan error, 1)
			go func() {
				err := HandlePAMProxy(ctx, gatewaySide, &GatewayPAMConfig{
					SessionId:          "00000000-0000-4000-8000-0000000000ab",
					ResourceType:       session.ResourceTypePostgres,
					ExpiryTime:         time.Now().Add(time.Hour),
					CredentialsManager: credentials,
				}, resty.New(), ProxyModeWebAccess)
				// As the gateway does once the handler returns
				_ = gatewaySide.Close()
				done <- err
			}()

			_ = platformSide.SetDeadline(time.Now().Add(10 * time.Second))
			frame, err := webaccess.ReadFrame(platformSide, webaccess.MaxOutboundFrameBytes)
			require.NoError(t, err)
			require.JSONEq(t, `{"type":"output","data":"Failed to connect: `+tc.reason+`\n","prompt":""}`, string(frame))
			require.Error(t, <-done)
		})
	}
}

// tlsPipe is a TLS connection as the gateway gets one from the platform, and the platform's end of it.
func tlsPipe(t *testing.T) (*tls.Conn, *tls.Conn) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	platformEnd, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	gatewayEnd, err := listener.Accept()
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = gatewayEnd.Close()
		_ = platformEnd.Close()
	})
	gateway := tls.Server(gatewayEnd, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	platform := tls.Client(platformEnd, &tls.Config{InsecureSkipVerify: true})
	return gateway, platform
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
