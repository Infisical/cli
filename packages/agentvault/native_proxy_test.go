package agentvault

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	chproto "github.com/ClickHouse/ch-go/proto"
	mysqlclient "github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"
	mysqlserver "github.com/go-mysql-org/go-mysql/server"
	"github.com/jackc/pgx/v5/pgproto3"
	"golang.org/x/crypto/ssh"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/config"
)

// A proxy behind the real door listener, so tests go through the TLS door the way `connect` does.
func newNativeProxy(t *testing.T, services []*resolvedService) (*proxyServer, *ConnectClient, string) {
	t.Helper()
	key, cert, err := generateRootCa()
	if err != nil {
		t.Fatal(err)
	}
	ps := &proxyServer{transport: newUpstreamTransport(), ca: newCaManager(key, cert)}
	ps.setConfig(ProxyConfig{TrafficPolicy: TrafficPolicyBundleHosts})
	ps.cache = newSessionCache(grantingResolver{services: services}, ps.pollInterval)
	ps.sessionLogs = newSessionLogRecorder("proxy-1", &fakeShipper{})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	door := newDoorListener(ln, proxyDoorTLSConfig(ps.ca), time.Second)
	srv := &http.Server{
		Handler:      http.HandlerFunc(ps.dispatch),
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	go func() { _ = srv.Serve(door) }()
	t.Cleanup(func() {
		ps.cache.closeNative(time.Second)
		_ = srv.Close()
	})

	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return ps, &ConnectClient{ProxyAddr: ln.Addr().String(), SessionToken: "agv_test-token", RootCAs: pool}, ln.Addr().String()
}

func nativeServiceAt(kind, name, addr string) *resolvedService {
	host, port, _ := net.SplitHostPort(addr)
	portNumber, _ := strconv.Atoi(port)
	return &resolvedService{
		id:               "id-" + name,
		name:             name,
		kind:             kind,
		accessBundleName: "bundle",
		native:           &nativeTarget{host: host, port: portNumber, database: "app"},
		credential:       credential{kind: credentialBasic, username: "agent", password: []byte("secret")},
	}
}

func nativeRecords(t *testing.T, ps *proxyServer, want int) []sessionLogRecord {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		ps.sessionLogs.mu.Lock()
		spool := ps.sessionLogs.spools["s1"]
		n := 0
		if spool != nil {
			n = spool.ring.len()
		}
		if n >= want || time.Now().After(deadline) {
			var records []sessionLogRecord
			if spool != nil {
				records = spool.ring.drain(n)
			}
			ps.sessionLogs.mu.Unlock()
			return records
		}
		ps.sessionLogs.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
}

func TestTheDoorServesPlainHTTPAndTLSOnOnePort(t *testing.T) {
	_, client, addr := newNativeProxy(t, nil)

	resp, err := http.Get("http://" + addr + "/_agent-vault/ca")
	if err != nil {
		t.Fatalf("plain request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("plain door answered %d", resp.StatusCode)
	}

	services, err := client.ListNativeServices(context.Background())
	if err != nil || len(services) != 0 {
		t.Fatalf("TLS door: services=%v err=%v", services, err)
	}
}

func TestTheServiceListSaysWhichClickHouseServicesTakeANativeClient(t *testing.T) {
	withNative := nativeServiceAt(serviceKindClickHouse, "events", "127.0.0.1:8123")
	withNative.native.nativePort = 9000
	_, client, _ := newNativeProxy(t, []*resolvedService{
		withNative,
		nativeServiceAt(serviceKindClickHouse, "metrics", "127.0.0.1:8123"),
	})

	services, err := client.ListNativeServices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, svc := range services {
		got[svc.Name] = svc.HasNativePort
	}
	if !got["events"] || got["metrics"] || len(got) != 2 {
		t.Fatalf("hasNativePort by service: %v, want events true and metrics false", got)
	}
}

func TestATLSConnectionIdleLongerThanThePeekIsNotCut(t *testing.T) {
	_, client, _ := newNativeProxy(t, nil)
	conn, err := client.dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	time.Sleep(1500 * time.Millisecond)

	if _, err := io.WriteString(conn, "GET "+NativeServicesPath+" HTTP/1.1\r\nHost: x\r\nProxy-Authorization: "+client.proxyAuthorization()+"\r\n\r\n"); err != nil {
		t.Fatalf("write after idling: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("a TLS connection idle past the peek deadline was cut: %v", err)
	}
	resp.Body.Close()
}

func TestANativeConnectOnThePlainDoorIsRefused(t *testing.T) {
	old := config.INFISICAL_URL
	config.INFISICAL_URL = "https://" + testInfisicalHost + "/api"
	t.Cleanup(func() { config.INFISICAL_URL = old })
	_, client, addr := newNativeProxy(t, []*resolvedService{nativeServiceAt(serviceKindPostgres, "db", "127.0.0.1:1")})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT db"+NativeServiceSuffix+":1 HTTP/1.1\r\nHost: db"+NativeServiceSuffix+":1\r\nProxy-Authorization: "+client.proxyAuthorization()+"\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a plaintext native CONNECT got %d, want 403", resp.StatusCode)
	}
	if got := resp.Header.Get(HeaderError); got != errorCodeTLSRequired {
		t.Fatalf("a plaintext native CONNECT got %s %q, want %q", HeaderError, got, errorCodeTLSRequired)
	}
	if proxyAPIURL() == "" {
		t.Fatal("the test needs an API URL the refusal could leak")
	}
	if got := resp.Header.Get(HeaderAPIURL); got != "" {
		t.Fatalf("a refusal sent before the session was checked named the proxy's Infisical: %q", got)
	}
}

func TestNativeRefusalsHappenBeforeTheTunnel(t *testing.T) {
	missingValues := nativeServiceAt(serviceKindPostgres, "members", "127.0.0.1:1")
	missingValues.personalValuesMissing = true
	badKey := nativeServiceAt(serviceKindSSH, "bastion", "127.0.0.1:1")
	badKey.credential = credential{kind: credentialSSHKey, username: "agent", privateKey: []byte("not a key")}
	_, client, _ := newNativeProxy(t, []*resolvedService{missingValues, badKey})

	for _, tc := range []struct{ service, want string }{
		{"nope", `no database or SSH service named "nope"`},
		{"members", "needs your own username or password"},
		{"bastion", `the SSH key stored on service "bastion" can't be used`},
	} {
		err := client.Probe(context.Background(), tc.service)
		var refused *ProxyRefusedError
		if !errors.As(err, &refused) || refused.Status != http.StatusForbidden || !strings.Contains(refused.Message, tc.want) {
			t.Errorf("probe %s: %v, want a 403 containing %q", tc.service, err, tc.want)
		}
		if refused != nil && (refused.Code != errorCodeServiceRefused || refused.SessionInvalid()) {
			t.Errorf("probe %s: code %q, want %q", tc.service, refused.Code, errorCodeServiceRefused)
		}
	}
}

func TestARefusedConnectionIsRecordedButAProbeIsNot(t *testing.T) {
	missingValues := nativeServiceAt(serviceKindPostgres, "members", "127.0.0.1:1")
	missingValues.personalValuesMissing = true
	ps, client, _ := newNativeProxy(t, []*resolvedService{missingValues})

	_ = client.Probe(context.Background(), "members")
	if records := nativeRecords(t, ps, 0); len(records) != 0 {
		t.Fatalf("a probe was recorded: %+v", records)
	}

	_, err := client.OpenTunnel(context.Background(), "members")
	var refused *ProxyRefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("open: %v, want a refusal", err)
	}
	records := nativeRecords(t, ps, 1)
	if len(records) != 1 || records[0].Decision != decisionBlocked || records[0].Native == nil ||
		!strings.HasPrefix(records[0].Native.Note, `Service "members" needs your own username or password`) {
		t.Fatalf("records = %+v, want one blocked row with the reason", records)
	}
}

func TestAFailedLoginIsRecordedAsAnErrorWithTheReason(t *testing.T) {
	upstream := startFakePostgres(t, "agent", "the-real-password")
	ps, client, _ := newNativeProxy(t, []*resolvedService{nativeServiceAt(serviceKindPostgres, "db", upstream)})

	tunnel, err := client.OpenTunnel(context.Background(), "db")
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	_ = tunnel.SetDeadline(time.Now().Add(5 * time.Second))
	frontend := pgproto3.NewFrontend(tunnel, tunnel)
	frontend.Send(&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersionNumber, Parameters: map[string]string{"user": "whoever"}})
	_ = frontend.Flush()

	records := nativeRecords(t, ps, 1)
	if len(records) != 1 || records[0].Decision != decisionError || records[0].Native == nil ||
		!strings.HasPrefix(records[0].Native.Note, "The proxy couldn't connect to the service: ") {
		t.Fatalf("records = %+v, want one error row with the reason", records)
	}
}

func TestAClientHangingUpIsNotAnError(t *testing.T) {
	for _, err := range []error{io.EOF, io.ErrUnexpectedEOF} {
		if !isClientHangUp(err) {
			t.Errorf("%v read as a failure", err)
		}
	}
	if isClientHangUp(fmt.Errorf("startup failed: %w", io.ErrUnexpectedEOF)) {
		t.Error("a wrapped startup failure read as the client hanging up")
	}
}

func TestANativeServiceNeverMatchesAnHTTPRequest(t *testing.T) {
	svc := nativeServiceAt(serviceKindPostgres, "db", "127.0.0.1:5432")
	svc.hostPattern = "127.0.0.1:5432"
	svc.hostPatterns = parseHostPatterns(svc.hostPattern)
	if bestMatch([]*resolvedService{svc}, "127.0.0.1", "5432") != nil {
		t.Fatal("a database service matched an HTTP request to its host")
	}
}

func TestAnInlineServiceWinsOverABundleServiceOfTheSameName(t *testing.T) {
	bundle := nativeServiceAt(serviceKindPostgres, "db", "10.0.0.1:5432")
	inline := nativeServiceAt(serviceKindPostgres, "db", "10.0.0.2:5432")
	inline.accessBundleName = ""
	if got := findNativeService([]*resolvedService{bundle, inline}, "db"); got != inline {
		t.Fatal("the bundle's service was picked over the session's own")
	}
}

// CockroachDB speaks the Postgres protocol and goes through the same handler, but its rows carry its own type.
func TestPostgresThroughTheProxyLogsInAsTheServiceAccountAndIsRecorded(t *testing.T) {
	for _, kind := range []string{serviceKindPostgres, serviceKindCockroachDB} {
		t.Run(kind, func(t *testing.T) {
			upstream := startFakePostgres(t, "agent", "secret")
			ps, client, _ := newNativeProxy(t, []*resolvedService{nativeServiceAt(kind, "db", upstream)})

			tunnel, err := client.OpenTunnel(context.Background(), "db")
			if err != nil {
				t.Fatal(err)
			}
			defer tunnel.Close()
			_ = tunnel.SetDeadline(time.Now().Add(5 * time.Second))

			frontend := pgproto3.NewFrontend(tunnel, tunnel)
			frontend.Send(&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersionNumber, Parameters: map[string]string{"user": "whoever", "database": "other"}})
			if err := frontend.Flush(); err != nil {
				t.Fatal(err)
			}
			waitFor[*pgproto3.ReadyForQuery](t, frontend)
			frontend.Send(&pgproto3.Query{String: "SELECT 1"})
			if err := frontend.Flush(); err != nil {
				t.Fatal(err)
			}
			waitFor[*pgproto3.ReadyForQuery](t, frontend)
			frontend.Send(&pgproto3.Terminate{})
			_ = frontend.Flush()

			records := nativeRecords(t, ps, 1)
			if len(records) != 1 || records[0].Native == nil || records[0].Native.Statement != "SELECT 1" || records[0].Method != strings.ToUpper(kind) {
				t.Fatalf("records = %+v, want one %s row for SELECT 1", records, strings.ToUpper(kind))
			}
		})
	}
}

func TestSSHExecThroughTheProxyRecordsTheCommandAndItsOutput(t *testing.T) {
	upstream := startFakeSSH(t, "agent", "secret")
	ps, client, _ := newNativeProxy(t, []*resolvedService{nativeServiceAt(serviceKindSSH, "bastion", upstream)})

	tunnel, err := client.OpenTunnel(context.Background(), "bastion")
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()

	sshConn, chans, reqs, err := ssh.NewClientConn(tunnel, "bastion", &ssh.ClientConfig{
		User:            "anyone",
		Auth:            []ssh.AuthMethod{ssh.Password("ignored")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh through the proxy: %v", err)
	}
	client2 := ssh.NewClient(sshConn, chans, reqs)
	defer client2.Close()
	exec := func() ([]byte, error) {
		session, err := client2.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		return session.Output("whoami")
	}
	// PAM's SSH handler can close the channel before it replies to a fast exec, which
	// shows here as EOF or "exec request failed". The connection stays usable, so the exec is tried again on a new
	// channel. One retry still lost it twice in a row within 60 runs with -race -cpu=1, hence a few.
	out, err := exec()
	for attempt := 1; attempt < 5 && err != nil && (errors.Is(err, io.EOF) || strings.Contains(err.Error(), "exec request failed")); attempt++ {
		out, err = exec()
	}
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if strings.TrimSpace(string(out)) != "agent" {
		t.Fatalf("the command ran as %q, want the service account", out)
	}
	_ = client2.Close()

	// The command's row is written when it starts and its output follows in a row of its own.
	var command, output bool
	records := nativeRecords(t, ps, 2)
	for _, record := range records {
		if record.Native == nil {
			continue
		}
		command = command || record.Native.Command == "whoami"
		output = output || strings.Contains(record.Native.Output, "agent")
	}
	if !command || !output {
		t.Fatalf("records = %+v, want a row for whoami and its output", records)
	}
}

func waitFor[T pgproto3.BackendMessage](t *testing.T, frontend *pgproto3.Frontend) T {
	t.Helper()
	for {
		msg, err := frontend.Receive()
		if err != nil {
			t.Fatalf("waiting for %T: %v", *new(T), err)
		}
		if typed, ok := msg.(T); ok {
			return typed
		}
		if errResp, ok := msg.(*pgproto3.ErrorResponse); ok {
			t.Fatalf("server error: %s", errResp.Message)
		}
	}
}

// A Postgres server just big enough for PAM's handler: refuses TLS, asks for a cleartext password, answers a query.
func startFakePostgres(t *testing.T, user, password string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakePostgres(conn, user, password)
		}
	}()
	return ln.Addr().String()
}

func serveFakePostgres(conn net.Conn, user, password string) {
	defer conn.Close()
	backend := pgproto3.NewBackend(conn, conn)
	for {
		startup, err := backend.ReceiveStartupMessage()
		if err != nil {
			return
		}
		if _, isSSL := startup.(*pgproto3.SSLRequest); isSSL {
			_, _ = conn.Write([]byte("N"))
			continue
		}
		msg, ok := startup.(*pgproto3.StartupMessage)
		if !ok || msg.Parameters["user"] != user {
			return
		}
		break
	}
	backend.Send(&pgproto3.AuthenticationCleartextPassword{})
	_ = backend.Flush()
	// The startup is read, so the backend now expects regular messages.
	backend.SetAuthType(pgproto3.AuthTypeCleartextPassword)
	msg, err := backend.Receive()
	if err != nil {
		return
	}
	if pw, ok := msg.(*pgproto3.PasswordMessage); !ok || pw.Password != password {
		backend.Send(&pgproto3.ErrorResponse{Severity: "FATAL", Code: "28P01", Message: "password authentication failed"})
		_ = backend.Flush()
		return
	}
	backend.Send(&pgproto3.AuthenticationOk{})
	backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	_ = backend.Flush()
	for {
		msg, err := backend.Receive()
		if err != nil {
			return
		}
		switch msg.(type) {
		case *pgproto3.Query:
			backend.Send(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")})
			backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
			_ = backend.Flush()
		case *pgproto3.Terminate:
			return
		}
	}
}

// An SSH server that accepts one account by password and answers `whoami` on an exec channel.
func startFakeSSH(t *testing.T, user, password string) string {
	t.Helper()
	hostKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{
		PasswordCallback: func(meta ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if meta.User() == user && string(pw) == password {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
	}
	config.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeSSH(conn, config)
		}
	}()
	return ln.Addr().String()
}

func serveFakeSSH(conn net.Conn, config *ssh.ServerConfig) {
	defer conn.Close()
	server, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	defer server.Close()
	go ssh.DiscardRequests(reqs)
	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			return
		}
		go func() {
			defer channel.Close()
			for req := range requests {
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}
				_ = req.Reply(true, nil)
				command := string(req.Payload[4:])
				if command == "whoami" {
					_, _ = io.Copy(channel, bytes.NewBufferString(server.User()+"\n"))
				}
				// As OpenSSH does: end of output, then the exit status, then close.
				_ = channel.CloseWrite()
				status := make([]byte, 4)
				binary.BigEndian.PutUint32(status, 0)
				_, _ = channel.SendRequest("exit-status", false, status)
				return
			}
		}()
	}
}

// Waits until every database and SSH tunnel the proxy opened has finished, so its last row is written.
func waitNativeDone(t *testing.T, ps *proxyServer) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for ps.nativeTunnels.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the native connection didn't finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func errorRows(records []sessionLogRecord) []sessionLogRecord {
	var out []sessionLogRecord
	for _, record := range records {
		if record.Decision == decisionError {
			out = append(out, record)
		}
	}
	return out
}

// PAM's handlers wrap a client's hang-up as they wrap a server failure, so these must still read as ordinary ends.
func TestAClientThatHangsUpLeavesNoErrorRow(t *testing.T) {
	for _, tc := range []struct {
		name     string
		kind     string
		upstream func(t *testing.T) string
		hangUp   func(t *testing.T, tunnel net.Conn)
	}{
		{"mysql client drops the socket", serviceKindMySQL, startFakeMySQL, func(t *testing.T, tunnel net.Conn) {
			if _, err := mysqlclient.ConnectWithDialer(context.Background(), "tcp", "db", "whoever", "", "",
				func(context.Context, string, string) (net.Conn, error) { return tunnel, nil }); err != nil {
				t.Fatalf("mysql through the proxy: %v", err)
			}
			_ = tunnel.Close()
		}},
		{"postgres client asks for TLS and hangs up", serviceKindPostgres, func(t *testing.T) string { return startFakePostgres(t, "agent", "secret") },
			func(t *testing.T, tunnel net.Conn) {
				sslRequest, _ := (&pgproto3.SSLRequest{}).Encode(nil)
				_, _ = tunnel.Write(sslRequest)
				reply := make([]byte, 1)
				if _, err := io.ReadFull(tunnel, reply); err != nil || reply[0] != 'N' {
					t.Fatalf("SSLRequest reply %q, err %v", reply, err)
				}
				_ = tunnel.Close()
			}},
		{"ssh client rejects the host key", serviceKindSSH, func(t *testing.T) string { return startFakeSSH(t, "agent", "secret") },
			func(t *testing.T, tunnel net.Conn) {
				_, _, _, err := ssh.NewClientConn(tunnel, "bastion", &ssh.ClientConfig{
					User:            "anyone",
					Auth:            []ssh.AuthMethod{ssh.Password("ignored")},
					HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return errors.New("unknown host key") },
					Timeout:         5 * time.Second,
				})
				if err == nil {
					t.Fatal("the SSH client accepted a host key it was told to reject")
				}
				_ = tunnel.Close()
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ps, client, _ := newNativeProxy(t, []*resolvedService{nativeServiceAt(tc.kind, "db", tc.upstream(t))})
			tunnel, err := client.OpenTunnel(context.Background(), "db")
			if err != nil {
				t.Fatal(err)
			}
			_ = tunnel.SetDeadline(time.Now().Add(5 * time.Second))
			tc.hangUp(t, tunnel)

			waitNativeDone(t, ps)
			if rows := errorRows(nativeRecords(t, ps, 0)); len(rows) != 0 {
				t.Fatalf("a client hanging up was recorded as an error: %+v", rows[0].Native)
			}
		})
	}
}

// The server side failing must still be recorded, including when what failed was an EOF from the server.
func TestAServerFailureIsStillAnErrorRow(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		reply      func(conn net.Conn)
	}{
		{"certificate not trusted", "certificate", func(conn net.Conn) {
			key, cert, _ := generateRootCa()
			leaf, _ := newCaManager(key, cert).mintLeaf("127.0.0.1")
			tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{leaf}})
			_ = tlsConn.Handshake()
			_ = tlsConn.Close()
		}},
		{"server hangs up during the TLS handshake", "TLS handshake failed", func(conn net.Conn) { _ = conn.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				if _, err := io.ReadFull(conn, make([]byte, 8)); err != nil {
					return
				}
				_, _ = conn.Write([]byte("S"))
				tc.reply(conn)
			}()

			svc := nativeServiceAt(serviceKindPostgres, "db", ln.Addr().String())
			svc.native.tlsEnabled, svc.native.tlsVerify = true, true
			ps, client, _ := newNativeProxy(t, []*resolvedService{svc})
			tunnel, err := client.OpenTunnel(context.Background(), "db")
			if err != nil {
				t.Fatal(err)
			}
			defer tunnel.Close()

			rows := errorRows(nativeRecords(t, ps, 1))
			if len(rows) != 1 || rows[0].Native == nil || !strings.Contains(rows[0].Native.Note, tc.want) {
				t.Fatalf("records = %+v, want one error row mentioning %q", rows, tc.want)
			}
		})
	}
}

// A session that ends between the lookup and the tunnel opening is refused as an ended session, not as its service.
func TestASessionEndingAsTheTunnelOpensIsRefusedAsAnEndedSession(t *testing.T) {
	ps, client, _ := newNativeProxy(t, nil)
	expired := time.Now().Add(-time.Second)
	ps.cache = newSessionCache(&stubResolver{result: &resolveResult{
		SessionID:  "s1",
		ExpiresAt:  &expired,
		Services:   []*resolvedService{nativeServiceAt(serviceKindPostgres, "db", "127.0.0.1:1")},
		SessionLog: &sessionLogGrant{sessionID: "s1", key: make([]byte, 32)},
	}}, ps.pollInterval)

	_, err := client.OpenTunnel(context.Background(), "db")
	var refused *ProxyRefusedError
	if !errors.As(err, &refused) || !refused.SessionInvalid() {
		t.Fatalf("open: %v, want a session-invalid refusal", err)
	}
	if records := nativeRecords(t, ps, 0); len(records) != 0 {
		t.Fatalf("an ended session was recorded against its service: %+v", records)
	}
}

func TestDatabaseAndSSHTunnelsLeaveDoorSlotsForHTTP(t *testing.T) {
	restore := maxNativeTunnels
	maxNativeTunnels = 1
	t.Cleanup(func() { maxNativeTunnels = restore })

	upstream := startFakePostgres(t, "agent", "secret")
	ps, client, _ := newNativeProxy(t, []*resolvedService{nativeServiceAt(serviceKindPostgres, "db", upstream)})
	first, err := client.OpenTunnel(context.Background(), "db")
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.OpenTunnel(context.Background(), "db")
	var refused *ProxyRefusedError
	if !errors.As(err, &refused) || strings.TrimSpace(refused.Message) != errNativeTunnelsFull.Error() {
		t.Fatalf("second open: %v, want the proxy-wide limit", err)
	}

	_ = first.Close()
	waitNativeDone(t, ps)
	again, err := client.OpenTunnel(context.Background(), "db")
	if err != nil {
		t.Fatalf("open after a tunnel closed: %v", err)
	}
	_ = again.Close()
}

// An upstream MySQL server that accepts agent/secret and answers every command with an empty result.
func startFakeMySQL(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	srv := mysqlserver.NewServer("8.0.11", mysql.DEFAULT_COLLATION_ID, mysql.AUTH_NATIVE_PASSWORD, nil, nil)
	authHandler := mysqlserver.NewInMemoryAuthenticationHandler(mysql.AUTH_NATIVE_PASSWORD)
	if err := authHandler.AddUser("agent", "secret"); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				served, err := srv.NewCustomizedConn(conn, authHandler, quietMySQLHandler{})
				if err != nil {
					return
				}
				for !served.Closed() {
					if served.HandleCommand() != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

type quietMySQLHandler struct{ mysqlserver.EmptyHandler }

func (quietMySQLHandler) UseDB(string) error { return nil }

func hookedNativeService(addr string, hook *serviceHook) *resolvedService {
	svc := nativeServiceAt(serviceKindPostgres, "db", addr)
	svc.hook = hook
	return svc
}

func TestAProbeDoesNotAskTheHookButAConnectionDoes(t *testing.T) {
	fake := newFakeHook(t, answerHook(`{"decision":"allow"}`))
	upstream := startFakePostgres(t, "agent", "secret")
	_, client, _ := newNativeProxy(t, []*resolvedService{hookedNativeService(upstream, fake.hook())})

	if err := client.Probe(context.Background(), "db"); err != nil {
		t.Fatal(err)
	}
	if got := len(fake.calls()); got != 0 {
		t.Fatalf("a probe asked the hook %d times", got)
	}

	tunnel, err := client.OpenTunnel(context.Background(), "db")
	if err != nil {
		t.Fatalf("an allowed connection was refused: %v", err)
	}
	_ = tunnel.Close()
	p := fake.only(t).payload(t)
	host, port, _ := net.SplitHostPort(upstream)
	if p.Request != nil || p.MCP != nil || p.Connection == nil || *p.Connection != (hookPayloadConnection{Host: host, Port: port, Database: "app"}) ||
		p.Service.Type != serviceKindPostgres {
		t.Fatalf("payload = %s", fake.only(t).body)
	}
}

func TestAHookRefusalOfAConnectionReachesConnectAndTheSessionLog(t *testing.T) {
	long := strings.Repeat("<a&b>", 400)
	for _, tc := range []struct {
		name     string
		answer   http.HandlerFunc
		status   int
		code     string
		message  string
		decision string
		note     string
	}{
		{"deny", answerHook(`{"decision":"deny","message":"Ask Ana first.","reason":"after hours"}`), http.StatusForbidden, errorCodeHookDenied,
			"Ask Ana first.", decisionBlocked, "The hook refused this connection: after hours"},
		{"deny without a reason", answerHook(`{"decision":"deny","message":"Ask Ana first."}`), http.StatusForbidden, errorCodeHookDenied,
			"Ask Ana first.", decisionBlocked, "The hook refused this connection: Ask Ana first."},
		{"deny with a long message", answerHook(`{"decision":"deny","message":"` + long + `"}`), http.StatusForbidden, errorCodeHookDenied,
			long[:maxNativeHookMessage], decisionBlocked, ""},
		{"failure", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }, http.StatusServiceUnavailable,
			errorCodeHookFailed, hookFailedConnectionMessage, decisionError, hookFailedConnectionNote},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeHook(t, tc.answer)
			ps, client, _ := newNativeProxy(t, []*resolvedService{hookedNativeService("127.0.0.1:1", fake.hook())})

			_, err := client.OpenTunnel(context.Background(), "db")
			var refused *ProxyRefusedError
			if !errors.As(err, &refused) || refused.Status != tc.status || refused.Code != tc.code || refused.Message != tc.message {
				t.Fatalf("open: %#v", err)
			}
			records := nativeRecords(t, ps, 1)
			if len(records) != 1 || records[0].Decision != tc.decision || records[0].Hook == nil || records[0].Native == nil ||
				(tc.note != "" && records[0].Native.Note != tc.note) {
				t.Fatalf("records = %s", recordJSON(t, records[0]))
			}
		})
	}
}

func TestADatabaseConnectionIsBilledOnceOnItsFirstQuery(t *testing.T) {
	upstream := startFakePostgres(t, "agent", "secret")
	ps, client, _ := newNativeProxy(t, []*resolvedService{nativeServiceAt(serviceKindPostgres, "db", upstream)})
	ps.usage = newUsageReporter(nil, nil)

	tunnel, err := client.OpenTunnel(context.Background(), "db")
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	_ = tunnel.SetDeadline(time.Now().Add(5 * time.Second))

	frontend := pgproto3.NewFrontend(tunnel, tunnel)
	frontend.Send(&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersionNumber, Parameters: map[string]string{"user": "whoever"}})
	if err := frontend.Flush(); err != nil {
		t.Fatal(err)
	}
	waitFor[*pgproto3.ReadyForQuery](t, frontend)
	if n := ps.usage.brokered.Load(); n != 0 {
		t.Fatalf("billed %d before any query", n)
	}
	for _, query := range []string{"SELECT 1", "SELECT 2"} {
		frontend.Send(&pgproto3.Query{String: query})
		if err := frontend.Flush(); err != nil {
			t.Fatal(err)
		}
		waitFor[*pgproto3.ReadyForQuery](t, frontend)
	}
	frontend.Send(&pgproto3.Terminate{})
	_ = frontend.Flush()
	waitNativeDone(t, ps)

	if n := ps.usage.brokered.Load(); n != 1 {
		t.Fatalf("billed %d for one connection with two queries, want 1", n)
	}
}

func TestADatabaseConnectionThatFailsToLogInIsNotBilled(t *testing.T) {
	upstream := startFakePostgres(t, "agent", "the-real-password")
	ps, client, _ := newNativeProxy(t, []*resolvedService{nativeServiceAt(serviceKindPostgres, "db", upstream)})
	ps.usage = newUsageReporter(nil, nil)

	tunnel, err := client.OpenTunnel(context.Background(), "db")
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	_ = tunnel.SetDeadline(time.Now().Add(5 * time.Second))
	frontend := pgproto3.NewFrontend(tunnel, tunnel)
	frontend.Send(&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersionNumber, Parameters: map[string]string{"user": "whoever"}})
	_ = frontend.Flush()

	if records := nativeRecords(t, ps, 1); len(errorRows(records)) != 1 {
		t.Fatalf("records = %+v, want the failed login's error row", records)
	}
	_ = tunnel.Close()
	waitNativeDone(t, ps)
	if n := ps.usage.brokered.Load(); n != 0 {
		t.Fatalf("billed %d for a connection that never logged in", n)
	}
}

func TestANativeConnectionAsksTheHookWhateverItsNarrowing(t *testing.T) {
	for _, tc := range []struct {
		name      string
		narrowing []api.AgentVaultServiceHook
	}{
		{"no narrowing", nil},
		{"narrowing that doesn't fit", []api.AgentVaultServiceHook{{Methods: []string{"GET"}, Paths: []string{"/x"}, Tools: []string{"x"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeHook(t, answerHook(`{"decision":"allow"}`))
			upstream := startFakePostgres(t, "agent", "secret")
			_, client, _ := newNativeProxy(t, []*resolvedService{hookedNativeService(upstream, fake.hook(tc.narrowing...))})

			tunnel, err := client.OpenTunnel(context.Background(), "db")
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			_ = tunnel.Close()
			if got := len(fake.calls()); got != 1 {
				t.Fatalf("hook calls = %d, want 1", got)
			}
		})
	}
}

func TestRedisThroughTheProxyLogsInAsTheServiceAccountAndIsRecorded(t *testing.T) {
	for _, tc := range []struct {
		username string
		wantAuth []string
	}{
		{"agent", []string{"AUTH", "agent", "secret"}},
		// Redis's legacy AUTH takes only a password, which is the default user's.
		{"default", []string{"AUTH", "secret"}},
	} {
		t.Run(tc.username, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			auths := startFakeRedis(t, ln, tc.wantAuth)
			svc := nativeServiceAt(serviceKindRedis, "cache", ln.Addr().String())
			svc.credential.username = tc.username
			ps, client, _ := newNativeProxy(t, []*resolvedService{svc})

			pingThroughRedisTunnel(t, client, "cache", [][]string{{"AUTH", "whoever", "guess"}, {"PING"}})

			select {
			case got := <-auths:
				if strings.Join(got, " ") != strings.Join(tc.wantAuth, " ") {
					t.Fatalf("the server got %q, want %q", got, tc.wantAuth)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the proxy never logged in to the server")
			}
			select {
			case got := <-auths:
				t.Fatalf("the client's AUTH reached the server: %q", got)
			default:
			}

			records := nativeRecords(t, ps, 1)
			if len(records) != 1 || records[0].Native == nil || records[0].Native.Statement != "PING" || records[0].Method != "REDIS" {
				t.Fatalf("records = %+v, want one REDIS row for PING", records)
			}
		})
	}
}

// The proxy's leg to Redis verifies the server against the CA stored on the service, and fails without it.
func TestRedisOverTLSTrustsOnlyTheServicesCA(t *testing.T) {
	key, cert, err := generateRootCa()
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := newCaManager(key, cert).mintLeaf("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))

	for _, tc := range []struct {
		name string
		ca   string
	}{
		{"the service's CA", caPEM},
		{"no CA", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{leaf}})
			if err != nil {
				t.Fatal(err)
			}
			auths := startFakeRedis(t, ln, []string{"AUTH", "agent", "secret"})
			svc := nativeServiceAt(serviceKindRedis, "cache", ln.Addr().String())
			svc.native.tlsEnabled, svc.native.tlsVerify, svc.native.ca = true, true, tc.ca
			ps, client, _ := newNativeProxy(t, []*resolvedService{svc})

			if tc.ca == "" {
				tunnel, err := client.OpenTunnel(context.Background(), "cache")
				if err != nil {
					t.Fatal(err)
				}
				defer tunnel.Close()
				if _, err := tunnel.Write(redisCommand("PING")); err != nil {
					t.Fatal(err)
				}
				rows := errorRows(nativeRecords(t, ps, 1))
				if len(rows) != 1 || rows[0].Native == nil || !strings.Contains(rows[0].Native.Note, "certificate") {
					t.Fatalf("records = %+v, want one error row about the server's certificate", rows)
				}
				select {
				case got := <-auths:
					t.Fatalf("the proxy logged in to a server it couldn't verify: %q", got)
				default:
				}
				return
			}

			pingThroughRedisTunnel(t, client, "cache", [][]string{{"PING"}})
			select {
			case <-auths:
			case <-time.After(5 * time.Second):
				t.Fatal("the proxy never logged in to the server over TLS")
			}
		})
	}
}

// Sends each command through a new tunnel and checks the answer: AUTH is answered by the proxy, PING by the server.
func pingThroughRedisTunnel(t *testing.T, client *ConnectClient, service string, commands [][]string) {
	t.Helper()
	tunnel, err := client.OpenTunnel(context.Background(), service)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tunnel.Close() })
	_ = tunnel.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(tunnel)
	for _, command := range commands {
		if _, err := tunnel.Write(redisCommand(command...)); err != nil {
			t.Fatal(err)
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("%s: %v", command[0], err)
		}
		if want := map[string]string{"AUTH": "+OK\r\n", "PING": "+PONG\r\n"}[command[0]]; line != want {
			t.Fatalf("%s answered %q, want %q", command[0], line, want)
		}
	}
}

func redisCommand(args ...string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, arg := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(arg), arg)
	}
	return []byte(b.String())
}

// A Redis server on ln that reports every AUTH to the channel, accepts only wantAuth, and answers PING only once
// logged in, as a server whose default user is off would.
func startFakeRedis(t *testing.T, ln net.Listener, wantAuth []string) <-chan []string {
	t.Helper()
	t.Cleanup(func() { _ = ln.Close() })
	auths := make(chan []string, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				loggedIn := false
				for {
					command, err := readRedisCommand(reader)
					if err != nil {
						return
					}
					switch strings.ToUpper(command[0]) {
					case "AUTH":
						auths <- command
						if strings.Join(command, " ") != strings.Join(wantAuth, " ") {
							_, _ = conn.Write([]byte("-WRONGPASS invalid username-password pair\r\n"))
							continue
						}
						loggedIn = true
						_, _ = conn.Write([]byte("+OK\r\n"))
					case "PING":
						if !loggedIn {
							_, _ = conn.Write([]byte("-NOAUTH Authentication required.\r\n"))
							continue
						}
						_, _ = conn.Write([]byte("+PONG\r\n"))
					default:
						_, _ = conn.Write([]byte("-ERR unknown command\r\n"))
					}
				}
			}()
		}
	}()
	return auths
}

func readRedisCommand(reader *bufio.Reader) ([]string, error) {
	header, err := reader.ReadString('\n')
	if err != nil {
		return nil, err
	}
	count, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(header, "*")))
	if err != nil || count < 1 {
		return nil, fmt.Errorf("bad command header %q", header)
	}
	command := make([]string, count)
	for i := range command {
		lengthLine, err := reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		length, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(lengthLine, "$")))
		if err != nil {
			return nil, fmt.Errorf("bad bulk length %q", lengthLine)
		}
		arg := make([]byte, length+2)
		if _, err := io.ReadFull(reader, arg); err != nil {
			return nil, err
		}
		command[i] = string(arg[:length])
	}
	return command, nil
}

func TestClickHouseOverHTTPThroughTheProxyLogsInAsTheServiceAccountAndIsRecorded(t *testing.T) {
	type seen struct{ user, key, authorization, queryUser, queryPassword, database, query string }
	requests := make(chan seen, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		requests <- seen{
			r.Header.Get("X-ClickHouse-User"), r.Header.Get("X-ClickHouse-Key"), r.Header.Get("Authorization"),
			q.Get("user"), q.Get("password"), q.Get("database"), q.Get("query"),
		}
		_, _ = io.WriteString(w, "1\n")
	}))
	t.Cleanup(upstream.Close)
	ps, client, _ := newNativeProxy(t, []*resolvedService{nativeServiceAt(serviceKindClickHouse, "events", upstream.Listener.Addr().String())})

	tunnel, err := client.OpenTunnel(context.Background(), "events")
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	_ = tunnel.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := io.WriteString(tunnel, "GET /?query=SELECT+1&user=whoever&password=guess&database=other HTTP/1.1\r\n"+
		"Host: x\r\nX-ClickHouse-User: whoever\r\nX-ClickHouse-Key: guess\r\nAuthorization: Basic d2hvZXZlcjpndWVzcw==\r\n"+
		"Connection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tunnel), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "1\n" {
		t.Fatalf("answered %d %q", resp.StatusCode, body)
	}

	want := seen{user: "agent", key: "secret", database: "app", query: "SELECT 1"}
	if got := <-requests; got != want {
		t.Fatalf("the server got %+v, want only the service's account and database (%+v)", got, want)
	}
	records := nativeRecords(t, ps, 1)
	if len(records) != 1 || records[0].Native == nil || records[0].Native.Statement != "SELECT 1" || records[0].Method != "CLICKHOUSE" {
		t.Fatalf("records = %+v, want one CLICKHOUSE row for SELECT 1", records)
	}
}

func TestAClickHouseServiceWithoutANativePortRefusesANativeClient(t *testing.T) {
	_, client, _ := newNativeProxy(t, []*resolvedService{nativeServiceAt(serviceKindClickHouse, "events", "127.0.0.1:1")})

	tunnel, err := client.OpenTunnel(context.Background(), "events")
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	_ = tunnel.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := tunnel.Write([]byte{0x00}); err != nil {
		t.Fatal(err)
	}
	reply, _ := io.ReadAll(tunnel)
	if !bytes.Contains(reply, []byte("native port")) {
		t.Fatalf("a native client got %q, want ClickHouse's error naming the missing native port", reply)
	}
}

// A native client goes to the service's native port, and its Hello reaches the server with the service's account.
func TestClickHouseNativeClientsLogInAsTheServiceAccountOnItsNativePort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	hellos := make(chan chproto.ClientHello, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := chproto.NewReader(bufio.NewReader(conn))
		code, err := r.UVarInt()
		if err != nil || chproto.ClientCode(code) != chproto.ClientCodeHello {
			return
		}
		var hello chproto.ClientHello
		if hello.Decode(r) == nil {
			hellos <- hello
		}
	}()

	svc := nativeServiceAt(serviceKindClickHouse, "events", "127.0.0.1:1")
	svc.native.nativePort = ln.Addr().(*net.TCPAddr).Port
	_, client, _ := newNativeProxy(t, []*resolvedService{svc})
	tunnel, err := client.OpenTunnel(context.Background(), "events")
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	var b chproto.Buffer
	chproto.ClientHello{
		Name:            "test client",
		Major:           24,
		Minor:           8,
		ProtocolVersion: chproto.Version,
		Database:        "other",
		User:            "whoever",
		Password:        "guess",
	}.Encode(&b)
	if _, err := tunnel.Write(b.Buf); err != nil {
		t.Fatal(err)
	}

	select {
	case hello := <-hellos:
		if hello.User != "agent" || hello.Password != "secret" || hello.Database != "app" {
			t.Fatalf("the server got user %q password %q database %q, want the service's account and database", hello.User, hello.Password, hello.Database)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a native client wasn't sent to the service's native port")
	}
}

// A MySQL client waits for the server's greeting, so only its tunnel opens before the client sends a byte.
func TestOnlyMySQLTunnelsOpenBeforeTheClientSpeaks(t *testing.T) {
	for _, kind := range []string{serviceKindPostgres, serviceKindCockroachDB, serviceKindRedis, serviceKindClickHouse, serviceKindSSH} {
		if !waitsForClient(kind) {
			t.Errorf("%s opens its tunnel before the client speaks, so a port check would log in", kind)
		}
	}
	if waitsForClient(serviceKindMySQL) {
		t.Error("mysql waits for a client that waits for the server")
	}
}

// A hook is asked once per connection and the connection billed once, however many commands follow, and the hook
// is told the service's own type rather than http.
func TestARedisConnectionAsksItsHookAndIsBilledOnce(t *testing.T) {
	fake := newFakeHook(t, answerHook(`{"decision":"allow"}`))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	startFakeRedis(t, ln, []string{"AUTH", "agent", "secret"})
	svc := nativeServiceAt(serviceKindRedis, "cache", ln.Addr().String())
	svc.hook = fake.hook()
	ps, client, _ := newNativeProxy(t, []*resolvedService{svc})
	ps.usage = newUsageReporter(nil, nil)

	pingThroughRedisTunnel(t, client, "cache", [][]string{{"PING"}, {"PING"}, {"PING"}})
	nativeRecords(t, ps, 3)

	var payload struct {
		Service struct {
			Type string `json:"type"`
		} `json:"service"`
	}
	if err := json.Unmarshal(fake.only(t).body, &payload); err != nil || payload.Service.Type != serviceKindRedis {
		t.Fatalf("the hook was told type %q (%v), want redis", payload.Service.Type, err)
	}
	if n := ps.usage.brokered.Load(); n != 1 {
		t.Fatalf("billed %d for one connection with three commands, want 1", n)
	}
}
