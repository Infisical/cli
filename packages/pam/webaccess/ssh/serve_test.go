package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	sshproxy "github.com/Infisical/infisical-merge/packages/pam/handlers/ssh"
	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"golang.org/x/crypto/ssh"
)

const step = 5 * time.Second

// fakeServer is an SSH server with a tiny line-based shell, so tests can see exactly what the handler requests.
type fakeServer struct {
	config      *ssh.ServerConfig
	rejectPty   bool
	rejectShell bool
	// Channel types the server tries to open towards the client once the shell starts
	reverseChannels []string

	mu             sync.Mutex
	users          []string
	pty            ptyRequest
	requestTypes   []string
	windowChanges  []windowChangeRequest
	commands       []string
	reverseResults map[string]error
	closed         chan struct{}
	closeOnce      sync.Once
}

func newFakeServer(t *testing.T) *fakeServer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeServer{closed: make(chan struct{}), reverseResults: map[string]error{}}
	f.config = &ssh.ServerConfig{
		NoClientAuth: true,
		NoClientAuthCallback: func(meta ssh.ConnMetadata) (*ssh.Permissions, error) {
			f.mu.Lock()
			f.users = append(f.users, meta.User())
			f.mu.Unlock()
			return nil, nil
		},
	}
	f.config.AddHostKey(signer)
	return f
}

func (f *fakeServer) requirePassword(user, password string) {
	f.config.NoClientAuth = false
	f.config.NoClientAuthCallback = nil
	f.config.PasswordCallback = func(meta ssh.ConnMetadata, given []byte) (*ssh.Permissions, error) {
		if meta.User() == user && string(given) == password {
			return nil, nil
		}
		return nil, errors.New("denied")
	}
}

func (f *fakeServer) serve(conn net.Conn) {
	defer f.closeOnce.Do(func() { close(f.closed) })
	defer conn.Close()
	serverConn, channels, requests, err := ssh.NewServerConn(conn, f.config)
	if err != nil {
		return
	}
	defer serverConn.Close()
	go ssh.DiscardRequests(requests)
	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			newChannel.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		channel, channelRequests, err := newChannel.Accept()
		if err != nil {
			continue
		}
		go f.session(serverConn, channel, channelRequests)
	}
}

func (f *fakeServer) dial() func(ctx context.Context) (net.Conn, error) {
	return webaccess.PipeDial(context.Background(), func(_ context.Context, conn net.Conn) error {
		f.serve(conn)
		return nil
	}, nil)
}

func (f *fakeServer) listen(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go f.serve(conn)
		}
	}()
	return listener.Addr().String()
}

func (f *fakeServer) session(serverConn *ssh.ServerConn, channel ssh.Channel, requests <-chan *ssh.Request) {
	for req := range requests {
		f.mu.Lock()
		f.requestTypes = append(f.requestTypes, req.Type)
		f.mu.Unlock()
		switch req.Type {
		case "pty-req":
			var pty ptyRequest
			_ = ssh.Unmarshal(req.Payload, &pty)
			f.mu.Lock()
			f.pty = pty
			f.mu.Unlock()
			_ = req.Reply(!f.rejectPty, nil)
		case "shell":
			_ = req.Reply(!f.rejectShell, nil)
			if !f.rejectShell {
				for _, channelType := range f.reverseChannels {
					reverse, _, err := serverConn.OpenChannel(channelType, nil)
					if reverse != nil {
						reverse.Close()
					}
					f.mu.Lock()
					f.reverseResults[channelType] = err
					f.mu.Unlock()
				}
				go f.shell(channel)
			}
		case "window-change":
			var size windowChangeRequest
			_ = ssh.Unmarshal(req.Payload, &size)
			f.mu.Lock()
			f.windowChanges = append(f.windowChanges, size)
			f.mu.Unlock()
			fmt.Fprintf(channel, "size %d %d\r\n", size.Rows, size.Columns)
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func (f *fakeServer) shell(channel ssh.Channel) {
	defer channel.Close()
	fmt.Fprint(channel, "$ ")
	var line []byte
	buf := make([]byte, 1024)
	for {
		n, err := channel.Read(buf)
		for _, b := range buf[:n] {
			if b == 0x15 || b == 0x03 {
				line = line[:0]
				continue
			}
			if b != '\r' && b != '\n' {
				line = append(line, b)
				continue
			}
			command := string(line)
			line = line[:0]
			f.mu.Lock()
			f.commands = append(f.commands, command)
			f.mu.Unlock()
			switch {
			case strings.HasPrefix(command, "echo "):
				fmt.Fprintf(channel, "%s\r\n", strings.TrimPrefix(command, "echo "))
			case strings.HasPrefix(command, "err "):
				fmt.Fprintf(channel.Stderr(), "%s\r\n", strings.TrimPrefix(command, "err "))
			case command == "split":
				_, _ = channel.Write([]byte("euro \xe2\x82"))
				time.Sleep(200 * time.Millisecond)
				_, _ = channel.Write([]byte("\xac done\r\n"))
			case command == "big":
				_, _ = channel.Write([]byte(strings.Repeat("x", 100_000) + "\r\n"))
			case command == "invalid":
				_, _ = channel.Write([]byte("bad \xe2\x82A\r\n"))
			case command == "exit":
				fmt.Fprint(channel, "bye\r\n")
				_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				return
			default:
				fmt.Fprintf(channel, "unknown: %s\r\n", command)
			}
			fmt.Fprint(channel, "$ ")
		}
		if err != nil {
			return
		}
	}
}

func (f *fakeServer) snapshot() (users []string, pty ptyRequest, requestTypes []string, sizes []windowChangeRequest, commands []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.users...), f.pty, append([]string(nil), f.requestTypes...),
		append([]windowChangeRequest(nil), f.windowChanges...), append([]string(nil), f.commands...)
}

func start(t *testing.T, dial func(ctx context.Context) (net.Conn, error)) *webaccesstest.Harness {
	t.Helper()
	return webaccesstest.Start(t, webaccesstest.Config{
		ResourceType: session.ResourceTypeSSH,
		Init:         webaccess.Init{ResourceName: "web-server", AccountType: "ssh"},
		Credentials:  &session.PAMCredentials{Username: "alice"},
		Dial:         dial,
		Handler:      Serve,
	})
}

func startReady(t *testing.T, dial func(ctx context.Context) (net.Conn, error)) *webaccesstest.Harness {
	t.Helper()
	h := start(t, dial)
	ready := h.Expect(webaccess.TerminalReady, step)
	if ready.String("data") != "Connected to web-server as alice\r\n" {
		t.Fatalf("ready data = %q", ready.String("data"))
	}
	return h
}

func input(h *webaccesstest.Harness, data string) {
	h.Send(map[string]string{"type": "input", "data": data})
}

// waitOutput collects output until it contains want, and returns everything collected.
func waitOutput(t *testing.T, h *webaccesstest.Harness, want string) string {
	t.Helper()
	var got strings.Builder
	h.WaitFor(func(m webaccesstest.Message) bool {
		if m.Type() != webaccess.TerminalOutput {
			t.Fatalf("unexpected message %v", m)
		}
		got.WriteString(m.String("data"))
		return strings.Contains(got.String(), want)
	}, step)
	return got.String()
}

func TestServeReadyMessageAndPty(t *testing.T) {
	f := newFakeServer(t)
	h := start(t, f.dial())
	ready := h.Expect(webaccess.TerminalReady, step)
	if len(ready) != 3 || ready.String("data") != "Connected to web-server as alice\r\n" || ready["prompt"] != "" {
		t.Fatalf("ready = %v", ready)
	}
	waitOutput(t, h, "$ ")

	users, pty, requestTypes, _, _ := f.snapshot()
	if len(users) != 1 || users[0] != "alice" {
		t.Fatalf("users = %v", users)
	}
	want := ptyRequest{Term: "xterm-256color", Columns: 80, Rows: 24, Width: 640, Height: 480, Modelist: "\x00"}
	if pty != want {
		t.Fatalf("pty = %+v, want %+v", pty, want)
	}
	if strings.Join(requestTypes, ",") != "pty-req,shell" {
		t.Fatalf("requests = %v", requestTypes)
	}
}

func TestServeInputAndOutput(t *testing.T) {
	f := newFakeServer(t)
	h := startReady(t, f.dial())
	msg := h.Next(step)
	if len(msg) != 3 || msg.Type() != "output" || msg["prompt"] != "" || msg.String("data") != "$ " {
		t.Fatalf("output message shape = %v", msg)
	}

	input(h, "echo hello world\r")
	out := waitOutput(t, h, "hello world\r\n")
	if !strings.HasPrefix(out, "hello world\r\n") {
		t.Fatalf("output = %q", out)
	}

	input(h, "echo <tag> & \"quoted\" \x1b[1m\r")
	waitOutput(t, h, "<tag> & \"quoted\" \x1b[1m\r\n")
}

func TestServeStderrBecomesOutput(t *testing.T) {
	f := newFakeServer(t)
	h := startReady(t, f.dial())
	waitOutput(t, h, "$ ")
	input(h, "err something failed\r")
	waitOutput(t, h, "something failed\r\n")
}

func TestServeMultibyteSplitAcrossChunks(t *testing.T) {
	f := newFakeServer(t)
	h := startReady(t, f.dial())
	waitOutput(t, h, "$ ")

	input(h, "split\r")
	var chunks []string
	h.WaitFor(func(m webaccesstest.Message) bool {
		chunks = append(chunks, m.String("data"))
		return strings.Contains(strings.Join(chunks, ""), "done\r\n")
	}, step)
	joined := strings.Join(chunks, "")
	if !strings.Contains(joined, "euro € done\r\n") {
		t.Fatalf("output = %q", joined)
	}
	for _, chunk := range chunks {
		if strings.ContainsRune(chunk, utf8.RuneError) || !utf8.ValidString(chunk) {
			t.Fatalf("a chunk carries a broken character: %q", chunk)
		}
	}
	if len(chunks) < 2 {
		t.Fatalf("the server's two writes arrived as one message, so the split was not exercised: %q", chunks)
	}

	input(h, "echo é\U0001F600世\r")
	waitOutput(t, h, "é\U0001F600世\r\n")
}

func TestServeInvalidBytesBecomeReplacementCharacters(t *testing.T) {
	f := newFakeServer(t)
	h := startReady(t, f.dial())
	waitOutput(t, h, "$ ")
	input(h, "invalid\r")
	waitOutput(t, h, "bad �A\r\n")
}

func TestServeLargeOutput(t *testing.T) {
	f := newFakeServer(t)
	h := startReady(t, f.dial())
	waitOutput(t, h, "$ ")
	input(h, "big\r")
	out := waitOutput(t, h, "\r\n$ ")
	if strings.Count(out, "x") != 100_000 {
		t.Fatalf("got %d bytes of output", strings.Count(out, "x"))
	}
}

func TestServeResize(t *testing.T) {
	f := newFakeServer(t)
	h := startReady(t, f.dial())
	waitOutput(t, h, "$ ")

	h.Send(map[string]string{"type": "resize", "data": `{"rows":30,"cols":100}`})
	waitOutput(t, h, "size 30 100\r\n")

	for _, invalid := range []string{"not json", "null", "", `{"rows":30`} {
		h.Send(map[string]string{"type": "resize", "data": invalid})
	}
	h.Send(map[string]string{"type": "resize", "data": `{"rows":"40","cols":120.7}`})
	waitOutput(t, h, "size 40 120\r\n")

	_, _, _, sizes, _ := f.snapshot()
	want := []windowChangeRequest{{Columns: 100, Rows: 30}, {Columns: 120, Rows: 40}}
	if len(sizes) != len(want) || sizes[0] != want[0] || sizes[1] != want[1] {
		t.Fatalf("window changes = %+v, want %+v", sizes, want)
	}
}

func TestServeIgnoresInvalidMessages(t *testing.T) {
	f := newFakeServer(t)
	h := startReady(t, f.dial())
	waitOutput(t, h, "$ ")

	for _, raw := range []string{
		`not json`, `null`, `[]`, `{"type":"query","data":"echo no\r"}`, `{"type":"input"}`,
		`{"type":"input","data":5}`, `{"TYPE":"input","DATA":"echo no\r"}`, `{"type":"control","data":"QUIT"}`,
		`{"type":"control","data":"exit"}`,
	} {
		h.SendRaw([]byte(raw))
	}
	input(h, "echo still here\r")
	out := waitOutput(t, h, "still here\r\n")
	if strings.Contains(out, "no\r\n") {
		t.Fatalf("an invalid message reached the shell: %q", out)
	}
	_, _, _, _, commands := f.snapshot()
	if len(commands) != 1 || commands[0] != "echo still here" {
		t.Fatalf("commands = %q", commands)
	}
}

func TestServeQuitEndsWithoutSessionEnd(t *testing.T) {
	f := newFakeServer(t)
	h := startReady(t, f.dial())
	waitOutput(t, h, "$ ")

	h.Send(map[string]string{"type": "control", "data": "quit"})
	for _, msg := range h.Drain(step) {
		if msg.Type() == webaccess.TerminalSessionEnd {
			t.Fatalf("quit sent a session_end, which the platform sends itself: %v", msg)
		}
	}
	if err := h.WaitClosed(step); err != nil {
		t.Fatalf("handler error = %v", err)
	}
	select {
	case <-f.closed:
	case <-time.After(step):
		t.Fatal("the SSH connection stayed open after quit")
	}
}

func TestServeShellExitEndsWithoutSessionEnd(t *testing.T) {
	f := newFakeServer(t)
	h := startReady(t, f.dial())
	waitOutput(t, h, "$ ")

	input(h, "exit\r")
	var out strings.Builder
	for _, msg := range h.Drain(step) {
		if msg.Type() != webaccess.TerminalOutput {
			t.Fatalf("unexpected message after exit: %v", msg)
		}
		out.WriteString(msg.String("data"))
	}
	if out.String() != "bye\r\n" {
		t.Fatalf("output before the shell closed = %q", out.String())
	}
	if err := h.WaitClosed(step); err != nil {
		t.Fatalf("handler error = %v", err)
	}
}

func TestServeConnectionLostEndsWithoutSessionEnd(t *testing.T) {
	var conns []net.Conn
	var mu sync.Mutex
	f := newFakeServer(t)
	dial := webaccess.PipeDial(context.Background(), func(_ context.Context, conn net.Conn) error {
		mu.Lock()
		conns = append(conns, conn)
		mu.Unlock()
		f.serve(conn)
		return nil
	}, nil)
	h := startReady(t, dial)
	waitOutput(t, h, "$ ")

	mu.Lock()
	conns[0].Close()
	mu.Unlock()
	for _, msg := range h.Drain(step) {
		if msg.Type() != webaccess.TerminalOutput {
			t.Fatalf("unexpected message after the connection dropped: %v", msg)
		}
	}
	if err := h.WaitClosed(step); err != nil {
		t.Fatalf("handler error = %v", err)
	}
}

func TestServeTunnelCloseClosesTheConnection(t *testing.T) {
	f := newFakeServer(t)
	h := startReady(t, f.dial())
	waitOutput(t, h, "$ ")
	h.Close()
	select {
	case <-f.closed:
	case <-time.After(step):
		t.Fatal("the SSH connection stayed open after the platform closed the tunnel")
	}
}

func expectSetupFailure(t *testing.T, h *webaccesstest.Harness, contains string) {
	t.Helper()
	msgs := h.Drain(step)
	if len(msgs) != 1 {
		t.Fatalf("messages = %v", msgs)
	}
	data := msgs[0].String("data")
	if msgs[0].Type() != webaccess.TerminalOutput || !strings.HasPrefix(data, "Failed to connect: ") ||
		!strings.HasSuffix(data, "\n") || !strings.Contains(data, contains) {
		t.Fatalf("setup failure message = %v", msgs[0])
	}
	if err := h.WaitClosed(step); err == nil {
		t.Fatal("the handler returned no error for a failed setup")
	}
}

func TestServeSetupFailures(t *testing.T) {
	t.Run("dial fails", func(t *testing.T) {
		h := start(t, func(context.Context) (net.Conn, error) { return nil, errors.New("no route to resource") })
		expectSetupFailure(t, h, "no route to resource")
	})
	t.Run("authentication refused", func(t *testing.T) {
		f := newFakeServer(t)
		f.requirePassword("alice", "secret")
		h := start(t, f.dial())
		expectSetupFailure(t, h, "unable to authenticate")
	})
	t.Run("pty refused", func(t *testing.T) {
		f := newFakeServer(t)
		f.rejectPty = true
		h := start(t, f.dial())
		expectSetupFailure(t, h, "unable to request a pseudo-terminal")
	})
	t.Run("shell refused", func(t *testing.T) {
		f := newFakeServer(t)
		f.rejectShell = true
		h := start(t, f.dial())
		expectSetupFailure(t, h, "could not start shell")
	})
	t.Run("connection closes during setup", func(t *testing.T) {
		h := start(t, func(context.Context) (net.Conn, error) {
			client, server := net.Pipe()
			server.Close()
			return client, nil
		})
		expectSetupFailure(t, h, "")
	})
}

// Opening the SSH connection must touch nothing but s.Dial: no agent, X11 or port forwarding the server could use to
// reach the gateway host, and no second connection.
func TestServeOpensNothingButTheDialedShell(t *testing.T) {
	f := newFakeServer(t)
	f.reverseChannels = []string{"auth-agent@openssh.com", "x11", "forwarded-tcpip", "direct-tcpip", "session"}
	var dials atomic.Int32
	inner := f.dial()
	h := startReady(t, func(ctx context.Context) (net.Conn, error) {
		dials.Add(1)
		return inner(ctx)
	})
	waitOutput(t, h, "$ ")
	h.Send(map[string]string{"type": "resize", "data": `{"rows":10,"cols":20}`})
	waitOutput(t, h, "size 10 20\r\n")

	if dials.Load() != 1 {
		t.Fatalf("dials = %d", dials.Load())
	}
	f.mu.Lock()
	for _, channelType := range f.reverseChannels {
		if f.reverseResults[channelType] == nil {
			t.Errorf("the client accepted a %s channel from the server", channelType)
		}
	}
	f.mu.Unlock()
	_, _, requestTypes, _, _ := f.snapshot()
	if strings.Join(requestTypes, ",") != "pty-req,shell,window-change" {
		t.Fatalf("the client sent requests beyond the shell's: %v", requestTypes)
	}
}

func proxyDial(t *testing.T, target string, recording *eventLog, blocked []*regexp.Regexp) func(ctx context.Context) (net.Conn, error) {
	t.Helper()
	proxy := sshproxy.NewSSHProxy(sshproxy.SSHProxyConfig{
		TargetAddr:             target,
		AuthMethod:             "password",
		InjectUsername:         "alice",
		InjectPassword:         "secret",
		SessionID:              "00000000-0000-4000-8000-000000000001",
		SessionLogger:          recording,
		BlockedCommandPatterns: blocked,
	})
	return webaccesstest.DialVia(proxy.HandleConnection)
}

func TestServeThroughTheGatewayProxy(t *testing.T) {
	f := newFakeServer(t)
	f.requirePassword("alice", "secret")
	recording := newEventLog()
	h := startReady(t, proxyDial(t, f.listen(t), recording, nil))
	waitOutput(t, h, "$ ")

	input(h, "echo through the proxy\r")
	waitOutput(t, h, "through the proxy\r\n")
	h.Send(map[string]string{"type": "resize", "data": `{"rows":50,"cols":132}`})
	waitOutput(t, h, "size 50 132\r\n")

	_, pty, _, sizes, _ := f.snapshot()
	if pty.Term != "xterm-256color" || pty.Rows != 24 || pty.Columns != 80 {
		t.Fatalf("pty through the proxy = %+v", pty)
	}
	if len(sizes) != 1 || sizes[0] != (windowChangeRequest{Columns: 132, Rows: 50}) {
		t.Fatalf("window changes through the proxy = %+v", sizes)
	}

	h.Send(map[string]string{"type": "control", "data": "quit"})
	if err := h.WaitClosed(step); err != nil {
		t.Fatalf("handler error = %v", err)
	}

	deadline := time.Now().Add(step)
	for !recorded(recording, "echo through the proxy") {
		if time.Now().After(deadline) {
			t.Fatalf("the recording has no input event for the command: %+v", recording.snapshot())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func recorded(recording *eventLog, text string) bool {
	return recordedEvent(recording, func(e session.SessionEvent) bool {
		return e.EventType == session.SessionEventInput && strings.Contains(string(e.Data), text)
	})
}

// eventLog wraps the harness's recording so a test can read the events while the proxy may still write them.
type eventLog struct {
	*webaccesstest.RecordingLogger
	mu     sync.Mutex
	events []session.SessionEvent
}

func newEventLog() *eventLog {
	return &eventLog{RecordingLogger: &webaccesstest.RecordingLogger{}}
}

func (l *eventLog) LogSessionEvent(event session.SessionEvent) error {
	l.mu.Lock()
	l.events = append(l.events, event)
	l.mu.Unlock()
	return l.RecordingLogger.LogSessionEvent(event)
}

func (l *eventLog) snapshot() []session.SessionEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]session.SessionEvent(nil), l.events...)
}

func recordedEvent(recording *eventLog, match func(session.SessionEvent) bool) bool {
	for _, event := range recording.snapshot() {
		if match(event) {
			return true
		}
	}
	return false
}

func TestServeCommandBlockingThroughTheGatewayProxy(t *testing.T) {
	f := newFakeServer(t)
	f.requirePassword("alice", "secret")
	recording := newEventLog()
	h := startReady(t, proxyDial(t, f.listen(t), recording, []*regexp.Regexp{regexp.MustCompile(`rm\s+-rf`)}))
	waitOutput(t, h, "$ ")

	input(h, "echo rm -rf /\r")
	waitOutput(t, h, "[BLOCKED] Command not permitted")
	input(h, "echo allowed\r")
	waitOutput(t, h, "allowed\r\n")

	_, _, _, _, commands := f.snapshot()
	for _, command := range commands {
		if strings.Contains(command, "rm -rf") {
			t.Fatalf("the blocked command reached the server: %q", commands)
		}
	}
	deadline := time.Now().Add(step)
	for !recordedEvent(recording, func(e session.SessionEvent) bool { return e.Blocked }) {
		if time.Now().After(deadline) {
			t.Fatal("the recording has no blocked event")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
