package pamwebaccess

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	sshproxy "github.com/Infisical/infisical-merge/packages/pam/handlers/ssh"
	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	sshwebaccess "github.com/Infisical/infisical-merge/packages/pam/webaccess/ssh"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/worker/workertest"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// Matches e2e/pam/testdata/ssh-server/entrypoint.sh
const (
	sshWebAccessUser     = "testuser"
	sshWebAccessPassword = "testpass"
)

func sshWebAccessStartServer(t *testing.T) string {
	t.Helper()
	ctr := startContainer(t, testcontainers.ContainerRequest{
		FromDockerfile: testcontainers.FromDockerfile{
			Context:    "../pam/testdata/ssh-server",
			Dockerfile: "Dockerfile",
		},
		ExposedPorts: []string{"22/tcp"},
		WaitingFor: wait.ForAll(
			wait.ForListeningPort("22/tcp"),
			wait.ForLog("Server listening"),
		).WithStartupTimeout(startupTimeout),
	})
	return fmt.Sprintf("%s:%d", ctr.Host, ctr.Port("22/tcp"))
}

// sshWebAccessRecording wraps the harness's recording so a test can read the events while the proxy may still
// write them.
type sshWebAccessRecording struct {
	*webaccesstest.RecordingLogger
	mu     sync.Mutex
	events []session.SessionEvent
}

func (r *sshWebAccessRecording) LogSessionEvent(event session.SessionEvent) error {
	r.mu.Lock()
	r.events = append(r.events, event)
	r.mu.Unlock()
	return r.RecordingLogger.LogSessionEvent(event)
}

func (r *sshWebAccessRecording) waitFor(t *testing.T, what string, match func(session.SessionEvent) bool) {
	t.Helper()
	found := func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, event := range r.events {
			if match(event) {
				return true
			}
		}
		return false
	}
	deadline := time.Now().Add(stepTimeout)
	for !found() {
		if time.Now().After(deadline) {
			r.mu.Lock()
			defer r.mu.Unlock()
			t.Fatalf("the recording has no %s: %+v", what, r.events)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

type sshWebAccessSession struct {
	t         *testing.T
	h         *webaccesstest.Harness
	recording *sshWebAccessRecording
	output    strings.Builder
}

func sshWebAccessStart(t *testing.T, target string, blocked []*regexp.Regexp) *sshWebAccessSession {
	t.Helper()
	recording := &sshWebAccessRecording{RecordingLogger: &webaccesstest.RecordingLogger{}}
	proxy := sshproxy.NewSSHProxy(sshproxy.SSHProxyConfig{
		TargetAddr:             target,
		AuthMethod:             "password",
		InjectUsername:         sshWebAccessUser,
		InjectPassword:         sshWebAccessPassword,
		SessionID:              "00000000-0000-4000-8000-000000000001",
		SessionLogger:          recording,
		BlockedCommandPatterns: blocked,
	})
	h := workertest.Start(t, webaccesstest.Config{
		ResourceType: session.ResourceTypeSSH,
		Init:         webaccess.Init{ResourceName: "e2e-ssh", AccountType: "ssh"},
		// The platform knows only the username; the proxy injects the password
		Credentials: &session.PAMCredentials{Username: sshWebAccessUser},
		Proxy:       proxy.HandleConnection,
		Handler:     sshwebaccess.Serve,
	})
	ready := h.Expect(webaccess.TerminalReady, stepTimeout)
	require.Equal(t, "Connected to e2e-ssh as testuser\r\n", ready.String("data"))
	require.Equal(t, "", ready["prompt"])
	s := &sshWebAccessSession{t: t, h: h, recording: recording}
	// A command typed before the shell's first prompt is recorded as plain input rather than on its line
	s.waitOutput("$ ")
	return s
}

func (s *sshWebAccessSession) input(data string) {
	s.h.Send(map[string]string{"type": "input", "data": data})
}

// waitOutput reads output until want appears and returns the output since the previous wait.
func (s *sshWebAccessSession) waitOutput(want string) string {
	s.t.Helper()
	start := s.output.Len()
	s.h.WaitFor(func(m webaccesstest.Message) bool {
		require.Equal(s.t, webaccess.TerminalOutput, m.Type(), "unexpected message %v", m)
		require.Len(s.t, m, 3, "output message shape %v", m)
		s.output.WriteString(m.String("data"))
		return strings.Contains(s.output.String()[start:], want)
	}, stepTimeout)
	return s.output.String()[start:]
}

// run types a command and waits for marker, which the command prints from an expression so the shell's echo of the
// typed line cannot match it.
func (s *sshWebAccessSession) run(command, marker string) string {
	s.t.Helper()
	s.input(command + "\r")
	return s.waitOutput(marker)
}

// expectEndWithoutSessionEnd checks the handler returned on its own and left session_end to the platform.
func (s *sshWebAccessSession) expectEndWithoutSessionEnd() {
	s.t.Helper()
	for _, msg := range s.h.Drain(stepTimeout) {
		require.NotEqual(s.t, webaccess.TerminalSessionEnd, msg.Type(), "the gateway sent a session_end: %v", msg)
	}
	require.NoError(s.t, s.h.WaitClosed(stepTimeout))
}

func TestSSHWebAccess(t *testing.T) {
	target := sshWebAccessStartServer(t)

	t.Run("commands, terminal and recording", func(t *testing.T) {
		s := sshWebAccessStart(t, target, nil)

		out := s.run(`echo "hello $((40+2))"`, "hello 42")
		require.Contains(t, out, "hello 42\r\n")

		s.run(`echo "TERM=$TERM user=$(id -un) SIZE=$(stty size)" | tr = :`, "SIZE:24 80")
		require.Contains(t, s.output.String(), "TERM:xterm-256color user:testuser")

		s.h.Send(map[string]string{"type": "resize", "data": `{"rows":33,"cols":101}`})
		s.run(`echo "NOW $(stty size)" | tr N n`, "nOW 33 101")

		s.h.Send(map[string]string{"type": "resize", "data": "not json"})
		s.h.Send(map[string]string{"type": "resize", "data": "null"})
		s.run(`echo "STILL $(stty size)" | tr S s`, "sTILL 33 101")

		out = s.run(`ls /no/such/path; echo "rc $((1+1))"`, "rc 2")
		require.Contains(t, out, "No such file or directory")

		out = s.run(`printf '\342\202\254 \360\237\230\200 \344\270\226\n'; echo "mb $((2+3))"`, "mb 5")
		require.Contains(t, out, "€ \U0001F600 世\r\n")

		out = s.run(`echo "<b> & \"q\" $((7*6))"`, `<b> & "q" 42`)
		require.Contains(t, out, `<b> & "q" 42`)

		s.input("exit\r")
		s.expectEndWithoutSessionEnd()

		for _, command := range []string{`echo "hello $((40+2))"`, `echo "NOW $(stty size)" | tr N n`, "exit"} {
			s.recording.waitFor(t, "record of "+command, func(e session.SessionEvent) bool {
				return e.Command == command
			})
		}
		s.recording.waitFor(t, "output of the first command", func(e session.SessionEvent) bool {
			return e.EventType == session.SessionEventOutput && string(e.Data) == "hello 42"
		})
		s.recording.waitFor(t, "multibyte output", func(e session.SessionEvent) bool {
			return string(e.Data) == "\u20ac \U0001F600 \u4e16"
		})
	})

	t.Run("multibyte character split across writes", func(t *testing.T) {
		s := sshWebAccessStart(t, target, nil)
		s.input(`printf 'split \342\202'; sleep 0.5; printf '\254 end%s\n' "$((3*3))"` + "\r")
		var chunks []string
		start := s.output.Len()
		s.h.WaitFor(func(m webaccesstest.Message) bool {
			data := m.String("data")
			chunks = append(chunks, data)
			s.output.WriteString(data)
			return strings.Contains(s.output.String()[start:], "end9")
		}, stepTimeout)
		require.Contains(t, s.output.String()[start:], "split € end9")
		for _, chunk := range chunks {
			require.True(t, utf8.ValidString(chunk), "invalid UTF-8 in %q", chunk)
			require.NotContains(t, chunk, "�", "a chunk carries a broken character")
		}
		s.h.Send(map[string]string{"type": "control", "data": "quit"})
		s.expectEndWithoutSessionEnd()
	})

	t.Run("quit during a running command", func(t *testing.T) {
		s := sshWebAccessStart(t, target, nil)
		s.run(`echo "go $((1+1))"; sleep 60`, "go 2")
		started := time.Now()
		s.h.Send(map[string]string{"type": "control", "data": "quit"})
		s.expectEndWithoutSessionEnd()
		require.Less(t, time.Since(started), 10*time.Second)
	})

	t.Run("ctrl-c interrupts a command", func(t *testing.T) {
		s := sshWebAccessStart(t, target, nil)
		s.run(`echo "wait $((2+2))"; sleep 60`, "wait 4")
		s.input("\x03")
		s.run(`echo "back $((5+5))"`, "back 10")
		s.h.Send(map[string]string{"type": "control", "data": "quit"})
		s.expectEndWithoutSessionEnd()
	})

	t.Run("connection killed server-side", func(t *testing.T) {
		s := sshWebAccessStart(t, target, nil)
		s.run(`echo "pid $((6+1))"`, "pid 7")
		// The shell's parent is the user's sshd session process, so this drops the SSH connection
		s.input("kill -9 $PPID\r")
		s.expectEndWithoutSessionEnd()
	})

	t.Run("command blocking still applies", func(t *testing.T) {
		s := sshWebAccessStart(t, target, []*regexp.Regexp{regexp.MustCompile(`touch\s+/tmp/blocked`)})
		s.input("touch /tmp/blocked-marker\r")
		s.waitOutput("[BLOCKED] Command not permitted")
		out := s.run(`ls /tmp/blocked-marker; echo "after $((4+4))"`, "after 8")
		require.Contains(t, out, "No such file or directory")

		s.recording.waitFor(t, "blocked event", func(e session.SessionEvent) bool {
			return e.Blocked && strings.Contains(string(e.Data), "[BLOCKED] Command not permitted")
		})
		s.recording.waitFor(t, "record of the blocked command", func(e session.SessionEvent) bool {
			return e.Command == "touch /tmp/blocked-marker"
		})
		s.h.Send(map[string]string{"type": "control", "data": "quit"})
		s.expectEndWithoutSessionEnd()
	})

	t.Run("several sessions at once", func(t *testing.T) {
		sessions := make([]*sshWebAccessSession, 3)
		for i := range sessions {
			sessions[i] = sshWebAccessStart(t, target, nil)
		}
		for i, s := range sessions {
			s.run(fmt.Sprintf(`echo "n%d $((%d*100))"`, i, i+1), fmt.Sprintf("n%d %d", i, (i+1)*100))
		}
		for _, s := range sessions {
			s.h.Send(map[string]string{"type": "control", "data": "quit"})
			s.expectEndWithoutSessionEnd()
		}
	})
}

func TestSSHWebAccessWrongPassword(t *testing.T) {
	target := sshWebAccessStartServer(t)
	proxy := sshproxy.NewSSHProxy(sshproxy.SSHProxyConfig{
		TargetAddr:     target,
		AuthMethod:     "password",
		InjectUsername: sshWebAccessUser,
		InjectPassword: "wrong",
		SessionID:      "00000000-0000-4000-8000-000000000001",
		SessionLogger:  &webaccesstest.RecordingLogger{},
	})
	h := workertest.Start(t, webaccesstest.Config{
		ResourceType: session.ResourceTypeSSH,
		Init:         webaccess.Init{ResourceName: "e2e-ssh", AccountType: "ssh"},
		Credentials:  &session.PAMCredentials{Username: sshWebAccessUser},
		Proxy:        proxy.HandleConnection,
		Handler:      sshwebaccess.Serve,
	})
	msg := h.Expect(webaccess.TerminalOutput, stepTimeout)
	require.True(t, strings.HasPrefix(msg.String("data"), "Failed to connect: "), "got %v", msg)
	requireSetupFailed(t, h)
}
