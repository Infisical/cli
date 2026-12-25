package worker

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/hashicorp/yamux"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const wait = 5 * time.Second

// A handler that greets with what the resource said first, then sends each line the browser types to the resource
// and shows its answer.
const echoType = "test-echo"

func init() {
	handlers[echoType] = func(ctx context.Context, s *webaccess.Session) error {
		conn, err := s.Dial(ctx)
		if err != nil {
			s.SendSetupFailure(err)
			return err
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		greeting, err := reader.ReadString('\n')
		if err != nil {
			s.SendSetupFailure(err)
			return err
		}
		if err := s.SendReady(fmt.Sprintf("%s as %s@%s:%d", strings.TrimSpace(greeting), s.Credentials.Username, s.Credentials.Host, s.Credentials.Port), "> "); err != nil {
			return err
		}
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-webaccess.ConnDone(conn):
				return s.SendSessionEnd("resource closed the connection")
			case frame, ok := <-s.Inbound:
				if !ok {
					return nil
				}
				if _, err := fmt.Fprintf(conn, "%s\n", frame); err != nil {
					return err
				}
				line, err := reader.ReadString('\n')
				if err != nil {
					return s.SendSessionEnd("resource closed the connection")
				}
				if err := s.SendOutput(strings.TrimSpace(line), "> "); err != nil {
					return err
				}
			}
		}
	}
}

// A handler that, like a driver closing its connection, tells the resource it's leaving once the session ends
const goodbyeType = "test-goodbye"

func init() {
	handlers[goodbyeType] = func(ctx context.Context, s *webaccess.Session) error {
		conn, err := s.Dial(ctx)
		if err != nil {
			s.SendSetupFailure(err)
			return err
		}
		defer conn.Close()
		if err := s.SendReady("ready", "> "); err != nil {
			return err
		}
		for range s.Inbound {
		}
		_, err = io.WriteString(conn, "goodbye\n")
		return err
	}
}

// echoResource stands in for a resource proxy: it greets, then answers each line in upper case.
type echoResource struct {
	served atomic.Int32
	open   atomic.Int32
	// Closed when the gateway ended a connection's context
	ended chan struct{}
	once  sync.Once
}

func newEchoResource() *echoResource {
	return &echoResource{ended: make(chan struct{})}
}

func (r *echoResource) serve(ctx context.Context, conn net.Conn) error {
	r.served.Add(1)
	r.open.Add(1)
	defer r.open.Add(-1)
	go func() {
		<-ctx.Done()
		r.once.Do(func() { close(r.ended) })
	}()

	if _, err := io.WriteString(conn, "hello\n"); err != nil {
		return err
	}
	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return nil
		}
		if strings.TrimSpace(line) == "hang up" {
			return nil
		}
		if _, err := io.WriteString(conn, strings.ToUpper(line)); err != nil {
			return err
		}
	}
}

// inProcess runs the worker on goroutines over in-memory pipes, without a sandbox.
type inProcess struct {
	mu      sync.Mutex
	started int
	kills   []func()
}

func (w *inProcess) launch(string, []string, uint64) (*child, error) {
	fromWorker, workerOut := io.Pipe()
	workerIn, toWorker := io.Pipe()
	stderr, stderrW := io.Pipe()

	done := make(chan error, 1)
	go func() {
		err := serve(stdio{in: workerIn, out: workerOut})
		_ = workerOut.Close()
		_ = stderrW.Close()
		done <- err
	}()

	killed := errors.New("killed")
	kill := func() {
		_ = workerIn.CloseWithError(killed)
		_ = workerOut.CloseWithError(killed)
	}
	w.mu.Lock()
	w.started++
	w.kills = append(w.kills, kill)
	w.mu.Unlock()

	return &child{
		stdin:  toWorker,
		stdout: fromWorker,
		stderr: stderr,
		kill:   func() error { kill(); return nil },
		wait: func() error {
			err := <-done
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		},
	}, nil
}

func (w *inProcess) killAll() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, kill := range w.kills {
		kill()
	}
}

func newInProcessSupervisor(t *testing.T) (*Supervisor, *inProcess) {
	t.Helper()
	w := &inProcess{}
	s := NewSupervisor(Options{Executable: "unused"})
	s.launch = w.launch
	s.checkSandbox = false
	t.Cleanup(s.Close)
	return s, w
}

func startEchoSession(t *testing.T, s *Supervisor, resource *echoResource) *webaccesstest.Harness {
	t.Helper()
	return webaccesstest.Start(t, webaccesstest.Config{
		Init: webaccess.Init{ResourceName: "echo", AccountType: echoType},
		Gateway: func(ctx context.Context, tunnel net.Conn) error {
			return s.Serve(ctx, tunnel, SessionConfig{
				SessionID:    "00000000-0000-4000-8000-000000000001",
				ResourceType: echoType,
				ExpiresAt:    time.Now().Add(time.Hour),
				Account:      Account{Username: "alice", Host: "db.internal", Port: 5432},
				ServeConn:    resource.serve,
			})
		},
	})
}

func TestSupportedResourceTypes(t *testing.T) {
	for _, resourceType := range []string{
		session.ResourceTypePostgres, session.ResourceTypeMysql, session.ResourceTypeMssql,
		session.ResourceTypeClickhouse, session.ResourceTypeSnowflake, session.ResourceTypeRedis, session.ResourceTypeSSH,
	} {
		assert.True(t, Supports(resourceType), resourceType)
	}
	for _, resourceType := range []string{session.ResourceTypeWindows, session.ResourceTypeKubernetes, session.ResourceTypeAwsIam, "unknown"} {
		assert.False(t, Supports(resourceType), resourceType)
	}
}

func TestSessionRunsInTheWorker(t *testing.T) {
	s, _ := newInProcessSupervisor(t)
	resource := newEchoResource()
	h := startEchoSession(t, s, resource)

	assert.Equal(t, "hello as alice@db.internal:5432", h.Expect(webaccess.TerminalReady, wait).String("data"))
	h.SendRaw([]byte("select 1"))
	assert.Equal(t, "SELECT 1", h.Expect(webaccess.TerminalOutput, wait).String("data"))
	assert.EqualValues(t, 1, resource.served.Load())

	h.Close()
	require.NoError(t, h.WaitClosed(wait))
	select {
	case <-resource.ended:
	case <-time.After(wait):
		t.Fatal("closing the tunnel didn't end the resource connection")
	}
	require.Eventually(t, func() bool { return resource.open.Load() == 0 }, wait, 10*time.Millisecond)
}

func TestSessionEndsOnlyOnceItsResourceConnectionsHaveEnded(t *testing.T) {
	s, _ := newInProcessSupervisor(t)
	resource := newEchoResource()
	var recorded atomic.Bool
	h := webaccesstest.Start(t, webaccesstest.Config{
		Init: webaccess.Init{ResourceName: "echo", AccountType: echoType},
		Gateway: func(ctx context.Context, tunnel net.Conn) error {
			return s.Serve(ctx, tunnel, SessionConfig{
				SessionID:    "00000000-0000-4000-8000-000000000001",
				ResourceType: echoType,
				ExpiresAt:    time.Now().Add(time.Hour),
				ServeConn: func(ctx context.Context, conn net.Conn) error {
					err := resource.serve(ctx, conn)
					// A proxy records the last of its connection's output as the connection ends, and the gateway
					// closes the recording once the session ends
					time.Sleep(200 * time.Millisecond)
					recorded.Store(true)
					return err
				},
			})
		},
	})
	h.Expect(webaccess.TerminalReady, wait)

	h.Close()
	require.NoError(t, h.WaitClosed(wait))
	assert.True(t, recorded.Load(), "the session ended while its resource connection was still recording")
}

func TestResourceConnectionReportsAPassedDeadlineAsNetConnDoes(t *testing.T) {
	s, _ := newInProcessSupervisor(t)
	resource := newEchoResource()
	timedOut := make(chan error, 1)
	h := webaccesstest.Start(t, webaccesstest.Config{
		Init: webaccess.Init{ResourceName: "echo", AccountType: echoType},
		Gateway: func(ctx context.Context, tunnel net.Conn) error {
			return s.Serve(ctx, tunnel, SessionConfig{
				SessionID:    "00000000-0000-4000-8000-000000000001",
				ResourceType: echoType,
				ExpiresAt:    time.Now().Add(time.Hour),
				ServeConn: func(ctx context.Context, conn net.Conn) error {
					// The Redis proxy polls with a short read deadline and keeps going when it passes
					_ = conn.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
					_, err := conn.Read(make([]byte, 1))
					timedOut <- err
					_ = conn.SetReadDeadline(time.Time{})
					return resource.serve(ctx, conn)
				},
			})
		},
	})

	select {
	case err := <-timedOut:
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	case <-time.After(wait):
		t.Fatal("the read deadline never passed")
	}
	h.Expect(webaccess.TerminalReady, wait)
	h.SendRaw([]byte("still here"))
	assert.Equal(t, "STILL HERE", h.Expect(webaccess.TerminalOutput, wait).String("data"))
}

func TestSessionEndLetsTheWorkerCloseItsConnectionsFirst(t *testing.T) {
	s, _ := newInProcessSupervisor(t)
	connected := make(chan struct{})
	heard := make(chan string, 1)
	h := webaccesstest.Start(t, webaccesstest.Config{
		Init: webaccess.Init{ResourceName: "goodbye", AccountType: goodbyeType},
		Gateway: func(ctx context.Context, tunnel net.Conn) error {
			return s.Serve(ctx, tunnel, SessionConfig{
				SessionID:    "00000000-0000-4000-8000-000000000001",
				ResourceType: goodbyeType,
				ExpiresAt:    time.Now().Add(time.Hour),
				ServeConn: func(ctx context.Context, conn net.Conn) error {
					close(connected)
					line, err := bufio.NewReader(conn).ReadString('\n')
					if ctx.Err() != nil {
						err = ctx.Err()
					}
					heard <- fmt.Sprintf("%q %v", line, err)
					return nil
				},
			})
		},
	})
	h.Expect(webaccess.TerminalReady, wait)
	// The worker reports ready once it sent the connection, which the gateway may not have taken yet
	select {
	case <-connected:
	case <-time.After(wait):
		t.Fatal("the worker's connection never reached the resource")
	}

	h.Close()
	require.NoError(t, h.WaitClosed(wait))
	select {
	case got := <-heard:
		assert.Equal(t, `"goodbye\n" <nil>`, got)
	case <-time.After(wait):
		t.Fatal("the resource connection never ended")
	}
}

func TestSessionsShareOneWorker(t *testing.T) {
	s, w := newInProcessSupervisor(t)
	first, second := newEchoResource(), newEchoResource()
	a := startEchoSession(t, s, first)
	b := startEchoSession(t, s, second)
	a.Expect(webaccess.TerminalReady, wait)
	b.Expect(webaccess.TerminalReady, wait)

	a.SendRaw([]byte("from a"))
	b.SendRaw([]byte("from b"))
	assert.Equal(t, "FROM A", a.Expect(webaccess.TerminalOutput, wait).String("data"))
	assert.Equal(t, "FROM B", b.Expect(webaccess.TerminalOutput, wait).String("data"))
	assert.EqualValues(t, 1, first.served.Load())
	assert.EqualValues(t, 1, second.served.Load())
	assert.Equal(t, 1, w.started)
}

// A driver learns that the resource dropped an idle connection without reading from it.
func TestResourceClosingAConnectionReachesTheDriver(t *testing.T) {
	s, _ := newInProcessSupervisor(t)
	h := startEchoSession(t, s, newEchoResource())
	h.Expect(webaccess.TerminalReady, wait)

	h.SendRaw([]byte("hang up"))
	assert.Equal(t, "resource closed the connection", h.Expect(webaccess.TerminalSessionEnd, wait).String("reason"))
	require.NoError(t, h.WaitClosed(wait))
}

func TestWorkerExitEndsItsSessionsAndTheNextSessionRestartsIt(t *testing.T) {
	s, w := newInProcessSupervisor(t)
	h := startEchoSession(t, s, newEchoResource())
	h.Expect(webaccess.TerminalReady, wait)

	w.killAll()
	_ = h.WaitClosed(wait)
	require.True(t, h.Closed())

	next := startEchoSession(t, s, newEchoResource())
	next.Expect(webaccess.TerminalReady, wait)
	assert.Equal(t, 2, w.started)
}

func TestWorkerThatCannotStartFailsTheSessionWithAReason(t *testing.T) {
	s := NewSupervisor(Options{Executable: "unused"})
	s.launch = func(string, []string, uint64) (*child, error) {
		return nil, errors.New("no sandbox here")
	}
	h := startEchoSession(t, s, newEchoResource())

	msg := h.Expect(webaccess.TerminalOutput, wait)
	assert.Contains(t, msg.String("data"), "Failed to connect: failed to start the PAM web access worker: no sandbox here")
	require.Error(t, h.WaitClosed(wait))
	assert.False(t, s.Available())
}

func TestWorkerThatCannotRestartIsNoLongerAdvertised(t *testing.T) {
	s, w := newInProcessSupervisor(t)
	require.True(t, s.Available())

	s.mu.Lock()
	p := s.current
	s.mu.Unlock()
	working := s.launch
	s.launch = func(string, []string, uint64) (*child, error) {
		return nil, errors.New("no sandbox here")
	}
	w.killAll()
	require.Eventually(t, func() bool { return !p.running() }, wait, 10*time.Millisecond)

	_, err := s.acquire()
	require.Error(t, err)
	assert.False(t, s.Available())

	// A heartbeat after the retry backoff starts it again
	s.launch = working
	s.mu.Lock()
	s.retryAt = time.Time{}
	s.mu.Unlock()
	assert.True(t, s.Available())
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func TestWorkerThatCannotSandboxItselfSaysWhyOnce(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() { log.Logger = previous })

	s := NewSupervisor(Options{Executable: "unused"})
	// As the worker does when the kernel refuses its seccomp filter: it logs why, then exits
	s.launch = func(string, []string, uint64) (*child, error) {
		stdout, stdoutW := io.Pipe()
		_ = stdoutW.Close()
		return &child{
			stdin:  nopWriteCloser{io.Discard},
			stdout: stdout,
			stderr: io.NopCloser(strings.NewReader(`{"level":"error","error":"failed to install the seccomp filter: function not implemented","message":"Failed to sandbox the PAM web access worker"}` + "\n")),
			kill:   func() error { return nil },
			wait:   func() error { return errors.New("exit status 1") },
		}, nil
	}
	t.Cleanup(s.Close)

	// One check per heartbeat, each after the retry backoff
	for range 3 {
		assert.False(t, s.Available())
		s.mu.Lock()
		s.retryAt = time.Time{}
		s.mu.Unlock()
	}

	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	require.Len(t, lines, 1, logs.String())
	assert.Contains(t, lines[0], `"level":"warn"`)
	assert.Contains(t, lines[0], "the PAM web access worker exited: failed to install the seccomp filter: function not implemented")
}

func TestGatewayWithTooLittleMemoryLeavesBrowserSessionsToInfisical(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() { log.Logger = previous })

	s, _ := newInProcessSupervisor(t)
	var limits []uint64
	launchInProcess := s.launch
	s.launch = func(exe string, env []string, memoryLimit uint64) (*child, error) {
		limits = append(limits, memoryLimit)
		return launchInProcess(exe, env, memoryLimit)
	}
	setMemory := func(memory uint64) {
		s.mu.Lock()
		s.machineMemory = func() uint64 { return memory }
		s.retryAt = time.Time{}
		s.mu.Unlock()
	}

	// One check per heartbeat, each after the retry backoff
	for range 3 {
		setMemory(128 << 20)
		assert.False(t, s.Available())
	}
	assert.Empty(t, limits)
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	require.Len(t, lines, 1, logs.String())
	assert.Contains(t, lines[0], `"level":"info"`)
	assert.Contains(t, lines[0], "will be run by Infisical, because the gateway has 128 MiB of memory and needs 512 MiB to run them itself")

	// A session sent here anyway is refused with the reason
	h := startEchoSession(t, s, newEchoResource())
	msg := h.Expect(webaccess.TerminalOutput, wait)
	assert.Contains(t, msg.String("data"), "Failed to connect: the gateway has 128 MiB of memory and needs 512 MiB to run browser sessions")
	require.Error(t, h.WaitClosed(wait))

	setMemory(512 << 20)
	assert.True(t, s.Available())
	assert.Equal(t, []uint64{256 << 20}, limits)
}

func TestIdleWorkerStopsAndStartsAgainForTheNextSession(t *testing.T) {
	s, w := newInProcessSupervisor(t)
	s.idleTimeout = 50 * time.Millisecond
	h := startEchoSession(t, s, newEchoResource())
	h.Expect(webaccess.TerminalReady, wait)

	// A session keeps it running past the idle timeout
	time.Sleep(200 * time.Millisecond)
	h.SendRaw([]byte("still here"))
	assert.Equal(t, "STILL HERE", h.Expect(webaccess.TerminalOutput, wait).String("data"))

	h.Close()
	require.NoError(t, h.WaitClosed(wait))
	require.Eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.current == nil
	}, wait, 10*time.Millisecond)

	next := startEchoSession(t, s, newEchoResource())
	next.Expect(webaccess.TerminalReady, wait)
	assert.Equal(t, 2, w.started)
	assert.True(t, s.Available())
}

// stuckWriter stands in for the pipe to a worker that stopped reading it, once stuck is set.
type stuckWriter struct {
	io.WriteCloser
	stuck  *atomic.Bool
	killed <-chan struct{}
}

func (w stuckWriter) Write(b []byte) (int, error) {
	if w.stuck.Load() {
		<-w.killed
		return 0, io.ErrClosedPipe
	}
	return w.WriteCloser.Write(b)
}

func TestWorkerThatStopsAnsweringIsRestarted(t *testing.T) {
	s, w := newInProcessSupervisor(t)
	s.livenessInterval = 50 * time.Millisecond
	s.livenessTimeout = 200 * time.Millisecond
	var stuck atomic.Bool
	s.launch = func(exe string, env []string, memoryLimit uint64) (*child, error) {
		c, err := w.launch(exe, env, memoryLimit)
		if err != nil {
			return nil, err
		}
		killed := make(chan struct{})
		var once sync.Once
		kill := c.kill
		c.kill = func() error {
			once.Do(func() { close(killed) })
			return kill()
		}
		c.stdin = stuckWriter{WriteCloser: c.stdin, stuck: &stuck, killed: killed}
		return c, nil
	}

	resource := newEchoResource()
	h := startEchoSession(t, s, resource)
	h.Expect(webaccess.TerminalReady, wait)

	// One that answers is left alone
	time.Sleep(10 * s.livenessInterval)
	h.SendRaw([]byte("still here"))
	assert.Equal(t, "STILL HERE", h.Expect(webaccess.TerminalOutput, wait).String("data"))

	stuck.Store(true)
	_ = h.WaitClosed(wait)
	stuck.Store(false)

	next := startEchoSession(t, s, resource)
	next.Expect(webaccess.TerminalReady, wait)
	w.mu.Lock()
	defer w.mu.Unlock()
	assert.Equal(t, 2, w.started)
}

func TestUnknownResourceTypeFailsTheSession(t *testing.T) {
	s, _ := newInProcessSupervisor(t)
	h := webaccesstest.Start(t, webaccesstest.Config{
		Init: webaccess.Init{ResourceName: "mongo", AccountType: "mongodb"},
		Gateway: func(ctx context.Context, tunnel net.Conn) error {
			return s.Serve(ctx, tunnel, SessionConfig{ResourceType: "mongodb", ServeConn: newEchoResource().serve})
		},
	})
	h.WaitClosed(wait)
	assert.True(t, h.Closed())
}

// The worker can only reach the proxies of sessions the gateway gave it.
func TestDialForAnotherChannelIsRefused(t *testing.T) {
	s, _ := newInProcessSupervisor(t)
	gatewayEnd, workerEnd := net.Pipe()
	gatewayMux, err := yamux.Client(gatewayEnd, muxConfig())
	require.NoError(t, err)
	workerMux, err := yamux.Server(workerEnd, muxConfig())
	require.NoError(t, err)
	t.Cleanup(func() { gatewayMux.Close(); workerMux.Close() })
	go s.acceptDials(&process{mux: gatewayMux})

	resource := newEchoResource()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.channels["known"] = &channel{ctx: ctx, serve: resource.serve, slots: make(chan struct{}, 1)}

	dial := func(channelID string) *yamux.Stream {
		stream, err := workerMux.OpenStream()
		require.NoError(t, err)
		require.NoError(t, writeJSONFrame(stream, header{Kind: kindDial, Dial: &dialRequest{ChannelID: channelID}}))
		return stream
	}

	refused := dial("unknown")
	_ = refused.SetReadDeadline(time.Now().Add(wait))
	_, err = refused.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)

	served := dial("known")
	_ = served.SetReadDeadline(time.Now().Add(wait))
	greeting, err := bufio.NewReader(served).ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, "hello\n", greeting)

	// One connection is this channel's limit
	overLimit := dial("known")
	_ = overLimit.SetReadDeadline(time.Now().Add(wait))
	_, err = overLimit.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)
}

func TestProbeRefusesAWorkerThatEscapedItsSandbox(t *testing.T) {
	probe, err := newSandboxProbe()
	require.NoError(t, err)
	defer probe.close()

	blocked := helloResponse{NetworkError: "operation not permitted", FileError: "operation not permitted"}
	assert.NoError(t, probe.verify(blocked))

	assert.ErrorContains(t, probe.verify(helloResponse{FileError: "denied"}), "could open network connections")
	assert.ErrorContains(t, probe.verify(helloResponse{NetworkError: "denied"}), "could read this machine's files")

	// The worker's word isn't enough when the gateway saw the connection arrive
	conn, err := net.Dial("tcp", probe.addr())
	require.NoError(t, err)
	conn.Close()
	require.Eventually(t, probe.reached.Load, wait, 10*time.Millisecond)
	assert.ErrorContains(t, probe.verify(blocked), "could open network connections")
}

func TestUnsandboxedWorkerFailsItsProbe(t *testing.T) {
	w := &inProcess{}
	s := NewSupervisor(Options{Executable: "unused"})
	s.launch = w.launch
	t.Cleanup(s.Close)

	s.mu.Lock()
	_, err := s.ensureLocked()
	s.mu.Unlock()
	assert.ErrorContains(t, err, "sandbox isn't working")
	assert.False(t, s.Available())
}

func TestRelayLogLineKeepsLevelAndFields(t *testing.T) {
	assert.NotPanics(t, func() {
		relayLogLine([]byte(`{"level":"warn","sessionId":"s1","time":"2026-12-16T00:00:00Z","message":"hello"}` + "\n"))
		relayLogLine([]byte("panic: not json\n"))
		relayLogLine([]byte(`{"level":"nonsense"}`))
	})
}
