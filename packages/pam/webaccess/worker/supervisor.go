package worker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/hashicorp/yamux"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

const (
	defaultMemoryLimit = 1 << 30
	// The worker gets half of the gateway's memory, and one session reading the largest results in four tabs at once
	// takes it near 200 MiB. A worker over its limit is restarted, ending every session it runs, so a gateway with less
	// memory than this runs no worker and Infisical keeps running its browser sessions.
	minGatewayMemory = 512 << 20
	helloTimeout     = 20 * time.Second
	// A data explorer session holds at most 20 tabs, each with a connection or two
	maxDialsPerSession = 64
	maxStartBackoff    = time.Minute
	initReadTimeout    = 5 * time.Second
	// How long a session that ended gives the worker to close its resource connections, as a client leaving does
	connsGracePeriod = 5 * time.Second
	// How much longer it waits for the connections it then closes to record what they still hold
	connsDrainTimeout = 5 * time.Second
	// An idle worker holds tens of MB, and starting one takes well under a second
	defaultIdleTimeout = 5 * time.Minute
	// How often the gateway checks that its worker still answers, and how long an answer may take
	defaultLivenessInterval = 15 * time.Second
	defaultLivenessTimeout  = 10 * time.Second
)

type Options struct {
	// The binary to start the worker from; the running one when empty
	Executable string
	// The most memory the worker may use before the gateway restarts it, ending its sessions. When zero, 1 GiB, or
	// half of this machine's or container's memory limit when that is lower. With less memory than minGatewayMemory,
	// the worker doesn't start.
	MemoryLimit uint64
}

type SessionConfig struct {
	SessionID    string
	ResourceType string
	ExpiresAt    time.Time
	Account      Account
	// The account's Max Rows Returned, which ServeConn enforces. Drivers page by it where the resource can't say
	// that rows were held back.
	MaxRowsReturned int
	// ServeConn serves one connection a driver opened to the resource, the way the resource's proxy serves a CLI
	// client. It returns when the connection ends.
	ServeConn func(ctx context.Context, conn net.Conn) error
}

// Supervisor runs the gateway's one worker process, starting it when a session needs it and again after it exits.
type Supervisor struct {
	opts Options
	// Replaced by tests that run the worker in-process, where nothing is sandboxed
	launch           func(exe string, env []string, memoryLimit uint64) (*child, error)
	machineMemory    func() uint64
	checkSandbox     bool
	idleTimeout      time.Duration
	livenessInterval time.Duration
	livenessTimeout  time.Duration

	mu        sync.Mutex
	current   *process
	lastErr   error
	failures  int
	retryAt   time.Time
	reported  string
	sessions  int
	idleTimer *time.Timer

	available atomic.Bool

	channelsMu sync.Mutex
	channels   map[string]*channel
}

func NewSupervisor(opts Options) *Supervisor {
	return &Supervisor{
		opts:             opts,
		launch:           launch,
		machineMemory:    machineMemoryLimit,
		checkSandbox:     true,
		idleTimeout:      defaultIdleTimeout,
		livenessInterval: defaultLivenessInterval,
		livenessTimeout:  defaultLivenessTimeout,
		channels:         map[string]*channel{},
	}
}

type process struct {
	child    *child
	mux      *yamux.Session
	exited   chan struct{}
	exitErr  error
	stopping atomic.Bool

	// Until the worker has started, its log lines are held back rather than relayed, so a worker that can't start
	// on this machine doesn't repeat itself at every retry, and what it said explains the failure instead.
	logMu     sync.Mutex
	started   bool
	heldLogs  [][]byte
	lastError string
	output    string
	logsDone  chan struct{}
}

func (p *process) running() bool {
	select {
	case <-p.exited:
		return false
	default:
		return !p.mux.IsClosed()
	}
}

type channel struct {
	ctx   context.Context
	serve func(ctx context.Context, conn net.Conn) error
	slots chan struct{}
	conns sync.WaitGroup
}

// Available starts the worker if it isn't running and reports whether this gateway can run browser sessions.
// The gateway advertises the capability only while it can, so the platform keeps running them itself otherwise.
func (s *Supervisor) Available() bool {
	if s.available.Load() {
		return true
	}
	s.mu.Lock()
	_, err := s.ensureLocked()
	s.mu.Unlock()
	if err != nil {
		s.mu.Lock()
		if s.reported != err.Error() {
			s.reported = err.Error()
			var lowMemory *lowMemoryError
			if errors.As(err, &lowMemory) {
				log.Info().Msgf("Browser sessions to PAM resources through this gateway will be run by Infisical, because the gateway has %d MiB of memory and needs %d MiB to run them itself", lowMemory.memory>>20, minGatewayMemory>>20)
			} else {
				log.Warn().Err(err).Msg("Browser sessions to PAM resources through this gateway will be run by Infisical, because the gateway can't isolate them on this machine")
			}
		}
		s.mu.Unlock()
		return false
	}
	return true
}

// Close stops the worker, ending every browser session it runs.
func (s *Supervisor) Close() {
	s.mu.Lock()
	p := s.current
	s.current = nil
	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	s.mu.Unlock()
	if p != nil {
		p.stop()
	}
}

func (s *Supervisor) acquire() (*process, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.ensureLocked()
	if err != nil {
		return nil, err
	}
	s.sessions++
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	return p, nil
}

func (s *Supervisor) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions--
	if s.sessions == 0 {
		s.armIdleTimerLocked()
	}
}

func (s *Supervisor) armIdleTimerLocked() {
	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	s.idleTimer = time.AfterFunc(s.idleTimeout, func() {
		s.mu.Lock()
		p := s.current
		if s.sessions > 0 || p == nil {
			s.mu.Unlock()
			return
		}
		s.current = nil
		s.mu.Unlock()
		log.Debug().Msg("Stopping the idle PAM web access worker")
		p.stop()
	})
}

func (p *process) stop() {
	p.stopping.Store(true)
	// Killed first: closing the mux waits for a write to the worker in progress, which a stuck worker may never read
	_ = p.child.kill()
	if p.mux != nil {
		_ = p.mux.Close()
	}
}

// Serve runs one browser session in the worker, relaying its frames over the tunnel, and returns when either side
// ends it or ctx is done. The tunnel is closed on return.
func (s *Supervisor) Serve(ctx context.Context, tunnel net.Conn, cfg SessionConfig) error {
	defer tunnel.Close()

	p, err := s.acquire()
	if err != nil {
		// Read what the platform already sent, so closing the tunnel can't reset it before the reason arrives
		_ = tunnel.SetReadDeadline(time.Now().Add(initReadTimeout))
		_, _ = webaccess.ReadFrame(tunnel, webaccess.MaxInboundFrameBytes)
		if writeErr := webaccess.WriteSetupFailure(tunnel, err); writeErr != nil {
			log.Debug().Err(writeErr).Str("sessionId", cfg.SessionID).Msg("Failed to send the web access setup failure")
		}
		return err
	}
	defer s.release()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	channelID, err := randomID()
	if err != nil {
		return err
	}
	ch := &channel{ctx: ctx, serve: cfg.ServeConn, slots: make(chan struct{}, maxDialsPerSession)}
	s.channelsMu.Lock()
	s.channels[channelID] = ch
	s.channelsMu.Unlock()
	defer func() {
		s.channelsMu.Lock()
		delete(s.channels, channelID)
		s.channelsMu.Unlock()
		// The caller closes the session's recording once this returns, and a proxy records the last of its
		// connection's output only as that connection ends
		drained := make(chan struct{})
		go func() {
			ch.conns.Wait()
			close(drained)
		}()
		// The worker sends the resource what a client leaving would, such as Redis's QUIT, before it closes
		select {
		case <-drained:
			return
		case <-time.After(connsGracePeriod):
			log.Debug().Str("sessionId", cfg.SessionID).Msg("Closing PAM web access resource connections the worker left open")
		}
		cancel()
		select {
		case <-drained:
		case <-time.After(connsDrainTimeout):
			log.Warn().Str("sessionId", cfg.SessionID).Msg("PAM web access resource connections didn't end in time, so the recording may miss their last events")
		}
	}()

	stream, err := p.mux.OpenStream()
	if err != nil {
		return fmt.Errorf("failed to reach the PAM web access worker: %w", err)
	}
	defer stream.Close()

	err = writeJSONFrame(stream, header{Kind: kindSession, Session: &sessionRequest{
		ChannelID:       channelID,
		SessionID:       cfg.SessionID,
		ResourceType:    cfg.ResourceType,
		ExpiresAt:       cfg.ExpiresAt,
		Account:         cfg.Account,
		MaxRowsReturned: cfg.MaxRowsReturned,
	}})
	if err != nil {
		return fmt.Errorf("failed to start the session in the PAM web access worker: %w", err)
	}

	copied := make(chan error, 2)
	go func() {
		_, err := io.Copy(stream, tunnel)
		copied <- err
	}()
	go func() {
		_, err := io.Copy(tunnel, stream)
		copied <- err
	}()

	select {
	case err = <-copied:
	case <-ctx.Done():
	case <-p.exited:
		err = errors.New("the PAM web access worker exited")
	}

	// Either side stopping ends the session, and closing both unblocks the other copy
	_ = tunnel.Close()
	_ = stream.SetDeadline(time.Now())
	_ = stream.Close()
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, yamux.ErrStreamClosed) {
		err = nil
	}
	return err
}

func (s *Supervisor) ensureLocked() (*process, error) {
	if p := s.current; p != nil && p.running() {
		return p, nil
	}
	s.current = nil
	if time.Now().Before(s.retryAt) {
		return nil, s.lastErr
	}

	p, err := s.start()
	if err != nil {
		s.failures++
		s.lastErr = err
		s.retryAt = time.Now().Add(min(time.Duration(1<<min(s.failures, 6))*time.Second, maxStartBackoff))
		s.available.Store(false)
		return nil, err
	}
	s.failures = 0
	s.lastErr = nil
	s.reported = ""
	s.current = p
	s.available.Store(true)
	if s.sessions == 0 {
		s.armIdleTimerLocked()
	}
	return p, nil
}

type lowMemoryError struct {
	memory uint64
}

func (e *lowMemoryError) Error() string {
	return fmt.Sprintf("the gateway has %d MiB of memory and needs %d MiB to run browser sessions", e.memory>>20, minGatewayMemory>>20)
}

func (s *Supervisor) memoryLimit() (uint64, error) {
	if s.opts.MemoryLimit > 0 {
		return s.opts.MemoryLimit, nil
	}
	machine := s.machineMemory()
	if machine == 0 || machine/2 >= defaultMemoryLimit {
		return defaultMemoryLimit, nil
	}
	if machine < minGatewayMemory {
		return 0, &lowMemoryError{memory: machine}
	}
	return machine / 2, nil
}

func (s *Supervisor) start() (*process, error) {
	limit, err := s.memoryLimit()
	if err != nil {
		return nil, err
	}

	exe := s.opts.Executable
	if exe == "" {
		if exe, err = defaultExecutable(); err != nil {
			return nil, fmt.Errorf("failed to find the gateway's executable: %w", err)
		}
	}

	probe, err := newSandboxProbe()
	if err != nil {
		return nil, err
	}
	defer probe.close()

	env := []string{
		// The runtime collects harder as it nears this, so the watchdog below only fires on a real leak
		"GOMEMLIMIT=" + strconv.FormatUint(limit/4*3, 10),
		logLevelEnv + "=" + zerolog.GlobalLevel().String(),
	}

	c, err := s.launch(exe, env, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to start the PAM web access worker: %w", err)
	}

	p := &process{child: c, exited: make(chan struct{}), logsDone: make(chan struct{})}
	go p.relayLogs(c.stderr)
	go func() {
		p.exitErr = c.wait()
		close(p.exited)
	}()

	p.mux, err = yamux.Client(pipeConn{r: c.stdout, w: c.stdin}, muxConfig())
	if err != nil {
		_ = c.kill()
		return nil, fmt.Errorf("failed to connect to the PAM web access worker: %w", err)
	}
	go func() {
		<-p.exited
		_ = p.mux.Close()
		if p.exitErr != nil && !p.stopping.Load() && p.hasStarted() {
			log.Warn().Err(p.exitErr).Msg("PAM web access worker exited")
		}
	}()

	resp, err := p.hello(probe)
	if err == nil && resp.ProtocolVersion != protocolVersion {
		err = fmt.Errorf("the PAM web access worker is from another build (protocol %d, want %d); restart the gateway", resp.ProtocolVersion, protocolVersion)
	}
	if err == nil && s.checkSandbox {
		err = probe.verify(resp)
	}
	if err != nil {
		p.stop()
		return nil, err
	}
	p.markStarted()

	go s.acceptDials(p)
	go watchLiveness(p, s.livenessInterval, s.livenessTimeout)
	if c.rss != nil {
		go watchMemory(p, limit)
	}
	log.Info().Int("pid", c.pid).Msg("Started the PAM web access worker")
	return p, nil
}

func (p *process) hello(probe *sandboxProbe) (helloResponse, error) {
	var resp helloResponse
	stream, err := p.mux.OpenStream()
	if err != nil {
		return resp, p.failure(err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(helloTimeout))

	err = writeJSONFrame(stream, header{Kind: kindHello, Hello: &helloRequest{
		ProtocolVersion: protocolVersion,
		ProbeAddr:       probe.addr(),
		ProbeFile:       probe.file,
	}})
	if err == nil {
		err = readJSONFrame(stream, &resp)
	}
	if err != nil {
		return resp, p.failure(err)
	}
	return resp, nil
}

// failure explains a broken connection to the worker by how the worker exited, when it did.
func (p *process) failure(err error) error {
	select {
	case <-p.exited:
		// Its stderr ends when it exits, so whatever it said last has arrived or is about to
		select {
		case <-p.logsDone:
		case <-time.After(time.Second):
		}
		if reason := p.startFailure(); reason != "" {
			return fmt.Errorf("the PAM web access worker exited: %s", reason)
		}
		if p.exitErr != nil {
			return fmt.Errorf("the PAM web access worker exited: %w", p.exitErr)
		}
		return errors.New("the PAM web access worker exited")
	case <-time.After(time.Second):
		return fmt.Errorf("the PAM web access worker didn't answer: %w", err)
	}
}

func (s *Supervisor) acceptDials(p *process) {
	for {
		stream, err := p.mux.AcceptStream()
		if err != nil {
			return
		}
		go s.serveDial(stream)
	}
}

func (s *Supervisor) serveDial(stream *yamux.Stream) {
	defer stream.Close()

	h, err := readHeader(stream)
	if err != nil || h.Kind != kindDial || h.Dial == nil {
		log.Debug().Err(err).Msg("Refused a PAM web access worker stream that isn't a connection")
		return
	}

	s.channelsMu.Lock()
	ch := s.channels[h.Dial.ChannelID]
	if ch != nil && ch.ctx.Err() == nil {
		ch.conns.Add(1)
	} else {
		ch = nil
	}
	s.channelsMu.Unlock()
	if ch == nil {
		return
	}
	defer ch.conns.Done()

	select {
	case ch.slots <- struct{}{}:
		defer func() { <-ch.slots }()
	default:
		log.Warn().Int("limit", maxDialsPerSession).Msg("Refused a PAM web access connection over the per-session limit")
		return
	}

	// The proxy may be waiting on the resource; ending the session must still end its connections
	stop := context.AfterFunc(ch.ctx, func() {
		_ = stream.SetDeadline(time.Now())
		_ = stream.Close()
	})
	defer stop()

	if err := ch.serve(ch.ctx, resourceConn{stream}); err != nil {
		log.Debug().Err(err).Msg("PAM web access resource connection ended")
	}
}

// watchLiveness restarts a worker that stops answering. Until then the gateway would keep advertising browser
// sessions that the worker never starts, where a worker that exits is restarted, or found unable to start, at once.
func watchLiveness(p *process, interval, timeout time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-p.exited:
			return
		case <-ticker.C:
		}
		err := p.ping(timeout)
		if err == nil || !p.running() {
			continue
		}
		log.Warn().Err(err).Msg("PAM web access worker stopped answering; restarting it, which ends its browser sessions")
		p.stop()
		return
	}
}

// ping asks the worker for an answer on a new stream, as a session does. Opening one can wait on a write the worker
// isn't reading, which no stream deadline covers, so the whole exchange is timed.
func (p *process) ping(timeout time.Duration) error {
	answered := make(chan error, 1)
	go func() {
		stream, err := p.mux.OpenStream()
		if err != nil {
			answered <- err
			return
		}
		defer stream.Close()
		_ = stream.SetDeadline(time.Now().Add(timeout))
		if err := writeJSONFrame(stream, header{Kind: kindPing}); err != nil {
			answered <- err
			return
		}
		var answer struct{}
		answered <- readJSONFrame(stream, &answer)
	}()
	select {
	case err := <-answered:
		return err
	case <-time.After(timeout):
		return fmt.Errorf("no answer within %s", timeout)
	}
}

func watchMemory(p *process, limit uint64) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-p.exited:
			return
		case <-ticker.C:
		}
		used, err := p.child.rss()
		if err != nil || used <= limit {
			continue
		}
		log.Warn().
			Uint64("usedMiB", used>>20).
			Uint64("limitMiB", limit>>20).
			Msg("PAM web access worker used more memory than allowed; restarting it, which ends its browser sessions")
		p.stop()
		return
	}
}

const maxLogLine = 64 << 10

// relayLogs logs the worker's log lines as the gateway's own.
const maxHeldLogLines = 100

func (p *process) relayLogs(r io.Reader) {
	defer close(p.logsDone)
	reader := bufio.NewReaderSize(r, maxLogLine)
	for {
		line, err := reader.ReadSlice('\n')
		if len(line) > 0 {
			p.logLine(line)
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return
		}
	}
}

func (p *process) logLine(line []byte) {
	p.logMu.Lock()
	defer p.logMu.Unlock()
	if p.started {
		relayLogLine(line)
		return
	}
	var fields map[string]any
	if err := json.Unmarshal(line, &fields); err != nil {
		// Output that isn't a log line comes from sandbox-exec or a crashing runtime, which say why on their first line
		if p.output == "" {
			p.output = strings.TrimSpace(string(line))
		}
	} else if reason := loggedError(fields); reason != "" {
		p.lastError = reason
	}
	if len(p.heldLogs) < maxHeldLogLines {
		p.heldLogs = append(p.heldLogs, bytes.Clone(line))
	}
}

// markStarted relays the lines held back while the worker started, and every later line as it comes.
func (p *process) markStarted() {
	p.logMu.Lock()
	defer p.logMu.Unlock()
	p.started = true
	for _, line := range p.heldLogs {
		relayLogLine(line)
	}
	p.heldLogs = nil
}

func (p *process) hasStarted() bool {
	p.logMu.Lock()
	defer p.logMu.Unlock()
	return p.started
}

// startFailure is what the worker said went wrong before it started: its last logged error, or else its output.
func (p *process) startFailure() string {
	p.logMu.Lock()
	defer p.logMu.Unlock()
	if p.lastError != "" {
		return p.lastError
	}
	return p.output
}

// loggedError is an error-level line's error field, or its message when it has none.
func loggedError(fields map[string]any) string {
	name, _ := fields[zerolog.LevelFieldName].(string)
	if level, err := zerolog.ParseLevel(name); err != nil || level < zerolog.ErrorLevel || level > zerolog.PanicLevel {
		return ""
	}
	if reason, _ := fields[zerolog.ErrorFieldName].(string); reason != "" {
		return reason
	}
	message, _ := fields[zerolog.MessageFieldName].(string)
	return message
}

func relayLogLine(line []byte) {
	var fields map[string]any
	if err := json.Unmarshal(line, &fields); err != nil {
		log.Info().Str("output", string(line)).Msg("PAM web access worker output")
		return
	}
	level := zerolog.InfoLevel
	if name, ok := fields[zerolog.LevelFieldName].(string); ok {
		if parsed, err := zerolog.ParseLevel(name); err == nil && parsed != zerolog.NoLevel {
			level = parsed
		}
	}
	message, _ := fields[zerolog.MessageFieldName].(string)
	delete(fields, zerolog.LevelFieldName)
	delete(fields, zerolog.MessageFieldName)
	delete(fields, zerolog.TimestampFieldName)
	log.WithLevel(level).Fields(fields).Str("component", "pam-web-access-worker").Msg(message)
}

type pipeConn struct {
	r io.ReadCloser
	w io.WriteCloser
}

func (p pipeConn) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p pipeConn) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p pipeConn) Close() error {
	return errors.Join(p.w.Close(), p.r.Close())
}

// child is a started worker process.
type child struct {
	pid    int
	stdin  io.WriteCloser
	stdout io.ReadCloser
	stderr io.ReadCloser
	kill   func() error
	wait   func() error
	// The memory the watchdog holds to the limit; nil where the operating system enforces the limit itself
	rss func() (uint64, error)
}

type sandboxProbe struct {
	listener  net.Listener
	file      string
	removable bool
	reached   atomic.Bool
}

func newSandboxProbe() (*sandboxProbe, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("failed to open a loopback port to check the PAM web access sandbox: %w", err)
	}
	probe := &sandboxProbe{listener: listener}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			probe.reached.Store(true)
			_ = conn.Close()
		}
	}()

	f, err := os.CreateTemp("", "infisical-pam-worker-probe-*")
	switch {
	case err == nil:
		_, _ = f.WriteString("probe")
		_ = f.Close()
		probe.file, probe.removable = f.Name(), true
	case fallbackProbeFile != "":
		// A read-only container has no temp directory, but every Unix system has this file
		probe.file = fallbackProbeFile
	default:
		_ = listener.Close()
		return nil, fmt.Errorf("failed to create a file to check the PAM web access sandbox: %w", err)
	}
	return probe, nil
}

func (p *sandboxProbe) addr() string {
	return p.listener.Addr().String()
}

func (p *sandboxProbe) verify(resp helloResponse) error {
	if resp.NetworkError == "" || p.reached.Load() {
		return errors.New("the PAM web access worker could open network connections, so its sandbox isn't working")
	}
	if resp.FileError == "" {
		return errors.New("the PAM web access worker could read this machine's files, so its sandbox isn't working")
	}
	return nil
}

func (p *sandboxProbe) close() {
	_ = p.listener.Close()
	if p.removable {
		_ = os.Remove(p.file)
	}
}

func randomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
