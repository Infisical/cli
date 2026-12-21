package iac

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-resty/resty/v2"
)

const gatewayToken = "gateway-identity-token"

// fakePlatform is the executor API as a gateway sees it: one claimable job, and a record of what each job token sent.
type fakePlatform struct {
	mu                sync.Mutex
	jobs              []ClaimedJob
	claimAuth         []string
	resultProxyHeader string
	logs              map[string]string
	results           map[string]map[string]any
	cancelAfter       string
	cancelAll         bool
	failLogs          bool
	// Refuses this many log uploads, each with Retry-After when logRetryAfter is set, then accepts them.
	failLogRequests int
	logRetryAfter   string
	logRequests     int
	refuseToken     string
	// Heartbeats wait until it is closed.
	holdHeartbeats chan struct{}
	resultArrived  chan string
	server         *httptest.Server
}

func newFakePlatform(t *testing.T, jobs ...ClaimedJob) *fakePlatform {
	t.Helper()
	p := &fakePlatform{jobs: jobs, logs: map[string]string{}, results: map[string]map[string]any{}, resultArrived: make(chan string, 8)}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/iac/executor/jobs/claim", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.claimAuth = append(p.claimAuth, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		var job *ClaimedJob
		if len(p.jobs) > 0 {
			job = &p.jobs[0]
			p.jobs = p.jobs[1:]
		} else {
			time.Sleep(20 * time.Millisecond)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"job": job})
	})
	jobRoute := func(path string, handle func(token string, body []byte) any) {
		mux.HandleFunc("/api/v1/iac/executor/job"+path, func(w http.ResponseWriter, r *http.Request) {
			token := r.Header.Get(jobTokenHeader)
			body, _ := io.ReadAll(r.Body)
			p.mu.Lock()
			defer p.mu.Unlock()
			if token == "" || token == p.refuseToken || r.Header.Get("Authorization") != "" {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{"message": "Invalid job token"})
				return
			}
			if path == "/logs" {
				p.logRequests++
			}
			if path == "/logs" && (p.failLogs || p.logRequests <= p.failLogRequests) {
				if p.logRetryAfter != "" {
					w.Header().Set("Retry-After", p.logRetryAfter)
				}
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if path == "/result" {
				p.resultProxyHeader = r.Header.Get("X-Proxy-Key")
			}
			_ = json.NewEncoder(w).Encode(handle(token, body))
		})
	}
	cancelState := func(token string) any {
		return map[string]bool{"cancelRequested": p.cancelAll || (p.cancelAfter != "" && strings.Contains(p.logs[token], p.cancelAfter))}
	}
	jobRoute("/logs", func(token string, body []byte) any {
		p.logs[token] += string(body)
		return cancelState(token)
	})
	jobRoute("/heartbeat", func(token string, _ []byte) any {
		if p.holdHeartbeats != nil {
			<-p.holdHeartbeats
		}
		return cancelState(token)
	})
	jobRoute("/result", func(token string, body []byte) any {
		var result map[string]any
		_ = json.Unmarshal(body, &result)
		p.results[token] = result
		p.resultArrived <- token
		return map[string]any{}
	})
	p.server = httptest.NewServer(mux)
	t.Cleanup(p.server.Close)
	return p
}

func (p *fakePlatform) waitForResult(t *testing.T) (token string, result map[string]any, logs string) {
	t.Helper()
	select {
	case token = <-p.resultArrived:
	case <-time.After(10 * time.Second):
		t.Fatal("the worker never reported a result")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return token, p.results[token], p.logs[token]
}

type fakeRun struct {
	spec    RunSpec
	output  *dockerLogWriter
	log     *fakeLog
	exit    chan int
	stopped bool
	removed bool
	// Set for a run List reports as created but never started.
	neverStarted bool
}

// fakeRuntime stands in for Docker: a run prints what the test writes and exits when the test, or Stop, says so.
type fakeRuntime struct {
	mu       sync.Mutex
	runs     map[string]*fakeRun
	started  chan *fakeRun
	startErr error
	envErr   error
	// Makes Start wait until it is abandoned, as a stalled image pull does.
	stallStart bool
	// Drops this much of the oldest output once it was scanned, as Docker rotating its log right then would.
	rotateAfterScan int
	// Makes reading the kept output hang until the reader is closed, as a stuck Docker daemon would.
	stallRetained bool
	notReady      atomic.Bool
}

// fakeLog keeps a run's output as Docker does: written without waiting for a reader, and read from the start any
// number of times, following it until the run ends.
type fakeLog struct {
	mu     sync.Mutex
	more   *sync.Cond
	data   []byte
	closed bool
	// The furthest any follower has read, which tells a test the worker has taken in what it wrote.
	read int
}

func newFakeLog() *fakeLog {
	l := &fakeLog{}
	l.more = sync.NewCond(&l.mu)
	return l
}

func (l *fakeLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.data = append(l.data, p...)
	l.more.Broadcast()
	return len(p), nil
}

func (l *fakeLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	l.more.Broadcast()
	return nil
}

func (l *fakeLog) snapshot() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.data...)
}

// waitTakenIn waits until a follower has read everything written so far. The worker passes what it reads on to its
// backlog before reading more, so by then the backlog holds, or has dropped, all but the last of it.
func (l *fakeLog) waitTakenIn(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		l.mu.Lock()
		done := l.read >= len(l.data)
		l.mu.Unlock()
		if done {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the worker did not read the run's output")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (l *fakeLog) follow() io.ReadCloser {
	return &fakeLogReader{log: l}
}

type fakeLogReader struct {
	log    *fakeLog
	offset int
	closed bool
}

func (r *fakeLogReader) Read(p []byte) (int, error) {
	l := r.log
	l.mu.Lock()
	defer l.mu.Unlock()
	for r.offset >= len(l.data) && !l.closed && !r.closed {
		l.more.Wait()
	}
	if r.offset >= len(l.data) {
		return 0, io.EOF
	}
	n := copy(p, l.data[r.offset:])
	r.offset += n
	l.read = max(l.read, r.offset)
	return n, nil
}

func (r *fakeLogReader) Close() error {
	r.log.mu.Lock()
	defer r.log.mu.Unlock()
	r.closed = true
	r.log.more.Broadcast()
	return nil
}

// dockerLogWriter writes a run's output the way docker logs --timestamps shows it: each line stamped with when it was
// written, and a line longer than Docker's message size split into messages that carry the line's stamp.
type dockerLogWriter struct {
	mu     sync.Mutex
	out    io.WriteCloser
	line   []byte
	lineAt time.Time
	last   time.Time
	// When set, stamps start here and step by a second instead of following the clock.
	next time.Time
	// Used first, in order, as a clock that can go back would stamp lines.
	stamps []time.Time
}

func (d *dockerLogWriter) stamp() time.Time {
	if len(d.stamps) > 0 {
		at := d.stamps[0]
		d.stamps, d.last = d.stamps[1:], at
		return at
	}
	at := time.Now().UTC()
	if !d.next.IsZero() {
		at, d.next = d.next, d.next.Add(time.Second)
	}
	if !at.After(d.last) {
		at = d.last.Add(time.Nanosecond)
	}
	d.last = at
	return at
}

func (d *dockerLogWriter) emit(text []byte, complete bool) error {
	if d.lineAt.IsZero() {
		d.lineAt = d.stamp()
	}
	message := append([]byte(d.lineAt.Format(logTimestampLayout)+" "), text...)
	if complete {
		d.lineAt = time.Time{}
	}
	_, err := d.out.Write(message)
	return err
}

func (d *dockerLogWriter) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.line = append(d.line, p...)
	for {
		if i := bytes.IndexByte(d.line, '\n'); i >= 0 && i < partialLogMessageBytes {
			if err := d.emit(d.line[:i+1], true); err != nil {
				return 0, err
			}
			d.line = d.line[i+1:]
			continue
		}
		if len(d.line) >= partialLogMessageBytes {
			if err := d.emit(d.line[:partialLogMessageBytes], false); err != nil {
				return 0, err
			}
			d.line = d.line[partialLogMessageBytes:]
			continue
		}
		return len(p), nil
	}
}

func (d *dockerLogWriter) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.line) > 0 {
		_ = d.emit(d.line, false)
		d.line = nil
	}
	return d.out.Close()
}

// lastStamp is the stamp of the last line written.
func (d *dockerLogWriter) lastStamp() time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.last
}

func newFakeRuntime() *fakeRuntime {
	return &fakeRuntime{runs: map[string]*fakeRun{}, started: make(chan *fakeRun, 8)}
}

func (f *fakeRuntime) add(spec RunSpec) *fakeRun {
	output := newFakeLog()
	run := &fakeRun{spec: spec, output: &dockerLogWriter{out: output}, log: output, exit: make(chan int, 1)}
	f.mu.Lock()
	f.runs[spec.JobID] = run
	f.mu.Unlock()
	return run
}

func (f *fakeRuntime) get(handle RunHandle) *fakeRun {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.runs[handle.JobID]
}

func (f *fakeRuntime) Name() string { return "fake" }
func (f *fakeRuntime) Ready(context.Context) error {
	if f.notReady.Load() {
		return errors.New("the daemon is down")
	}
	return nil
}

func (f *fakeRuntime) Start(ctx context.Context, spec RunSpec) (RunHandle, error) {
	if f.stallStart {
		<-ctx.Done()
		return RunHandle{}, ctx.Err()
	}
	if f.startErr != nil {
		return RunHandle{}, f.startErr
	}
	f.started <- f.add(spec)
	return RunHandle{ID: "container-" + spec.JobID, JobID: spec.JobID}, nil
}

// Logs always starts at the beginning: unlike Docker's, the fake's output can be written before a stream is opened.
func (f *fakeRuntime) Logs(_ context.Context, handle RunHandle, _ bool) (io.ReadCloser, error) {
	return f.get(handle).log.follow(), nil
}

func (f *fakeRuntime) RetainedLogs(_ context.Context, handle RunHandle) (io.ReadCloser, error) {
	if f.stallRetained {
		reader, _ := io.Pipe()
		return reader, nil
	}
	output := f.get(handle).log
	kept := output.snapshot()
	if f.rotateAfterScan > 0 {
		output.mu.Lock()
		output.data = output.data[f.rotateAfterScan:]
		output.mu.Unlock()
		f.rotateAfterScan = 0
	}
	return io.NopCloser(bytes.NewReader(kept)), nil
}

func (f *fakeRuntime) Wait(ctx context.Context, handle RunHandle) (int, error) {
	select {
	case code := <-f.get(handle).exit:
		return code, nil
	case <-ctx.Done():
		return -1, ctx.Err()
	}
}

func (f *fakeRuntime) Stop(_ context.Context, handle RunHandle, _ time.Duration) error {
	run := f.get(handle)
	f.mu.Lock()
	run.stopped = true
	f.mu.Unlock()
	run.finish(143)
	return nil
}

func (f *fakeRuntime) List(context.Context) ([]RunHandle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var handles []RunHandle
	for jobID, run := range f.runs {
		handles = append(handles, RunHandle{ID: "container-" + jobID, JobID: jobID, NeverStarted: run.neverStarted})
	}
	return handles, nil
}

func (f *fakeRuntime) Env(_ context.Context, handle RunHandle, name string) (string, error) {
	if f.envErr != nil {
		return "", f.envErr
	}
	value, ok := f.get(handle).spec.Env[name]
	if !ok {
		return "", ErrNotRecorded
	}
	return value, nil
}

func (f *fakeRuntime) Token(_ context.Context, handle RunHandle) (string, error) {
	if f.envErr != nil {
		return "", f.envErr
	}
	if token := f.get(handle).spec.Token; token != "" {
		return token, nil
	}
	return "", ErrNotRecorded
}

func (f *fakeRuntime) Cleanup(_ context.Context, handle RunHandle) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs[handle.JobID].removed = true
	return nil
}

func (r *fakeRun) finish(code int) {
	_ = r.output.Close()
	r.exit <- code
}

// The worker removes a container after it reports, so removal is waited for rather than read once.
func (f *fakeRuntime) waitRemoved(t *testing.T, jobID string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, removed := f.state(jobID); removed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the container of job %s was not removed", jobID)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (f *fakeRuntime) state(jobID string) (stopped, removed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.runs[jobID].stopped, f.runs[jobID].removed
}

func startWorker(t *testing.T, platform *fakePlatform, runtime Runtime, config WorkerConfig) {
	t.Helper()
	config.APIURL = platform.server.URL + "/api"
	if config.StateDir == "" {
		config.StateDir = t.TempDir()
	}
	worker := NewWorker(config, runtime, resty.New().SetAuthToken(gatewayToken))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		worker.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the worker did not stop")
		}
	})
}

func waitStarted(t *testing.T, runtime *fakeRuntime) *fakeRun {
	t.Helper()
	select {
	case run := <-runtime.started:
		return run
	case <-time.After(5 * time.Second):
		t.Fatal("the worker never started a run")
		return nil
	}
}

// jid turns a readable test name into the UUID form job identifiers have.
func jid(name string) string {
	sum := sha256.Sum256([]byte(name))
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

func job(id string) ClaimedJob {
	return ClaimedJob{Token: "iacjob." + id + ".secret", Spec: JobSpec{JobID: jid(id), RunID: "run-" + id, Type: "plan", Engine: "opentofu", EngineVersion: "1.10.6"}}
}

func TestWorkerRunsAClaimedJobAndReportsItsOutputAndExit(t *testing.T) {
	platform := newFakePlatform(t, job("a"))
	runtime := newFakeRuntime()
	startWorker(t, platform, runtime, WorkerConfig{RunAPIURL: "http://infisical.internal/api", DefaultImage: "runner:1"})

	run := waitStarted(t, runtime)
	_, _ = run.output.Write([]byte("Plan: 1 to add, 0 to change, 0 to destroy.\n"))
	run.finish(0)
	token, result, logs := platform.waitForResult(t)

	if token != "iacjob.a.secret" || result["exitCode"] != float64(0) || result["errorMessage"] != nil {
		t.Fatalf("result from %s = %v", token, result)
	}
	if logs != "Plan: 1 to add, 0 to change, 0 to destroy.\n" {
		t.Fatalf("logs = %q", logs)
	}
	if run.spec.Image != "runner:1" || strings.Join(run.spec.Args, " ") != "iac exec" {
		t.Fatalf("started %s %v", run.spec.Image, run.spec.Args)
	}
	if run.spec.Env[APIURLEnvName] != "http://infisical.internal/api" {
		t.Fatalf("the run was pointed at %q", run.spec.Env[APIURLEnvName])
	}
	runtime.waitRemoved(t, jid("a"))
}

func TestWorkerNeverGivesTheRunTheGatewayCredential(t *testing.T) {
	platform := newFakePlatform(t, job("a"))
	runtime := newFakeRuntime()
	startWorker(t, platform, runtime, WorkerConfig{})

	run := waitStarted(t, runtime)
	run.finish(0)
	platform.waitForResult(t)

	for name, value := range run.spec.Env {
		if strings.Contains(value, gatewayToken) {
			t.Fatalf("%s carries the gateway's token into the run", name)
		}
		// An environment variable stays readable at /proc/1/environ for the whole run.
		if strings.Contains(value, "iacjob.a.secret") {
			t.Fatalf("%s carries the job token in the run's environment", name)
		}
	}
	if run.spec.Token != "iacjob.a.secret" {
		t.Fatalf("the run got job token %q", run.spec.Token)
	}
	platform.mu.Lock()
	defer platform.mu.Unlock()
	if platform.claimAuth[0] != "Bearer "+gatewayToken {
		t.Fatalf("the claim was sent with %q", platform.claimAuth[0])
	}
}

func TestWorkerReportsAFailingRunWithItsExitStatus(t *testing.T) {
	platform := newFakePlatform(t, job("a"))
	runtime := newFakeRuntime()
	startWorker(t, platform, runtime, WorkerConfig{})

	waitStarted(t, runtime).finish(1)
	_, result, _ := platform.waitForResult(t)

	if result["exitCode"] != float64(1) || !strings.Contains(result["errorMessage"].(string), "status 1") {
		t.Fatalf("result = %v", result)
	}
}

func TestWorkerReportsARunItCouldNotStart(t *testing.T) {
	platform := newFakePlatform(t, job("a"))
	runtime := newFakeRuntime()
	runtime.startErr = errors.New("could not pull image runner:1")
	startWorker(t, platform, runtime, WorkerConfig{})

	_, result, _ := platform.waitForResult(t)

	if result["exitCode"] != float64(-1) || !strings.Contains(result["errorMessage"].(string), "could not pull image") {
		t.Fatalf("result = %v", result)
	}
}

func TestWorkerStopsTheRunWhenThePlatformAsksToCancel(t *testing.T) {
	platform := newFakePlatform(t, job("a"))
	platform.cancelAfter = "Applying"
	runtime := newFakeRuntime()
	startWorker(t, platform, runtime, WorkerConfig{})

	run := waitStarted(t, runtime)
	_, _ = run.output.Write([]byte("Applying...\n"))
	// The run only ends because the worker stops it: the test never finishes it.
	_, result, _ := platform.waitForResult(t)

	if stopped, _ := runtime.state(jid("a")); !stopped {
		t.Fatal("the run was not stopped")
	}
	if result["exitCode"] != float64(143) {
		t.Fatalf("result = %v", result)
	}
}

func TestWorkerStopsARunWhoseTokenThePlatformNoLongerAccepts(t *testing.T) {
	platform := newFakePlatform(t, job("a"))
	platform.refuseToken = "iacjob.a.secret"
	runtime := newFakeRuntime()
	startWorker(t, platform, runtime, WorkerConfig{})

	run := waitStarted(t, runtime)
	_, _ = run.output.Write([]byte("still applying\n"))

	deadline := time.Now().Add(10 * time.Second)
	for {
		if stopped, removed := runtime.state(jid("a")); stopped && removed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a run the platform disowned kept running")
		}
		time.Sleep(20 * time.Millisecond)
	}
	platform.mu.Lock()
	defer platform.mu.Unlock()
	if len(platform.results) != 0 || platform.logs["iacjob.a.secret"] != "" {
		t.Fatalf("a refused token still delivered: %v %q", platform.results, platform.logs["iacjob.a.secret"])
	}
}

func TestWorkerRunsNoMoreJobsAtOnceThanItsConcurrency(t *testing.T) {
	platform := newFakePlatform(t, job("a"), job("b"))
	runtime := newFakeRuntime()
	startWorker(t, platform, runtime, WorkerConfig{Concurrency: 1})

	first := waitStarted(t, runtime)
	select {
	case <-runtime.started:
		t.Fatal("a second run started while the only slot was taken")
	case <-time.After(300 * time.Millisecond):
	}
	first.finish(0)
	second := waitStarted(t, runtime)
	second.finish(0)

	if first.spec.JobID != jid("a") || second.spec.JobID != jid("b") {
		t.Fatalf("ran %s then %s", first.spec.JobID, second.spec.JobID)
	}
}

func TestWorkerResumesARunLeftByAPreviousStart(t *testing.T) {
	platform := newFakePlatform(t)
	runtime := newFakeRuntime()
	left := runtime.add(RunSpec{JobID: jid("old"), Token: "iacjob.old.secret"})
	startWorker(t, platform, runtime, WorkerConfig{})

	_, _ = left.output.Write([]byte("Apply complete!\n"))
	left.finish(0)
	token, result, logs := platform.waitForResult(t)

	if token != "iacjob.old.secret" || result["exitCode"] != float64(0) || logs != "Apply complete!\n" {
		t.Fatalf("token=%s result=%v logs=%q", token, result, logs)
	}
	runtime.waitRemoved(t, jid("old"))
}

func TestWorkerStopsAResumedRunAtTheTimeLimitItWasStartedWith(t *testing.T) {
	platform := newFakePlatform(t)
	runtime := newFakeRuntime()
	runtime.add(RunSpec{
		JobID: jid("old"),
		Token: "iacjob.old.secret",
		Env:   map[string]string{DeadlineEnvName: strconv.FormatInt(time.Now().Add(-time.Minute).Unix(), 10)},
	})
	startWorker(t, platform, runtime, WorkerConfig{})

	_, result, _ := platform.waitForResult(t)

	if stopped, _ := runtime.state(jid("old")); !stopped {
		t.Fatal("the resumed run was not stopped at its time limit")
	}
	if result["exitCode"] != float64(143) {
		t.Fatalf("result = %v", result)
	}
}

func TestWorkerStopsAnOverdueResumedRunWithoutWaitingForTheFirstHeartbeat(t *testing.T) {
	platform := newFakePlatform(t)
	platform.holdHeartbeats = make(chan struct{})
	t.Cleanup(func() { close(platform.holdHeartbeats) })
	runtime := newFakeRuntime()
	runtime.add(RunSpec{
		JobID: jid("old"),
		Token: "iacjob.old.secret",
		Env:   map[string]string{DeadlineEnvName: strconv.FormatInt(time.Now().Add(-time.Minute).Unix(), 10)},
	})
	startWorker(t, platform, runtime, WorkerConfig{})

	deadline := time.Now().Add(5 * time.Second)
	for {
		if stopped, _ := runtime.state(jid("old")); stopped {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the overdue run was not stopped while the first heartbeat was still waiting")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestWorkerRecordsTheTimeLimitOnTheRun(t *testing.T) {
	limited := job("a")
	limited.Spec.MaxDurationSeconds = 3600
	platform := newFakePlatform(t, limited)
	runtime := newFakeRuntime()
	startWorker(t, platform, runtime, WorkerConfig{})

	run := waitStarted(t, runtime)
	recorded, err := strconv.ParseInt(run.spec.Env[DeadlineEnvName], 10, 64)
	if err != nil {
		t.Fatalf("no time limit recorded: %v", err)
	}
	if until := time.Until(time.Unix(recorded, 0)); until < 59*time.Minute || until > time.Hour {
		t.Fatalf("recorded time limit is %s away", until)
	}
	run.finish(0)
	platform.waitForResult(t)
}

func TestWorkerRemovesALeftoverRunItHasNoTokenFor(t *testing.T) {
	platform := newFakePlatform(t)
	runtime := newFakeRuntime()
	runtime.add(RunSpec{JobID: jid("orphan"), Env: map[string]string{}})
	startWorker(t, platform, runtime, WorkerConfig{})

	runtime.waitRemoved(t, jid("orphan"))
}

func TestDockerRuntimeRefusesAnImageThatWouldBeReadAsAnOption(t *testing.T) {
	runtime := &DockerRuntime{GatewayName: "gw", BinaryPath: "/bin/true", command: "docker-must-not-be-called"}

	for _, image := range []string{"--privileged", "-v=/:/host", "alpine --privileged", ""} {
		_, err := runtime.Start(context.Background(), RunSpec{JobID: jid("a"), Image: image})
		if err == nil || !strings.Contains(err.Error(), "not a container image reference") {
			t.Errorf("image %q: got %v", image, err)
		}
	}
}

func TestWorkerReportsALeftoverRunThatNeverStartedAsFailed(t *testing.T) {
	platform := newFakePlatform(t)
	runtime := newFakeRuntime()
	left := runtime.add(RunSpec{JobID: jid("created"), Token: "iacjob.created.secret"})
	left.neverStarted = true
	// What `docker wait` answers for a container that was never started.
	left.exit <- 0
	startWorker(t, platform, runtime, WorkerConfig{})

	token, result, _ := platform.waitForResult(t)

	if token != "iacjob.created.secret" || result["exitCode"] != float64(-1) {
		t.Fatalf("token=%s result=%v", token, result)
	}
	runtime.waitRemoved(t, jid("created"))
}

func TestWorkerTakesNoJobWhileItsRuntimeIsDown(t *testing.T) {
	platform := newFakePlatform(t, job("a"))
	runtime := newFakeRuntime()
	runtime.notReady.Store(true)
	readyRetryDelay = 50 * time.Millisecond
	t.Cleanup(func() { readyRetryDelay = 5 * time.Second })
	startWorker(t, platform, runtime, WorkerConfig{})

	time.Sleep(300 * time.Millisecond)
	platform.mu.Lock()
	claims := len(platform.claimAuth)
	platform.mu.Unlock()
	if claims != 0 {
		t.Fatalf("the worker asked for a job %d times with its runtime down", claims)
	}

	runtime.notReady.Store(false)
	waitStarted(t, runtime).finish(0)
}

func TestWorkerSendsTheCustomHeadersWithJobRequests(t *testing.T) {
	t.Setenv("INFISICAL_CUSTOM_HEADERS", "X-Proxy-Key=let-me-in")
	platform := newFakePlatform(t, job("a"))
	runtime := newFakeRuntime()
	startWorker(t, platform, runtime, WorkerConfig{})

	run := waitStarted(t, runtime)
	run.finish(0)
	platform.waitForResult(t)

	platform.mu.Lock()
	defer platform.mu.Unlock()
	if platform.resultProxyHeader != "let-me-in" {
		t.Fatalf("the result was sent with X-Proxy-Key %q", platform.resultProxyHeader)
	}
	for name, value := range run.spec.Env {
		if strings.Contains(value, "let-me-in") {
			t.Fatalf("the run was given the custom header in %s", name)
		}
	}
}

func TestWorkerUploadsOnlyTheOutputAPreviousStartDidNotUpload(t *testing.T) {
	platform := newFakePlatform(t)
	runtime := newFakeRuntime()
	left := runtime.add(RunSpec{JobID: jid("old"), Token: "iacjob.old.secret"})
	stateDir := t.TempDir()
	uploaded := "Applying...\n"
	if err := os.WriteFile(filepath.Join(stateDir, jid("old")+".uploaded"), []byte(strconv.Itoa(len(uploaded))), 0o600); err != nil {
		t.Fatal(err)
	}
	startWorker(t, platform, runtime, WorkerConfig{StateDir: stateDir})

	_, _ = left.output.Write([]byte(uploaded + "Error: written while the gateway was down\n"))
	left.finish(1)
	_, _, logs := platform.waitForResult(t)

	if logs != "Error: written while the gateway was down\n" {
		t.Fatalf("logs=%q", logs)
	}
}

func writePosition(t *testing.T, stateDir, jobID, position string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(stateDir, jobID+".uploaded"), []byte(position), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestWorkerResumesAfterTheLastLineAPreviousStartUploaded(t *testing.T) {
	platform := newFakePlatform(t)
	runtime := newFakeRuntime()
	left := runtime.add(RunSpec{JobID: jid("old"), Token: "iacjob.old.secret"})
	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	left.output.next = base
	stateDir := t.TempDir()
	writePosition(t, stateDir, jid("old"), "@"+base.Add(time.Second).Format(time.RFC3339Nano))
	_, _ = left.output.Write([]byte("Initializing...\nApplying...\nError: written while the gateway was down\n"))
	startWorker(t, platform, runtime, WorkerConfig{StateDir: stateDir})
	left.finish(1)
	_, _, logs := platform.waitForResult(t)

	if logs != "Error: written while the gateway was down\n" {
		t.Fatalf("logs=%q", logs)
	}
}

func TestWorkerResumesAfterTheSavedLineWhenTheClockWentBack(t *testing.T) {
	platform := newFakePlatform(t)
	runtime := newFakeRuntime()
	left := runtime.add(RunSpec{JobID: jid("old"), Token: "iacjob.old.secret"})
	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	left.output.stamps = []time.Time{base, base.Add(10 * time.Second), base.Add(2 * time.Second), base.Add(3 * time.Second)}
	stateDir := t.TempDir()
	writePosition(t, stateDir, jid("old"), "@"+base.Add(10*time.Second).Format(time.RFC3339Nano))
	_, _ = left.output.Write([]byte("Initializing...\nApplying...\nwritten after the clock went back\nApply complete!\n"))
	startWorker(t, platform, runtime, WorkerConfig{StateDir: stateDir})
	left.finish(0)
	_, _, logs := platform.waitForResult(t)

	if logs != "written after the clock went back\nApply complete!\n" {
		t.Fatalf("logs=%q", logs)
	}
}

func TestWorkerResumesAfterTheSavedLineWhenTheClockWentBackBeforeIt(t *testing.T) {
	platform := newFakePlatform(t)
	runtime := newFakeRuntime()
	left := runtime.add(RunSpec{JobID: jid("old"), Token: "iacjob.old.secret"})
	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	left.output.stamps = []time.Time{base.Add(10 * time.Second), base.Add(2 * time.Second), base.Add(3 * time.Second)}
	stateDir := t.TempDir()
	writePosition(t, stateDir, jid("old"), "@"+base.Add(2*time.Second).Format(time.RFC3339Nano))

	_, _ = left.output.Write([]byte("Initializing...\nApplying...\nApply complete!\n"))
	startWorker(t, platform, runtime, WorkerConfig{StateDir: stateDir})
	left.finish(0)
	_, _, logs := platform.waitForResult(t)

	if logs != "Apply complete!\n" {
		t.Fatalf("logs=%q", logs)
	}
}

func TestWorkerResumesAfterASavedLineDockerSplit(t *testing.T) {
	platform := newFakePlatform(t)
	runtime := newFakeRuntime()
	left := runtime.add(RunSpec{JobID: jid("old"), Token: "iacjob.old.secret"})
	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	// The clock went back before the long line was written, so its parts are stamped earlier than the line before.
	left.output.stamps = []time.Time{base.Add(10 * time.Second), base.Add(2 * time.Second), base.Add(3 * time.Second)}
	stateDir := t.TempDir()
	writePosition(t, stateDir, jid("old"), "@"+base.Add(2*time.Second).Format(time.RFC3339Nano))

	_, _ = left.output.Write([]byte("Initializing...\n" + strings.Repeat("y", 2*partialLogMessageBytes+10) + "\nApply complete!\n"))
	startWorker(t, platform, runtime, WorkerConfig{StateDir: stateDir})
	left.finish(0)
	_, _, logs := platform.waitForResult(t)

	if logs != "Apply complete!\n" {
		t.Fatalf("got %d bytes of logs: %.40q", len(logs), logs)
	}
}

func TestWorkerSaysWhenOutputWasRotatedAwayWhileItWasDown(t *testing.T) {
	platform := newFakePlatform(t)
	runtime := newFakeRuntime()
	left := runtime.add(RunSpec{JobID: jid("old"), Token: "iacjob.old.secret"})
	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	left.output.next = base
	stateDir := t.TempDir()
	// The last line uploaded was written before the oldest line Docker still keeps.
	writePosition(t, stateDir, jid("old"), "@"+base.Add(-time.Minute).Format(time.RFC3339Nano))
	_, _ = left.output.Write([]byte("still applying\nApply complete!\n"))
	startWorker(t, platform, runtime, WorkerConfig{StateDir: stateDir})
	left.finish(0)
	_, _, logs := platform.waitForResult(t)

	if logs != logsLostNotice+"still applying\nApply complete!\n" {
		t.Fatalf("logs=%q", logs)
	}
}

func TestWorkerRelaysEverythingKeptWhenTheSavedLineWasRotatedAwayAndTheClockWentBack(t *testing.T) {
	platform := newFakePlatform(t)
	runtime := newFakeRuntime()
	left := runtime.add(RunSpec{JobID: jid("old"), Token: "iacjob.old.secret"})
	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	left.output.stamps = []time.Time{base.Add(2 * time.Second), base.Add(3 * time.Second)}
	stateDir := t.TempDir()
	writePosition(t, stateDir, jid("old"), "@"+base.Add(10*time.Second).Format(time.RFC3339Nano))

	_, _ = left.output.Write([]byte("still applying\nApply complete!\n"))
	startWorker(t, platform, runtime, WorkerConfig{StateDir: stateDir})
	left.finish(0)
	_, _, logs := platform.waitForResult(t)

	if logs != logsLostNotice+"still applying\nApply complete!\n" {
		t.Fatalf("logs=%q", logs)
	}
}

func TestWorkerFindsTheSavedLineWhenDockerRotatesBetweenTheScanAndTheFollow(t *testing.T) {
	platform := newFakePlatform(t)
	runtime := newFakeRuntime()
	left := runtime.add(RunSpec{JobID: jid("old"), Token: "iacjob.old.secret"})
	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	left.output.next = base
	stateDir := t.TempDir()
	writePosition(t, stateDir, jid("old"), "@"+base.Add(time.Second).Format(time.RFC3339Nano))

	_, _ = left.output.Write([]byte("one\ntwo\nthree\nfour\n"))
	runtime.rotateAfterScan = logTimestampBytes + 1 + len("one\n")
	startWorker(t, platform, runtime, WorkerConfig{StateDir: stateDir})
	left.finish(0)
	_, _, logs := platform.waitForResult(t)

	if logs != "three\nfour\n" {
		t.Fatalf("logs=%q", logs)
	}
}

func TestWorkerRelaysWhatDockerKeptWhenItRotatedTheSavedLineAwayBetweenTheScanAndTheFollow(t *testing.T) {
	platform := newFakePlatform(t)
	runtime := newFakeRuntime()
	left := runtime.add(RunSpec{JobID: jid("old"), Token: "iacjob.old.secret"})
	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	left.output.next = base
	stateDir := t.TempDir()
	writePosition(t, stateDir, jid("old"), "@"+base.Add(time.Second).Format(time.RFC3339Nano))

	_, _ = left.output.Write([]byte("old\nsaved\nerror\ndone\n"))
	runtime.rotateAfterScan = 2*(logTimestampBytes+1) + len("old\nsaved\n")
	startWorker(t, platform, runtime, WorkerConfig{StateDir: stateDir})
	left.finish(0)
	_, _, logs := platform.waitForResult(t)

	if logs != logsLostNotice+"error\ndone\n" {
		t.Fatalf("logs=%q", logs)
	}
}

func TestWorkerRelaysByStampWhenReadingTheKeptOutputHangs(t *testing.T) {
	previous := checkpointScanTimeout
	checkpointScanTimeout = 50 * time.Millisecond
	t.Cleanup(func() { checkpointScanTimeout = previous })
	platform := newFakePlatform(t)
	runtime := newFakeRuntime()
	runtime.stallRetained = true
	left := runtime.add(RunSpec{JobID: jid("old"), Token: "iacjob.old.secret"})
	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	left.output.next = base
	stateDir := t.TempDir()
	writePosition(t, stateDir, jid("old"), "@"+base.Add(time.Second).Format(time.RFC3339Nano))

	_, _ = left.output.Write([]byte("old\nsaved\nerror\ndone\n"))
	startWorker(t, platform, runtime, WorkerConfig{StateDir: stateDir})
	left.finish(0)
	_, _, logs := platform.waitForResult(t)

	if logs != "error\ndone\n" {
		t.Fatalf("logs=%q", logs)
	}
}

func TestWorkerResendsALongLineItUploadedOnlyInPart(t *testing.T) {
	platform := newFakePlatform(t)
	runtime := newFakeRuntime()
	left := runtime.add(RunSpec{JobID: jid("old"), Token: "iacjob.old.secret"})
	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	left.output.next = base
	stateDir := t.TempDir()
	writePosition(t, stateDir, jid("old"), "@"+base.Format(time.RFC3339Nano))
	long := strings.Repeat("y", 2*partialLogMessageBytes+10) + "\n"
	_, _ = left.output.Write([]byte("uploaded\n" + long + "done\n"))
	startWorker(t, platform, runtime, WorkerConfig{StateDir: stateDir})
	left.finish(0)
	_, _, logs := platform.waitForResult(t)

	if logs != long+"done\n" {
		t.Fatalf("got %d bytes of logs, want the long line whole and the next one", len(logs))
	}
}

func TestWorkerSavesNoPositionPartwayThroughALongLine(t *testing.T) {
	platform := newFakePlatform(t, job("a"))
	runtime := newFakeRuntime()
	stateDir := t.TempDir()
	startWorker(t, platform, runtime, WorkerConfig{StateDir: stateDir})

	run := waitStarted(t, runtime)
	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	run.output.next = base
	_, _ = run.output.Write([]byte("first\n" + strings.Repeat("y", partialLogMessageBytes+100)))
	for deadline := time.Now().Add(5 * time.Second); ; {
		platform.mu.Lock()
		uploaded := len(platform.logs[job("a").Token])
		platform.mu.Unlock()
		if uploaded >= len("first\n")+partialLogMessageBytes {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the first part of the long line was never uploaded")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// A restart resumes after "first", so the long line is sent again whole rather than from its middle.
	var saved time.Time
	for deadline := time.Now().Add(5 * time.Second); saved.IsZero() && time.Now().Before(deadline); {
		saved = (&Worker{config: WorkerConfig{StateDir: stateDir}}).resumePosition(jid("a")).after
		time.Sleep(10 * time.Millisecond)
	}
	if !saved.Equal(base) {
		t.Fatalf("saved %s, want the stamp of the last complete line", saved.Format(time.RFC3339Nano))
	}
	_, _ = run.output.Write([]byte("\n"))
	run.finish(0)
	platform.waitForResult(t)
}

func TestLogBacklogKeepsCheckpointsBoundedForShortLines(t *testing.T) {
	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	var backlog logBacklog
	var last time.Time
	line := 0
	for !backlog.dropping {
		chunk := logChunk{data: bytes.Repeat([]byte("\n"), 32*1024)}
		for end := 1; end <= len(chunk.data); end++ {
			last = base.Add(time.Duration(line))
			chunk.marks = append(chunk.marks, logMark{end: int64(end), at: last})
			line++
		}
		backlog.hold(chunk)
	}

	if limit := maxPendingLogBytes/logMarkSpacing + 2; len(backlog.marks) > limit {
		t.Fatalf("%d checkpoints held for %d bytes of output, want at most %d", len(backlog.marks), backlog.held, limit)
	}
	var resumeAfter time.Time
	for len(backlog.pending) > 0 {
		if at := backlog.sent(min(len(backlog.pending), logChunkBytes)); !at.IsZero() {
			resumeAfter = at
		}
	}
	if !resumeAfter.Equal(last) {
		t.Fatalf("resumes after %s, want the last line dropped", resumeAfter)
	}
}

func TestWorkerCountsARecoveredRunAgainstItsConcurrency(t *testing.T) {
	platform := newFakePlatform(t, job("new"))
	runtime := newFakeRuntime()
	left := runtime.add(RunSpec{JobID: jid("old"), Token: "iacjob.old.secret"})
	startWorker(t, platform, runtime, WorkerConfig{Concurrency: 1})

	select {
	case <-runtime.started:
		t.Fatal("a job started while the recovered run held the only slot")
	case <-time.After(300 * time.Millisecond):
	}
	left.finish(0)
	started := waitStarted(t, runtime)
	started.finish(0)

	if started.spec.JobID != jid("new") {
		t.Fatalf("started %s", started.spec.JobID)
	}
}

func TestWorkerAbandonsAStalledStartWhenTheRunIsCanceled(t *testing.T) {
	claimed := job("a")
	claimed.Spec.LeaseSeconds = 1
	platform := newFakePlatform(t, claimed)
	platform.cancelAll = true
	runtime := newFakeRuntime()
	runtime.stallStart = true
	startWorker(t, platform, runtime, WorkerConfig{})

	_, result, _ := platform.waitForResult(t)

	if result["exitCode"] != float64(-1) || result["errorMessage"] != "The run was canceled before it started." {
		t.Fatalf("result=%v", result)
	}
}

func TestWorkerReportsATimeLimitReachedBeforeTheRunStarted(t *testing.T) {
	limited := job("a")
	limited.Spec.MaxDurationSeconds = 1
	platform := newFakePlatform(t, limited)
	runtime := newFakeRuntime()
	runtime.stallStart = true
	startWorker(t, platform, runtime, WorkerConfig{})

	_, result, _ := platform.waitForResult(t)

	if result["exitCode"] != float64(-1) || result["errorMessage"] != "The run reached its time limit before it started." {
		t.Fatalf("result=%v", result)
	}
}

func TestWorkerSpendsNoFinalLogAttemptWhileTheServerAsksItToWait(t *testing.T) {
	previous := finalLogRetryDelay
	finalLogRetryDelay = 10 * time.Millisecond
	t.Cleanup(func() { finalLogRetryDelay = previous })
	platform := newFakePlatform(t, job("a"))
	// One refusal while the run is live, then as many as there are final attempts less one.
	platform.failLogRequests = finalLogAttempts
	platform.logRetryAfter = "1"
	runtime := newFakeRuntime()
	startWorker(t, platform, runtime, WorkerConfig{})

	run := waitStarted(t, runtime)
	if _, err := run.output.Write(bytes.Repeat([]byte("x"), logChunkBytes)); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; {
		platform.mu.Lock()
		requests := platform.logRequests
		platform.mu.Unlock()
		if requests > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the output was never uploaded")
		}
		time.Sleep(10 * time.Millisecond)
	}
	run.finish(0)
	_, _, logs := platform.waitForResult(t)

	if len(logs) != logChunkBytes {
		t.Fatalf("uploaded %d of %d bytes", len(logs), logChunkBytes)
	}
}

func TestWorkerDropsOutputItCannotUploadInsteadOfHoldingAllOfIt(t *testing.T) {
	platform := newFakePlatform(t, job("a"))
	platform.failLogs = true
	runtime := newFakeRuntime()
	startWorker(t, platform, runtime, WorkerConfig{})

	run := waitStarted(t, runtime)
	chunk := bytes.Repeat([]byte("x"), 1024*1024)
	for written := 0; written < 2*maxPendingLogBytes; written += len(chunk) {
		if _, err := run.output.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	run.log.waitTakenIn(t)
	platform.mu.Lock()
	platform.failLogs = false
	platform.mu.Unlock()
	run.finish(0)
	_, result, logs := platform.waitForResult(t)

	if result["exitCode"] != float64(0) || len(logs) > maxPendingLogBytes+len(logsDroppedNotice)+len(chunk) || !strings.Contains(logs, logsDroppedNotice) {
		t.Fatalf("result=%v, %d bytes of logs", result, len(logs))
	}
}

func TestWorkerResumesAfterOutputItHadToDrop(t *testing.T) {
	platform := newFakePlatform(t, job("a"))
	platform.failLogs = true
	runtime := newFakeRuntime()
	stateDir := t.TempDir()
	startWorker(t, platform, runtime, WorkerConfig{StateDir: stateDir})

	run := waitStarted(t, runtime)
	chunk := bytes.Repeat([]byte(strings.Repeat("x", 1023)+"\n"), 1024)
	for total := 0; total < 2*maxPendingLogBytes; total += len(chunk) {
		if _, err := run.output.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	last := run.output.lastStamp()
	run.log.waitTakenIn(t)
	platform.mu.Lock()
	platform.failLogs = false
	platform.mu.Unlock()

	// The worker removes the position once the run is reported, so it is read while the run is still going.
	deadline := time.Now().Add(10 * time.Second)
	for {
		if position := (&Worker{config: WorkerConfig{StateDir: stateDir}}).resumePosition(jid("a")); position.after.Equal(last) {
			break
		}
		if time.Now().After(deadline) {
			saved, err := os.ReadFile(filepath.Join(stateDir, jid("a")+".uploaded"))
			t.Fatalf("saved %q (%v), the last line was written at %s", saved, err, last.Format(time.RFC3339Nano))
		}
		time.Sleep(10 * time.Millisecond)
	}
	run.finish(0)
	platform.waitForResult(t)
}

func TestJobClientDoesNotFollowARedirectToAnotherHost(t *testing.T) {
	var leaked atomic.Value
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		leaked.Store(r.Header.Get(jobTokenHeader))
	}))
	defer other.Close()
	infisical := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/login", http.StatusTemporaryRedirect)
	}))
	defer infisical.Close()

	_, err := NewJobClient(infisical.URL+"/api", "iacjob.a.secret").Heartbeat(context.Background())

	if err == nil || !strings.Contains(err.Error(), "another address") {
		t.Fatalf("got %v", err)
	}
	if token := leaked.Load(); token != nil {
		t.Fatalf("the other host received the job token %q", token)
	}
}

func TestWorkerStopsARunAtItsTimeLimitWithoutBeingAsked(t *testing.T) {
	limited := job("a")
	limited.Spec.MaxDurationSeconds = 1
	platform := newFakePlatform(t, limited)
	runtime := newFakeRuntime()
	startWorker(t, platform, runtime, WorkerConfig{})

	waitStarted(t, runtime)
	_, result, _ := platform.waitForResult(t)

	if stopped, _ := runtime.state(jid("a")); !stopped {
		t.Fatal("the run was not stopped at its time limit")
	}
	if result["exitCode"] != float64(143) {
		t.Fatalf("result = %v", result)
	}
}

func TestWorkerLeavesARunWithoutATimeLimitRunning(t *testing.T) {
	platform := newFakePlatform(t, job("a"))
	runtime := newFakeRuntime()
	startWorker(t, platform, runtime, WorkerConfig{})

	run := waitStarted(t, runtime)
	time.Sleep(1500 * time.Millisecond)

	if stopped, _ := runtime.state(jid("a")); stopped {
		t.Fatal("a run with no time limit was stopped")
	}
	run.finish(0)
	platform.waitForResult(t)
}

func TestWorkerBacksOffWhileLogUploadsFail(t *testing.T) {
	platform := newFakePlatform(t, job("a"))
	platform.failLogs = true
	runtime := newFakeRuntime()
	startWorker(t, platform, runtime, WorkerConfig{})

	run := waitStarted(t, runtime)
	chunk := bytes.Repeat([]byte("x"), 32*1024)
	for stopAt := time.Now().Add(2500 * time.Millisecond); time.Now().Before(stopAt); {
		if _, err := run.output.Write(chunk); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	platform.mu.Lock()
	requests := platform.logRequests
	platform.failLogs = false
	platform.mu.Unlock()
	run.finish(0)
	platform.waitForResult(t)

	// 1s, then 2s: at most three attempts fit in 2.5 seconds, where each 32 KiB of output used to bring another.
	if requests > 3 {
		t.Fatalf("the worker tried %d uploads in 2.5 seconds while they failed", requests)
	}
}

func TestRetryAfterReadsSecondsAndDates(t *testing.T) {
	if got := retryAfter("7"); got != 7*time.Second {
		t.Errorf("seconds: %v", got)
	}
	if got := retryAfter(time.Now().Add(10 * time.Second).UTC().Format(http.TimeFormat)); got < 8*time.Second || got > 10*time.Second {
		t.Errorf("date: %v", got)
	}
	for _, value := range []string{"", "soon", "-3"} {
		if got := retryAfter(value); got != 0 {
			t.Errorf("%q: %v", value, got)
		}
	}
}
