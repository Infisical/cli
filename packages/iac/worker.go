package iac

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/go-resty/resty/v2"
	"github.com/rs/zerolog/log"
)

const (
	claimRetryDelay   = 5 * time.Second
	logFlushInterval  = time.Second
	logChunkBytes     = 128 * 1024
	heartbeatInterval = 30 * time.Second
	// Output held while uploads fail. Past this, new output is dropped rather than held in the gateway's memory.
	maxPendingLogBytes = 8 * 1024 * 1024
	logsDroppedNotice  = "\n[Infisical: some output was dropped because it could not be uploaded]\n"
	envReadAttempts    = 3
	stopGracePeriod    = 30 * time.Second
	// A job whose result could not be delivered is left for the platform's lease expiry to end.
	resultAttempts = 5
	// The platform holds a claim open for up to 25 seconds when no job is waiting.
	claimTimeout      = 60 * time.Second
	finalLogAttempts  = 5
	logReopenAttempts = 5
	waitAttempts      = 10

	// After a failed upload the next waits this long, doubling to the maximum, so a rate limit or an outage is not met
	// with a request for every piece of output the run prints.
	logRetryInitialDelay = time.Second
	logRetryMaxDelay     = 30 * time.Second
	// The longest Retry-After honoured, so a misbehaving proxy cannot park a run's output for good.
	maxLogRetryAfter = 2 * time.Minute
	// How long a finished run's remaining output keeps being retried before the run is reported and removed.
	finalLogBudget = 3 * time.Minute
)

// Job ids become file names and container labels, so only the form Infisical issues is accepted.
var jobIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

var (
	readyRetryDelay  = 5 * time.Second
	runtimeLostAfter = time.Minute
	// Reading back the most a run's log keeps (3 files of 32 MB) takes seconds; a read still going after this is stuck.
	checkpointScanTimeout = time.Minute
	envReadRetryDelay     = 2 * time.Second
	finalLogRetryDelay    = 2 * time.Second

	// Infisical holds an empty claim open for 25 seconds. An empty answer that comes sooner (a proxy that cuts long
	// requests, or a server that stops holding) would otherwise have every idle gateway ask in a tight loop.
	minEmptyClaimInterval = 5 * time.Second
)

// heartbeatEvery renews a lease three times within its length, so one lost request does not expire it.
func heartbeatEvery(leaseSeconds int) time.Duration {
	if every := time.Duration(leaseSeconds) * time.Second / 3; every > 0 && every < heartbeatInterval {
		return every
	}
	return heartbeatInterval
}

// slotPool limits how many runs execute at once. Runs recovered after a restart count even past the limit.
type slotPool struct {
	slots chan struct{}
	mu    sync.Mutex
	over  int
}

func newSlotPool(size int) *slotPool { return &slotPool{slots: make(chan struct{}, size)} }

func (p *slotPool) acquireNow() {
	select {
	case p.slots <- struct{}{}:
	default:
		p.mu.Lock()
		p.over++
		p.mu.Unlock()
	}
}

func (p *slotPool) release() {
	p.mu.Lock()
	if p.over > 0 {
		p.over--
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()
	<-p.slots
}

type WorkerConfig struct {
	// APIURL ends in /api.
	APIURL string
	// RunAPIURL is the address runs use to reach Infisical, when it differs from the gateway's (a container cannot
	// reach the host's loopback).
	RunAPIURL    string
	DefaultImage string
	Concurrency  int
	// StateDir holds how much of each run's output has been uploaded, so a restarted gateway resumes from there.
	StateDir string
}

type Worker struct {
	config  WorkerConfig
	runtime Runtime
	// Carries the gateway's own token. Only used to claim; a run never sees it.
	gatewayHTTP *resty.Client
	// What INFISICAL_CUSTOM_HEADERS adds to the gateway's requests, for the calls made with a job's token.
	headers map[string]string
}

func NewWorker(config WorkerConfig, runtime Runtime, gatewayHTTP *resty.Client) *Worker {
	if config.Concurrency < 1 {
		config.Concurrency = 1
	}
	if config.DefaultImage == "" {
		config.DefaultImage = DefaultImage
	}
	if config.RunAPIURL == "" {
		config.RunAPIURL = config.APIURL
	}
	if config.StateDir == "" {
		// Not the shared temporary directory, where another local user could plant the directory or a link in it.
		// A systemd service runs as root with no home directory to derive a cache directory from.
		if os.Geteuid() == 0 {
			config.StateDir = "/var/lib/infisical/iac"
		} else if cache, err := os.UserCacheDir(); err == nil {
			config.StateDir = filepath.Join(cache, "infisical", "iac")
		}
	}
	headers, err := util.GetInfisicalCustomHeadersMap()
	if err != nil {
		log.Warn().Err(err).Msg("IaC: INFISICAL_CUSTOM_HEADERS could not be read and is not sent with job requests")
	}
	return &Worker{config: config, runtime: runtime, gatewayHTTP: gatewayHTTP, headers: headers}
}

func (w *Worker) jobClient(token string) *JobClient {
	client := NewJobClient(w.config.APIURL, token)
	client.headers = w.headers
	return client
}

// waitUntilReady returns once the runtime can start a run, so a gateway whose runtime is down takes no jobs.
func (w *Worker) waitUntilReady(ctx context.Context) {
	for warned := false; ctx.Err() == nil; {
		readyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := w.runtime.Ready(readyCtx)
		cancel()
		if err == nil {
			return
		}
		if !warned {
			log.Warn().Err(err).Msg("IaC: the runtime is not ready; not taking jobs until it is")
			warned = true
		}
		select {
		case <-time.After(readyRetryDelay):
		case <-ctx.Done():
		}
	}
}

func (w *Worker) claim(ctx context.Context) (*ClaimedJob, error) {
	var out struct {
		Job *ClaimedJob `json:"job"`
	}
	ctx, cancel := context.WithTimeout(ctx, claimTimeout)
	defer cancel()
	res, err := w.gatewayHTTP.R().SetContext(ctx).SetResult(&out).Post(w.config.APIURL + "/v1/iac/executor/jobs/claim")
	if err != nil {
		return nil, err
	}
	if res.IsError() {
		return nil, fmt.Errorf("claim refused (%d): %s", res.StatusCode(), res.String())
	}
	if out.Job != nil && !jobIDPattern.MatchString(out.Job.Spec.JobID) {
		return nil, errors.New("Infisical returned a job with an identifier that is not a UUID")
	}
	return out.Job, nil
}

// heartbeat gives one renewal less time than the gap to the next, so a stalled request cannot outlast the lease.
func heartbeat(ctx context.Context, client *JobClient, every time.Duration) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, every)
	defer cancel()
	return client.Heartbeat(ctx)
}

// Run blocks until ctx ends. Jobs already running are left to finish on their own lease.
func (w *Worker) Run(ctx context.Context) {
	pool := newSlotPool(w.config.Concurrency)
	var running sync.WaitGroup

	w.waitUntilReady(ctx)
	w.recover(ctx, pool, &running)

	for ctx.Err() == nil {
		select {
		case pool.slots <- struct{}{}:
		case <-ctx.Done():
			continue
		}
		w.waitUntilReady(ctx)
		if ctx.Err() != nil {
			pool.release()
			continue
		}
		asked := time.Now()
		job, err := w.claim(ctx)
		if err != nil || job == nil {
			pool.release()
			if ctx.Err() != nil {
				continue
			}
			wait := minEmptyClaimInterval - time.Since(asked)
			if err != nil {
				log.Warn().Err(err).Msg("IaC: could not ask Infisical for a job")
				wait = claimRetryDelay
			}
			if wait > 0 {
				select {
				case <-time.After(wait):
				case <-ctx.Done():
				}
			}
			continue
		}
		running.Add(1)
		go func() {
			defer running.Done()
			defer pool.release()
			w.execute(ctx, job)
		}()
	}
	running.Wait()
}

func (w *Worker) execute(ctx context.Context, job *ClaimedJob) {
	// Measured from the claim, as Infisical measures it, so pulling the image counts too.
	var deadline time.Time
	if job.Spec.MaxDurationSeconds > 0 {
		deadline = time.Now().Add(time.Duration(job.Spec.MaxDurationSeconds) * time.Second)
	}
	logger := log.With().Str("jobId", job.Spec.JobID).Str("runId", job.Spec.RunID).Logger()
	client := w.jobClient(job.Token)

	specJSON, err := json.Marshal(job.Spec)
	if err != nil {
		logger.Error().Err(err).Msg("IaC: could not encode the job")
		return
	}
	image := w.config.DefaultImage
	if job.Spec.CustomImage != nil && *job.Spec.CustomImage != "" {
		image = *job.Spec.CustomImage
	}
	logger.Info().Str("type", job.Spec.Type).Str("image", image).Msg("IaC: starting job")
	every := heartbeatEvery(job.Spec.LeaseSeconds)
	// Starting can mean pulling an image, which may take longer than the lease.
	startCtx, abandonStart := context.WithCancel(ctx)
	defer abandonStart()
	if !deadline.IsZero() {
		var expire context.CancelFunc
		startCtx, expire = context.WithDeadline(startCtx, deadline)
		defer expire()
	}
	started := make(chan struct{})
	var canceled atomic.Bool
	go func() {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-started:
				return
			case <-ticker.C:
				if stopRequested(heartbeat(ctx, client, every)) {
					canceled.Store(true)
					abandonStart()
					return
				}
			}
		}
	}()
	// Without a saved position a restart cannot tell that none of the run's output was uploaded.
	w.writePosition(job.Spec.JobID, "0")
	env := map[string]string{
		JobSpecEnvName: string(specJSON),
		APIURLEnvName:  w.config.RunAPIURL,
		"HOME":         "/workspace",
	}
	if !deadline.IsZero() {
		env[DeadlineEnvName] = strconv.FormatInt(deadline.Unix(), 10)
	}
	handle, err := w.runtime.Start(startCtx, RunSpec{
		JobID: job.Spec.JobID,
		Image: image,
		Args:  []string{"iac", "exec"},
		Env:   env,
		Token: job.Token,
	})
	close(started)
	if canceled.Load() {
		logger.Info().Msg("IaC: the run was canceled before it started")
		if err == nil {
			// The cancel can arrive as the run starts, so it is stopped like any other before being removed.
			_ = w.runtime.Stop(context.WithoutCancel(ctx), handle, stopGracePeriod)
			_ = w.runtime.Cleanup(context.WithoutCancel(ctx), handle)
		}
		_ = os.Remove(w.positionFile(job.Spec.JobID))
		w.report(client, -1, "The run was canceled before it started.")
		return
	}
	if err != nil && !deadline.IsZero() && !time.Now().Before(deadline) {
		logger.Warn().Msg("IaC: the run reached its time limit before it started")
		_ = os.Remove(w.positionFile(job.Spec.JobID))
		w.report(client, -1, "The run reached its time limit before it started.")
		return
	}
	if err != nil {
		logger.Error().Err(err).Msg("IaC: could not start the run")
		_ = os.Remove(w.positionFile(job.Spec.JobID))
		w.report(client, -1, "The executor could not start the run: "+err.Error())
		return
	}
	w.follow(ctx, handle, client, logPosition{known: true}, every, false, deadline)
}

// stopRequested reads a heartbeat or upload answer: the user canceled, or the platform no longer recognises the job
// (lease expired, force-unlocked) and nothing it does may land.
func stopRequested(cancelRequested bool, err error) bool {
	var refused *statusError
	return cancelRequested || (errors.As(err, &refused) && refused.Status == 401)
}

func (w *Worker) positionFile(jobID string) string {
	return filepath.Join(w.config.StateDir, jobID+".uploaded")
}

// follow relays a run's output from where from says it was uploaded to, stops it on request, and reports how it ended.
func (w *Worker) follow(ctx context.Context, handle RunHandle, client *JobClient, from logPosition, every time.Duration, stopNow bool, deadline time.Time) {
	logger := log.With().Str("jobId", handle.JobID).Logger()
	// A gateway shutdown must not kill the run mid-apply: the container keeps going and the next start recovers it.
	runCtx := context.WithoutCancel(ctx)
	defer func() {
		if ctx.Err() != nil {
			return
		}
		if err := w.runtime.Cleanup(runCtx, handle); err != nil {
			logger.Warn().Err(err).Msg("IaC: could not remove the run's container")
		}
		_ = os.Remove(w.positionFile(handle.JobID))
	}()

	var stopOnce sync.Once
	var exited atomic.Bool
	stop := func() {
		if exited.Load() {
			return
		}
		stopOnce.Do(func() {
			logger.Info().Msg("IaC: cancel requested, stopping the run")
			go func() {
				if err := w.runtime.Stop(runCtx, handle, stopGracePeriod); err != nil {
					logger.Warn().Err(err).Msg("IaC: could not stop the run")
				}
			}()
		})
	}

	// The gateway was away while the run was canceled or its token ended.
	if stopNow {
		stop()
	}
	// Infisical asks for the same stop through the heartbeat. This one works when Infisical cannot be reached.
	if !deadline.IsZero() {
		timer := time.AfterFunc(time.Until(deadline), func() {
			logger.Warn().Msg("IaC: the run reached its time limit")
			stop()
		})
		defer timer.Stop()
	}

	logsDone := make(chan struct{})
	go func() {
		defer close(logsDone)
		w.relayLogs(ctx, handle, client, from, stop)
	}()

	// The lease is renewed until the result is delivered, not only until the container exits.
	reported := make(chan struct{})
	defer close(reported)
	go func() {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-reported:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				if stopRequested(heartbeat(ctx, client, every)) {
					stop()
				}
			}
		}
	}()

	exitCode, err := w.runtime.Wait(ctx, handle)
	// A dropped connection to the runtime says nothing about the run, which may be mid-apply: ask again once the
	// runtime answers, and only give the run up when it still cannot be found.
	for attempt := 1; err != nil && ctx.Err() == nil && attempt < waitAttempts; attempt++ {
		logger.Warn().Err(err).Msg("IaC: could not wait for the run; asking the runtime again")
		select {
		case <-time.After(readyRetryDelay):
		case <-ctx.Done():
		}
		// A runtime that stays away must use up the attempts, or the lease would be renewed for a run nobody watches.
		readyCtx, cancel := context.WithTimeout(ctx, runtimeLostAfter)
		w.waitUntilReady(readyCtx)
		cancel()
		exitCode, err = w.runtime.Wait(ctx, handle)
	}
	// Losing track of the run is not an exit: a cancel must still stop it while its output is drained.
	exited.Store(err == nil)
	if ctx.Err() != nil {
		return
	}
	<-logsDone
	if err != nil {
		logger.Error().Err(err).Msg("IaC: lost track of the run")
		w.report(client, -1, "The executor lost track of the run: "+err.Error())
		return
	}
	logger.Info().Int("exitCode", exitCode).Msg("IaC: job finished")
	message := ""
	if exitCode != 0 {
		message = fmt.Sprintf("The run exited with status %d. See the logs for details.", exitCode)
	}
	w.report(client, exitCode, message)
}

func (w *Worker) relayLogs(ctx context.Context, handle RunHandle, client *JobClient, from logPosition, stop func()) {
	reader, err := w.runtime.Logs(ctx, handle, from.known)
	if err != nil {
		log.Warn().Err(err).Str("jobId", handle.JobID).Msg("IaC: could not read the run's output")
		return
	}

	chunks := make(chan logChunk)
	go func() {
		defer close(chunks)
		defer func() { reader.Close() }()
		// Docker drops its oldest log file as a run writes more, so the offset of what was uploaded stops matching
		// the stream a restarted gateway reads. It resumes after the line stamped with the saved time instead, found
		// first in what Docker kept: a clock set back stamps lines out of order, so no stamp alone says whether a
		// line came before or after the saved one.
		after, legacySkip := from.after, from.legacyBytes
		seeking := !after.IsZero()
		checkpoint := w.findCheckpoint(ctx, handle, after, seeking)
		realigned := 0
		var index int64
		var lastAt, relayedAt time.Time
		failures := 0
		messages := newLogMessageReader(reader)
		var chunk logChunk
		for {
			msg, readErr := messages.next()
			if msg.at.IsZero() {
				msg.at = lastAt
			}
			lastAt = msg.at
			text := msg.text
			if seeking && len(text) > 0 && index == 0 && checkpoint.scanned && checkpoint.first.seen && !checkpoint.first.same(recordOf(msg)) {
				// Docker rotated its log between the scan and this read, so the scan's count no longer lines up
				// with it. Scanning again and reading after it lines them up unless Docker rotates again in between.
				if realigned < logReopenAttempts {
					realigned++
					reader.Close()
					checkpoint = w.findCheckpoint(ctx, handle, after, seeking)
					reopened, openErr := w.runtime.Logs(ctx, handle, from.known)
					if openErr != nil {
						log.Warn().Err(openErr).Str("jobId", handle.JobID).Msg("IaC: could not read the run's output")
						return
					}
					reader, messages = reopened, newLogMessageReader(reopened)
					lastAt = time.Time{}
					continue
				}
				checkpoint.scanned = false
			}
			if seeking && len(text) > 0 {
				switch {
				case checkpoint.scanned && checkpoint.found:
					text = nil
					// Docker rotating its log since the scan moves the saved line earlier, never later. Reaching
					// where it was without passing it means rotation took it, and the output after it, away.
					if msg.complete && msg.at.Equal(after) {
						seeking = false
					} else if index == checkpoint.index {
						seeking = false
						chunk.data = append(chunk.data, logsLostNotice...)
					}
				case checkpoint.scanned:
					// Rotation drops the oldest output first, so everything kept was written after the saved line.
					seeking = false
					chunk.data = append(chunk.data, logsLostNotice...)
				case msg.at.Equal(after):
					text = nil
					seeking = !msg.complete
				case msg.at.After(after):
					seeking = false
					chunk.data = append(chunk.data, logsLostNotice...)
				default:
					text = nil
				}
				index++
			}
			if legacySkip > 0 {
				skipped := min(int64(len(text)), legacySkip)
				legacySkip -= skipped
				text = text[skipped:]
			}
			if len(text) > 0 {
				chunk.data = append(chunk.data, text...)
				failures = 0
			}
			if len(text) > 0 && msg.complete && !msg.at.IsZero() {
				chunk.marks = appendMark(chunk.marks, logMark{end: int64(len(chunk.data)), at: msg.at})
				relayedAt = msg.at
			}
			if len(chunk.data) > 0 && (readErr != nil || messages.buffered() == 0 || len(chunk.data) >= 32*1024) {
				chunks <- chunk
				chunk = logChunk{}
			}
			if readErr == nil {
				continue
			}
			// The stream ending in an error is the runtime's connection failing, not the run finishing. A stream
			// that started partway through cannot be lined up with a new one, so it is not reopened.
			if errors.Is(readErr, io.EOF) || !from.known || ctx.Err() != nil || failures >= logReopenAttempts {
				return
			}
			failures++
			log.Warn().Err(readErr).Str("jobId", handle.JobID).Msg("IaC: the run's output stream broke; reopening it")
			select {
			case <-time.After(readyRetryDelay):
			case <-ctx.Done():
				return
			}
			reopened, openErr := w.runtime.Logs(ctx, handle, true)
			if openErr != nil {
				return
			}
			reader.Close()
			reader, messages = reopened, newLogMessageReader(reopened)
			// A line passed on only in part is passed on again whole, rather than risk losing the rest of it.
			if !relayedAt.IsZero() {
				after, legacySkip, seeking = relayedAt, 0, true
			} else {
				after, legacySkip, seeking = from.after, from.legacyBytes, !from.after.IsZero()
			}
			checkpoint = w.findCheckpoint(ctx, handle, after, seeking)
			index = 0
			lastAt = time.Time{}
		}
	}()

	var backlog logBacklog
	var retryAt time.Time
	var retryDelay time.Duration
	flush := func(sendCtx context.Context) (attempted bool) {
		if time.Now().Before(retryAt) {
			return false
		}
		for len(backlog.pending) > 0 {
			attempted = true
			size := min(len(backlog.pending), logChunkBytes)
			cancelRequested, sendErr := client.AppendLogs(sendCtx, backlog.pending[:size])
			if sendErr != nil {
				log.Warn().Err(sendErr).Str("jobId", handle.JobID).Msg("IaC: could not upload run output")
				if stopRequested(false, sendErr) {
					stop()
					backlog = logBacklog{}
				}
				retryDelay = min(max(retryDelay*2, logRetryInitialDelay), logRetryMaxDelay)
				// Spread over the second half of the delay, so gateways that failed together do not retry together.
				wait := retryDelay/2 + rand.N(retryDelay/2+1)
				var refused *statusError
				if errors.As(sendErr, &refused) && refused.RetryAfter > 0 {
					wait = min(refused.RetryAfter, maxLogRetryAfter)
				}
				retryAt = time.Now().Add(wait)
				return true
			}
			retryDelay, retryAt = 0, time.Time{}
			if resumeAfter := backlog.sent(size); !resumeAfter.IsZero() {
				w.savePosition(handle.JobID, resumeAfter)
			}
			if cancelRequested {
				stop()
			}
		}
		return attempted
	}
	ticker := time.NewTicker(logFlushInterval)
	defer ticker.Stop()
	for {
		select {
		case chunk, ok := <-chunks:
			if !ok {
				// Nothing reads the output again once the run is removed, so the last of it is retried, each attempt
				// waiting out the server's back-off so none is spent on a request it would refuse.
				giveUpAt := time.Now().Add(finalLogBudget)
				finalCtx, cancelFinal := context.WithDeadline(context.WithoutCancel(ctx), giveUpAt)
				defer cancelFinal()
				for attempts := 0; len(backlog.pending) > 0 && attempts < finalLogAttempts; {
					wait := time.Until(retryAt)
					if attempts > 0 {
						wait = max(wait, finalLogRetryDelay)
					}
					if wait > 0 {
						if time.Now().Add(wait).After(giveUpAt) {
							break
						}
						time.Sleep(wait)
					}
					if flush(finalCtx) {
						attempts++
					}
				}
				return
			}
			backlog.hold(chunk)
			if len(backlog.pending) >= logChunkBytes {
				flush(context.WithoutCancel(ctx))
			}
		case <-ticker.C:
			flush(context.WithoutCancel(ctx))
		}
	}
}

// findCheckpoint looks for the saved line in the output the runtime keeps. scanned is false when that could not be
// read, and the stream is then searched by stamp alone.
func (w *Worker) findCheckpoint(ctx context.Context, handle RunHandle, after time.Time, seeking bool) logCheckpoint {
	if !seeking {
		return logCheckpoint{}
	}
	for attempt := 1; ; attempt++ {
		checkpoint, err := w.scanRetainedLogs(ctx, handle, after)
		if err == nil {
			checkpoint.scanned = true
			return checkpoint
		}
		log.Warn().Err(err).Str("jobId", handle.JobID).Msg("IaC: could not read the run's kept output")
		// A runtime that did not answer in time is not asked again: the relay, and the job's slot with it, would wait.
		if attempt == logReopenAttempts || errors.Is(err, context.DeadlineExceeded) {
			return logCheckpoint{}
		}
		select {
		case <-time.After(readyRetryDelay):
		case <-ctx.Done():
			return logCheckpoint{}
		}
	}
}

// scanRetainedLogs reads the kept output within checkpointScanTimeout. The reader is closed when time runs out, so a
// runtime whose read ignores the context cannot hold the relay either.
func (w *Worker) scanRetainedLogs(ctx context.Context, handle RunHandle, after time.Time) (logCheckpoint, error) {
	scanCtx, cancel := context.WithTimeout(ctx, checkpointScanTimeout)
	defer cancel()
	reader, err := w.runtime.RetainedLogs(scanCtx, handle)
	if err != nil {
		return logCheckpoint{}, err
	}
	defer reader.Close()
	stopClosing := context.AfterFunc(scanCtx, func() { reader.Close() })
	defer stopClosing()
	checkpoint, err := scanForCheckpoint(reader, after)
	if scanErr := scanCtx.Err(); scanErr != nil && ctx.Err() == nil {
		return logCheckpoint{}, scanErr
	}
	return checkpoint, err
}

func (w *Worker) report(client *JobClient, exitCode int, message string) {
	for attempt := 1; attempt <= resultAttempts; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := client.ReportResult(ctx, exitCode, message)
		cancel()
		if err == nil {
			return
		}
		var refused *statusError
		if errors.As(err, &refused) && refused.Status < 500 {
			log.Warn().Err(err).Msg("IaC: Infisical did not accept the job's result")
			return
		}
		time.Sleep(time.Duration(attempt) * 2 * time.Second)
	}
	log.Error().Msg("IaC: could not report the job's result; Infisical will end the run when its lease expires")
}

func (w *Worker) recover(ctx context.Context, pool *slotPool, running *sync.WaitGroup) {
	handles, err := w.runtime.List(ctx)
	// Taking jobs before this succeeds would leave earlier runs with no lease renewal, output or result.
	for err != nil && ctx.Err() == nil {
		log.Warn().Err(err).Msg("IaC: could not look for runs left by a previous start; trying again")
		select {
		case <-time.After(readyRetryDelay):
		case <-ctx.Done():
			return
		}
		w.waitUntilReady(ctx)
		handles, err = w.runtime.List(ctx)
	}
	if err != nil {
		return
	}
	for _, handle := range handles {
		if !jobIDPattern.MatchString(handle.JobID) {
			log.Warn().Str("containerId", handle.ID).Msg("IaC: ignoring a container whose job identifier is not a UUID")
			continue
		}
		token, err := w.recoveredToken(ctx, handle)
		if errors.Is(err, ErrNotRecorded) {
			log.Warn().Str("jobId", handle.JobID).Msg("IaC: removing a run that has no job token")
			_ = w.runtime.Cleanup(ctx, handle)
			continue
		}
		if err != nil {
			// It may be a healthy apply: Infisical ends it when its lease expires, and the next start looks again.
			log.Warn().Err(err).Str("jobId", handle.JobID).Msg("IaC: could not inspect a run left by a previous start; leaving it alone")
			continue
		}
		client := w.jobClient(token)
		pool.acquireNow()
		running.Add(1)
		if handle.NeverStarted {
			log.Warn().Str("jobId", handle.JobID).Msg("IaC: removing a run the previous start never started")
			_ = w.runtime.Cleanup(ctx, handle)
			go func() {
				defer running.Done()
				defer pool.release()
				w.report(client, -1, "The executor restarted before the run started.")
			}()
			continue
		}
		log.Info().Str("jobId", handle.JobID).Msg("IaC: resuming a run left by a previous start")
		every := w.recoveredHeartbeatInterval(ctx, handle)
		deadline := w.recoveredDeadline(ctx, handle)
		go func() {
			defer running.Done()
			defer pool.release()
			// The lease went unrenewed while the gateway was down, so it is renewed before the first tick. A run already
			// past its limit is stopped without waiting on that request, which can take as long as Infisical does.
			overdue := !deadline.IsZero() && !time.Now().Before(deadline)
			stopNow := overdue || stopRequested(heartbeat(ctx, client, every))
			w.follow(ctx, handle, client, w.resumePosition(handle.JobID), every, stopNow, deadline)
		}()
	}
}

func (w *Worker) recoveredHeartbeatInterval(ctx context.Context, handle RunHandle) time.Duration {
	var spec JobSpec
	if raw, err := w.runtime.Env(ctx, handle, JobSpecEnvName); err == nil && json.Unmarshal([]byte(raw), &spec) == nil {
		return heartbeatEvery(spec.LeaseSeconds)
	}
	return heartbeatInterval
}

// A run started by a gateway that did not record its limit has none here, and Infisical still stops it through the
// heartbeat. A limit that passed while the gateway was down stops the run as soon as it is followed.
func (w *Worker) recoveredDeadline(ctx context.Context, handle RunHandle) time.Time {
	raw, err := w.runtime.Env(ctx, handle, DeadlineEnvName)
	if err != nil {
		return time.Time{}
	}
	seconds, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || seconds <= 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0)
}

func (w *Worker) recoveredToken(ctx context.Context, handle RunHandle) (token string, err error) {
	for attempt := 1; ; attempt++ {
		token, err = w.runtime.Token(ctx, handle)
		if err == nil || errors.Is(err, ErrNotRecorded) || attempt == envReadAttempts {
			return token, err
		}
		select {
		case <-time.After(envReadRetryDelay):
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
}
