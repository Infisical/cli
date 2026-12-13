package iac

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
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
	stopGracePeriod   = 30 * time.Second
	// A job whose result could not be delivered is left for the platform's lease expiry to end.
	resultAttempts = 5
)

var readyRetryDelay = 5 * time.Second

type WorkerConfig struct {
	// APIURL ends in /api.
	APIURL string
	// RunAPIURL is the address runs use to reach Infisical, when it differs from the gateway's (a container cannot
	// reach the host's loopback).
	RunAPIURL    string
	DefaultImage string
	Concurrency  int
}

// Worker claims jobs for one gateway and runs each in its own container.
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
	res, err := w.gatewayHTTP.R().SetContext(ctx).SetResult(&out).Post(w.config.APIURL + "/v1/iac/executor/jobs/claim")
	if err != nil {
		return nil, err
	}
	if res.IsError() {
		return nil, fmt.Errorf("claim refused (%d): %s", res.StatusCode(), res.String())
	}
	return out.Job, nil
}

// Run blocks until ctx ends. Jobs already running are left to finish on their own lease.
func (w *Worker) Run(ctx context.Context) {
	slots := make(chan struct{}, w.config.Concurrency)
	var running sync.WaitGroup

	w.recover(ctx, slots, &running)

	for ctx.Err() == nil {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			continue
		}
		w.waitUntilReady(ctx)
		if ctx.Err() != nil {
			<-slots
			continue
		}
		job, err := w.claim(ctx)
		if err != nil || job == nil {
			<-slots
			if err != nil && ctx.Err() == nil {
				log.Warn().Err(err).Msg("IaC: could not ask Infisical for a job")
				select {
				case <-time.After(claimRetryDelay):
				case <-ctx.Done():
				}
			}
			continue
		}
		running.Add(1)
		go func() {
			defer running.Done()
			defer func() { <-slots }()
			w.execute(ctx, job)
		}()
	}
	running.Wait()
}

func (w *Worker) execute(ctx context.Context, job *ClaimedJob) {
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
	// Starting can mean pulling an image, which may take longer than the lease.
	started := make(chan struct{})
	go func() {
		ticker := time.NewTicker(heartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-started:
				return
			case <-ticker.C:
				_, _ = client.Heartbeat(ctx)
			}
		}
	}()
	handle, err := w.runtime.Start(ctx, RunSpec{
		JobID: job.Spec.JobID,
		Image: image,
		Args:  []string{"iac", "exec"},
		Env: map[string]string{
			JobTokenEnvName: job.Token,
			JobSpecEnvName:  string(specJSON),
			APIURLEnvName:   w.config.RunAPIURL,
			"HOME":          "/workspace",
		},
	})
	close(started)
	if err != nil {
		logger.Error().Err(err).Msg("IaC: could not start the run")
		w.report(client, -1, "The executor could not start the run: "+err.Error())
		return
	}
	w.follow(ctx, handle, client, true)
}

// follow relays a run's output, stops it on request, and reports how it ended.
func (w *Worker) follow(ctx context.Context, handle RunHandle, client *JobClient, fromStart bool) {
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
	}()

	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			logger.Info().Msg("IaC: cancel requested, stopping the run")
			go func() {
				if err := w.runtime.Stop(runCtx, handle, stopGracePeriod); err != nil {
					logger.Warn().Err(err).Msg("IaC: could not stop the run")
				}
			}()
		})
	}

	logsDone := make(chan struct{})
	go func() {
		defer close(logsDone)
		w.relayLogs(ctx, handle, client, fromStart, stop)
	}()

	waitDone := make(chan struct{})
	go func() {
		ticker := time.NewTicker(heartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-waitDone:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				cancelRequested, err := client.Heartbeat(ctx)
				var refused *statusError
				// The platform no longer recognises the job (lease expired, force-unlocked): nothing it does may land.
				if cancelRequested || (errors.As(err, &refused) && refused.Status == 401) {
					stop()
				}
			}
		}
	}()

	exitCode, err := w.runtime.Wait(ctx, handle)
	close(waitDone)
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

func (w *Worker) relayLogs(ctx context.Context, handle RunHandle, client *JobClient, fromStart bool, stop func()) {
	reader, err := w.runtime.Logs(ctx, handle, fromStart)
	if err != nil {
		log.Warn().Err(err).Str("jobId", handle.JobID).Msg("IaC: could not read the run's output")
		return
	}
	defer reader.Close()

	chunks := make(chan []byte)
	go func() {
		defer close(chunks)
		buffer := make([]byte, 32*1024)
		for {
			n, readErr := reader.Read(buffer)
			if n > 0 {
				chunks <- append([]byte(nil), buffer[:n]...)
			}
			if readErr != nil {
				return
			}
		}
	}()

	var pending []byte
	flush := func() {
		for len(pending) > 0 {
			size := min(len(pending), logChunkBytes)
			cancelRequested, sendErr := client.AppendLogs(context.WithoutCancel(ctx), pending[:size])
			if sendErr != nil {
				log.Warn().Err(sendErr).Str("jobId", handle.JobID).Msg("IaC: could not upload run output")
				var refused *statusError
				if errors.As(sendErr, &refused) && refused.Status == 401 {
					stop()
					pending = nil
				}
				return
			}
			pending = pending[size:]
			if cancelRequested {
				stop()
			}
		}
	}
	ticker := time.NewTicker(logFlushInterval)
	defer ticker.Stop()
	for {
		select {
		case chunk, ok := <-chunks:
			if !ok {
				flush()
				return
			}
			pending = append(pending, chunk...)
			if len(pending) >= logChunkBytes {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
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

// recover picks up runs a previous gateway process left behind.
func (w *Worker) recover(ctx context.Context, slots chan struct{}, running *sync.WaitGroup) {
	handles, err := w.runtime.List(ctx)
	if err != nil {
		log.Warn().Err(err).Msg("IaC: could not look for runs left by a previous start")
		return
	}
	for _, handle := range handles {
		token, err := w.runtime.Env(ctx, handle, JobTokenEnvName)
		if err != nil {
			log.Warn().Err(err).Str("jobId", handle.JobID).Msg("IaC: removing a run that cannot be recovered")
			_ = w.runtime.Cleanup(ctx, handle)
			continue
		}
		if handle.NeverStarted {
			log.Warn().Str("jobId", handle.JobID).Msg("IaC: removing a run the previous start never started")
			_ = w.runtime.Cleanup(ctx, handle)
			w.report(w.jobClient(token), -1, "The executor restarted before the run started.")
			continue
		}
		log.Info().Str("jobId", handle.JobID).Msg("IaC: resuming a run left by a previous start")
		running.Add(1)
		go func() {
			defer running.Done()
			// Recovered runs may exceed the concurrency limit until they finish; they hold a slot when one is free.
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			default:
			}
			w.follow(ctx, handle, w.jobClient(token), false)
		}()
	}
}
