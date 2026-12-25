package iac

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	jobTokenHeader = "x-infisical-iac-job-token"
	// A project's variables are the largest answer besides a saved plan, which has its own limit. Anything bigger is
	// refused rather than read into memory.
	maxResponseBytes = maxExtractedFileBytes
)

type JobSpec struct {
	JobID            string  `json:"jobId"`
	RunID            string  `json:"runId"`
	ProjectID        string  `json:"projectId"`
	Type             string  `json:"type"`
	IsSpeculative    bool    `json:"isSpeculative"`
	IsDestroy        bool    `json:"isDestroy"`
	Engine           string  `json:"engine"`
	EngineVersion    string  `json:"engineVersion"`
	CustomImage      *string `json:"customImage"`
	CustomCommand    *string `json:"customCommand"`
	WorkingDirectory string  `json:"workingDirectory"`
	LeaseSeconds     int     `json:"leaseSeconds"`
	// Infisical stops the job after this long from its claim. Zero from a server that sets no limit.
	MaxDurationSeconds int `json:"maxDurationSeconds"`
	// False from a server that would show the engine's color codes as text.
	SupportsColoredLogs bool `json:"supportsColoredLogs"`
}

type ClaimedJob struct {
	Token string  `json:"token"`
	Spec  JobSpec `json:"spec"`
}

type Variable struct {
	Key         string `json:"key"`
	Value       string `json:"value"`
	Category    string `json:"category"`
	IsSensitive bool   `json:"isSensitive"`
	IsHcl       bool   `json:"isHcl"`
}

// JobClient calls the endpoints one job's token reaches. apiURL ends in /api.
type JobClient struct {
	apiURL string
	token  string
	http   *http.Client
	// Sent with every request. The gateway sets these from INFISICAL_CUSTOM_HEADERS; a run has none.
	headers map[string]string
}

func NewJobClient(apiURL, token string) *JobClient {
	client := &http.Client{
		Timeout: 5 * time.Minute,
		// Go resends custom headers on a redirect, which would hand the job token to wherever it points.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			origin := via[0].URL
			if req.URL.Scheme != origin.Scheme || req.URL.Host != origin.Host {
				return errors.New("Infisical redirected the request to another address, which is not followed")
			}
			if len(via) >= 5 {
				return errors.New("Infisical redirected the request too many times")
			}
			return nil
		},
	}
	return &JobClient{apiURL: strings.TrimRight(apiURL, "/"), token: token, http: client}
}

type statusError struct {
	Status  int
	Message string
	// What Infisical asked for in Retry-After, or zero.
	RetryAfter time.Duration
}

func (e *statusError) Error() string {
	return fmt.Sprintf("Infisical answered %d: %s", e.Status, e.Message)
}

func (c *JobClient) url(path string) string { return c.apiURL + "/v1/iac/executor/job" + path }

func (c *JobClient) do(ctx context.Context, method, path, contentType string, body []byte) ([]byte, error) {
	return c.doWithLimit(ctx, method, path, contentType, body, maxResponseBytes)
}

func (c *JobClient) doWithLimit(ctx context.Context, method, path, contentType string, body []byte, limit int) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.url(path), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for name, value := range c.headers {
		req.Header.Set(name, value)
	}
	req.Header.Set(jobTokenHeader, c.token)
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errors.New("Infisical's answer is larger than a run accepts")
	}
	if res.StatusCode >= 300 {
		var parsed struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &parsed)
		return nil, &statusError{Status: res.StatusCode, Message: parsed.Message, RetryAfter: retryAfter(res.Header.Get("Retry-After"))}
	}
	return data, nil
}

// retryAfter reads either form the header takes: a number of seconds or a date.
func retryAfter(value string) time.Duration {
	if seconds, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		return max(time.Until(at), 0)
	}
	return 0
}

func (c *JobClient) postJSON(ctx context.Context, method, path string, payload, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	data, err := c.do(ctx, method, path, "application/json", body)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

type cancelState struct {
	CancelRequested bool `json:"cancelRequested"`
}

func (c *JobClient) Heartbeat(ctx context.Context) (cancelRequested bool, err error) {
	var out cancelState
	err = c.postJSON(ctx, http.MethodPost, "/heartbeat", struct{}{}, &out)
	return out.CancelRequested, err
}

func (c *JobClient) AppendLogs(ctx context.Context, chunk []byte) (cancelRequested bool, err error) {
	data, err := c.do(ctx, http.MethodPost, "/logs", "application/octet-stream", chunk)
	if err != nil {
		return false, err
	}
	var out cancelState
	err = json.Unmarshal(data, &out)
	return out.CancelRequested, err
}

func (c *JobClient) ReportResult(ctx context.Context, exitCode int, errorMessage string) error {
	payload := map[string]any{"exitCode": exitCode}
	if errorMessage != "" {
		payload["errorMessage"] = errorMessage
	}
	return c.postJSON(ctx, http.MethodPost, "/result", payload, nil)
}

// SourceURL is where the run's repository archive is downloaded from. It is fetched without the job token.
func (c *JobClient) SourceURL(ctx context.Context) (string, error) {
	data, err := c.do(ctx, http.MethodGet, "/source", "", nil)
	if err != nil {
		return "", err
	}
	var out struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", err
	}
	parsed, err := url.Parse(out.URL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return "", errors.New("Infisical did not say where to download the source from")
	}
	return out.URL, nil
}

func (c *JobClient) Variables(ctx context.Context) ([]Variable, error) {
	data, err := c.do(ctx, http.MethodGet, "/variables", "", nil)
	if err != nil {
		return nil, err
	}
	var out struct {
		Variables []Variable `json:"variables"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out.Variables, nil
}

func (c *JobClient) UploadPlan(ctx context.Context, planFile, planJSON []byte) error {
	return c.postJSON(ctx, http.MethodPut, "/plan", map[string]string{
		"planFile": base64.StdEncoding.EncodeToString(planFile),
		"planJson": base64.StdEncoding.EncodeToString(planJSON),
	}, nil)
}

func (c *JobClient) PlanFile(ctx context.Context) ([]byte, error) {
	return c.doWithLimit(ctx, http.MethodGet, "/plan", "", nil, maxPlanBytes)
}
