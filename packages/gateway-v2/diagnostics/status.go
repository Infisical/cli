package diagnostics

import (
	"net/http"
	"sync"
	"time"
)

type Transport string

const (
	TransportAPI   Transport = "api"
	TransportRelay Transport = "relay"
)

const maxErrorMessageLength = 500

const (
	HeartbeatInterval = 3 * time.Minute
	// Two missed heartbeats, plus the time a slow one takes.
	heartbeatFreshFor = 2*HeartbeatInterval + time.Minute
)

// StatusCode is 0 when Infisical sent no response.
type HeartbeatResult struct {
	StatusCode int       `json:"statusCode"`
	Message    string    `json:"message,omitempty"`
	At         time.Time `json:"at"`
}

type TransportError struct {
	Kind    FailureKind `json:"kind"`
	Message string      `json:"message"`
	At      time.Time   `json:"at"`
}

type TransportState struct {
	Connected       bool            `json:"connected"`
	LastConnectedAt *time.Time      `json:"lastConnectedAt,omitempty"`
	LastError       *TransportError `json:"lastError,omitempty"`
}

type Status struct {
	StartedAt           time.Time                    `json:"startedAt"`
	UptimeSeconds       int64                        `json:"uptimeSeconds"`
	OS                  string                       `json:"os"`
	Arch                string                       `json:"arch"`
	DeployMode          DeployMode                   `json:"deployMode"`
	Transports          map[Transport]TransportState `json:"transports"`
	InfisicalProbeError *TransportError              `json:"infisicalProbeError,omitempty"`
}

func (s Status) Scrubbed() Status {
	transports := make(map[Transport]TransportState, len(s.Transports))
	for name, state := range s.Transports {
		if state.LastError != nil {
			lastErr := *state.LastError
			lastErr.Message = Scrub(lastErr.Message)
			state.LastError = &lastErr
		}
		transports[name] = state
	}
	s.Transports = transports
	if s.InfisicalProbeError != nil {
		probeErr := *s.InfisicalProbeError
		probeErr.Message = Scrub(probeErr.Message)
		s.InfisicalProbeError = &probeErr
	}
	return s
}

type Tracker struct {
	mu         sync.Mutex
	startedAt  time.Time
	deployMode DeployMode
	probeError *TransportError
	acceptedAt *time.Time
	heartbeat  *HeartbeatResult
	transports map[Transport]*TransportState
}

func NewTracker() *Tracker {
	return &Tracker{
		startedAt:  time.Now(),
		deployMode: DetectDeployMode(),
		transports: map[Transport]*TransportState{},
	}
}

func (t *Tracker) state(transport Transport) *TransportState {
	s, ok := t.transports[transport]
	if !ok {
		s = &TransportState{}
		t.transports[transport] = s
	}
	return s
}

func (t *Tracker) RecordConnected(transport Transport) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.state(transport)
	if !s.Connected {
		now := time.Now().UTC()
		s.LastConnectedAt = &now
	}
	s.Connected = true
}

func (t *Tracker) RecordDisconnected(transport Transport, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.state(transport)
	s.Connected = false
	if err != nil {
		s.LastError = &TransportError{Kind: Classify(err), Message: truncate(Scrub(err.Error())), At: time.Now().UTC()}
	}
}

func (t *Tracker) IsConnected(transport Transport) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.transports[transport]
	return ok && s.Connected
}

func (t *Tracker) RecordHeartbeat(statusCode int, message string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now().UTC()
	message = truncate(Scrub(message))
	t.heartbeat = &HeartbeatResult{StatusCode: statusCode, Message: message, At: now}
	switch statusCode {
	case http.StatusOK:
		t.probeError = nil
		t.acceptedAt = &now
	case http.StatusBadRequest:
		// A 400 is Infisical failing to connect back to the gateway through its transports.
		t.probeError = &TransportError{Kind: FailureKindUnknown, Message: message, At: now}
	}
}

func (t *Tracker) LastHeartbeat() *HeartbeatResult {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.heartbeat == nil {
		return nil
	}
	result := *t.heartbeat
	return &result
}

func (t *Tracker) HeartbeatAcceptedAt() *time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.acceptedAt == nil {
		return nil
	}
	at := *t.acceptedAt
	return &at
}

func (t *Tracker) Snapshot() Status {
	t.mu.Lock()
	defer t.mu.Unlock()

	transports := make(map[Transport]TransportState, len(t.transports))
	for name, s := range t.transports {
		copied := *s
		if s.LastError != nil {
			lastErr := *s.LastError
			copied.LastError = &lastErr
		}
		transports[name] = copied
	}

	var probeError *TransportError
	if t.probeError != nil {
		value := *t.probeError
		probeError = &value
	}

	host := CurrentHost()
	return Status{
		InfisicalProbeError: probeError,
		StartedAt:           t.startedAt.UTC(),
		UptimeSeconds:       int64(time.Since(t.startedAt) / time.Second),
		OS:                  host.OS,
		Arch:                host.Arch,
		DeployMode:          t.deployMode,
		Transports:          transports,
	}
}

func truncate(message string) string {
	runes := []rune(message)
	if len(runes) <= maxErrorMessageLength {
		return message
	}
	return string(runes[:maxErrorMessageLength])
}
