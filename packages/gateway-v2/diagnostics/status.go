package diagnostics

import (
	"sync"
	"time"
)

type Transport string

const (
	TransportAPI    Transport = "api"
	TransportRelay  Transport = "relay"
	TransportDirect Transport = "direct"
)

const maxErrorMessageLength = 500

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
	ClockSkewSeconds    *int64                       `json:"clockSkewSeconds,omitempty"`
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
	clockSkew  *int64
	probeError *TransportError
	acceptedAt *time.Time
	transports map[Transport]*TransportState
	onConnect  func()
}

func NewTracker() *Tracker {
	return &Tracker{
		startedAt:  time.Now(),
		deployMode: DetectDeployMode(),
		transports: map[Transport]*TransportState{},
	}
}

// Not called on disconnect: an early report would have Infisical probe, and mark down, a transport about to reconnect.
func (t *Tracker) OnConnect(fn func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.onConnect = fn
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
	s := t.state(transport)
	changed := !s.Connected
	if changed {
		now := time.Now().UTC()
		s.LastConnectedAt = &now
	}
	s.Connected = true
	notify := t.onConnect
	t.mu.Unlock()

	if changed && notify != nil {
		notify()
	}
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

func (t *Tracker) RecordInfisicalProbe(message string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if message == "" {
		t.probeError = nil
		now := time.Now().UTC()
		t.acceptedAt = &now
		return
	}
	t.probeError = &TransportError{Kind: FailureKindUnknown, Message: truncate(Scrub(message)), At: time.Now().UTC()}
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

func (t *Tracker) RecordClockSkew(skew time.Duration) {
	seconds := int64(skew.Round(time.Second) / time.Second)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.clockSkew = &seconds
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

	var skew *int64
	if t.clockSkew != nil {
		value := *t.clockSkew
		skew = &value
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
		ClockSkewSeconds:    skew,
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
