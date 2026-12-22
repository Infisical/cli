package diagnostics

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDoctorReportsRejectedHeartbeats(t *testing.T) {
	cases := []struct {
		name       string
		statusCode int
		message    string
		wantAPI    CheckResult
		wantProbe  CheckResult
	}{
		{"accepted", 200, "", CheckPass, CheckPass},
		{"infisical can't connect back", 400, "connect ECONNREFUSED", CheckPass, CheckFail},
		{"identity revoked", 401, "Token expired", CheckFail, CheckSkip},
		{"access removed", 403, "Forbidden", CheckFail, CheckSkip},
		{"gateway deleted", 404, "Gateway gw not found", CheckFail, CheckSkip},
		{"rate limited", 429, "Too many requests", CheckWarn, CheckSkip},
		{"server error", 500, "Something went wrong", CheckWarn, CheckSkip},
		{"network error", 0, "dial tcp: connection refused", CheckFail, CheckSkip},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tracker := NewTracker()
			tracker.RecordConnected(TransportAPI)
			tracker.RecordHeartbeat(200, "")
			if tc.statusCode == 0 {
				tracker.RecordDisconnected(TransportAPI, errors.New(tc.message))
			}
			tracker.RecordHeartbeat(tc.statusCode, tc.message)
			running := &StatusResponse{Status: tracker.Snapshot(), HeartbeatAcceptedAt: tracker.HeartbeatAcceptedAt(), LastHeartbeat: tracker.LastHeartbeat()}

			apiCheck := checkGatewayAPI(running)
			if apiCheck.Result != tc.wantAPI {
				t.Errorf("Gateway to Infisical = %+v, want %s", apiCheck, tc.wantAPI)
			}
			if tc.wantAPI != CheckPass && (!strings.Contains(apiCheck.Detail, tc.message) || (tc.statusCode != 0 && apiCheck.Hint == "")) {
				t.Errorf("the check should give the reason and a hint: %+v", apiCheck)
			}
			if probe := checkInfisicalProbe(running); probe.Result != tc.wantProbe {
				t.Errorf("Infisical to gateway = %+v, want %s", probe, tc.wantProbe)
			}

			old := time.Now().Add(-heartbeatFreshFor - time.Second)
			running.HeartbeatAcceptedAt = &old
			if probe := checkInfisicalProbe(running); probe.Result == CheckPass {
				t.Errorf("an old heartbeat should not pass: %+v", probe)
			}

			tracker.RecordConnected(TransportAPI)
			tracker.RecordHeartbeat(200, "")
			recovered := &StatusResponse{Status: tracker.Snapshot(), HeartbeatAcceptedAt: tracker.HeartbeatAcceptedAt(), LastHeartbeat: tracker.LastHeartbeat()}
			if checkGatewayAPI(recovered).Result != CheckPass || checkInfisicalProbe(recovered).Result != CheckPass {
				t.Error("both checks should pass again after an accepted heartbeat")
			}
		})
	}
}

func TestDoctorDropsAnOldProbeErrorAfterARejectedHeartbeat(t *testing.T) {
	tracker := NewTracker()
	tracker.RecordConnected(TransportAPI)
	tracker.RecordHeartbeat(400, "connect ECONNREFUSED")
	tracker.RecordHeartbeat(404, "Gateway gw not found")
	probe := checkInfisicalProbe(&StatusResponse{Status: tracker.Snapshot(), LastHeartbeat: tracker.LastHeartbeat()})
	if probe.Result != CheckSkip || strings.Contains(probe.Detail, "ECONNREFUSED") {
		t.Errorf("Infisical to gateway = %+v, want a skip without the old error", probe)
	}
}
