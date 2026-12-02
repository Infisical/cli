package pam

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/config"
	"github.com/fatih/color"
	"github.com/go-resty/resty/v2"
)

func TestPrintDeviceChecksShowsOnlyTheResult(t *testing.T) {
	color.NoColor = true
	local := api.PAMDeviceInfo{SerialNumber: "X1", Model: "Mac16,7", OSName: "macOS", OSVersion: "15.4.1"}
	cases := map[string]struct {
		verification *api.PAMDeviceVerification
		want         string
	}{
		"passed": {&api.PAMDeviceVerification{Status: api.PAMDeviceVerificationPassed, Providers: []string{"SentinelOne"}},
			"Checking this device with SentinelOne for prod-dbs/pg-bg...\n  Device  Mac16,7, macOS 15.4.1, serial X1\n\n  ✔ Device check passed\n\n"},
		"failed": {&api.PAMDeviceVerification{Status: api.PAMDeviceVerificationFailed, Providers: []string{"SentinelOne"}},
			"Checking this device with SentinelOne for prod-dbs/pg-bg...\n  Device  Mac16,7, macOS 15.4.1, serial X1\n\n  ✘ Device check failed\n\n"},
		"error": {&api.PAMDeviceVerification{Status: api.PAMDeviceVerificationError, Message: "Couldn't reach SentinelOne"},
			"Checking this device with your endpoint security provider for prod-dbs/pg-bg...\n  Device  Mac16,7, macOS 15.4.1, serial X1\n\n  Couldn't reach SentinelOne\n\n"},
	}
	for name, tc := range cases {
		var out bytes.Buffer
		PrintDeviceChecks(&out, CheckingDeviceHeader(tc.verification, "prod-dbs/pg-bg"), tc.verification, local)
		if out.String() != tc.want {
			t.Errorf("%s: got:\n%q\nwant:\n%q", name, out.String(), tc.want)
		}
	}
}

func TestDeviceGateParsing(t *testing.T) {
	required := &api.APIError{StatusCode: 403, Name: "PermissionDenied", Details: map[string]any{
		"code": "DEVICE_VERIFICATION_REQUIRED", "accountId": "a1", "accessType": "session",
	}}
	requirement, ok := DeviceVerificationRequiredFrom(required)
	if !ok || requirement.AccountID != "a1" || requirement.AccessType != "session" {
		t.Errorf("got %+v, %v", requirement, ok)
	}
	if _, ok := DevicePostureFailedFrom(required); ok {
		t.Error("a verification-required error isn't a posture failure")
	}

	failed := &api.APIError{StatusCode: 403, Details: map[string]any{
		"code": "DEVICE_POSTURE_FAILED",
		"verification": map[string]any{
			"id": "v1", "status": "failed", "providers": []any{"SentinelOne"},
			"message": "This device doesn't meet your organization's device requirements. Contact your IT team.",
		},
	}}
	verification, ok := DevicePostureFailedFrom(failed)
	if !ok || verification.Id != "v1" || verification.Message == "" {
		t.Errorf("got %+v, %v", verification, ok)
	}

	other := &api.APIError{StatusCode: 404, Details: map[string]any{"code": "DEVICE_VERIFICATION_REQUIRED"}}
	if _, ok := DeviceVerificationRequiredFrom(other); ok {
		t.Error("only a 403 is a device gate")
	}
}

type deviceStubServer struct {
	checkStatus      int
	checkBody        string
	createStatus     []int
	createBodies     []string
	createRequests   []map[string]any
	checkRequests    []map[string]any
	accountsResponse string
}

func (s *deviceStubServer) start(t *testing.T) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/pam/accounts/accessible":
			_, _ = io.WriteString(w, s.accountsResponse)
		case "/v1/pam/device-verifications/check":
			s.checkRequests = append(s.checkRequests, body)
			w.WriteHeader(s.checkStatus)
			_, _ = io.WriteString(w, s.checkBody)
		case "/v1/pam/access-requests":
			i := len(s.createRequests)
			s.createRequests = append(s.createRequests, body)
			w.WriteHeader(s.createStatus[i])
			_, _ = io.WriteString(w, s.createBodies[i])
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	oldURL, oldCollect := config.INFISICAL_URL, collectDeviceInfo
	config.INFISICAL_URL = server.URL
	collectDeviceInfo = func() (api.PAMDeviceInfo, error) {
		return api.PAMDeviceInfo{SerialNumber: "C02FX4ZHMD6R", Platform: "macos"}, nil
	}
	t.Cleanup(func() {
		server.Close()
		config.INFISICAL_URL, collectDeviceInfo = oldURL, oldCollect
	})
}

const stubAccounts = `{"accounts":[{"id":"acc-1","name":"pg-bg","folderName":"prod-dbs"}],"totalCount":1}`
const stubCreated = `{"request":{"id":"req-1","status":"approved"}}`

func verificationJSON(status string, appliesTo string) string {
	return `{"verification":{"id":"ver-1","status":"` + status + `","providers":["SentinelOne"],"checks":[{"provider":"SentinelOne","label":"Disk Encrypted","passed":` +
		map[bool]string{true: "true", false: "false"}[status == "passed"] + `}]},"appliesTo":` + appliesTo + `}`
}

func TestCreateAccessRequestSendsAPassedCheck(t *testing.T) {
	s := &deviceStubServer{accountsResponse: stubAccounts, checkStatus: 200, checkBody: verificationJSON("passed", `["template"]`),
		createStatus: []int{200}, createBodies: []string{stubCreated}}
	s.start(t)

	_, id, err := createAccessRequest(resty.New(), api.PAMCreateAccessRequestBody{Path: "prod-dbs/pg-bg", Duration: "3600000ms"})
	if err != nil || id != "ver-1" {
		t.Fatalf("id %q, err %v", id, err)
	}
	if s.checkRequests[0]["forRequest"] != true || s.checkRequests[0]["accountId"] != "acc-1" {
		t.Errorf("unexpected check body %v", s.checkRequests[0])
	}
	if s.createRequests[0]["deviceVerificationId"] != "ver-1" {
		t.Errorf("request sent without the verification: %v", s.createRequests[0])
	}
}

func TestCreateAccessRequestFailedTemplateStops(t *testing.T) {
	s := &deviceStubServer{accountsResponse: stubAccounts, checkStatus: 200, checkBody: verificationJSON("failed", `["template"]`)}
	s.start(t)

	_, _, err := createAccessRequest(resty.New(), api.PAMCreateAccessRequestBody{Path: "prod-dbs/pg-bg"})
	var postureErr *DevicePostureError
	if !errors.As(err, &postureErr) || len(s.createRequests) != 0 {
		t.Fatalf("expected a posture error and no request, got %v, %d requests", err, len(s.createRequests))
	}
}

func TestCreateAccessRequestOlderServerSkipsTheCheck(t *testing.T) {
	s := &deviceStubServer{accountsResponse: stubAccounts, checkStatus: 404, checkBody: `{"message":"Route not found"}`,
		createStatus: []int{200}, createBodies: []string{stubCreated}}
	s.start(t)

	if _, id, err := createAccessRequest(resty.New(), api.PAMCreateAccessRequestBody{Path: "prod-dbs/pg-bg"}); err != nil || id != "" {
		t.Fatalf("id %q, err %v", id, err)
	}
}

func TestCreateAccessRequestAnswersADeviceGateOnce(t *testing.T) {
	gate := `{"message":"Device check required","error":"PermissionDenied","details":{"code":"DEVICE_VERIFICATION_REQUIRED","accountId":"acc-1","accessType":"session"}}`
	s := &deviceStubServer{accountsResponse: `{"accounts":[],"totalCount":0}`, checkStatus: 200, checkBody: verificationJSON("passed", `["template"]`),
		createStatus: []int{403, 200}, createBodies: []string{gate, stubCreated}}
	s.start(t)

	_, id, err := createAccessRequest(resty.New(), api.PAMCreateAccessRequestBody{Path: "prod-dbs/pg-bg"})
	if err != nil || id != "ver-1" || len(s.createRequests) != 2 || s.createRequests[1]["deviceVerificationId"] != "ver-1" {
		t.Fatalf("id %q, err %v, requests %v", id, err, s.createRequests)
	}
	if s.checkRequests[0]["accessType"] != "session" {
		t.Errorf("access type not passed on: %v", s.checkRequests[0])
	}
}
