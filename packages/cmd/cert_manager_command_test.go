package cmd

import (
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
)

const (
	testApplicationID      = "5a1c2b3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	testOtherApplicationID = "6b2d3c4e-5f6a-4b7c-9d8e-0f1a2b3c4d5e"
	testRequestID          = "7c3e4d5f-6a7b-4c8d-8e9f-1a2b3c4d5e6f"
	testCertificatePEM     = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"
)

// fakeCertManagerAPI answers the Certificate Manager routes the certificate commands call, for
// application payments-api, and records every request. certificateApp and requestApp are the
// application the certificate and the request belong to: testApplicationID unless set, and none when
// set to "none".
type fakeCertManagerAPI struct {
	certificateApp string
	// certificateStatus is the certificate's status as the server sends it: "active" unless set.
	certificateStatus string
	requestApp        string
	requestStatus     string
	noPrivateKey      bool
	renewForbidden    bool
	revokeForbidden   bool
	listDenied        bool
	// readDeniedAs makes the certificate and request reads a 403 with this error name: Infisical sends
	// PermissionDenied for a role without certificate read and ForbiddenError for a caller who isn't a
	// member of the certificate's application.
	readDeniedAs string
	// renewRequestID makes renew reply with a certificate request ID, as a renewal through a request does.
	renewRequestID bool
	// htmlPolls makes every read of the request after the first a proxy's 200 HTML page.
	htmlPolls   bool
	mu          sync.Mutex
	requests    []string
	requestGets int
}

func (f *fakeCertManagerAPI) serve(t *testing.T) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/api/v1/cert-manager")
		f.mu.Lock()
		f.requests = append(f.requests, r.Method+" "+path)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		owner := func(app string) any {
			switch app {
			case "":
				return testApplicationID
			case "none":
				return nil
			}
			return app
		}
		switch {
		case r.Method == http.MethodGet && path == "/applications" && f.listDenied:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"PermissionDenied","message":"You are not allowed to list on Application","reqId":"req-test"}`))
		case r.Method == http.MethodGet && path == "/applications/by-name/payments-api":
			_ = json.NewEncoder(w).Encode(map[string]any{"application": map[string]any{"id": testApplicationID, "name": "payments-api"}})
		case r.Method == http.MethodGet && f.readDeniedAs != "" && (path == "/certificates/"+testCertificateID || path == "/certificates/certificate-requests/"+testRequestID):
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": f.readDeniedAs, "message": "You are not allowed to read on Certificates", "reqId": "req-test"})
		case r.Method == http.MethodGet && path == "/certificates/"+testCertificateID:
			_ = json.NewEncoder(w).Encode(map[string]any{"certificate": map[string]any{"id": testCertificateID, "status": cmp.Or(f.certificateStatus, "active"),
				"commonName": "app.example.com", "applicationId": owner(f.certificateApp), "hasPrivateKey": !f.noPrivateKey}})
		case r.Method == http.MethodGet && path == "/certificates/"+testCertificateID+"/certificate":
			_ = json.NewEncoder(w).Encode(api.CertificateBodyResponse{Certificate: testCertificatePEM})
		case r.Method == http.MethodPost && path == "/certificates/"+testCertificateID+"/renew" && f.renewForbidden:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"ForbiddenError","message":"Certificate is not eligible for renewal: ACME certificates cannot be renewed","reqId":"req-test"}`))
		case r.Method == http.MethodPost && path == "/certificates/"+testCertificateID+"/renew":
			reply := api.RenewCertificateResponse{Certificate: testCertificatePEM, CertificateChain: testCertificatePEM, PrivateKey: "KEY", SerialNumber: "01", CertificateID: testCertificateID}
			if f.renewRequestID {
				reply.CertificateRequestID, reply.Status = testRequestID, api.CertificateRequestStatusIssued
			}
			_ = json.NewEncoder(w).Encode(reply)
		case r.Method == http.MethodPost && path == "/certificates/"+testCertificateID+"/revoke" && f.revokeForbidden:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"ForbiddenError","message":"Only an Application Admin can revoke this certificate","reqId":"req-test"}`))
		case r.Method == http.MethodGet && path == "/certificates/certificate-requests/"+testRequestID:
			f.mu.Lock()
			f.requestGets++
			first := f.requestGets == 1
			f.mu.Unlock()
			if f.htmlPolls && !first {
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<html>Sign in</html>"))
				return
			}
			status := f.requestStatus
			if status == "" {
				status = "pending"
			}
			reply := map[string]any{"status": status, "applicationId": owner(f.requestApp)}
			if status == api.CertificateRequestStatusIssued {
				reply["certificateId"], reply["serialNumber"] = testCertificateID, "01"
				reply["certificate"], reply["certificateChain"] = testCertificatePEM, testCertificatePEM
			}
			_ = json.NewEncoder(w).Encode(reply)
		case r.Method == http.MethodPost && path == "/certificates/certificate-requests/search":
			_ = json.NewEncoder(w).Encode(map[string]any{"certificateRequests": []any{}, "totalCount": 0})
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"NotFound","message":"not found","reqId":"req-test"}`))
		}
	}))
	t.Cleanup(server.Close)
	withMockInfisicalURL(t, server.URL+"/api")
}

// sent reports whether a request whose method and path start with prefix reached the server.
func (f *fakeCertManagerAPI) sent(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.requests, func(request string) bool { return strings.HasPrefix(request, prefix) })
}

func runCertificates(t *testing.T, fake *fakeCertManagerAPI, args ...string) (stderr, stdout string, exited bool) {
	t.Helper()
	fake.serve(t)
	return runUnderSecretsManager(t, buildCertManagerCertificatesCmd, append([]string{"certificates"}, args...)...)
}

// A value from the server can't move the cursor or retitle the terminal when the table prints it.
func TestCertGetTableStripsControlCharactersFromServerValues(t *testing.T) {
	fake := &fakeCertManagerAPI{certificateStatus: "active\x1b[2J\x1b]0;owned\x07"}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	realStdout := os.Stdout
	os.Stdout = writer
	_, _, exited := runCertificates(t, fake, "get", testCertificateID, "--application", "payments-api")
	os.Stdout = realStdout
	_ = writer.Close()
	table, _ := io.ReadAll(reader)
	if exited || !strings.Contains(string(table), "active") {
		t.Fatalf("exited=%v table=%q", exited, table)
	}
	if strings.ContainsAny(string(table), "\x1b\x07") {
		t.Errorf("table = %q, want no escape or bell characters", table)
	}
}

// A certificate in another application, or in none, is reported as not found, and nothing is renewed,
// revoked or downloaded.
func TestCertCommandsRefuseACertificateFromAnotherApplication(t *testing.T) {
	for _, owner := range []string{testOtherApplicationID, "none"} {
		for _, args := range [][]string{
			{"renew", testCertificateID},
			{"revoke", testCertificateID, "--yes", "--reason", "superseded"},
			{"get", testCertificateID, "--output-certificate-file", "cert.pem"},
		} {
			fake := &fakeCertManagerAPI{certificateApp: owner}
			stderr, _, exited := runCertificates(t, fake, append(args, "--application", "payments-api", "-o", "json")...)
			if !exited || errorCode(t, stderr) != errCodeCertificateNotFound {
				t.Errorf("%s, owner %s: exited=%v stderr=%s", args[0], owner, exited, stderr)
			}
			if fake.sent("POST /certificates/"+testCertificateID) || fake.sent("GET /certificates/"+testCertificateID+"/") {
				t.Errorf("%s, owner %s: sent %v", args[0], owner, fake.requests)
			}
		}
	}
}

// The certificate is already in Infisical when a write fails, so automation needs the command that
// downloads it again, with the caller's choices, in error.next: a request's pickup when the reply names
// one, and the certificate's download otherwise.
func TestCertDownloadsReportAFailedWriteWithTheDownloadCommand(t *testing.T) {
	renameCertFile = func(from, to string) error {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: errors.New("disk full")}
	}
	t.Cleanup(func() { renameCertFile = os.Rename })
	file := "certs/cert.pem"
	download := "infisical cert-manager certificates get " + testCertificateID + " --application payments-api"
	pickup := "infisical cert-manager certificates requests get " + testRequestID + " --application payments-api"
	for _, tc := range []struct {
		args           []string
		renewRequestID bool
		want           string
	}{
		{args: []string{"get", testCertificateID}, want: download},
		{args: []string{"requests", "get", testRequestID, "--remove-roots-from-chain"}, want: pickup},
		// Renew makes a new key, so it needs a key file beside the certificate.
		{args: []string{"renew", testCertificateID, "--remove-roots-from-chain", "--output-private-key-file", "certs/key.pem"}, want: download},
		{args: []string{"renew", testCertificateID, "--remove-roots-from-chain", "--output-private-key-file", "certs/key.pem"}, renewRequestID: true, want: pickup},
	} {
		fake := &fakeCertManagerAPI{requestStatus: api.CertificateRequestStatusIssued, renewRequestID: tc.renewRequestID}
		stderr, stdout, exited := runCertificates(t, fake, append(tc.args, "--application", "payments-api", "--output-certificate-file", file, "--force", "-o", "json")...)
		name := strings.Join(tc.args, " ")
		if tc.renewRequestID {
			name += " (through a request)"
		}
		if !exited || stdout != "" {
			t.Errorf("%s: exited=%v stdout=%q stderr=%s", name, exited, stdout, stderr)
			continue
		}
		got := decodeCLIError(t, util.OUTPUT_FORMAT_JSON, stderr)
		if got.Code != errCodeCertificateNotWritten || len(got.Next) != 1 {
			t.Errorf("%s: code=%s next=%q msg=%s", name, got.Code, got.Next, got.Message)
			continue
		}
		next := got.Next[0]
		// Only a pickup repeats --remove-roots-from-chain: a download reads the chain as stored.
		if !strings.HasPrefix(next, tc.want) || !strings.Contains(next, "--output-certificate-file "+file) || !strings.Contains(next, "--force") ||
			strings.HasPrefix(next, pickup) != strings.Contains(next, "--remove-roots-from-chain") {
			t.Errorf("%s: next=%q", name, next)
		}
	}
}

func TestCertRequestsGetRefusesARequestFromAnotherApplication(t *testing.T) {
	for _, owner := range []string{testOtherApplicationID, "none"} {
		fake := &fakeCertManagerAPI{requestApp: owner, requestStatus: api.CertificateRequestStatusIssued}
		stderr, _, exited := runCertificates(t, fake, "requests", "get", testRequestID, "--application", "payments-api", "--output-certificate-file", "cert.pem", "-o", "json")
		if !exited || errorCode(t, stderr) != errCodeCertificateRequestNotFound {
			t.Errorf("owner %s: exited=%v stderr=%s", owner, exited, stderr)
		}
		if fake.sent("GET /certificates/" + testCertificateID) {
			t.Errorf("owner %s: read the certificate: %v", owner, fake.requests)
		}
		if _, err := os.Stat("cert.pem"); err == nil {
			t.Errorf("owner %s: wrote cert.pem", owner)
		}
	}
}

// Infisical's 403 already says the certificate or request exists, and it can't be told apart from a
// role denial, so it points at the application's admins.
func TestCertReadsReportADenialAsPermissionDenied(t *testing.T) {
	for _, deniedAs := range []string{"PermissionDenied", "ForbiddenError"} {
		for _, args := range [][]string{
			{"requests", "get", testRequestID, "--output-certificate-file", "cert.pem"},
			{"get", testCertificateID, "--output-certificate-file", "cert.pem"},
			{"renew", testCertificateID, "--output-certificate-file", "cert.pem", "--output-private-key-file", "key.pem"},
			{"revoke", testCertificateID, "--reason", "superseded", "--yes"},
		} {
			fake := &fakeCertManagerAPI{readDeniedAs: deniedAs}
			stderr, _, exited := runCertificates(t, fake, append(args, "--application", "payments-api", "-o", "json")...)
			if !exited || errorCode(t, stderr) != errCodePermissionDenied || !strings.Contains(stderr, "Ask an admin of the application") {
				t.Errorf("%s %v: exited=%v stderr=%s", deniedAs, args, exited, stderr)
			}
			if fake.sent("POST ") {
				t.Errorf("%s %v: sent %v", deniedAs, args, fake.requests)
			}
			if _, err := os.Stat("cert.pem"); err == nil {
				t.Errorf("%s %v: wrote cert.pem", deniedAs, args)
			}
		}
	}
}

func TestCertGetRefusesAKeyTheCertificateDoesntHave(t *testing.T) {
	fake := &fakeCertManagerAPI{noPrivateKey: true}
	stderr, _, exited := runCertificates(t, fake, "get", testCertificateID, "--application", "payments-api", "--output-private-key-file", "key.pem", "-o", "json")
	if !exited || errorCode(t, stderr) != errCodePrivateKeyUnavailable || fake.sent("GET /certificates/"+testCertificateID+"/") {
		t.Errorf("exited=%v requests=%v stderr=%s", exited, fake.requests, stderr)
	}
	if _, err := os.Stat("key.pem"); err == nil {
		t.Error("wrote key.pem")
	}
}

// Renew's ForbiddenError is a rule about the certificate, such as one issued through ACME, which no
// admin can grant, and revoke's already says who can revoke.
func TestCertRenewAndRevokeRefusalsGiveOnlyInfisicalsReason(t *testing.T) {
	stderr, _, exited := runCertificates(t, &fakeCertManagerAPI{renewForbidden: true}, "renew", testCertificateID, "--application", "payments-api", "-o", "json")
	if !exited || errorCode(t, stderr) != errCodeCertificateNotRenewable || !strings.Contains(stderr, "not eligible for renewal") || strings.Contains(strings.ToLower(stderr), "admin") {
		t.Errorf("renew: exited=%v stderr=%s", exited, stderr)
	}
	stderr, _, exited = runCertificates(t, &fakeCertManagerAPI{revokeForbidden: true}, "revoke", testCertificateID, "--yes", "--reason", "superseded", "--application", "payments-api", "-o", "json")
	if !exited || errorCode(t, stderr) != errCodePermissionDenied || !strings.Contains(stderr, "Only an Application Admin") || strings.Contains(stderr, "Ask ") {
		t.Errorf("revoke: exited=%v stderr=%s", exited, stderr)
	}
}

// A proxy's page in place of the request must not read as a rejection: the wait keeps going, and runs
// out with the request still pending.
func TestCertRequestsGetKeepsWaitingThroughAnUnreadableReply(t *testing.T) {
	fake := &fakeCertManagerAPI{htmlPolls: true}
	stderr, _, exited := runCertificates(t, fake, "requests", "get", testRequestID, "--application", "payments-api", "--wait", "--timeout", "1s", "-o", "json")
	if !exited || errorCode(t, stderr) != errCodeCertificateRequestPending || fake.requestGets < 2 {
		t.Errorf("exited=%v reads=%d stderr=%s", exited, fake.requestGets, stderr)
	}
}

func TestCertFlagsRejectedBeforeAnythingIsSent(t *testing.T) {
	for _, tc := range []struct {
		flag string
		args []string
	}{
		{"timeout", []string{"renew", testCertificateID, "--no-wait", "--timeout", "1m"}},
		{"timeout", []string{"revoke", testCertificateID, "--yes", "--reason", "superseded", "--no-wait", "--timeout", "1m"}},
		{"expires-within", []string{"get", "--expires-within", "213504d"}},
		{"expires-within", []string{"get", "--expires-within=-106752d"}},
		{"expires-within", []string{"get", "--expires-within", "876024h"}},
	} {
		fake := &fakeCertManagerAPI{}
		stderr, _, exited := runCertificates(t, fake, append(tc.args, "--application", "payments-api", "-o", "json")...)
		if !exited || errorCode(t, stderr) != errCodeInvalidFlagValue || !strings.Contains(stderr, "--"+tc.flag) || len(fake.requests) != 0 {
			t.Errorf("%v: exited=%v requests=%v stderr=%s", tc.args, exited, fake.requests, stderr)
		}
	}
}

func TestCertRequestsGetSaysWhenTheFiltersMatchNothing(t *testing.T) {
	stderr, _, exited := runCertificates(t, &fakeCertManagerAPI{}, "requests", "get", "--application", "payments-api", "--status", "rejected")
	if exited || !strings.Contains(stderr, "match the filters") {
		t.Errorf("exited=%v stderr=%s", exited, stderr)
	}
}

// Listing applications isn't about one application, so a denial points at a Certificate Manager admin.
func TestCertApplicationsListDenialPointsAtCertificateManager(t *testing.T) {
	fake := &fakeCertManagerAPI{listDenied: true}
	fake.serve(t)
	stderr, _, exited := runUnderSecretsManager(t, buildCertManagerApplicationsCmd, "applications", "get", "-o", "json")
	if !exited || errorCode(t, stderr) != errCodePermissionDenied || !strings.Contains(stderr, "Certificate Manager admin") ||
		strings.Contains(stderr, "admin of the application") {
		t.Errorf("exited=%v stderr=%s", exited, stderr)
	}
}

func TestCertRevokeRerunKeepsTheEnvironmentsLogin(t *testing.T) {
	t.Setenv(util.INFISICAL_PROFILE_ENV_NAME, "scott@example.com--acme-x4k2")
	t.Setenv(util.INFISICAL_ORG_ENV_NAME, "acme")
	stderr, _, exited := runCertificates(t, &fakeCertManagerAPI{}, "revoke", testCertificateID, "--reason", "superseded", "--application", "payments-api", "-o", "json")
	if !exited || errorCode(t, stderr) != errCodeConfirmationRequired || !strings.Contains(stderr, "--profile scott@example.com--acme-x4k2") || !strings.Contains(stderr, "--org acme") {
		t.Errorf("exited=%v stderr=%s", exited, stderr)
	}
}
