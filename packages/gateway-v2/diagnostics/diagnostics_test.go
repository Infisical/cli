package diagnostics

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"os"
	"path/filepath"
	"runtime"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want FailureKind
	}{
		{"dns", &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "relay.example.com", IsNotFound: true}}, FailureKindDNS},
		{"refused", &net.OpError{Op: "dial", Err: &osSyscallError{syscall.ECONNREFUSED}}, FailureKindTCPRefused},
		{"timeout", &net.OpError{Op: "dial", Err: timeoutErr{}}, FailureKindTCPTimeout},
		{"deadline", context.DeadlineExceeded, FailureKindTCPTimeout},
		{"unknown authority", fmt.Errorf("wrapped: %w", x509.UnknownAuthorityError{}), FailureKindTLSUntrusted},
		{"expired", x509.CertificateInvalidError{Reason: x509.Expired}, FailureKindCertExpired},
		{"proxy", errors.New("proxyconnect tcp: dial tcp 10.0.0.1:3128: connect: connection refused"), FailureKindProxy},
		{"ssh auth", errors.New("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none publickey]"), FailureKindSSHAuth},
		{"closed", errors.New("ssh: handshake failed: EOF"), FailureKindConnectionClosed},
		{"api status", api.NewGenericRequestError("op", &api.APIError{StatusCode: 502}), FailureKindHTTPStatus},
		{"wrapped api transport", api.NewGenericRequestError("op", &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host"}}), FailureKindDNS},
		{"other", errors.New("something else"), FailureKindUnknown},
		{"nil", nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Classify(tc.err); got != tc.want {
				t.Fatalf("Classify(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

type osSyscallError struct{ errno syscall.Errno }

func (e *osSyscallError) Error() string { return e.errno.Error() }
func (e *osSyscallError) Unwrap() error { return e.errno }

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// Built at runtime so secret scanners don't flag the fixtures.
var fakePassword = "not-a-" + "real-value"

func TestScrub(t *testing.T) {
	cases := map[string]string{
		"enrolling with gwe" + "_AbC123-xyz_9":                                   "enrolling with [REDACTED]",
		"Authorization: Bearer abc.def.ghi":                                      "Authorization: Bearer [REDACTED]",
		"token eyJ" + "hbGciOi.eyJzdWIiOi.c2lnbmF0dXJl here":                     "token [REDACTED] here",
		"dial postgres://admin:" + fakePassword + "@db.internal:5432/app":        "dial postgres://[REDACTED]@db.internal:5432/app",
		"login failed password=" + fakePassword + " user=admin":                  "login failed password=[REDACTED] user=admin",
		`{"clientSecret":"` + fakePassword + `","name":"gw"}`:                    `{"clientSecret":"[REDACTED]","name":"gw"}`,
		`{"accessToken":"abc","tokenVersion":3}`:                                 `{"accessToken":"[REDACTED]","tokenVersion":3}`,
		"-----BEGIN " + "PRIVATE KEY-----\nMIIE\n-----END " + "PRIVATE KEY-----": "[REDACTED]",
		"relay host relay.example.com:2222 unreachable":                          "relay host relay.example.com:2222 unreachable",
		"ping=12ms": "ping=12ms",
	}
	for in, want := range cases {
		if got := Scrub(in); got != want {
			t.Errorf("Scrub(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScrubLogLine(t *testing.T) {
	if _, ok := ScrubLogLine([]byte(`not json`)); ok {
		t.Fatal("a line that is not JSON should be dropped")
	}

	cases := map[string]string{
		`{"level":"info","message":"token=abc"}`:                                 `{"level":"info","message":"token=[REDACTED]"}`,
		`{"message":"key -----BEGIN RSA ` + `PRIVATE KEY-----\nMIIE truncated"}`: `{"message":"key [REDACTED]"}`,
		`{"message":"← CLIENT Query","query":"ALTER USER x WITH PASSWORD 'p'"}`:  `{"message":"← CLIENT Query","query":"[REDACTED]"}`,
		`{"command":"mysql -p ` + fakePassword + `","message":"exec"}`:           `{"command":"[REDACTED]","message":"exec"}`,
		`{"message":"x","pin":1234,"tokenVersion":3}`:                            `{"message":"x","pin":"[REDACTED]","tokenVersion":3}`,
		`{"message":"upstream said ALTER ROLE a PASSWORD 'it''s'"}`:              `{"message":"upstream said ALTER ROLE a PASSWORD '[REDACTED]'"}`,
		`{"nested":{"clientSecret":"s"},"message":"ok"}`:                         `{"message":"ok","nested":{"clientSecret":"[REDACTED]"}}`,
	}
	for in, want := range cases {
		got, ok := ScrubLogLine([]byte(in))
		if !ok || string(got) != want {
			t.Errorf("ScrubLogLine(%s) = %s, %v; want %s", in, got, ok, want)
		}
	}
}

func TestLogBufferKeepsMostRecentInOrder(t *testing.T) {
	b := NewLogBuffer(3)
	for i := 1; i <= 5; i++ {
		_, _ = fmt.Fprintf(b, "{\"n\":%d}\n", i)
	}
	lines := b.Lines()
	if len(lines) != 3 || string(lines[0]) != `{"n":3}` || string(lines[2]) != `{"n":5}` {
		t.Fatalf("got %q", lines)
	}
}

func TestTrackerRecordsTheLastError(t *testing.T) {
	tr := NewTracker()

	tr.RecordDisconnected(TransportRelay, errors.New("first"))
	tr.RecordDisconnected(TransportRelay, errors.New("second"))
	tr.RecordConnected(TransportRelay)
	tr.RecordConnected(TransportRelay)
	tr.RecordDisconnected(TransportRelay, &net.OpError{Op: "dial", Err: timeoutErr{}})

	state := tr.Snapshot().Transports[TransportRelay]
	if state.Connected || state.LastError == nil || state.LastError.Kind != FailureKindTCPTimeout || state.LastConnectedAt == nil {
		t.Fatalf("unexpected state %+v", state)
	}
}

func TestTrackerKeepsTheStartOfTheCurrentConnection(t *testing.T) {
	tr := NewTracker()
	tr.RecordConnected(TransportAPI)
	first := *tr.Snapshot().Transports[TransportAPI].LastConnectedAt
	time.Sleep(time.Millisecond)
	tr.RecordConnected(TransportAPI)
	if got := *tr.Snapshot().Transports[TransportAPI].LastConnectedAt; !got.Equal(first) {
		t.Fatalf("lastConnectedAt moved from %v to %v while still connected", first, got)
	}
}

func TestTrackerTruncatesLongErrors(t *testing.T) {
	tr := NewTracker()
	tr.RecordDisconnected(TransportAPI, errors.New(strings.Repeat("x", 2000)))
	if got := len(tr.Snapshot().Transports[TransportAPI].LastError.Message); got != maxErrorMessageLength {
		t.Fatalf("message length = %d", got)
	}
}

func TestDoctorAgainstLocalServers(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", time.Now().Add(-2*time.Minute).UTC().Format(http.TimeFormat))
		_, _ = io.WriteString(w, `{"message":"Ok"}`)
	}))
	defer api.Close()

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	_ = closed.Close()

	report := RunDoctor(context.Background(), DoctorInput{APIURL: api.URL + "/api", RelayHost: closedAddr})
	results := map[string]Check{}
	for _, c := range report.Checks {
		results[c.ID] = c
	}

	if results["infisical_api"].Result != CheckPass {
		t.Errorf("infisical_api = %+v", results["infisical_api"])
	}
	if c := results["clock_skew"]; c.Result != CheckWarn || c.Kind != FailureKindClockSkew {
		t.Errorf("clock_skew = %+v", c)
	}
	if c := results["relay_tcp"]; c.Result != CheckFail || c.Kind != FailureKindTCPRefused || c.Hint != hintFor(FailureKindTCPRefused, hopGatewayToRelay) {
		t.Errorf("relay_tcp = %+v", c)
	}
	if _, ran := results["relay_ssh"]; ran {
		t.Error("relay_ssh should not run after relay_tcp fails")
	}
	if !report.Failed() {
		t.Error("report should fail")
	}
}

func TestDoctorReportsRunningGatewayView(t *testing.T) {
	at := time.Now().UTC()
	running := &StatusResponse{
		Gateway: GatewayInfo{Name: "gw", RelayHost: "127.0.0.1:1", ListenAddress: "10.0.0.5:16615", DirectListening: false},
		Status: Status{Transports: map[Transport]TransportState{
			TransportAPI:   {Connected: true, LastConnectedAt: &at},
			TransportRelay: {LastError: &TransportError{Kind: FailureKindTCPTimeout, Message: "i/o timeout", At: at}},
		}},
	}
	report := RunDoctor(context.Background(), DoctorInput{APIURL: "http://127.0.0.1:1/api", Running: running})
	results := map[string]Check{}
	for _, c := range report.Checks {
		results[c.ID] = c
	}
	if c := results["gateway_relay"]; c.Result != CheckFail || !strings.Contains(c.Hint, "outbound TCP") {
		t.Errorf("gateway_relay = %+v", c)
	}
	if results["gateway_api"].Result != CheckPass {
		t.Errorf("gateway_api = %+v", results["gateway_api"])
	}
	if results["direct_listener"].Result != CheckFail {
		t.Errorf("direct_listener = %+v", results["direct_listener"])
	}
}

func TestBundleContents(t *testing.T) {
	running := &StatusResponse{Gateway: GatewayInfo{Name: "gw", ID: "id-1"}}
	logs := strings.Join([]string{
		`{"level":"info","message":"enrolled with gwe_abc"}`,
		`{"level":"warn","message":"cert -----BEGIN ` + `PRIVATE KEY-----\nabc"}`,
		`{"level":"info","message":"ok"}`,
		`not json`,
	}, "\n")

	var buf bytes.Buffer
	summary, err := WriteBundle(&buf, BundleInput{
		Doctor:    DoctorReport{Checks: []Check{{ID: "x", Name: "X", Result: CheckPass}}},
		Running:   running,
		Logs:      []byte(logs),
		LogSource: "the running gateway",
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.LogLines != 3 || summary.DroppedLogLines != 1 {
		t.Fatalf("summary = %+v", summary)
	}

	reader, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	contents := map[string]string{}
	for _, f := range reader.File {
		rc, _ := f.Open()
		data, _ := io.ReadAll(rc)
		_ = rc.Close()
		contents[f.Name] = string(data)
	}
	for _, name := range []string{"doctor.json", "host.json", "status.json", "logs.jsonl"} {
		if _, ok := contents[name]; !ok {
			t.Errorf("bundle is missing %s", name)
		}
	}
	for name, content := range contents {
		if strings.Contains(content, "gwe_abc") || strings.Contains(content, "BEGIN PRIVATE KEY") {
			t.Errorf("%s leaks a secret: %s", name, content)
		}
	}
}

func TestDoctorStopsAtTheFirstFailedHop(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	_ = closed.Close()

	report := RunDoctor(context.Background(), DoctorInput{APIURL: "http://" + closedAddr + "/api"})
	results := map[string]Check{}
	for _, c := range report.Checks {
		results[c.ID] = c
	}

	if c := results["infisical_tcp"]; c.Result != CheckFail || c.Kind != FailureKindTCPRefused {
		t.Errorf("infisical_tcp = %+v", c)
	}
	if c := results["infisical_api"]; c.Result != CheckSkip {
		t.Errorf("infisical_api = %+v", c)
	}
	if _, ran := results["clock_skew"]; ran {
		t.Error("clock_skew should not run when Infisical is unreachable")
	}
}

func TestSocketDiscovery(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a non-root unix user")
	}
	t.Setenv("HOME", t.TempDir())
	base, err := os.MkdirTemp("/tmp", "gwd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	oldBase := shortSocketBase
	shortSocketBase = base
	t.Cleanup(func() { shortSocketBase = oldBase })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go ServeSocket(ctx, "gw-a", func() StatusResponse {
		return StatusResponse{Gateway: GatewayInfo{Name: "gw-a"}}
	}, NewLogBuffer(10))

	var path string
	for i := 0; i < 50 && path == ""; i++ {
		path, _ = FindSocket("gw-a")
		time.Sleep(20 * time.Millisecond)
	}
	if path == "" {
		t.Fatal("the running gateway's socket was not found")
	}
	info, statErr := os.Stat(path)
	if statErr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %v, %v", info.Mode().Perm(), statErr)
	}

	stale := filepath.Join(filepath.Dir(path), socketPrefix+"crashed"+socketSuffix)
	if err := os.WriteFile(stale, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if found, err := FindSocket(""); err != nil || found != path {
		t.Fatalf("FindSocket(\"\") = %q, %v; a stale socket should be ignored", found, err)
	}
	status, err := NewSocketClient(path).Status()
	if err != nil || status.Gateway.Name != "gw-a" {
		t.Fatalf("status = %+v, %v", status, err)
	}
	if _, err := FindSocket("gw-b"); !errors.Is(err, ErrNoRunningGateway) {
		t.Fatalf("FindSocket(gw-b) err = %v", err)
	}
}

func TestSocketPathStaysShort(t *testing.T) {
	path := socketPathIn("/"+strings.Repeat("d", 80), strings.Repeat("long-gateway-name", 4))
	if len(path) > maxSocketPathLength || !strings.HasSuffix(path, socketSuffix) {
		t.Fatalf("path %q is too long", path)
	}
}

func TestCheckPrivateDirRefusesSharedDirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if checkPrivateDir(dir) == nil {
		t.Fatal("a world-writable directory should be refused")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivateDir(dir); err != nil {
		t.Fatal(err)
	}
}

func TestDoctorRunningGatewayChecks(t *testing.T) {
	soon := time.Now().Add(18 * time.Hour)
	running := &StatusResponse{
		Gateway: GatewayInfo{Name: "gw", ListenAddress: "gw.example.com:16498", BindAddress: "0.0.0.0:16499", DirectListening: true, ServerCertificateNotAfter: &soon},
		Status: Status{
			Transports:          map[Transport]TransportState{TransportAPI: {Connected: true}},
			InfisicalProbeError: &TransportError{Kind: FailureKindUnknown, Message: "connect ECONNREFUSED 10.0.0.1:16498", At: time.Now()},
		},
	}
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
	report := RunDoctor(context.Background(), DoctorInput{APIURL: "https://infisical.invalid/api", Running: running})
	results := map[string]Check{}
	for _, c := range report.Checks {
		results[c.ID] = c
	}
	if c := results["infisical_to_gateway"]; c.Result != CheckFail || !strings.Contains(c.Hint, "gw.example.com:16498") {
		t.Errorf("infisical_to_gateway = %+v", c)
	}
	if results["direct_bind_port"].Result != CheckWarn {
		t.Errorf("direct_bind_port = %+v", results["direct_bind_port"])
	}
	if results["server_certificate"].Result != CheckPass {
		t.Errorf("a certificate with 18h left is normal: %+v", results["server_certificate"])
	}
	if results["infisical_dns"].Result != CheckSkip {
		t.Errorf("DNS should be left to the proxy: %+v", results["infisical_dns"])
	}
	if report.Summary.Failed == 0 || !report.Failed() {
		t.Errorf("summary = %+v", report.Summary)
	}

	missing := RunDoctor(context.Background(), DoctorInput{APIURL: "https://infisical.invalid/api", RequestedName: "gw-x"})
	if c := missing.Checks[0]; c.ID != "gateway_running" || c.Result != CheckWarn || !strings.Contains(c.Hint, "restart the gateway") {
		t.Errorf("a named gateway that is not running should warn and mention restarting after an update: %+v", c)
	}

	unreadable := RunDoctor(context.Background(), DoctorInput{APIURL: "https://infisical.invalid/api", RequestedName: "gw-x", UnreadablePath: "/var/run/infisical"})
	if c := unreadable.Checks[0]; c.Result != CheckWarn || !strings.Contains(c.Detail, "/var/run/infisical") || !strings.Contains(c.Hint, "sudo") {
		t.Errorf("an unreadable socket folder should point at sudo: %+v", c)
	}
}

func TestRenderDoctorDropsControlCharacters(t *testing.T) {
	out := RenderDoctor(DoctorReport{Checks: []Check{{Name: "Relay SSH handshake", Result: CheckPass, Detail: "SSH-2.0-x\x1b]52;c;ZXZpbA==\x07"}}})
	if strings.ContainsAny(out, "\x1b\x07") {
		t.Fatalf("control characters reached the terminal: %q", out)
	}
}

func TestScrubStripsQueriesFromURLsInText(t *testing.T) {
	in := "Proxying GET /o to https://storage.googleapis.com/b/o?X-Goog-Signature=abc123&X-Goog-Expires=900 now"
	if got := Scrub(in); got != "Proxying GET /o to https://storage.googleapis.com/b/o?[REDACTED] now" {
		t.Fatalf("Scrub = %q", got)
	}
}

func TestBundleScrubsEveryFile(t *testing.T) {
	at := time.Now().UTC()
	secrets := []string{"gwe_statuslasterror", "gwe_probeerror", "hunter2", "sig-in-url", "gwe_doctordetail", "apiuserpass", "gwe_logfileerror", "gwe_heartbeat"}
	running := &StatusResponse{
		LogFileError:  "open failed: token=gwe_logfileerror",
		LastHeartbeat: &HeartbeatResult{StatusCode: 401, Message: "bad token gwe_heartbeat", At: at},
		Gateway:       GatewayInfo{Name: "gw", Domain: "https://user:apiuserpass@infisical.example.com/api?token=sig-in-url"},
		Status: Status{
			Transports: map[Transport]TransportState{
				TransportRelay: {LastError: &TransportError{Kind: FailureKindUnknown, Message: "enroll failed for gwe_statuslasterror", At: at}},
			},
			InfisicalProbeError: &TransportError{Kind: FailureKindUnknown, Message: "probe with gwe_probeerror password=hunter2", At: at},
		},
	}
	doctor := DoctorReport{
		APIURL: "https://user:apiuserpass@infisical.example.com/api?sig=sig-in-url",
		Checks: []Check{{ID: "x", Name: "X", Result: CheckFail, Detail: "token=gwe_doctordetail"}},
	}
	var buf bytes.Buffer
	if _, err := WriteBundle(&buf, BundleInput{Doctor: doctor, Running: running}); err != nil {
		t.Fatal(err)
	}
	reader, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range reader.File {
		rc, _ := f.Open()
		data, _ := io.ReadAll(rc)
		_ = rc.Close()
		for _, secret := range secrets {
			if strings.Contains(string(data), secret) {
				t.Errorf("%s leaks %q: %s", f.Name, secret, data)
			}
		}
	}
}

func TestShortenLogLineKeepsTheStartOfLongValues(t *testing.T) {
	stack := strings.Repeat(`goroutine 1 [running]:\n`, 600)
	line := []byte(`{"level":"error","time":"2026-12-21T10:00:00Z","message":"recovered from a panic","stack":"` + stack + `","password":"hunter2"}`)
	b := NewLogBuffer(5)
	_, _ = b.Write(line)
	got := b.Lines()[0]
	if len(got) > maxLogLineBytes {
		t.Fatalf("line is %d bytes, more than %d", len(got), maxLogLineBytes)
	}
	var fields map[string]any
	if err := json.Unmarshal(got, &fields); err != nil {
		t.Fatalf("shortened line is not JSON: %v: %s", err, got)
	}
	if fields["message"] != "recovered from a panic" || fields["level"] != "error" || fields["time"] == nil {
		t.Fatalf("level, time and message should survive: %s", got)
	}
	if stackText, _ := fields["stack"].(string); !strings.HasPrefix(stackText, "goroutine 1 [running]:") || !strings.Contains(stackText, "more bytes cut") {
		t.Fatalf("stack should keep its start and say it was cut: %.200s", stackText)
	}
	if strings.Contains(string(got), "hunter2") {
		t.Fatalf("shortened line leaks a password: %s", got)
	}
}

func TestClockSkewFailsWhereConnectionsBreak(t *testing.T) {
	cases := []struct {
		skew time.Duration
		want CheckResult
	}{
		{10 * time.Second, CheckPass},
		{-90 * time.Second, CheckWarn},
		{-3 * time.Minute, CheckFail},
		{5 * time.Minute, CheckWarn},
		{8 * time.Minute, CheckFail},
	}
	for _, tc := range cases {
		skew := tc.skew
		if got := checkClockSkew(&skew).Result; got != tc.want {
			t.Errorf("skew %s = %s, want %s", tc.skew, got, tc.want)
		}
	}
}

func TestExpiredInfisicalCertificatePointsAtTheClock(t *testing.T) {
	if hint := hintFor(FailureKindCertExpired, hopTLS); !strings.Contains(hint, "clock") || strings.Contains(hint, "restart the gateway") {
		t.Fatalf("hint = %q", hint)
	}
	if hint := hintFor(FailureKindCertExpired, hopGatewayToRelay); !strings.Contains(hint, "restart the gateway") {
		t.Fatalf("the gateway's own certificates still need a restart: %q", hint)
	}
}
