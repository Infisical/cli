package gatewayv2

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
)

const (
	binaryWithAutoUpdate    = "#!/bin/sh\necho '      --auto-update   install new gateway releases'\n"
	binaryWithoutAutoUpdate = "#!/bin/sh\necho '      --bind string'\n"
)

type fakeRelease struct {
	binary      string
	badChecksum bool
}

type fakeReleaseServer struct {
	*httptest.Server
	archiveRequests atomic.Int64
}

func newFakeReleaseServer(t *testing.T, releases map[string]fakeRelease) *fakeReleaseServer {
	t.Helper()
	server := &fakeReleaseServer{}
	mux := http.NewServeMux()
	for version, release := range releases {
		archiveName := fmt.Sprintf("cli_%s_linux_amd64.tar.gz", version)
		archive := buildTarGz(t, map[string]string{"README.md": "readme", releaseBinaryName: release.binary})
		sum := sha256.Sum256(archive)
		listed := hex.EncodeToString(sum[:])
		if release.badChecksum {
			listed = strings.Repeat("0", 64)
		}
		mux.HandleFunc("/v"+version+"/"+releaseChecksumsFile, func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, "%s  %s\n", listed, archiveName)
		})
		mux.HandleFunc("/v"+version+"/"+archiveName, func(w http.ResponseWriter, _ *http.Request) {
			server.archiveRequests.Add(1)
			_, _ = w.Write(archive)
		})
	}
	server.Server = httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

func buildTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, name := range names {
		content := files[name]
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type fakeAutoUpdateHost struct {
	open     atomic.Int64
	restarts chan *UpdateRestart
	updater  *AutoUpdater
	// Load reports Infisical didn't accept. Otherwise each one reaches Infisical as soon as it's asked for.
	reportsFail atomic.Bool
	reports     atomic.Int32
}

func (h *fakeAutoUpdateHost) openConnections() int64 {
	return h.open.Load()
}

func (h *fakeAutoUpdateHost) requestLoadReport() {
	h.reports.Add(1)
	if !h.reportsFail.Load() {
		h.updater.drainReported()
	}
}

func (h *fakeAutoUpdateHost) requestUpdateRestart(restart *UpdateRestart) bool {
	select {
	case h.restarts <- restart:
		return true
	default:
		return false
	}
}

type testAutoUpdater struct {
	*AutoUpdater
	host  *fakeAutoUpdateHost
	execs chan string
	exits chan int
}

func newTestAutoUpdater(t *testing.T, current string, baseURL string) *testAutoUpdater {
	t.Helper()
	u := newAutoUpdater(current, releasePlatform{goos: "linux", goarch: "amd64"}, releaseSource{baseURL: baseURL, client: http.DefaultClient})
	u.dir = t.TempDir()
	u.jitter = func() time.Duration { return 0 }
	u.drainPoll = 5 * time.Millisecond
	u.drainNotice = 0
	u.stopGrace = 0

	test := &testAutoUpdater{
		AutoUpdater: u,
		host:        &fakeAutoUpdateHost{restarts: make(chan *UpdateRestart, 1), updater: u},
		execs:       make(chan string, 4),
		exits:       make(chan int, 4),
	}
	u.exec = func(path string) error {
		test.execs <- path
		return errors.New("exec is faked in tests")
	}
	u.exit = func(code int) { test.exits <- code }
	u.attach(test.host)
	return test
}

func (u *testAutoUpdater) writeState(t *testing.T, state *autoUpdateState) {
	t.Helper()
	if err := u.AutoUpdater.writeState(state); err != nil {
		t.Fatal(err)
	}
}

func (u *testAutoUpdater) state(t *testing.T) *autoUpdateState {
	t.Helper()
	state, err := u.loadState()
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func (u *testAutoUpdater) waitForReport(t *testing.T, message string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for u.Report().Message != message {
		if time.Now().After(deadline) {
			t.Fatalf("report never said %q, last: %+v", message, u.Report())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (u *testAutoUpdater) placeRelease(t *testing.T, version string) string {
	t.Helper()
	path := u.releaseBinaryPath(version)
	writeExecutable(t, path, binaryWithAutoUpdate)
	return path
}

func writeExecutable(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(5 * time.Second):
		t.Fatal("timed out")
		panic("unreachable")
	}
}

func directive(target string, pinned bool) *api.GatewayAutoUpdateDirective {
	return &api.GatewayAutoUpdateDirective{TargetVersion: target, Pinned: pinned}
}

func TestUpdateTarget(t *testing.T) {
	cases := []struct {
		name      string
		current   string
		directive *api.GatewayAutoUpdateDirective
		want      string
		valid     bool
	}{
		{"no directive", "0.45.19", nil, "", true},
		{"no target", "0.45.19", directive("", false), "", true},
		{"newer release", "0.45.19", directive("0.45.20", false), "0.45.20", true},
		{"same release", "0.45.19", directive("0.45.19", false), "", true},
		{"compares numerically", "0.45.9", directive("0.45.10", false), "0.45.10", true},
		{"latest never moves back", "0.45.19", directive("0.45.9", false), "", true},
		{"a pin moves back", "0.45.19", directive("0.45.9", true), "0.45.9", true},
		{"not a release version", "0.45.19", directive("../0.45.20", true), "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, valid := updateTarget(tc.current, tc.directive)
			if got != tc.want || valid != tc.valid {
				t.Fatalf("updateTarget() = %q, %v, want %q, %v", got, valid, tc.want, tc.valid)
			}
		})
	}
}

func TestReleaseArchiveName(t *testing.T) {
	cases := []struct {
		platform releasePlatform
		want     string
	}{
		{releasePlatform{goos: "linux", goarch: "amd64"}, "cli_0.45.20_linux_amd64.tar.gz"},
		{releasePlatform{goos: "linux", goarch: "arm64"}, "cli_0.45.20_linux_arm64.tar.gz"},
		{releasePlatform{goos: "linux", goarch: "386"}, "cli_0.45.20_linux_386.tar.gz"},
		{releasePlatform{goos: "linux", goarch: "arm", goarm: "6"}, "cli_0.45.20_linux_armv6.tar.gz"},
		{releasePlatform{goos: "linux", goarch: "arm", goarm: "7"}, "cli_0.45.20_linux_armv7.tar.gz"},
	}
	for _, tc := range cases {
		got, err := releaseArchiveName("0.45.20", tc.platform)
		if err != nil || got != tc.want {
			t.Fatalf("releaseArchiveName(%+v) = %q, %v, want %q", tc.platform, got, err, tc.want)
		}
	}
	for _, platform := range []releasePlatform{
		{goos: "darwin", goarch: "arm64"},
		{goos: "linux", goarch: "riscv64"},
		{goos: "linux", goarch: "arm"},
	} {
		if _, err := releaseArchiveName("0.45.20", platform); err == nil {
			t.Fatalf("releaseArchiveName(%+v) should fail", platform)
		}
	}
}

func TestFindChecksum(t *testing.T) {
	amd64 := strings.Repeat("a", 64)
	checksums := []byte(amd64 + "  cli_0.45.20_linux_amd64.tar.gz\n" + strings.Repeat("b", 64) + "  cli_0.45.20_linux_arm64.tar.gz\n")
	if got, err := findChecksum(checksums, "cli_0.45.20_linux_amd64.tar.gz"); err != nil || got != amd64 {
		t.Fatalf("findChecksum() = %q, %v", got, err)
	}
	if _, err := findChecksum(checksums, "cli_0.45.20_linux_386.tar.gz"); err == nil {
		t.Fatal("a missing archive should fail")
	}
	if _, err := findChecksum([]byte("zz  cli_0.45.20_linux_386.tar.gz\n"), "cli_0.45.20_linux_386.tar.gz"); err == nil {
		t.Fatal("a malformed checksum should fail")
	}
}

func TestReleaseErrorsLeaveOutMirrorCredentials(t *testing.T) {
	server := newFakeReleaseServer(t, map[string]fakeRelease{})
	sources := map[string]releaseSource{
		"missing file":       {baseURL: strings.Replace(server.URL, "http://", "http://mirror-user:mirror-pass@", 1), client: http.DefaultClient},
		"unreachable server": {baseURL: "http://mirror-user:mirror-pass@127.0.0.1:1", client: http.DefaultClient},
		"malformed URL":      {baseURL: "http://mirror-user:mirror-pass@127.0.0.1:port", client: http.DefaultClient},
	}
	for name, source := range sources {
		_, err := source.expectedChecksum(context.Background(), "0.45.20", "cli_0.45.20_linux_amd64.tar.gz")
		if err == nil {
			t.Fatalf("%s: expected an error", name)
		}
		if strings.Contains(err.Error(), "mirror-user") || strings.Contains(err.Error(), "mirror-pass") {
			t.Fatalf("%s: error names the mirror's credentials: %v", name, err)
		}
	}

	_, err := sources["missing file"].expectedChecksum(context.Background(), "0.45.20", "cli_0.45.20_linux_amd64.tar.gz")
	if want := "/v0.45.20/checksums.txt returned HTTP 404"; !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q should still say which file failed (%q)", err, want)
	}
}

func TestReleaseMirrorHasToUseHTTPS(t *testing.T) {
	t.Setenv(envGatewayReleaseURLBase, "")
	if source, err := defaultReleaseSource(); err != nil || source.baseURL != releaseURLBase {
		t.Fatalf("defaultReleaseSource() = %q, %v", source.baseURL, err)
	}

	t.Setenv(envGatewayReleaseURLBase, "https://mirror.example.com/infisical-cli/")
	if source, err := defaultReleaseSource(); err != nil || source.baseURL != "https://mirror.example.com/infisical-cli" {
		t.Fatalf("defaultReleaseSource() = %q, %v", source.baseURL, err)
	}

	for _, base := range []string{"http://mirror.example.com/infisical-cli", "mirror.example.com", "https://"} {
		t.Setenv(envGatewayReleaseURLBase, base)
		if _, err := defaultReleaseSource(); err == nil {
			t.Fatalf("defaultReleaseSource() accepted %q", base)
		}
	}
}

func TestReleaseDownloadsDontFollowRedirectsOffHTTPS(t *testing.T) {
	plain := newFakeReleaseServer(t, map[string]fakeRelease{"0.45.20": {binary: binaryWithAutoUpdate}})
	redirecting := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(redirecting.Close)
	client := redirecting.Client()
	client.CheckRedirect = refuseInsecureRedirect

	source := releaseSource{baseURL: redirecting.URL, client: client}
	_, err := source.expectedChecksum(context.Background(), "0.45.20", "cli_0.45.20_linux_amd64.tar.gz")
	if err == nil || !strings.Contains(err.Error(), "isn't https") {
		t.Fatalf("expected the redirect to be refused, got %v", err)
	}
}

func TestHeartbeatResponseWithoutTarget(t *testing.T) {
	var resp api.GatewayHeartbeatResponse
	if err := json.Unmarshal([]byte(`{"message":"ok","autoUpdate":{"targetVersion":null,"pinned":false}}`), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.AutoUpdate == nil || resp.AutoUpdate.TargetVersion != "" {
		t.Fatalf("unexpected directive: %+v", resp.AutoUpdate)
	}
}

func TestAutoUpdateInstallsReleaseAndRestartsIntoIt(t *testing.T) {
	server := newFakeReleaseServer(t, map[string]fakeRelease{"0.45.20": {binary: binaryWithAutoUpdate}})
	u := newTestAutoUpdater(t, "0.45.19", server.URL)

	u.HandleHeartbeat(directive("0.45.20", false))
	u.reconcile(context.Background())

	restart := receive(t, u.host.restarts)
	if restart.Version != "0.45.20" || restart.path != u.releaseBinaryPath("0.45.20") || !restart.forward {
		t.Fatalf("unexpected restart: %+v", restart)
	}
	if trial := u.state(t).Trial; trial == nil || trial.Version != "0.45.20" || trial.Path != restart.path {
		t.Fatalf("unexpected trial: %+v", trial)
	}
	if report := u.Report(); report.Status != autoUpdateStatusPending || report.Version != "0.45.20" {
		t.Fatalf("unexpected report: %+v", report)
	}
	if _, err := os.Stat(u.downloadsDir()); err == nil {
		entries, _ := os.ReadDir(u.downloadsDir())
		if len(entries) != 0 {
			t.Fatalf("the downloaded archive was left behind: %v", entries)
		}
	}

	u.reconcile(context.Background())
	if server.archiveRequests.Load() != 1 {
		t.Fatalf("a restarting gateway shouldn't download again, got %d downloads", server.archiveRequests.Load())
	}
}

func TestAutoUpdateWaitsForOpenConnections(t *testing.T) {
	server := newFakeReleaseServer(t, map[string]fakeRelease{"0.45.20": {binary: binaryWithAutoUpdate}})
	u := newTestAutoUpdater(t, "0.45.19", server.URL)
	u.host.open.Store(2)
	u.HandleHeartbeat(directive("0.45.20", false))

	done := make(chan struct{})
	go func() {
		u.reconcile(context.Background())
		close(done)
	}()

	u.waitForReport(t, "Waiting for 2 open connections to close before restarting into version 0.45.20.")
	select {
	case restart := <-u.host.restarts:
		t.Fatalf("restarted with connections open: %+v", restart)
	default:
	}

	u.host.open.Store(0)
	receive(t, u.host.restarts)
	receive(t, done)
}

func TestAutoUpdateStopsWaitingWhenTheTargetChanges(t *testing.T) {
	server := newFakeReleaseServer(t, map[string]fakeRelease{"0.45.20": {binary: binaryWithAutoUpdate}})
	u := newTestAutoUpdater(t, "0.45.19", server.URL)
	running := u.placeRelease(t, "0.45.19")
	u.writeState(t, &autoUpdateState{Active: &activeRelease{Version: "0.45.19", Path: running}})
	u.host.open.Store(1)
	u.HandleHeartbeat(directive("0.45.20", false))

	done := make(chan struct{})
	go func() {
		u.reconcile(context.Background())
		close(done)
	}()
	u.waitForReport(t, "Waiting for 1 open connection to close before restarting into version 0.45.20.")
	if !u.Draining() {
		t.Fatal("waited for connections to close without telling Infisical the gateway is draining")
	}
	u.HandleHeartbeat(directive("", false))
	receive(t, done)

	if trial := u.state(t).Trial; trial != nil {
		t.Fatalf("started a trial nobody asked for: %+v", trial)
	}
	if u.Draining() {
		t.Fatal("still draining after the update was called off")
	}
	if _, err := os.Stat(filepath.Dir(u.releaseBinaryPath("0.45.20"))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("kept the release staged for the update that was called off (%v)", err)
	}
	if _, err := os.Stat(running); err != nil {
		t.Fatalf("removed the release the gateway runs: %v", err)
	}
}

func TestAutoUpdateWaitDoesntStartOverWhenTheTargetChanges(t *testing.T) {
	server := newFakeReleaseServer(t, map[string]fakeRelease{
		"0.45.20": {binary: binaryWithAutoUpdate},
		"0.45.21": {binary: binaryWithAutoUpdate},
	})
	u := newTestAutoUpdater(t, "0.45.19", server.URL)
	start := time.Now()
	var elapsed atomic.Int64
	u.now = func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
	u.maxDrainWait = 5 * time.Minute
	u.host.open.Store(1)
	u.HandleHeartbeat(directive("0.45.20", false))

	done := make(chan struct{})
	go func() {
		u.reconcile(context.Background())
		close(done)
	}()
	u.waitForReport(t, "Waiting for 1 open connection to close before restarting into version 0.45.20.")
	elapsed.Store(int64(3 * time.Minute))
	u.HandleHeartbeat(directive("0.45.21", false))
	receive(t, done)

	done = make(chan struct{})
	go func() {
		u.reconcile(context.Background())
		close(done)
	}()
	u.waitForReport(t, "Waiting for 1 open connection to close before restarting into version 0.45.21.")
	// Five minutes in all, counting the three spent waiting to restart into 0.45.20.
	elapsed.Store(int64(5 * time.Minute))
	if restart := receive(t, u.host.restarts); restart.Version != "0.45.21" {
		t.Fatalf("unexpected restart: %+v", restart)
	}
	receive(t, done)
}

func TestAutoUpdateGivesNoticeBeforeRestarting(t *testing.T) {
	server := newFakeReleaseServer(t, map[string]fakeRelease{"0.45.20": {binary: binaryWithAutoUpdate}})
	u := newTestAutoUpdater(t, "0.45.19", server.URL)
	u.drainNotice = 500 * time.Millisecond
	u.HandleHeartbeat(directive("0.45.20", false))
	if u.Draining() {
		t.Fatal("draining before an update started")
	}

	done := make(chan struct{})
	go func() {
		u.reconcile(context.Background())
		close(done)
	}()

	// An idle gateway still waits, so connections Infisical routed here before it heard about the drain can arrive.
	u.waitForReport(t, "Preparing to restart into version 0.45.20.")
	if !u.Draining() {
		t.Fatal("preparing to restart without telling Infisical the gateway is draining")
	}
	select {
	case restart := <-u.host.restarts:
		t.Fatalf("restarted before the notice ran out: %+v", restart)
	default:
	}

	receive(t, u.host.restarts)
	receive(t, done)
	if !u.Draining() {
		t.Fatal("stopped draining before the restart")
	}
}

func TestAutoUpdateOnlyFollowsADirectiveInfisicalStillSends(t *testing.T) {
	server := newFakeReleaseServer(t, map[string]fakeRelease{"0.45.20": {binary: binaryWithAutoUpdate}})
	u := newTestAutoUpdater(t, "0.45.19", server.URL)
	u.HandleHeartbeat(directive("0.45.20", true))

	// Heartbeats have failed since, so Infisical can't say whether an admin called the update off.
	later := time.Now().Add(autoUpdateDirectiveLifetime + time.Minute)
	u.now = func() time.Time { return later }
	u.reconcile(context.Background())

	if requests := server.archiveRequests.Load(); requests != 0 {
		t.Fatalf("downloaded the release %d times on a directive Infisical stopped sending", requests)
	}
	if report := u.Report(); report.Status != autoUpdateStatusIdle {
		t.Fatalf("unexpected report: %+v", report)
	}
	select {
	case restart := <-u.host.restarts:
		t.Fatalf("restarted on a directive Infisical stopped sending: %+v", restart)
	default:
	}
}

func TestAutoUpdateNoticeStartsOnceInfisicalHearsOfTheDrain(t *testing.T) {
	server := newFakeReleaseServer(t, map[string]fakeRelease{"0.45.20": {binary: binaryWithAutoUpdate}})
	u := newTestAutoUpdater(t, "0.45.19", server.URL)
	u.host.reportsFail.Store(true)
	u.HandleHeartbeat(directive("0.45.20", false))

	done := make(chan struct{})
	go func() {
		u.reconcile(context.Background())
		close(done)
	}()

	u.waitForReport(t, "Preparing to restart into version 0.45.20.")
	if u.host.reports.Load() == 0 {
		t.Fatal("didn't send a load report when the drain started")
	}
	// Idle, but until a load report says it's draining, the gateway's pool can still route new connections here.
	time.Sleep(20 * u.drainPoll)
	select {
	case restart := <-u.host.restarts:
		t.Fatalf("restarted before Infisical heard about the drain: %+v", restart)
	default:
	}

	u.drainReported()
	receive(t, u.host.restarts)
	receive(t, done)
}

func TestAutoUpdateRefusesReleaseOlderThanAutoUpdate(t *testing.T) {
	server := newFakeReleaseServer(t, map[string]fakeRelease{"0.44.0": {binary: binaryWithoutAutoUpdate}})
	u := newTestAutoUpdater(t, "0.45.19", server.URL)

	u.HandleHeartbeat(directive("0.44.0", true))
	u.reconcile(context.Background())

	report := u.Report()
	if report.Status != autoUpdateStatusFailed || report.Version != "0.44.0" || !strings.Contains(report.Message, "older than gateway auto-update") {
		t.Fatalf("unexpected report: %+v", report)
	}
	if failed := u.state(t).Failed; failed == nil || failed.Version != "0.44.0" {
		t.Fatalf("the failure wasn't recorded: %+v", failed)
	}
	if _, err := os.Stat(u.releaseBinaryPath("0.44.0")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the unusable release was kept: %v", err)
	}

	u.reconcile(context.Background())
	if server.archiveRequests.Load() != 1 {
		t.Fatalf("a release that can't update itself was downloaded again: %d downloads", server.archiveRequests.Load())
	}
}

func TestAutoUpdateRetriesDownloadFailuresLater(t *testing.T) {
	server := newFakeReleaseServer(t, map[string]fakeRelease{"0.45.20": {binary: binaryWithAutoUpdate, badChecksum: true}})
	u := newTestAutoUpdater(t, "0.45.19", server.URL)

	u.HandleHeartbeat(directive("0.45.20", false))
	u.reconcile(context.Background())

	report := u.Report()
	if report.Status != autoUpdateStatusFailed || !strings.Contains(report.Message, "doesn't match its checksum") || !strings.Contains(report.Message, "Trying again in 15 minutes.") {
		t.Fatalf("unexpected report: %+v", report)
	}
	if failed := u.state(t).Failed; failed != nil {
		t.Fatalf("a download failure shouldn't wait for a restart: %+v", failed)
	}
	if _, err := os.Stat(u.releaseBinaryPath("0.45.20")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an unverified binary was kept: %v", err)
	}

	u.reconcile(context.Background())
	if server.archiveRequests.Load() != 1 {
		t.Fatalf("retried before the delay: %d downloads", server.archiveRequests.Load())
	}
}

func TestFreshStartAfterTrialStoppedRecordsFailure(t *testing.T) {
	u := newTestAutoUpdater(t, "0.45.19", "")
	trialPath := u.placeRelease(t, "0.45.20")
	u.writeState(t, &autoUpdateState{Trial: &trialRelease{Version: "0.45.20", Path: trialPath, StartedAt: time.Now()}})

	active, err := u.prepareFreshStart()
	if err != nil || active != nil {
		t.Fatalf("prepareFreshStart() = %+v, %v", active, err)
	}
	state := u.state(t)
	if state.Trial != nil || state.Installed == nil || state.Installed.Version != "0.45.19" {
		t.Fatalf("unexpected state: %+v", state)
	}
	if state.Failed == nil || state.Failed.Version != "0.45.20" || state.Failed.Reason != "Version 0.45.20 stopped before it reached Infisical, so the gateway went back to version 0.45.19." {
		t.Fatalf("unexpected failure: %+v", state.Failed)
	}
	if _, err := os.Stat(trialPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the failed release was kept: %v", err)
	}
	if report := u.Report(); report.Status != autoUpdateStatusFailed || report.Version != "0.45.20" {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestFreshStartRunsTheReleaseAutoUpdateInstalled(t *testing.T) {
	u := newTestAutoUpdater(t, "0.45.19", "")
	activePath := u.placeRelease(t, "0.45.20")
	stalePath := u.placeRelease(t, "0.45.18")
	u.writeState(t, &autoUpdateState{Active: &activeRelease{Version: "0.45.20", Path: activePath, InstalledVersion: "0.45.19"}})

	active, err := u.prepareFreshStart()
	if err != nil || active == nil || active.Version != "0.45.20" || active.Path != activePath {
		t.Fatalf("prepareFreshStart() = %+v, %v", active, err)
	}
	if starts := u.state(t).Active.UnconfirmedStarts; starts != 1 {
		t.Fatalf("UnconfirmedStarts = %d, want 1", starts)
	}
	if _, err := os.Stat(stalePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a release nothing points at was kept: %v", err)
	}
}

func TestFreshStartOnlyRunsReleasesItDownloaded(t *testing.T) {
	u := newTestAutoUpdater(t, "0.45.19", "")
	elsewhere := filepath.Join(t.TempDir(), "infisical")
	writeExecutable(t, elsewhere, binaryWithAutoUpdate)
	u.placeRelease(t, "0.45.20")
	states := []*activeRelease{
		{Version: "0.45.20", Path: elsewhere, InstalledVersion: "0.45.19"},
		{Version: "../../elsewhere", Path: elsewhere, InstalledVersion: "0.45.19"},
	}
	for _, active := range states {
		u.writeState(t, &autoUpdateState{Active: active})
		if run, err := u.prepareFreshStart(); err != nil || run != nil {
			t.Fatalf("prepareFreshStart() = %+v, %v for %+v", run, err, active)
		}
		if state := u.state(t); state.Active != nil {
			t.Fatalf("kept a release at a path the updater doesn't use: %+v", state.Active)
		}
	}
}

func TestFreshStartRunsAnInstalledBinaryUpgradedByHand(t *testing.T) {
	u := newTestAutoUpdater(t, "0.45.21", "")
	activePath := u.placeRelease(t, "0.45.20")
	u.writeState(t, &autoUpdateState{Active: &activeRelease{Version: "0.45.20", Path: activePath, InstalledVersion: "0.45.19"}})

	active, err := u.prepareFreshStart()
	if err != nil || active != nil {
		t.Fatalf("prepareFreshStart() = %+v, %v", active, err)
	}
	if state := u.state(t); state.Active != nil || state.Failed != nil {
		t.Fatalf("unexpected state: %+v", state)
	}
}

func TestFreshStartStopsRunningAReleaseThatKeepsDying(t *testing.T) {
	u := newTestAutoUpdater(t, "0.45.19", "")
	activePath := u.placeRelease(t, "0.45.20")
	u.writeState(t, &autoUpdateState{Active: &activeRelease{
		Version:           "0.45.20",
		Path:              activePath,
		InstalledVersion:  "0.45.19",
		UnconfirmedStarts: autoUpdateMaxUnconfirmedStarts,
	}})

	active, err := u.prepareFreshStart()
	if err != nil || active != nil {
		t.Fatalf("prepareFreshStart() = %+v, %v", active, err)
	}
	failed := u.state(t).Failed
	if failed == nil || failed.Version != "0.45.20" || !strings.Contains(failed.Reason, "stopped 3 times in a row") {
		t.Fatalf("unexpected failure: %+v", failed)
	}
}

func TestFreshStartTriesAFailedReleaseAgain(t *testing.T) {
	u := newTestAutoUpdater(t, "0.45.19", "")
	u.writeState(t, &autoUpdateState{Failed: &failedRelease{Version: "0.45.20", Reason: "x"}})

	if _, err := u.prepareFreshStart(); err != nil {
		t.Fatal(err)
	}
	if failed := u.state(t).Failed; failed != nil {
		t.Fatalf("the failure survived a restart: %+v", failed)
	}
}

func TestTrialIsConfirmedByTheFirstHeartbeat(t *testing.T) {
	u := newTestAutoUpdater(t, "0.45.20", "")
	previousPath := u.placeRelease(t, "0.45.19")
	trialPath := u.placeRelease(t, "0.45.20")
	u.writeState(t, &autoUpdateState{
		Installed: &releaseBinary{Version: "0.45.18", Path: "/usr/local/bin/infisical"},
		Active:    &activeRelease{Version: "0.45.19", Path: previousPath, InstalledVersion: "0.45.18"},
		Trial:     &trialRelease{Version: "0.45.20", Path: trialPath, StartedAt: time.Now()},
	})

	u.resumeAfterExec()
	if report := u.Report(); report.Status != autoUpdateStatusPending {
		t.Fatalf("unexpected report during the trial: %+v", report)
	}
	u.HandleHeartbeat(directive("0.45.20", false))

	state := u.state(t)
	if state.Trial != nil || state.Active == nil || state.Active.Version != "0.45.20" || state.Active.Path != trialPath || state.Active.InstalledVersion != "0.45.18" {
		t.Fatalf("unexpected state: %+v", state)
	}
	if _, err := os.Stat(previousPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the previous release was kept: %v", err)
	}
	if u.endTrial(false) {
		t.Fatal("the trial can still be rolled back after it was confirmed")
	}
	if report := u.Report(); report.Status != autoUpdateStatusIdle {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestTrialConfirmationIsSavedAtALaterHeartbeat(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write to a read-only directory")
	}
	u := newTestAutoUpdater(t, "0.45.20", "")
	previousPath := u.placeRelease(t, "0.45.19")
	trialPath := u.placeRelease(t, "0.45.20")
	u.writeState(t, &autoUpdateState{
		Active: &activeRelease{Version: "0.45.19", Path: previousPath, InstalledVersion: "0.45.18"},
		Trial:  &trialRelease{Version: "0.45.20", Path: trialPath, StartedAt: time.Now()},
	})
	u.resumeAfterExec()

	// A full or read-only disk: the next start would still find the release on trial, and go back.
	if err := os.Chmod(u.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(u.dir, 0o700) })
	u.HandleHeartbeat(directive("0.45.20", false))
	if state := u.state(t); state.Trial == nil {
		t.Fatalf("the trial ended in a state that couldn't be saved: %+v", state)
	}
	if !isExecutableFile(previousPath) {
		t.Fatal("removed the release to go back to before the confirmation was saved")
	}
	if !u.busy() {
		t.Fatal("ready to move on before the confirmation was saved")
	}

	if err := os.Chmod(u.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	u.HandleHeartbeat(directive("0.45.20", false))
	state := u.state(t)
	if state.Trial != nil || state.Active == nil || state.Active.Version != "0.45.20" || state.Active.Path != trialPath {
		t.Fatalf("the next heartbeat didn't save the confirmation: %+v", state)
	}
	if isExecutableFile(previousPath) {
		t.Fatal("kept the previous release after the confirmation was saved")
	}
	if u.busy() || u.endTrial(false) {
		t.Fatal("the confirmed trial still holds the gateway back")
	}
}

func TestTrialRollsBackWhenItDoesNotReachInfisical(t *testing.T) {
	u := newTestAutoUpdater(t, "0.45.20", "")
	u.attach(nil)
	u.trialTimeout = 10 * time.Millisecond
	installedPath := filepath.Join(t.TempDir(), "infisical")
	writeExecutable(t, installedPath, binaryWithAutoUpdate)
	trialPath := u.placeRelease(t, "0.45.20")
	u.writeState(t, &autoUpdateState{
		Installed: &releaseBinary{Version: "0.45.19", Path: installedPath},
		Trial:     &trialRelease{Version: "0.45.20", Path: trialPath, StartedAt: time.Now()},
	})

	u.resumeAfterExec()
	if got := receive(t, u.execs); got != installedPath {
		t.Fatalf("went back to %q, want %q", got, installedPath)
	}
	receive(t, u.exits)

	state := u.state(t)
	if state.Trial != nil || state.Active != nil {
		t.Fatalf("unexpected state: %+v", state)
	}
	if state.Failed == nil || state.Failed.Version != "0.45.20" ||
		!strings.HasPrefix(state.Failed.Reason, "Version 0.45.20 didn't reach Infisical within") ||
		!strings.HasSuffix(state.Failed.Reason, "of starting, so the gateway went back to version 0.45.19.") {
		t.Fatalf("unexpected failure: %+v", state.Failed)
	}

	u.HandleHeartbeat(nil)
	if active := u.state(t).Active; active != nil {
		t.Fatalf("a heartbeat confirmed a release that was rolled back: %+v", active)
	}
}

func TestReportWhenDisabled(t *testing.T) {
	u := newAutoUpdater("devel", releasePlatform{goos: "linux", goarch: "amd64"}, releaseSource{})
	u.disabled = u.unsupportedReason()
	report := u.Report()
	if report.Status != autoUpdateStatusDisabled || report.Message != "Auto-update isn't available in development builds." {
		t.Fatalf("unexpected report: %+v", report)
	}

	var nilUpdater *AutoUpdater
	if nilUpdater.Report() != nil {
		t.Fatal("a gateway without an updater reports nothing")
	}
	nilUpdater.HandleHeartbeat(directive("0.45.20", false))
}

func TestPipelineHidesExitCode(t *testing.T) {
	cases := map[string]struct {
		args  []string
		hides bool
	}{
		"log file service before auto-update": {[]string{"/bin/bash", "-c", `infisical gateway start 2>&1 | tee "/var/log/gateway.log"`}, true},
		"log file service with pipefail":      {[]string{"/bin/bash", "-c", `set -o pipefail; infisical gateway start 2>&1 | tee "/var/log/gateway.log"`}, false},
		"shell without a pipeline":            {[]string{"/bin/sh", "-c", "infisical gateway start"}, false},
		"systemd":                             {[]string{"/usr/lib/systemd/systemd", "--system"}, false},
		"interactive shell":                   {[]string{"-bash"}, false},
	}
	for name, tc := range cases {
		if got := pipelineHidesExitCode(tc.args); got != tc.hides {
			t.Fatalf("%s: pipelineHidesExitCode() = %v, want %v", name, got, tc.hides)
		}
	}
}

func TestTruncateUTF8(t *testing.T) {
	if got := truncateUTF8("héllo", 2); got != "h" {
		t.Fatalf("truncateUTF8() = %q", got)
	}
	if got := truncateUTF8("hello", 10); got != "hello" {
		t.Fatalf("truncateUTF8() = %q", got)
	}
}

func TestAutoUpdateDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root always uses the system directory")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir, err := autoUpdateDir("my-gateway")
	if want := filepath.Join(home, ".infisical", "gateway-updates", "my-gateway"); err != nil || dir != want {
		t.Fatalf("autoUpdateDir() = %q, %v, want %q", dir, err, want)
	}

	t.Setenv("HOME", "/")
	candidates, err := autoUpdateDirCandidates("my-gateway")
	if err != nil || len(candidates) != 1 || candidates[0] != filepath.Join(autoUpdateSystemDir, "my-gateway") {
		t.Fatalf("autoUpdateDirCandidates() = %v, %v", candidates, err)
	}

	for _, name := range []string{"", ".", "..", "../etc", "a/b"} {
		if _, err := autoUpdateDirCandidates(name); err == nil {
			t.Fatalf("autoUpdateDirCandidates(%q) should fail", name)
		}
	}
}

func TestOptOutOnlyRemovesUpdateDirsItCanTrust(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root always uses the system directory")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	updates := filepath.Join(home, ".infisical", "gateway-updates")
	elsewhere := t.TempDir()
	kept := filepath.Join(elsewhere, "my-gateway", "keep")
	writeExecutable(t, kept, "keep")
	if err := os.MkdirAll(filepath.Dir(updates), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, updates); err != nil {
		t.Fatal(err)
	}

	discardReleases("my-gateway")
	if _, err := os.Stat(kept); err != nil {
		t.Fatalf("removed a directory the update directory's symlink points at: %v", err)
	}

	if err := os.Remove(updates); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, filepath.Join(updates, "my-gateway", "versions", "0.45.20", "infisical"), binaryWithAutoUpdate)
	discardReleases("my-gateway")
	if _, err := os.Stat(filepath.Join(updates, "my-gateway")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("kept the releases after the host opted out: %v", err)
	}
}

func TestAutoUpdateDirRefusesADirectoryOtherUsersCanChange(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root always uses the system directory")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	updates := filepath.Join(home, ".infisical", "gateway-updates")

	if err := os.MkdirAll(filepath.Join(updates, "my-gateway"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(updates, "my-gateway"), 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := autoUpdateDir("my-gateway"); err == nil || !strings.Contains(err.Error(), "every user can write to") {
		t.Fatalf("autoUpdateDir() accepted a directory every user can write to: %v", err)
	}

	elsewhere := t.TempDir()
	if err := os.RemoveAll(updates); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, updates); err != nil {
		t.Fatal(err)
	}
	if _, err := autoUpdateDir("my-gateway"); err == nil || !strings.Contains(err.Error(), "isn't a directory") {
		t.Fatalf("autoUpdateDir() followed a link: %v", err)
	}
}
