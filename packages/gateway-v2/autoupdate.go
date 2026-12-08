package gatewayv2

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/rs/zerolog/log"
)

// Set on every exec into a gateway binary, so the binary knows the service manager didn't start it.
const autoUpdateExecEnvName = "INFISICAL_GATEWAY_AUTO_UPDATE_EXEC"

// The platform drops a report with any other status, so new detail goes in the message.
const (
	autoUpdateStatusIdle     = "idle"
	autoUpdateStatusPending  = "pending"
	autoUpdateStatusFailed   = "failed"
	autoUpdateStatusDisabled = "disabled"
)

const (
	autoUpdateTrialTimeout         = 10 * time.Minute
	autoUpdateStopGrace            = 30 * time.Second
	autoUpdateDrainPollInterval    = 5 * time.Second
	autoUpdateMaxJitter            = 10 * time.Minute
	autoUpdateMinRetryDelay        = 15 * time.Minute
	autoUpdateMaxRetryDelay        = 6 * time.Hour
	autoUpdateMaxUnconfirmedStarts = 3
	autoUpdateDownloadTimeout      = 15 * time.Minute
	autoUpdateProbeTimeout         = 30 * time.Second
	autoUpdateMaxMessageBytes      = 500
)

// Counts from the first load report that tells Infisical the gateway is draining, so connections Infisical routed here
// just before that report can arrive.
const autoUpdateDrainNotice = 30 * time.Second

// PAM sessions last at most 24 hours, so every session open when the wait starts has ended before it runs out.
const autoUpdateMaxDrainWait = 25 * time.Hour

// How long a directive holds without another heartbeat (one every 3 minutes) reaching Infisical, so a gateway cut off
// from Infisical doesn't go on with an update an admin has called off since.
const autoUpdateDirectiveLifetime = 10 * time.Minute

const autoUpdateRetryAfterRestart = " The gateway tries it again after it restarts."

type AutoUpdateOptions struct {
	GatewayName string
	// False when the host opted out with --auto-update=false or INFISICAL_GATEWAY_AUTO_UPDATE=false.
	Enabled bool
}

// AutoUpdater moves the gateway to the release Infisical names in each heartbeat response. It restarts the gateway
// by exec, which works the same under systemd, Docker and Kubernetes. A new release is on trial until it reaches
// Infisical: if it doesn't in time, or exits first, the gateway goes back to the release it ran before.
type AutoUpdater struct {
	current  string
	dir      string
	disabled string
	platform releasePlatform
	source   releaseSource

	now          func() time.Time
	jitter       func() time.Duration
	exec         func(path string) error
	executable   func() (string, error)
	exit         func(code int)
	trialTimeout time.Duration
	stopGrace    time.Duration
	maxDrainWait time.Duration
	drainPoll    time.Duration
	drainNotice  time.Duration

	stateMu sync.Mutex

	mu         sync.Mutex
	host       autoUpdateHost
	directive  *api.GatewayAutoUpdateDirective
	heardAt    time.Time // when a heartbeat last brought the directive
	report     api.GatewayAutoUpdateReport
	confirmed  bool
	draining   bool
	drainSeen  time.Time // when Infisical first accepted a load report that said the gateway is draining
	restarting bool
	trial      *trialRelease
	trialOver  bool
	trialKept  bool
	trialTimer *time.Timer

	wake chan struct{}

	// Only the run goroutine touches these.
	attempt    updateAttempt
	retryTimer *time.Timer
}

type autoUpdateHost interface {
	openConnections() int64
	requestUpdateRestart(*UpdateRestart) bool
	// Sends a load report now, rather than at the next interval or after a backoff.
	requestLoadReport()
}

type updateAttempt struct {
	version   string
	notBefore time.Time
	failures  int
	// How long the gateway has waited for connections to close. A new target doesn't reset it, or a gateway that's
	// never idle could keep waiting for as long as new releases come out.
	drained time.Duration
}

// UpdateRestart is what Start returns when auto-update needs the gateway to restart into another release. The caller
// stops the gateway and calls Exec.
type UpdateRestart struct {
	Version string
	path    string
	forward bool
	updater *AutoUpdater
}

func (r *UpdateRestart) Error() string {
	return fmt.Sprintf("restarting the gateway into version %s", r.Version)
}

// Exec replaces this process with the release. It doesn't return.
func (r *UpdateRestart) Exec() {
	err := r.updater.exec(r.path)
	log.Error().Err(err).Str("version", r.Version).Msg("Couldn't restart the gateway into the release")
	if r.forward {
		r.updater.abandonUpdate(r.Version, err)
	}
	r.updater.exit(1)
}

func newAutoUpdater(current string, platform releasePlatform, source releaseSource) *AutoUpdater {
	return &AutoUpdater{
		current:      current,
		platform:     platform,
		source:       source,
		now:          time.Now,
		jitter:       func() time.Duration { return rand.N(autoUpdateMaxJitter) },
		exec:         execGatewayBinary,
		executable:   os.Executable,
		exit:         os.Exit,
		trialTimeout: autoUpdateTrialTimeout,
		stopGrace:    autoUpdateStopGrace,
		maxDrainWait: autoUpdateMaxDrainWait,
		drainPoll:    autoUpdateDrainPollInterval,
		drainNotice:  autoUpdateDrainNotice,
		report:       api.GatewayAutoUpdateReport{Status: autoUpdateStatusIdle},
		wake:         make(chan struct{}, 1),
	}
}

// PrepareAutoUpdate runs before the gateway starts. When the service manager started the installed binary and the
// gateway had updated itself, it execs that release instead and doesn't return.
func PrepareAutoUpdate(options AutoUpdateOptions) *AutoUpdater {
	source, sourceErr := defaultReleaseSource()
	u := newAutoUpdater(util.CLI_VERSION, currentReleasePlatform(), source)
	if reason := u.unsupportedReason(); reason != "" {
		u.disabled = reason
		return u
	}
	startedByExec := os.Getenv(autoUpdateExecEnvName) != ""
	if !options.Enabled {
		u.disabled = fmt.Sprintf("Auto-update is turned off on this host with --auto-update=false or %s=false.", AUTO_UPDATE_ENV_NAME)
		if !startedByExec {
			discardReleases(options.GatewayName)
		}
		return u
	}
	if sourceErr != nil {
		u.disabled = fmt.Sprintf("Auto-update can't run: %v.", sourceErr)
		return u
	}
	if parentHidesExitCode() {
		u.disabled = "Auto-update is off because this gateway's systemd service pipes its output to tee without pipefail, so systemd wouldn't restart the gateway if an update failed. Add \"set -o pipefail;\" to the start of the command in the service's ExecStart line, then run systemctl daemon-reload and restart the service."
		return u
	}

	dir, err := autoUpdateDir(options.GatewayName)
	if err != nil {
		u.disabled = fmt.Sprintf("Auto-update can't run: %v.", err)
		return u
	}
	u.dir = dir
	if startedByExec {
		u.resumeAfterExec()
		return u
	}

	active, err := u.prepareFreshStart()
	if err != nil {
		u.disabled = fmt.Sprintf("Auto-update can't keep its state in %s: %v.", u.dir, err)
		return u
	}
	// Whatever this start execs next, the PKCS#11 launcher included, is part of this start.
	_ = os.Setenv(autoUpdateExecEnvName, "1")
	if active != nil {
		log.Info().Str("version", active.Version).Msg("Starting the gateway release installed by auto-update")
		err := u.exec(active.Path)
		log.Warn().Err(err).Str("version", active.Version).Msg("Couldn't start the release installed by auto-update, running the installed binary instead")
		if err := u.updateStateAndPrune(func(state *autoUpdateState) {
			state.Active = nil
		}); err != nil {
			log.Warn().Err(err).Msg("Couldn't save the auto-update state")
		}
	}
	return u
}

func (u *AutoUpdater) unsupportedReason() string {
	if u.platform.goos != "linux" {
		return fmt.Sprintf("Auto-update is only available for gateways on Linux, and this one runs on %s.", u.platform.goos)
	}
	if _, ok := parseReleaseVersion(u.current); !ok {
		return "Auto-update isn't available in development builds."
	}
	if _, err := releaseArchiveName(u.current, u.platform); err != nil {
		return fmt.Sprintf("Auto-update isn't available on this host: %v.", err)
	}
	return ""
}

// Services that `gateway systemd install --log-file` set up before auto-update run the gateway as
// `bash -c 'infisical gateway start 2>&1 | tee <file>'` without pipefail. Systemd sees tee's exit code there, so it
// never restarts a release that stops on trial, and the gateway would stay down instead of going back.
func parentHidesExitCode() bool {
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", os.Getppid()))
	if err != nil {
		return false
	}
	return pipelineHidesExitCode(strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00"))
}

func pipelineHidesExitCode(args []string) bool {
	if len(args) < 3 || !strings.HasSuffix(filepath.Base(args[0]), "sh") || args[1] != "-c" {
		return false
	}
	return strings.Contains(args[2], "| tee") && !strings.Contains(args[2], "pipefail")
}

// A host that opted out runs exactly the binary it installed.
func discardReleases(gatewayName string) {
	candidates, err := autoUpdateDirCandidates(gatewayName)
	if err != nil {
		return
	}
	for _, dir := range candidates {
		if _, err := os.Lstat(dir); err != nil {
			continue
		}
		if err := removePrivateDir(dir); err != nil {
			log.Warn().Err(err).Str("path", dir).Msg("Couldn't remove the releases auto-update downloaded")
			continue
		}
		log.Info().Str("path", dir).Msg("Auto-update is turned off on this host, so the releases it downloaded were removed")
	}
}

// Runs when the service manager started the gateway: settles a trial that never reached Infisical and picks the
// release to run.
func (u *AutoUpdater) prepareFreshStart() (*activeRelease, error) {
	var run *activeRelease
	var failed *failedRelease
	err := u.updateStateAndPrune(func(state *autoUpdateState) {
		state.Installed = &releaseBinary{Version: u.current, Path: installedBinaryPath()}
		trial := state.Trial
		state.Trial = nil
		if trial == nil && state.Failed != nil {
			log.Info().Str("version", state.Failed.Version).Msg("Auto-update will try a release that failed before again, since the gateway restarted")
			state.Failed = nil
		}

		if active := state.Active; active != nil {
			switch {
			case active.InstalledVersion != u.current:
				log.Info().Str("installedVersion", u.current).Str("autoUpdateVersion", active.Version).Msg("The installed gateway binary changed since auto-update last ran, so it runs instead of the release auto-update installed")
				state.Active = nil
			case active.Version == u.current || !u.isDownloadedRelease(active.Version, active.Path):
				state.Active = nil
			case active.UnconfirmedStarts >= autoUpdateMaxUnconfirmedStarts:
				state.Failed = &failedRelease{
					Version: active.Version,
					At:      u.now(),
					Reason:  fmt.Sprintf("Version %s stopped %d times in a row before it reached Infisical, so the gateway went back to version %s.", active.Version, active.UnconfirmedStarts, u.current),
				}
				state.Active = nil
			default:
				active.UnconfirmedStarts++
				started := *active
				run = &started
			}
		}

		if trial != nil {
			previous := u.current
			if run != nil {
				previous = run.Version
			}
			state.Failed = &failedRelease{
				Version: trial.Version,
				At:      u.now(),
				Reason:  fmt.Sprintf("Version %s stopped before it reached Infisical, so the gateway went back to version %s.", trial.Version, previous),
			}
		}

		_ = os.RemoveAll(u.downloadsDir())
		failed = state.Failed
	})
	if err != nil {
		return nil, err
	}
	u.reportFailure(failed)
	return run, nil
}

// Runs when a gateway exec'd this binary. The release on trial keeps the deadline from when the gateway first
// restarted into it, however many execs it took to get here.
func (u *AutoUpdater) resumeAfterExec() {
	state, err := u.loadState()
	if err != nil {
		log.Warn().Err(err).Msg("Couldn't read the auto-update state")
		return
	}
	if trial := state.Trial; trial != nil && trial.Version == u.current {
		u.trial = trial
		u.setReport(autoUpdateStatusPending, u.current, fmt.Sprintf("Checking that version %s can reach Infisical.", u.current))
		u.startTrialWatchdog()
		return
	}
	u.reportFailure(state.Failed)
}

func (u *AutoUpdater) startTrialWatchdog() {
	wait := u.trial.StartedAt.Add(u.trialTimeout).Sub(u.now())
	u.mu.Lock()
	defer u.mu.Unlock()
	u.trialTimer = time.AfterFunc(wait, func() {
		u.rollBackTrial(fmt.Sprintf("Version %s didn't reach Infisical within %s of starting", u.current, humanDuration(u.trialTimeout)))
	})
}

// Ends the trial exactly once, for whichever of confirming and rolling back gets there first. Confirming can end it
// again, to try saving a confirmation that couldn't be saved before.
func (u *AutoUpdater) endTrial(confirming bool) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.trial == nil || (u.trialOver && !(confirming && u.trialKept)) {
		return false
	}
	u.trialOver = true
	u.trialKept = confirming
	if u.trialTimer != nil {
		u.trialTimer.Stop()
	}
	return true
}

func (u *AutoUpdater) rollBackTrial(reason string) {
	if !u.endTrial(false) {
		return
	}
	u.setRestarting()

	var previous *releaseBinary
	err := u.updateStateAndPrune(func(state *autoUpdateState) {
		previous = u.rollbackTarget(state)
		wentBackTo := "the installed version"
		if previous != nil {
			wentBackTo = "version " + previous.Version
		}
		state.Failed = &failedRelease{Version: u.current, At: u.now(), Reason: fmt.Sprintf("%s, so the gateway went back to %s.", reason, wentBackTo)}
		state.Trial = nil
	})
	if err != nil {
		log.Error().Err(err).Msg("Couldn't record the failed auto-update")
	}
	if previous == nil {
		log.Error().Str("version", u.current).Msg("Auto-update has no previous release to go back to, so the gateway exits for its service manager to restart it")
		u.exit(1)
		return
	}

	log.Warn().Str("version", u.current).Str("previousVersion", previous.Version).Msg(reason + ", going back to the previous release")
	restart := &UpdateRestart{Version: previous.Version, path: previous.Path, updater: u}
	if host := u.getHost(); host != nil && host.requestUpdateRestart(restart) {
		time.Sleep(u.stopGrace)
		log.Warn().Msg("The gateway didn't stop in time, going back to the previous release without waiting for it")
	}
	restart.Exec()
}

func (u *AutoUpdater) rollbackTarget(state *autoUpdateState) *releaseBinary {
	if active := state.Active; active != nil && active.Version != u.current && u.isDownloadedRelease(active.Version, active.Path) {
		return &releaseBinary{Version: active.Version, Path: active.Path}
	}
	if installed := state.Installed; installed != nil && isExecutableFile(installed.Path) {
		return &releaseBinary{Version: installed.Version, Path: installed.Path}
	}
	return nil
}

// The exec into a new release failed, so the gateway never left the one it runs: record the failure and start that
// one again.
func (u *AutoUpdater) abandonUpdate(version string, execErr error) {
	if err := u.updateStateAndPrune(func(state *autoUpdateState) {
		state.Trial = nil
		state.Failed = &failedRelease{Version: version, At: u.now(), Reason: fmt.Sprintf("Couldn't start version %s (%v).", version, execErr)}
	}); err != nil {
		log.Error().Err(err).Msg("Couldn't record the failed auto-update")
	}
	self, err := os.Executable()
	if err == nil {
		err = u.exec(self)
	}
	log.Error().Err(err).Msg("Couldn't restart the gateway")
}

// HandleHeartbeat takes the directive from a successful heartbeat. The first one confirms that the release this
// process runs reached Infisical, and later ones until that confirmation is saved.
func (u *AutoUpdater) HandleHeartbeat(directive *api.GatewayAutoUpdateDirective) {
	if u == nil {
		return
	}
	u.mu.Lock()
	u.directive = directive
	u.heardAt = u.now()
	confirmed := u.confirmed
	u.mu.Unlock()

	if !confirmed && (u.disabled != "" || u.confirmStart()) {
		u.mu.Lock()
		u.confirmed = true
		u.mu.Unlock()
	}
	u.poke()
}

// Returns false when the confirmation couldn't be saved, so the next heartbeat tries again.
func (u *AutoUpdater) confirmStart() bool {
	if u.trial != nil {
		if !u.endTrial(true) {
			return true
		}
		err := u.updateStateAndPrune(func(state *autoUpdateState) {
			installedVersion := ""
			if state.Installed != nil {
				installedVersion = state.Installed.Version
			}
			state.Active = &activeRelease{Version: u.current, Path: u.trial.Path, InstalledVersion: installedVersion}
			state.Trial = nil
			if state.Failed != nil && state.Failed.Version == u.current {
				state.Failed = nil
			}
		})
		if err != nil {
			log.Warn().Err(err).Msg("Couldn't record that the new release reached Infisical, trying again at the next heartbeat")
			return false
		}
		u.mu.Lock()
		u.trial = nil
		u.mu.Unlock()
		log.Info().Str("version", u.current).Msg("Auto-update finished: the new release reached Infisical")
		u.setReport(autoUpdateStatusIdle, "", "")
		return true
	}

	state, err := u.loadState()
	if err != nil || state.Active == nil || state.Active.Version != u.current || state.Active.UnconfirmedStarts == 0 {
		return true
	}
	if err := u.updateState(func(state *autoUpdateState) {
		if state.Active != nil && state.Active.Version == u.current {
			state.Active.UnconfirmedStarts = 0
		}
	}); err != nil {
		log.Warn().Err(err).Msg("Couldn't save the auto-update state, trying again at the next heartbeat")
		return false
	}
	return true
}

// Report is what the gateway tells Infisical about auto-update with each heartbeat.
func (u *AutoUpdater) Report() *api.GatewayAutoUpdateReport {
	if u == nil {
		return nil
	}
	if u.disabled != "" {
		return &api.GatewayAutoUpdateReport{Status: autoUpdateStatusDisabled, Message: truncateUTF8(u.disabled, autoUpdateMaxMessageBytes)}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	report := u.report
	return &report
}

func (u *AutoUpdater) setReport(status, version, message string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.report = api.GatewayAutoUpdateReport{Status: status, Version: version, Message: truncateUTF8(message, autoUpdateMaxMessageBytes)}
}

func (u *AutoUpdater) reportFailure(failed *failedRelease) {
	if failed != nil {
		u.setReport(autoUpdateStatusFailed, failed.Version, failed.Reason)
	}
}

func (u *AutoUpdater) attach(host autoUpdateHost) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.host = host
}

func (u *AutoUpdater) getHost() autoUpdateHost {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.host
}

func (u *AutoUpdater) currentDirective() *api.GatewayAutoUpdateDirective {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.now().Sub(u.heardAt) > autoUpdateDirectiveLifetime {
		return nil
	}
	return u.directive
}

// Draining is true from the moment the gateway starts waiting to restart into an update until it restarts. The gateway
// sends it with each load report, and gateway pools route new work to their other members meanwhile.
func (u *AutoUpdater) Draining() bool {
	if u == nil {
		return false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.draining
}

func (u *AutoUpdater) setDraining(draining bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.draining = draining
	u.drainSeen = time.Time{}
}

// drainReported takes a load report that said the gateway is draining, once Infisical accepted it.
func (u *AutoUpdater) drainReported() {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.draining && u.drainSeen.IsZero() {
		u.drainSeen = u.now()
	}
}

func (u *AutoUpdater) drainNoticeGiven() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return !u.drainSeen.IsZero() && !u.now().Before(u.drainSeen.Add(u.drainNotice))
}

func (u *AutoUpdater) setRestarting() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.restarting = true
}

// A release on trial has to reach Infisical, and that has to be saved, before the gateway moves on. A gateway already
// restarting has nothing left to do.
func (u *AutoUpdater) busy() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.restarting || u.trial != nil
}

func (u *AutoUpdater) poke() {
	select {
	case u.wake <- struct{}{}:
	default:
	}
}

func (u *AutoUpdater) retryAfter(delay time.Duration) {
	if u.retryTimer == nil {
		u.retryTimer = time.AfterFunc(delay, u.poke)
		return
	}
	u.retryTimer.Reset(delay)
}

func (u *AutoUpdater) run(ctx context.Context) {
	if u == nil || u.disabled != "" {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-u.wake:
			u.reconcile(ctx)
		}
	}
}

func (u *AutoUpdater) reconcile(ctx context.Context) {
	if u.busy() {
		return
	}

	directive := u.currentDirective()
	target, ok := updateTarget(u.current, directive)
	if !ok {
		u.setReport(autoUpdateStatusFailed, "", "Infisical asked for a version that isn't a release version.")
		return
	}
	if target == "" {
		u.attempt = updateAttempt{}
		u.setReport(autoUpdateStatusIdle, "", "")
		return
	}
	if failed := u.recordedFailure(target); failed != nil {
		u.setReport(autoUpdateStatusFailed, target, failed.Reason+autoUpdateRetryAfterRestart)
		return
	}

	// Gateways in a pool hear about a release within one heartbeat of each other, and shouldn't all restart at once.
	if u.attempt.version != target {
		u.attempt = updateAttempt{version: target, notBefore: u.now().Add(u.jitter()), drained: u.attempt.drained}
		u.setReport(autoUpdateStatusPending, target, fmt.Sprintf("Updating to version %s.", target))
	}
	if wait := u.attempt.notBefore.Sub(u.now()); wait > 0 {
		u.retryAfter(wait)
		return
	}

	u.setReport(autoUpdateStatusPending, target, fmt.Sprintf("Downloading version %s.", target))
	binPath, err := u.prepareRelease(ctx, target)
	if err == nil {
		u.setDraining(true)
		drainStarted := u.now()
		// Leaves time for Infisical to hear about this drain and for the notice to run out, even when an earlier target
		// used up the wait.
		idle := u.waitForIdle(ctx, target, max(u.maxDrainWait-u.attempt.drained, 2*u.drainNotice))
		u.attempt.drained += u.now().Sub(drainStarted)
		if idle {
			err = u.updateState(func(state *autoUpdateState) {
				state.Trial = &trialRelease{Version: target, Path: binPath, StartedAt: u.now()}
			})
			if err == nil {
				u.restartInto(target, binPath)
				return
			}
		} else {
			// Nothing will run the release staged for an update that was called off.
			u.pruneUnusedReleases()
		}
		u.setDraining(false)
	}
	if err != nil && ctx.Err() == nil {
		u.handleUpdateFailure(target, err)
	}
}

// The release Infisical wants this gateway on, or "" to stay put. Following the latest release only moves forward,
// so a gateway someone upgraded by hand isn't taken back down; a pinned version is followed either way.
func updateTarget(current string, directive *api.GatewayAutoUpdateDirective) (string, bool) {
	if directive == nil || directive.TargetVersion == "" {
		return "", true
	}
	target, ok := parseReleaseVersion(directive.TargetVersion)
	if !ok {
		return "", false
	}
	running, _ := parseReleaseVersion(current)
	if order := target.compare(running); order == 0 || (order < 0 && !directive.Pinned) {
		return "", true
	}
	return directive.TargetVersion, true
}

func (u *AutoUpdater) recordedFailure(version string) *failedRelease {
	state, err := u.loadState()
	if err != nil || state.Failed == nil || state.Failed.Version != version {
		return nil
	}
	return state.Failed
}

func (u *AutoUpdater) handleUpdateFailure(target string, err error) {
	var unusable *unusableReleaseError
	if errors.As(err, &unusable) {
		log.Warn().Str("version", target).Msg(unusable.reason)
		if recordErr := u.updateState(func(state *autoUpdateState) {
			state.Failed = &failedRelease{Version: target, At: u.now(), Reason: unusable.reason}
		}); recordErr != nil {
			log.Warn().Err(recordErr).Msg("Couldn't save the auto-update state")
		}
		u.setReport(autoUpdateStatusFailed, target, unusable.reason+autoUpdateRetryAfterRestart)
		return
	}

	delay := min(autoUpdateMinRetryDelay<<min(u.attempt.failures, 5), autoUpdateMaxRetryDelay)
	u.attempt.failures++
	u.attempt.notBefore = u.now().Add(delay)
	u.retryAfter(delay)
	log.Warn().Err(err).Str("version", target).Msgf("Auto-update couldn't update the gateway, trying again in %s", humanDuration(delay))
	u.setReport(autoUpdateStatusFailed, target, fmt.Sprintf("Couldn't update to version %s: %v. Trying again in %s.", target, err, humanDuration(delay)))
}

func (u *AutoUpdater) prepareRelease(ctx context.Context, version string) (string, error) {
	binPath := u.releaseBinaryPath(version)
	if !isExecutableFile(binPath) {
		if err := u.downloadRelease(ctx, version, binPath); err != nil {
			return "", err
		}
	}
	if err := probeReleaseBinary(ctx, binPath, version); err != nil {
		var unusable *unusableReleaseError
		if errors.As(err, &unusable) {
			_ = os.RemoveAll(filepath.Dir(binPath))
		}
		return "", err
	}
	return binPath, nil
}

func (u *AutoUpdater) downloadRelease(ctx context.Context, version, binPath string) error {
	ctx, cancel := context.WithTimeout(ctx, autoUpdateDownloadTimeout)
	defer cancel()

	archive, err := releaseArchiveName(version, u.platform)
	if err != nil {
		return err
	}
	sum, err := u.source.expectedChecksum(ctx, version, archive)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(u.downloadsDir(), 0o700); err != nil {
		return err
	}
	archivePath, err := u.source.downloadArchive(ctx, version, archive, sum, u.downloadsDir())
	if err != nil {
		return err
	}
	defer os.Remove(archivePath) //nolint:errcheck

	if err := os.MkdirAll(filepath.Dir(binPath), 0o700); err != nil {
		return err
	}
	if err := extractReleaseBinary(archivePath, binPath); err != nil {
		return err
	}
	log.Info().Str("version", version).Msg("Auto-update downloaded and verified the new release")
	return nil
}

// Waits until restarting cuts nobody off, or maxWait passes. Gives up when Infisical stops asking for target.
// Idle doesn't count until drainNotice has passed since Infisical heard that the gateway is draining, so Infisical has
// stopped routing work here first.
func (u *AutoUpdater) waitForIdle(ctx context.Context, target string, maxWait time.Duration) bool {
	u.getHost().requestLoadReport()
	deadline := u.now().Add(maxWait)
	ticker := time.NewTicker(u.drainPoll)
	defer ticker.Stop()
	for {
		if next, _ := updateTarget(u.current, u.currentDirective()); next != target {
			u.poke()
			return false
		}
		open := u.getHost().openConnections()
		if open == 0 && u.drainNoticeGiven() {
			return true
		}
		if !u.now().Before(deadline) {
			if open > 0 {
				log.Warn().Str("version", target).Int64("openConnections", open).Msgf("Connections stayed open for %s, so the gateway restarts into the new release anyway", humanDuration(u.maxDrainWait))
			} else {
				log.Warn().Str("version", target).Msgf("No load report reached Infisical for %s, so the gateway restarts into the new release without telling Infisical it's draining", humanDuration(maxWait))
			}
			return true
		}
		if open == 0 {
			u.setReport(autoUpdateStatusPending, target, fmt.Sprintf("Preparing to restart into version %s.", target))
		} else {
			u.setReport(autoUpdateStatusPending, target, fmt.Sprintf("Waiting for %s to close before restarting into version %s.", plural(open, "open connection"), target))
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}

func (u *AutoUpdater) restartInto(version, binPath string) {
	u.setRestarting()
	log.Info().Str("version", version).Msg("Auto-update is restarting the gateway into the new release")
	u.setReport(autoUpdateStatusPending, version, fmt.Sprintf("Restarting into version %s.", version))
	restart := &UpdateRestart{Version: version, path: binPath, forward: true, updater: u}
	if !u.getHost().requestUpdateRestart(restart) {
		log.Warn().Str("version", version).Msg("The gateway is already restarting")
	}
}

func execGatewayBinary(path string) error {
	argv := append([]string{path}, os.Args[1:]...)
	return syscall.Exec(path, argv, envWith(os.Environ(), autoUpdateExecEnvName, "1"))
}

func envWith(env []string, key, value string) []string {
	prefix := key + "="
	result := make([]string, 0, len(env)+1)
	for _, entry := range env {
		if !strings.HasPrefix(entry, prefix) {
			result = append(result, entry)
		}
	}
	return append(result, prefix+value)
}

func truncateUTF8(value string, maxBytes int) string {
	if len(value) <= maxBytes {
		return value
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}

func plural(count int64, noun string) string {
	if count == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	return fmt.Sprintf("%d %ss", count, noun)
}

func humanDuration(d time.Duration) string {
	switch {
	case d >= time.Hour && d%time.Hour == 0:
		return plural(int64(d/time.Hour), "hour")
	case d >= time.Minute:
		return plural(int64(d.Round(time.Minute)/time.Minute), "minute")
	default:
		return plural(int64(d.Round(time.Second)/time.Second), "second")
	}
}
