package gatewayv2

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

const (
	autoUpdateStateSchema = 1
	autoUpdateSystemDir   = "/var/lib/infisical/gateway-updates"
)

type autoUpdateState struct {
	Schema int `json:"schema"`
	// The binary the service manager starts. The gateway goes back to it when no downloaded release can run.
	Installed *releaseBinary `json:"installed,omitempty"`
	Active    *activeRelease `json:"active,omitempty"`
	Trial     *trialRelease  `json:"trial,omitempty"`
	Failed    *failedRelease `json:"failed,omitempty"`
}

type releaseBinary struct {
	Version string `json:"version"`
	Path    string `json:"path"`
}

// A downloaded release that reached Infisical, which runs in place of the installed binary.
type activeRelease struct {
	Version string `json:"version"`
	Path    string `json:"path"`
	// The installed binary this release replaced. When the service manager starts a different one, someone upgraded
	// the gateway by hand, and their version runs instead.
	InstalledVersion string `json:"installedVersion"`
	// Starts since the release last reached Infisical, so one that keeps dying stops being started.
	UnconfirmedStarts int `json:"unconfirmedStarts"`
}

// A release the gateway restarted into that hasn't reached Infisical yet.
type trialRelease struct {
	Version   string    `json:"version"`
	Path      string    `json:"path"`
	StartedAt time.Time `json:"startedAt"`
}

type failedRelease struct {
	Version string    `json:"version"`
	At      time.Time `json:"at"`
	Reason  string    `json:"reason"`
}

// Root gateways keep releases under /var/lib/infisical like the PKCS#11 binary. Others prefer their home directory,
// which the Helm chart keeps on a volume that outlives the pod, and fall back to /var/lib/infisical, which the chart
// always mounts writable.
func autoUpdateDirCandidates(gatewayName string) ([]string, error) {
	if gatewayName == "" || gatewayName == "." || gatewayName == ".." || strings.ContainsAny(gatewayName, "/\\\x00") {
		return nil, errors.New("the gateway name can't be used as a directory name")
	}
	system := filepath.Join(autoUpdateSystemDir, gatewayName)
	if os.Geteuid() == 0 {
		return []string{system}, nil
	}
	var candidates []string
	if home, err := os.UserHomeDir(); err == nil && home != "/" {
		candidates = append(candidates, filepath.Join(home, ".infisical", "gateway-updates", gatewayName))
	}
	return append(candidates, system), nil
}

func autoUpdateDir(gatewayName string) (string, error) {
	candidates, err := autoUpdateDirCandidates(gatewayName)
	if err != nil {
		return "", err
	}
	var untrusted []string
	for _, dir := range candidates {
		if !isWritableDir(dir) {
			continue
		}
		if err := checkPrivateDir(dir); err != nil {
			untrusted = append(untrusted, err.Error())
			continue
		}
		return dir, nil
	}
	if len(untrusted) > 0 {
		return "", errors.New(strings.Join(untrusted, ", and "))
	}
	return "", fmt.Errorf("there is nowhere writable to keep downloaded releases (tried %s)", strings.Join(candidates, " and "))
}

// The gateway runs binaries from this directory, as root under systemd, so another user who could change it could run
// code as the gateway. Group write is allowed because Kubernetes gives a pod's volumes to its fsGroup.
func checkPrivateDir(dir string) error {
	for _, path := range []string{filepath.Dir(dir), dir} {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if err := checkPrivate(path, info); err != nil {
			return err
		}
	}
	return nil
}

func checkPrivate(path string, info os.FileInfo) error {
	switch {
	case !info.IsDir():
		return fmt.Errorf("%s isn't a directory", path)
	case ownedByAnotherUser(info):
		return fmt.Errorf("%s belongs to another user", path)
	case info.Mode().Perm()&0o002 != 0:
		return fmt.Errorf("every user can write to %s", path)
	}
	return nil
}

// Removes dir through a handle on the parent it checked, so another user who swaps the parent for a symlink can't
// point the removal somewhere else.
func removePrivateDir(dir string) error {
	parentPath, name := filepath.Dir(dir), filepath.Base(dir)
	checked, err := os.Lstat(parentPath)
	if err != nil {
		return err
	}
	if err := checkPrivate(parentPath, checked); err != nil {
		return err
	}
	parent, err := os.OpenRoot(parentPath)
	if err != nil {
		return err
	}
	defer parent.Close() //nolint:errcheck
	opened, err := parent.Stat(".")
	if err != nil {
		return err
	}
	if !os.SameFile(checked, opened) {
		return fmt.Errorf("%s changed while it was being checked", parentPath)
	}
	info, err := parent.Lstat(name)
	if err != nil {
		return err
	}
	if err := checkPrivate(dir, info); err != nil {
		return err
	}
	return parent.RemoveAll(name)
}

func isWritableDir(dir string) bool {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false
	}
	probe, err := os.CreateTemp(dir, ".probe-*")
	if err != nil {
		return false
	}
	probe.Close()           //nolint:errcheck
	os.Remove(probe.Name()) //nolint:errcheck
	return true
}

func (u *AutoUpdater) statePath() string {
	return filepath.Join(u.dir, "state.json")
}

func (u *AutoUpdater) releasesDir() string {
	return filepath.Join(u.dir, "versions")
}

func (u *AutoUpdater) releaseBinaryPath(version string) string {
	return filepath.Join(u.releasesDir(), version, releaseBinaryName)
}

// Runs only a release this updater downloaded, from where it keeps that version, so a path in state.json can't point
// anywhere else.
func (u *AutoUpdater) isDownloadedRelease(version, path string) bool {
	_, ok := parseReleaseVersion(version)
	return ok && path == u.releaseBinaryPath(version) && isExecutableFile(path)
}

// The directory of the downloaded release this process runs, or "" when it runs the installed binary.
func (u *AutoUpdater) runningReleaseDir() string {
	if u == nil || u.dir == "" {
		return ""
	}
	self, err := u.executable()
	if err != nil {
		return ""
	}
	running, err := os.Stat(self)
	if err != nil {
		return ""
	}
	release := u.releaseBinaryPath(u.current)
	if downloaded, err := os.Stat(release); err != nil || !os.SameFile(running, downloaded) {
		return ""
	}
	return filepath.Dir(release)
}

func (u *AutoUpdater) downloadsDir() string {
	return filepath.Join(u.dir, "downloads")
}

func (u *AutoUpdater) loadState() (*autoUpdateState, error) {
	u.stateMu.Lock()
	defer u.stateMu.Unlock()
	return u.readState()
}

func (u *AutoUpdater) updateState(change func(*autoUpdateState)) error {
	u.stateMu.Lock()
	defer u.stateMu.Unlock()
	_, err := u.changeState(change)
	return err
}

// Also removes the releases the new state no longer points at, but only once it's saved: until then, the next start
// reads the previous state, which can still need them.
func (u *AutoUpdater) updateStateAndPrune(change func(*autoUpdateState)) error {
	u.stateMu.Lock()
	defer u.stateMu.Unlock()
	state, err := u.changeState(change)
	if err != nil {
		return err
	}
	u.pruneReleases(state)
	return nil
}

func (u *AutoUpdater) changeState(change func(*autoUpdateState)) (*autoUpdateState, error) {
	state, err := u.readState()
	if err != nil {
		log.Warn().Err(err).Str("path", u.statePath()).Msg("Auto-update state is unreadable, starting over")
		state = &autoUpdateState{}
	}
	change(state)
	return state, u.writeState(state)
}

func (u *AutoUpdater) readState() (*autoUpdateState, error) {
	data, err := os.ReadFile(u.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return &autoUpdateState{}, nil
	}
	if err != nil {
		return nil, err
	}
	var state autoUpdateState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	return &state, nil
}

// Replaces the file by rename so a crash mid-write leaves the previous state rather than a torn one.
func (u *AutoUpdater) writeState(state *autoUpdateState) error {
	state.Schema = autoUpdateStateSchema
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(u.dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(u.dir, ".state-*.json")
	if err != nil {
		return err
	}
	_, writeErr := tmp.Write(data)
	if err := errors.Join(writeErr, tmp.Sync(), tmp.Close()); err != nil {
		os.Remove(tmp.Name()) //nolint:errcheck
		return err
	}
	return os.Rename(tmp.Name(), u.statePath())
}

func (u *AutoUpdater) pruneUnusedReleases() {
	u.stateMu.Lock()
	defer u.stateMu.Unlock()
	state, err := u.readState()
	if err != nil {
		log.Warn().Err(err).Msg("Couldn't read the auto-update state")
		return
	}
	u.pruneReleases(state)
}

// Removes every downloaded release the state no longer points at.
func (u *AutoUpdater) pruneReleases(state *autoUpdateState) {
	keep := map[string]bool{}
	if state.Active != nil {
		keep[state.Active.Version] = true
	}
	if state.Trial != nil {
		keep[state.Trial.Version] = true
	}
	entries, err := os.ReadDir(u.releasesDir())
	if err != nil {
		return
	}
	for _, entry := range entries {
		if keep[entry.Name()] {
			continue
		}
		if err := os.RemoveAll(filepath.Join(u.releasesDir(), entry.Name())); err != nil {
			log.Warn().Err(err).Str("version", entry.Name()).Msg("Couldn't remove a release auto-update no longer needs")
		}
	}
}
