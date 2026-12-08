package gatewayv2

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"

	"github.com/Infisical/infisical-merge/packages/api"
)

const (
	releaseURLBase            = "https://github.com/Infisical/cli/releases/download"
	envGatewayReleaseURLBase  = "INFISICAL_GATEWAY_RELEASE_URL_BASE"
	releaseChecksumsFile      = "checksums.txt"
	releaseBinaryName         = "infisical"
	maxReleaseArchiveBytes    = 512 << 20
	maxReleaseBinaryBytes     = 1 << 30
	maxReleaseChecksumsBytes  = 1 << 20
	maxProbeOutputInMessage   = 200
	autoUpdateFlagInStartHelp = "--auto-update"
)

// Matches the versions the platform accepts in a heartbeat report.
var releaseVersionPattern = regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})\.(\d{1,6})$`)

type releaseVersion [3]int

func parseReleaseVersion(value string) (releaseVersion, bool) {
	match := releaseVersionPattern.FindStringSubmatch(value)
	if match == nil {
		return releaseVersion{}, false
	}
	var version releaseVersion
	for i := range version {
		version[i], _ = strconv.Atoi(match[i+1])
	}
	return version, true
}

func (v releaseVersion) compare(other releaseVersion) int {
	return slices.Compare(v[:], other[:])
}

// A release that downloads intact but can't run this gateway. Downloading it again gives the same binary, so it is
// not retried until the gateway restarts.
type unusableReleaseError struct {
	reason string
}

func (e *unusableReleaseError) Error() string {
	return e.reason
}

type releasePlatform struct {
	goos   string
	goarch string
	goarm  string
}

func currentReleasePlatform() releasePlatform {
	return releasePlatform{goos: runtime.GOOS, goarch: runtime.GOARCH, goarm: buildGOARM()}
}

// The release for 32-bit ARM differs by ARM version, which only the build settings record.
func buildGOARM() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, setting := range info.Settings {
		if setting.Key == "GOARM" {
			return strings.SplitN(setting.Value, ",", 2)[0]
		}
	}
	return ""
}

func releaseArchiveName(version string, platform releasePlatform) (string, error) {
	if platform.goos != "linux" {
		return "", fmt.Errorf("no gateway release is published for %s", platform.goos)
	}
	arch := platform.goarch
	switch platform.goarch {
	case "amd64", "arm64", "386":
	case "arm":
		if platform.goarm != "6" && platform.goarm != "7" {
			return "", fmt.Errorf("no gateway release is published for ARM version %q", platform.goarm)
		}
		arch = "armv" + platform.goarm
	default:
		return "", fmt.Errorf("no gateway release is published for linux/%s", platform.goarch)
	}
	return fmt.Sprintf("cli_%s_linux_%s.tar.gz", version, arch), nil
}

type releaseSource struct {
	baseURL string
	client  *http.Client
}

// The checksums come from the same server as the archives, so only TLS keeps someone on the network from swapping
// both. A mirror has to use https, and a redirect can't leave it.
func defaultReleaseSource() (releaseSource, error) {
	source := releaseSource{baseURL: releaseURLBase, client: &http.Client{CheckRedirect: refuseInsecureRedirect}}
	override, err := releaseURLBaseFromEnv(envGatewayReleaseURLBase)
	if err != nil || override == "" {
		return source, err
	}
	source.baseURL = override
	return source, nil
}

// "" when envName isn't set. Plain http would let anyone on the path swap a release and its checksum.
func releaseURLBaseFromEnv(envName string) (string, error) {
	override := strings.TrimSpace(os.Getenv(envName))
	if override == "" {
		return "", nil
	}
	if parsed, err := url.Parse(override); err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return "", fmt.Errorf("%s has to be an https URL", envName)
	}
	return strings.TrimRight(override, "/"), nil
}

func refuseInsecureRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return errors.New("the release server redirected to a URL that isn't https")
	}
	return nil
}

func (s releaseSource) assetURL(version, name string) string {
	return fmt.Sprintf("%s/v%s/%s", s.baseURL, version, name)
}

func (s releaseSource) open(ctx context.Context, assetURL string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, nil)
	if err != nil {
		return nil, redactURLError(err)
	}
	req.Header.Set("User-Agent", api.USER_AGENT)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, redactURLError(err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close() //nolint:errcheck
		return nil, fmt.Errorf("%s returned HTTP %d", redactURL(assetURL), resp.StatusCode)
	}
	return resp.Body, nil
}

// A release mirror's URL can carry credentials, and download errors end up in logs and in the update status Infisical
// shows anyone who can list gateways.
func redactURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "the release server"
	}
	parsed.User = nil
	return parsed.String()
}

func redactURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return &url.Error{Op: urlErr.Op, URL: redactURL(urlErr.URL), Err: urlErr.Err}
	}
	return err
}

func (s releaseSource) expectedChecksum(ctx context.Context, version, archive string) (string, error) {
	body, err := s.open(ctx, s.assetURL(version, releaseChecksumsFile))
	if err != nil {
		return "", err
	}
	defer body.Close() //nolint:errcheck
	checksums, err := io.ReadAll(io.LimitReader(body, maxReleaseChecksumsBytes))
	if err != nil {
		return "", err
	}
	return findChecksum(checksums, archive)
}

func findChecksum(checksums []byte, archive string) (string, error) {
	for _, line := range strings.Split(string(checksums), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[1] != archive {
			continue
		}
		sum := strings.ToLower(fields[0])
		if decoded, err := hex.DecodeString(sum); err != nil || len(decoded) != sha256.Size {
			return "", fmt.Errorf("%s lists a malformed checksum for %s", releaseChecksumsFile, archive)
		}
		return sum, nil
	}
	return "", fmt.Errorf("%s doesn't list %s", releaseChecksumsFile, archive)
}

// Streams to disk rather than memory: a release archive is tens of megabytes and gateways often run with tight
// memory limits.
func (s releaseSource) downloadArchive(ctx context.Context, version, archive, wantSum, dir string) (string, error) {
	body, err := s.open(ctx, s.assetURL(version, archive))
	if err != nil {
		return "", err
	}
	defer body.Close() //nolint:errcheck

	file, err := os.CreateTemp(dir, archive+".*")
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(file, hash), io.LimitReader(body, maxReleaseArchiveBytes+1))
	if err := errors.Join(copyErr, file.Close()); err != nil {
		os.Remove(file.Name()) //nolint:errcheck
		return "", err
	}
	if written > maxReleaseArchiveBytes {
		os.Remove(file.Name()) //nolint:errcheck
		return "", fmt.Errorf("%s is larger than %d MB", archive, maxReleaseArchiveBytes>>20)
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != wantSum {
		os.Remove(file.Name()) //nolint:errcheck
		return "", fmt.Errorf("%s doesn't match its checksum in %s", archive, releaseChecksumsFile)
	}
	return file.Name(), nil
}

// Writes next to destPath and renames, so a binary only ever appears at destPath whole and verified.
func extractReleaseBinary(archivePath, destPath string) error {
	archive, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer archive.Close() //nolint:errcheck

	gz, err := gzip.NewReader(archive)
	if err != nil {
		return err
	}
	defer gz.Close() //nolint:errcheck

	tr := tar.NewReader(gz)
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("the release archive has no %s binary", releaseBinaryName)
		}
		if err != nil {
			return err
		}
		if header.Typeflag != tar.TypeReg || path.Clean(header.Name) != releaseBinaryName {
			continue
		}
		if header.Size > maxReleaseBinaryBytes {
			return fmt.Errorf("the %s binary in the release archive is larger than %d MB", releaseBinaryName, maxReleaseBinaryBytes>>20)
		}

		tmpPath := destPath + ".tmp"
		out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, io.LimitReader(tr, header.Size))
		if err := errors.Join(copyErr, out.Sync(), out.Close()); err != nil {
			os.Remove(tmpPath) //nolint:errcheck
			return err
		}
		return os.Rename(tmpPath, destPath)
	}
}

// Runs the new binary before the gateway stops for it. A release older than auto-update would never confirm
// itself or roll back, leaving the gateway on it for good, so the gateway refuses to move to one.
func probeReleaseBinary(ctx context.Context, binPath, version string) error {
	probeCtx, cancel := context.WithTimeout(ctx, autoUpdateProbeTimeout)
	defer cancel()

	output, err := exec.CommandContext(probeCtx, binPath, "gateway", "start", "--help").CombinedOutput()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		if detail := truncateUTF8(strings.TrimSpace(string(output)), maxProbeOutputInMessage); detail != "" {
			err = fmt.Errorf("%w: %s", err, detail)
		}
		return &unusableReleaseError{reason: fmt.Sprintf("Version %s doesn't run on this host (%v).", version, err)}
	}
	if !bytes.Contains(output, []byte(autoUpdateFlagInStartHelp)) {
		return &unusableReleaseError{reason: fmt.Sprintf("Version %s is older than gateway auto-update, so the gateway won't move to it. Pin a newer version.", version)}
	}
	return nil
}

func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

func installedBinaryPath() string {
	if found, err := exec.LookPath(os.Args[0]); err == nil {
		if abs, err := filepath.Abs(found); err == nil {
			return abs
		}
	}
	executable, _ := os.Executable()
	return executable
}
