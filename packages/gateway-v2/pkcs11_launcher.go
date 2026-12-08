//go:build !pkcs11

package gatewayv2

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/rs/zerolog/log"
)

const (
	envReleaseURLBaseOverride = "INFISICAL_PKCS11_RELEASE_URL_BASE"
	pkcs11SystemBinDir        = "/var/lib/infisical/bin"
	pkcs11BinaryName          = "infisical-pkcs11"
	// The two most recently used. Releases auto-update downloaded keep theirs beside them, so only installed binaries,
	// which change when someone upgrades the CLI, keep theirs here.
	pkcs11BinariesKept = 2
)

var pkcs11HTTPClient = &http.Client{Timeout: 90 * time.Second, CheckRedirect: refuseInsecureRedirect}

func pkcs11TarballName(version, goos, goarch string) string {
	return fmt.Sprintf("infisical-pkcs11_%s_%s_%s.tar.gz", version, goos, goarch)
}

func MaybeExecPkcs11Launcher(pkcs11ModulePath string, originalArgs []string, updater *AutoUpdater) error {
	if strings.TrimSpace(pkcs11ModulePath) == "" {
		return nil
	}
	if runtime.GOOS != "linux" {
		return fmt.Errorf("--pkcs11-module is only supported on Linux (detected %s)", runtime.GOOS)
	}
	if util.IsDevelopmentMode() {
		return fmt.Errorf("--pkcs11-module auto-download is not available in development builds")
	}
	binPath, err := ensurePkcs11Binary(util.CLI_VERSION, runtime.GOOS, runtime.GOARCH, updater.runningReleaseDir())
	if err != nil {
		return fmt.Errorf("failed to provision infisical-pkcs11: %w", err)
	}
	newArgv := append([]string{binPath}, originalArgs[1:]...)
	return syscall.Exec(binPath, newArgv, os.Environ())
}

func pkcs11BinDir() string {
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".infisical", "bin")
	}
	return pkcs11SystemBinDir
}

// releaseDir is where auto-update keeps the release this process runs, or "" when it runs the installed binary.
func ensurePkcs11Binary(version, goos, goarch, releaseDir string) (string, error) {
	binDir := pkcs11BinDir()
	// One file per version: gateways that run as the same user share binDir and can run different versions.
	binPath := filepath.Join(binDir, pkcs11BinaryName+"-"+version)
	if releaseDir != "" {
		// Kept with the release, so it's there for as long as the gateway can go back to that release, whatever other
		// gateways that run as this user install.
		binDir, binPath = releaseDir, filepath.Join(releaseDir, pkcs11BinaryName)
	}

	if isExecutableFile(binPath) {
		now := time.Now()
		_ = os.Chtimes(binPath, now, now)
		return binPath, nil
	}

	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", fmt.Errorf("failed to create %s for the infisical-pkcs11 binary, set HOME to a writable directory: %w", binDir, err)
	}

	base, err := releaseURLBaseFromEnv(envReleaseURLBaseOverride)
	if err != nil {
		return "", err
	}
	if base == "" {
		source, err := defaultReleaseSource()
		if err != nil {
			return "", err
		}
		base = source.baseURL
	}
	tarName := pkcs11TarballName(version, goos, goarch)
	sumsURL := fmt.Sprintf("%s/v%s/checksums.txt", base, version)
	tarURL := fmt.Sprintf("%s/v%s/%s", base, version, tarName)

	log.Info().Str("version", version).Msg("installing infisical-pkcs11 (one-time setup)")

	expectedSum, err := fetchChecksum(sumsURL, tarName)
	if err != nil {
		return "", err
	}
	tarBytes, actualSum, err := downloadAndHash(tarURL)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(actualSum, expectedSum) {
		return "", fmt.Errorf("checksum mismatch for %s", tarName)
	}
	if err := extractPkcs11FromTarball(tarBytes, binPath); err != nil {
		return "", err
	}
	if releaseDir == "" {
		prunePkcs11Binaries(binDir)
	}
	log.Info().Str("path", binPath).Msg("infisical-pkcs11 installed")
	return binPath, nil
}

func downloadAndHash(url string) ([]byte, string, error) {
	resp, err := pkcs11HTTPClient.Get(url)
	if err != nil {
		return nil, "", redactURLError(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("download %s: HTTP %d", redactURL(url), resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(body)
	return body, hex.EncodeToString(sum[:]), nil
}

func fetchChecksum(url, filename string) (string, error) {
	resp, err := pkcs11HTTPClient.Get(url)
	if err != nil {
		return "", redactURLError(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch %s: HTTP %d", redactURL(url), resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && fields[1] == filename {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("checksum for %s not found in %s", filename, redactURL(url))
}

func extractPkcs11FromTarball(tarGz []byte, outPath string) error {
	gz, err := gzip.NewReader(bytes.NewReader(tarGz))
	if err != nil {
		return err
	}
	defer gz.Close() //nolint:errcheck
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg || filepath.Base(hdr.Name) != pkcs11BinaryName {
			continue
		}
		// Renamed into place rather than written there: another gateway that runs as this user may already run
		// outPath, and Linux refuses writes to a running binary.
		tmp, err := os.CreateTemp(filepath.Dir(outPath), "."+pkcs11BinaryName+"-*")
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tmp, tr)
		if err := errors.Join(copyErr, tmp.Chmod(0o755), tmp.Close()); err != nil {
			os.Remove(tmp.Name()) //nolint:errcheck
			return err
		}
		if err := os.Rename(tmp.Name(), outPath); err != nil {
			os.Remove(tmp.Name()) //nolint:errcheck
			return err
		}
		return nil
	}
	return fmt.Errorf("infisical-pkcs11 binary not found in tarball")
}

// Removing a binary a gateway still runs is safe: the gateway keeps running, and downloads it again if it starts on
// that version.
func prunePkcs11Binaries(binDir string) {
	entries, err := os.ReadDir(binDir)
	if err != nil {
		return
	}
	var binaries []os.FileInfo
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			continue
		}
		name := entry.Name()
		switch {
		// Where releases before per-version binaries kept theirs.
		case name == pkcs11BinaryName, name == pkcs11BinaryName+".version":
			removePkcs11File(filepath.Join(binDir, name))
		// Left by an install that stopped partway.
		case strings.HasPrefix(name, "."+pkcs11BinaryName+"-") && time.Since(info.ModTime()) > time.Hour:
			removePkcs11File(filepath.Join(binDir, name))
		case strings.HasPrefix(name, pkcs11BinaryName+"-"):
			binaries = append(binaries, info)
		}
	}
	sort.Slice(binaries, func(i, j int) bool { return binaries[i].ModTime().After(binaries[j].ModTime()) })
	for _, info := range binaries[min(len(binaries), pkcs11BinariesKept):] {
		removePkcs11File(filepath.Join(binDir, info.Name()))
	}
}

func removePkcs11File(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Warn().Err(err).Str("path", path).Msg("Couldn't remove an infisical-pkcs11 binary that's no longer used")
	}
}
