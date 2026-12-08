//go:build !pkcs11

package gatewayv2

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPkcs11BinDirUsesHomeWhenSet(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if got, want := pkcs11BinDir(), filepath.Join(home, ".infisical", "bin"); got != want {
		t.Fatalf("pkcs11BinDir() = %q, want %q", got, want)
	}
}

func TestPkcs11BinDirFallsBackWithoutHome(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	if got := pkcs11BinDir(); got != pkcs11SystemBinDir {
		t.Fatalf("pkcs11BinDir() = %q, want %q", got, pkcs11SystemBinDir)
	}
}

func pkcs11Tarball(t *testing.T, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: pkcs11BinaryName, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Serves the given versions from a release mirror and points HOME at an empty directory. Returns the download count.
func servePkcs11Releases(t *testing.T, versions ...string) *atomic.Int32 {
	t.Helper()
	files := map[string][]byte{}
	for _, version := range versions {
		name := pkcs11TarballName(version, "linux", "amd64")
		tarball := pkcs11Tarball(t, "infisical-pkcs11 "+version)
		sum := sha256.Sum256(tarball)
		files["/v"+version+"/"+name] = tarball
		files["/v"+version+"/checksums.txt"] = []byte(hex.EncodeToString(sum[:]) + "  " + name + "\n")
	}
	var downloads atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if filepath.Ext(r.URL.Path) == ".gz" {
			downloads.Add(1)
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)
	client := pkcs11HTTPClient
	pkcs11HTTPClient = server.Client()
	t.Cleanup(func() { pkcs11HTTPClient = client })
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv(envReleaseURLBaseOverride, server.URL)
	return &downloads
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestPkcs11BinaryInstallLeavesOtherVersionsAlone(t *testing.T) {
	downloads := servePkcs11Releases(t, "0.45.20", "0.45.21")

	running, err := ensurePkcs11Binary("0.45.20", "linux", "amd64", "")
	if err != nil {
		t.Fatal(err)
	}
	updated, err := ensurePkcs11Binary("0.45.21", "linux", "amd64", "")
	if err != nil {
		t.Fatal(err)
	}
	if updated == running {
		t.Fatalf("both versions were installed to %s", running)
	}
	if got := readFile(t, running); got != "infisical-pkcs11 0.45.20" {
		t.Fatalf("installing 0.45.21 changed the 0.45.20 binary to %q", got)
	}
	if got := readFile(t, updated); got != "infisical-pkcs11 0.45.21" {
		t.Fatalf("the 0.45.21 binary holds %q", got)
	}

	// A gateway that goes back to 0.45.20 reuses its binary, and marks it as used so pruning keeps it.
	old := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(running, old, old); err != nil {
		t.Fatal(err)
	}
	again, err := ensurePkcs11Binary("0.45.20", "linux", "amd64", "")
	if err != nil {
		t.Fatal(err)
	}
	if again != running || downloads.Load() != 2 {
		t.Fatalf("going back to 0.45.20 gave %s after %d downloads, want %s after 2", again, downloads.Load(), running)
	}
	if info, err := os.Stat(running); err != nil || !info.ModTime().After(old) {
		t.Fatalf("reusing the 0.45.20 binary didn't mark it as used (%v)", err)
	}
}

// A gateway that goes back to the binary it was installed with needs that version's infisical-pkcs11, however many
// releases other gateways that run as the same user update to.
func TestDownloadedReleasesKeepTheirPkcs11BinaryWithThem(t *testing.T) {
	servePkcs11Releases(t, "0.45.20", "0.45.21", "0.45.22")
	installed, err := ensurePkcs11Binary("0.45.20", "linux", "amd64", "")
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(installed, old, old); err != nil {
		t.Fatal(err)
	}

	for _, version := range []string{"0.45.21", "0.45.22"} {
		releaseDir := filepath.Join(t.TempDir(), "versions", version)
		if err := os.MkdirAll(releaseDir, 0o700); err != nil {
			t.Fatal(err)
		}
		path, err := ensurePkcs11Binary(version, "linux", "amd64", releaseDir)
		if err != nil {
			t.Fatal(err)
		}
		if path != filepath.Join(releaseDir, pkcs11BinaryName) || readFile(t, path) != "infisical-pkcs11 "+version {
			t.Fatalf("installed infisical-pkcs11 %s at %s, want it with the release", version, path)
		}
	}

	if got := readFile(t, installed); got != "infisical-pkcs11 0.45.20" {
		t.Fatalf("the installed binary's infisical-pkcs11 holds %q", got)
	}
}

func TestRunningReleaseDirIsTheDownloadedReleaseThisProcessRuns(t *testing.T) {
	u := newTestAutoUpdater(t, "0.45.21", "")
	release := u.placeRelease(t, "0.45.21")
	u.executable = func() (string, error) { return release, nil }
	if got := u.runningReleaseDir(); got != filepath.Dir(release) {
		t.Fatalf("runningReleaseDir() = %q for the downloaded release, want %q", got, filepath.Dir(release))
	}

	// The kernel reports where the binary really is, which differs from the updater's path when that runs through a
	// symlink.
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(u.dir, alias); err != nil {
		t.Fatal(err)
	}
	u.executable = func() (string, error) { return filepath.Join(alias, "versions", "0.45.21", releaseBinaryName), nil }
	if got := u.runningReleaseDir(); got != filepath.Dir(release) {
		t.Fatalf("runningReleaseDir() = %q for the downloaded release through a symlink, want %q", got, filepath.Dir(release))
	}

	installed := filepath.Join(t.TempDir(), releaseBinaryName)
	writeExecutable(t, installed, binaryWithAutoUpdate)
	u.executable = func() (string, error) { return installed, nil }
	if got := u.runningReleaseDir(); got != "" {
		t.Fatalf("runningReleaseDir() = %q for the installed binary", got)
	}

	if got := (*AutoUpdater)(nil).runningReleaseDir(); got != "" {
		t.Fatalf("runningReleaseDir() = %q without an updater", got)
	}
}

func TestPkcs11ReleaseMirrorHasToUseHTTPS(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(envReleaseURLBaseOverride, "http://mirror.example.com/infisical-cli")
	if _, err := ensurePkcs11Binary("0.45.20", "linux", "amd64", ""); err == nil || !strings.Contains(err.Error(), envReleaseURLBaseOverride) {
		t.Fatalf("ensurePkcs11Binary() accepted an http mirror: %v", err)
	}
}

func TestPrunePkcs11BinariesKeepsTheTwoMostRecentlyUsed(t *testing.T) {
	binDir := t.TempDir()
	now := time.Now()
	files := map[string]time.Time{
		"infisical-pkcs11-0.45.21": now,
		"infisical-pkcs11-0.45.19": now.Add(-time.Hour),
		"infisical-pkcs11-0.45.20": now.Add(-2 * time.Hour),
		"infisical-pkcs11":         now,
		"infisical-pkcs11.version": now,
		".infisical-pkcs11-stale":  now.Add(-2 * time.Hour),
		".infisical-pkcs11-active": now,
		"unrelated":                now.Add(-48 * time.Hour),
	}
	for name, modTime := range files {
		path := filepath.Join(binDir, name)
		if err := os.WriteFile(path, []byte(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, modTime, modTime); err != nil {
			t.Fatal(err)
		}
	}

	prunePkcs11Binaries(binDir)

	entries, err := os.ReadDir(binDir)
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, entry := range entries {
		kept = append(kept, entry.Name())
	}
	want := []string{".infisical-pkcs11-active", "infisical-pkcs11-0.45.19", "infisical-pkcs11-0.45.21", "unrelated"}
	if len(kept) != len(want) {
		t.Fatalf("kept %v, want %v", kept, want)
	}
	for i := range want {
		if kept[i] != want[i] {
			t.Fatalf("kept %v, want %v", kept, want)
		}
	}
}
