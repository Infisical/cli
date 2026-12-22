package diagnostics

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

const (
	socketPrefix   = "gateway-"
	socketSuffix   = ".sock"
	statusPath     = "/v1/status"
	logsPath       = "/v1/logs"
	clientTimeout  = 10 * time.Second
	maxStatusBytes = 1 << 20
)

type GatewayInfo struct {
	Name                        string     `json:"name"`
	ID                          string     `json:"id,omitempty"`
	Domain                      string     `json:"domain"`
	RelayName                   string     `json:"relayName,omitempty"`
	RelayHost                   string     `json:"relayHost,omitempty"`
	RelaySSHPort                int        `json:"relaySshPort,omitempty"`
	ListenAddress               string     `json:"listenAddress,omitempty"`
	BindAddress                 string     `json:"bindAddress,omitempty"`
	DirectListening             bool       `json:"directListening"`
	Pkcs11ModulePath            string     `json:"pkcs11ModulePath,omitempty"`
	CLIVersion                  string     `json:"cliVersion"`
	ServerCertificateNotAfter   *time.Time `json:"serverCertificateNotAfter,omitempty"`
	RelaySSHCertificateNotAfter *time.Time `json:"relaySshCertificateNotAfter,omitempty"`
}

type StatusResponse struct {
	Gateway             GatewayInfo      `json:"gateway"`
	Status              Status           `json:"status"`
	HeartbeatAcceptedAt *time.Time       `json:"heartbeatAcceptedAt,omitempty"`
	LastHeartbeat       *HeartbeatResult `json:"lastHeartbeat,omitempty"`
	Resources           *Resources       `json:"resources,omitempty"`
	LogFileError        string           `json:"logFileError,omitempty"`
}

type Resources struct {
	MemoryBytes       uint64 `json:"memoryBytes"`
	HeapBytes         uint64 `json:"heapBytes"`
	Goroutines        int    `json:"goroutines"`
	RelayConnections  int64  `json:"relayConnections"`
	DirectConnections int64  `json:"directConnections"`
	PAMSessions       int    `json:"pamSessions"`
}

const rootSocketDir = "/var/run/infisical"

// Unix socket paths are limited to about 104 bytes on macOS and 108 on Linux.
const maxSocketPathLength = 100

func SocketDir() string {
	if os.Geteuid() == 0 && runtime.GOOS != "windows" {
		return rootSocketDir
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" && home != "/" {
		return filepath.Join(home, ".infisical", "run")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("infisical-%d", os.Geteuid()))
}

var shortSocketBase = "/tmp"

func shortSocketDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.TempDir(), "infisical")
	}
	return filepath.Join(shortSocketBase, fmt.Sprintf("infisical-%d", os.Geteuid()))
}

// A doctor run with or without sudo must still find a gateway run by the other user.
func searchDirs() []string {
	dirs := []string{SocketDir(), shortSocketDir()}
	// Windows has no root user, and any local user can create folders under C:\, so only this user's own folders count.
	if runtime.GOOS == "windows" {
		return dirs
	}
	if os.Geteuid() != 0 {
		dirs = append(dirs, rootSocketDir)
	} else if sudoUser := os.Getenv("SUDO_USER"); sudoUser != "" {
		if u, err := user.Lookup(sudoUser); err == nil && u.HomeDir != "" {
			dirs = append(dirs, filepath.Join(u.HomeDir, ".infisical", "run"))
		}
		if uid := os.Getenv("SUDO_UID"); uid != "" {
			dirs = append(dirs, filepath.Join(shortSocketBase, "infisical-"+uid))
		}
	}
	seen := map[string]bool{}
	unique := dirs[:0]
	for _, dir := range dirs {
		if !seen[dir] {
			seen[dir] = true
			unique = append(unique, dir)
		}
	}
	return unique
}

func socketName(gatewayName string) string {
	return socketPrefix + safeFileName(gatewayName) + socketSuffix
}

func socketPathIn(dir, gatewayName string) string {
	path := filepath.Join(dir, socketName(gatewayName))
	if len(path) <= maxSocketPathLength {
		return path
	}
	sum := sha256.Sum256([]byte(gatewayName))
	short := socketPrefix + hex.EncodeToString(sum[:8]) + socketSuffix
	if path = filepath.Join(dir, short); len(path) <= maxSocketPathLength {
		return path
	}
	return filepath.Join(shortSocketDir(), short)
}

func SocketPath(gatewayName string) string {
	return socketPathIn(SocketDir(), gatewayName)
}

// Never fails the gateway: a socket it cannot create only costs the diagnostics commands their live data.
func ServeSocket(ctx context.Context, gatewayName string, status func() StatusResponse, logs *LogBuffer) {
	path := SocketPath(gatewayName)
	if err := makePrivateDir(filepath.Dir(path)); err != nil {
		log.Warn().Err(err).Msgf("Not serving gateway diagnostics from %s; gateway diagnostics will not see this gateway", filepath.Dir(path))
		return
	}

	if _, err := os.Stat(path); err == nil {
		if conn, dialErr := net.DialTimeout("unix", path, time.Second); dialErr == nil {
			_ = conn.Close()
			log.Warn().Msgf("Another gateway named %q is already serving diagnostics at %s; this one will not", gatewayName, path)
			return
		}
		_ = os.Remove(path)
	}

	listener, err := net.Listen("unix", path)
	if err != nil {
		log.Warn().Err(err).Msgf("Unable to open the diagnostics socket %s; gateway diagnostics will not see this gateway", path)
		return
	}
	_ = os.Chmod(path, 0o600)

	mux := http.NewServeMux()
	mux.HandleFunc(statusPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		response := status()
		response.LogFileError = logs.FileError()
		_ = json.NewEncoder(w).Encode(response)
	})
	mux.HandleFunc(logsPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		for _, line := range logs.Lines() {
			if scrubbed, ok := ScrubLogLine(line); ok {
				_, _ = w.Write(scrubbed)
				_, _ = w.Write([]byte("\n"))
			}
		}
	})

	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		_ = server.Close()
		_ = os.Remove(path)
	}()

	log.Debug().Msgf("Serving gateway diagnostics on %s", path)
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Warn().Err(err).Msg("Gateway diagnostics socket stopped")
	}
}

var ErrNoRunningGateway = errors.New("no running gateway found")

// A gateway run by root keeps its socket where another user can't look.
type UnreadableError struct {
	Path string
}

func (e *UnreadableError) Error() string {
	return fmt.Sprintf("can't read %s as this user", e.Path)
}

type MultipleGatewaysError struct {
	Names []string
}

func (e *MultipleGatewaysError) Error() string {
	return fmt.Sprintf("more than one gateway is running on this host: %s", strings.Join(e.Names, ", "))
}

func SearchedDirs() string {
	return strings.Join(searchDirs(), " and ")
}

// A socket that refuses connections was left by a gateway that crashed, so it is ignored.
func FindSocket(gatewayName string) (string, error) {
	if gatewayName != "" {
		var stale, unreadable string
		for _, dir := range searchDirs() {
			path := socketPathIn(dir, gatewayName)
			if _, err := os.Stat(path); err != nil {
				if errors.Is(err, os.ErrPermission) && unreadable == "" {
					unreadable = filepath.Dir(path)
				}
				continue
			}
			if !isTrustedSocket(path) {
				continue
			}
			if isLive(path) {
				return path, nil
			}
			if stale == "" {
				stale = path
			}
		}
		if unreadable != "" {
			return "", &UnreadableError{Path: unreadable}
		}
		if stale != "" {
			return stale, nil
		}
		return "", ErrNoRunningGateway
	}

	var live []string
	unreadable := ""
	for _, dir := range searchDirs() {
		if _, err := os.ReadDir(dir); errors.Is(err, os.ErrPermission) && unreadable == "" {
			unreadable = dir
		}
		matches, _ := filepath.Glob(filepath.Join(dir, socketPrefix+"*"+socketSuffix))
		for _, match := range matches {
			if isTrustedSocket(match) && isLive(match) {
				live = append(live, match)
			}
		}
	}
	switch {
	case len(live) == 0 && unreadable != "":
		return "", &UnreadableError{Path: unreadable}
	case len(live) == 0:
		return "", ErrNoRunningGateway
	case len(live) == 1:
		return live[0], nil
	}
	names := make([]string, 0, len(live))
	for _, match := range live {
		names = append(names, strings.TrimSuffix(strings.TrimPrefix(filepath.Base(match), socketPrefix), socketSuffix))
	}
	sort.Strings(names)
	return "", &MultipleGatewaysError{Names: names}
}

func isLive(path string) bool {
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		// A socket this user may not open still belongs to a running gateway.
		return errors.Is(err, os.ErrPermission)
	}
	_ = conn.Close()
	return true
}

type SocketClient struct {
	http *http.Client
}

func NewSocketClient(path string) *SocketClient {
	return &SocketClient{http: &http.Client{
		Timeout: clientTimeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", path)
			},
		},
	}}
}

func (c *SocketClient) get(path string) ([]byte, error) {
	resp, err := c.http.Get("http://gateway" + path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gateway diagnostics socket returned %s", resp.Status)
	}
	return io.ReadAll(resp.Body)
}

func (c *SocketClient) Status() (*StatusResponse, error) {
	body, err := c.get(statusPath)
	if err != nil {
		return nil, err
	}
	if len(body) > maxStatusBytes {
		return nil, errors.New("gateway status response is too large")
	}
	var out StatusResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *SocketClient) Logs() ([]byte, error) {
	return c.get(logsPath)
}
