package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

const (
	brokerUser   = "infisical-broker"
	stateDir     = "/var/lib/infisical-ci-broker"
	caPath       = "/usr/local/share/ca-certificates/infisical-ci-broker.crt"
	systemBundle = "/etc/ssl/certs/ca-certificates.crt"
	dockerSocket = "/var/run/docker.sock"
	startTimeout = 2 * time.Minute
)

// No core dump of a process that holds the secrets.
func lockDown() {
	_, _, _ = syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0)
}

// Start sets up the runner: it starts the daemon, trusts its CA, closes the network and removes the job
// user's ways to undo that. It must run as root, before any step the job doesn't trust.
func Start(ctx context.Context, cfg *Config, rawConfig []byte) error {
	// First, before anything is changed: on such a machine the rules could not close the network.
	routes, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return err
	}
	if iface := bridgeUplink(string(routes)); iface != "" {
		return fmt.Errorf("this machine's default route uses the interface %s, and the broker treats interfaces named docker0 or br-* as container bridges, so it can't close this network", iface)
	}
	// A config with no secrets block never logs in, so the job needs no OIDC permission.
	jwt := ""
	if cfg.Secrets != nil {
		if jwt, err = GitHubOIDCToken(ctx, cfg.Secrets.Infisical.Auth.OIDC.Audience); err != nil {
			return err
		}
	}
	upstream := ""
	for _, file := range []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"} {
		if data, err := os.ReadFile(file); err == nil && upstream == "" {
			upstream = parseResolvConf(string(data))
		}
	}
	if upstream == "" {
		return errors.New("no upstream DNS server found in resolv.conf")
	}
	uid, gid, err := ensureUser()
	if err != nil {
		return err
	}
	// Before the daemon exists. From its first moment it listens on every interface, and a request to its
	// port gets the secrets set on it, so the ports are closed to other machines first.
	if err := applyRules("iptables", InputRules(DefaultPorts)); err != nil {
		return err
	}

	daemon, caPEM, err := startDaemon(Payload{Config: rawConfig, JWT: jwt, DNSUpstream: upstream}, uid, gid)
	if err != nil {
		return err
	}
	if err := closeRunner(cfg, caPEM, uid); err != nil {
		_ = daemon.Kill()
		return err
	}
	return daemon.Release()
}

func applyRules(command string, rules [][]string) error {
	for _, rule := range rules {
		if err := run(command, append([]string{"-w"}, rule...)...); err != nil {
			return err
		}
	}
	return nil
}

func closeRunner(cfg *Config, caPEM string, uid int) error {
	if err := installCA(caPEM); err != nil {
		return err
	}
	docker := exec.Command("systemctl", "is-active", "--quiet", "docker").Run() == nil
	// The Docker daemon reads the system CAs once, so it needs a restart to trust the broker's.
	// shortcut: the restart stops containers that started before the broker, such as a job's service
	// containers; switch to live-restore when a job needs both.
	if docker && !cfg.Hardening.DockerDisabled() && cfg.intercepts() {
		if err := run("systemctl", "restart", "docker"); err != nil {
			return err
		}
	}

	forwardChain := "FORWARD"
	if exec.Command("iptables", "-w", "-n", "-L", "DOCKER-USER").Run() == nil {
		forwardChain = "DOCKER-USER"
	}
	v4, v6 := FirewallRules(uid, DefaultPorts, forwardChain)
	if err := applyRules("iptables", v4); err != nil {
		return err
	}
	if _, err := os.Stat("/proc/net/if_inet6"); err == nil {
		if err := applyRules("ip6tables", v6); err != nil {
			return err
		}
	}

	// Access to the Docker socket is root access, which can remove the rules above.
	if cfg.Hardening.DockerDisabled() {
		err := os.Chown(dockerSocket, 0, 0)
		if err == nil {
			err = os.Chmod(dockerSocket, 0o700)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	// Last, because everything above needs root.
	if cfg.Hardening.SudoDisabled() {
		entries, _ := filepath.Glob("/etc/sudoers.d/*")
		for _, entry := range entries {
			if err := os.Remove(entry); err != nil {
				return err
			}
		}
		if err := os.WriteFile("/etc/sudoers", []byte("root ALL=(ALL:ALL) ALL\n"), 0o440); err != nil {
			return err
		}
	}
	return nil
}

func ensureUser() (uid, gid int, err error) {
	account, err := user.Lookup(brokerUser)
	if err != nil {
		if err := run("useradd", "--system", "--no-create-home", "--home-dir", stateDir, "--shell", "/usr/sbin/nologin", brokerUser); err != nil {
			return 0, 0, err
		}
		if account, err = user.Lookup(brokerUser); err != nil {
			return 0, 0, err
		}
	}
	if uid, err = strconv.Atoi(account.Uid); err != nil {
		return 0, 0, err
	}
	if gid, err = strconv.Atoi(account.Gid); err != nil {
		return 0, 0, err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return 0, 0, err
	}
	return uid, gid, os.Chown(stateDir, uid, gid)
}

func startDaemon(payload Payload, uid, gid int) (*os.Process, string, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, "", err
	}
	input, err := json.Marshal(payload)
	if err != nil {
		return nil, "", err
	}
	logFile, err := os.OpenFile(LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, "", err
	}
	defer logFile.Close()
	readyRead, readyWrite, err := os.Pipe()
	if err != nil {
		return nil, "", err
	}
	defer readyRead.Close()

	daemon := exec.Command(executable, "ci-broker", "serve", "--silent")
	daemon.Dir = "/"
	daemon.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + stateDir}
	daemon.Stdin = bytes.NewReader(input)
	daemon.Stdout, daemon.Stderr = logFile, logFile
	daemon.ExtraFiles = []*os.File{readyWrite}
	daemon.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)},
		Setsid:     true,
	}
	err = daemon.Start()
	readyWrite.Close()
	if err != nil {
		return nil, "", fmt.Errorf("can't start the broker daemon as %s (it must be able to read %s): %w", brokerUser, executable, err)
	}

	result := make(chan Ready, 1)
	go func() {
		var ready Ready
		if err := json.NewDecoder(readyRead).Decode(&ready); err != nil {
			ready.Error = "the daemon stopped before it was ready; see " + LogPath
		}
		result <- ready
	}()
	select {
	case ready := <-result:
		if ready.Error != "" {
			_ = daemon.Process.Kill()
			return nil, "", errors.New(ready.Error)
		}
		return daemon.Process, ready.CAPEM, nil
	case <-time.After(startTimeout):
		_ = daemon.Process.Kill()
		return nil, "", fmt.Errorf("the daemon was not ready after %s; see %s", startTimeout, LogPath)
	}
}

func installCA(caPEM string) error {
	if err := os.WriteFile(caPath, []byte(caPEM), 0o644); err != nil {
		return err
	}
	if err := run("update-ca-certificates"); err != nil {
		return err
	}
	// Node, Python requests and the AWS tools ship their own CA lists and need to be pointed at the system's.
	githubEnv := os.Getenv("GITHUB_ENV")
	if githubEnv == "" {
		return nil
	}
	file, err := os.OpenFile(githubEnv, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = fmt.Fprintf(file, "NODE_EXTRA_CA_CERTS=%s\nSSL_CERT_FILE=%s\nREQUESTS_CA_BUNDLE=%s\nAWS_CA_BUNDLE=%s\n", caPath, systemBundle, systemBundle, systemBundle)
	return err
}

func run(name string, args ...string) error {
	if output, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s %v failed: %w: %s", name, args, err, bytes.TrimSpace(output))
	}
	return nil
}
