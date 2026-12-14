package broker

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const integrationConfig = `
version: 1
auth:
  method: oidc
  oidc:
    identityId: integration
infisical:
  projectId: integration
  environment: integration
allowedHosts:
  - example.com
  - registry-1.docker.io
  - auth.docker.io
  # Docker Hub serves image layers from a CDN host that differs by region. Warn mode shows which one.
  - production.cloudfront.docker.com
  - production.cloudflare.docker.com
  - "*.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com"
secretMap:
  - host: postman-echo.com/headers*
    header:
      name: X-Broker-Test
      value: /ci/KEY
`

var integrationSecrets = map[string]string{"/ci/KEY": "integration-secret", "/ci/DOCKER_USER": "infisical-broker-test", "/ci/DOCKER_PASSWORD": "wrong-password"}

// BROKER_TEST_WARN=1 runs in warn mode, which shows the hosts a job needs. BROKER_TEST_DOCKER_AUTH=1 adds a
// Docker Hub credential rule with a wrong password, to prove the header reaches the token endpoint.
func integrationCfg(t *testing.T) *Config {
	cfg, err := ParseConfig([]byte(integrationConfig))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Warn = os.Getenv("BROKER_TEST_WARN") == "1"
	if os.Getenv("BROKER_TEST_DOCKER_AUTH") == "1" {
		cfg.SecretMap = append(cfg.SecretMap, SecretRule{Host: "auth.docker.io/token*", Header: &HeaderAction{
			Name: "Authorization", Basic: &BasicAuth{Username: "/ci/DOCKER_USER", Password: "/ci/DOCKER_PASSWORD"}}})
	}
	return cfg
}

// TestRunnerIntegration applies the real firewall rules and removes sudo, so it only runs when asked, as
// root, in a machine that is thrown away afterwards. The Docker image has a Docker daemon, so the test also
// covers the daemon and containers:
//
//	GOOS=linux CGO_ENABLED=0 go test -c -o /tmp/w/broker.test ./packages/broker
//	docker run --rm --privileged --entrypoint sh -v /tmp/w:/w docker:27-dind -c 'apk add -q curl ca-certificates shadow;
//	  (dockerd >/dev/null 2>&1 &); until docker info >/dev/null 2>&1; do sleep 1; done; cp /w/broker.test /usr/local/bin/;
//	  INFISICAL_CI_BROKER_INTEGRATION=1 broker.test -test.run TestRunnerIntegration -test.v'
//
// It needs the internet, and it skips the Infisical login: the daemon gets fixed secrets.
func TestRunnerIntegration(t *testing.T) {
	if os.Getenv("INFISICAL_CI_BROKER_INTEGRATION") != "1" || os.Geteuid() != 0 {
		t.Skip("set INFISICAL_CI_BROKER_INTEGRATION=1 and run as root in a throwaway container")
	}
	cfg := integrationCfg(t)
	resolvConf, _ := os.ReadFile("/etc/resolv.conf")
	upstream := parseResolvConf(string(resolvConf))
	uid, gid, err := ensureUser()
	if err != nil || upstream == "" {
		t.Fatalf("user: %v, upstream DNS: %q", err, upstream)
	}

	caFile := filepath.Join(stateDir, "ca.pem")
	daemon := exec.Command(os.Args[0], "-test.run=^TestIntegrationDaemon$")
	daemon.Env = append(os.Environ(), "BROKER_TEST_DAEMON="+caFile, "BROKER_TEST_UPSTREAM="+upstream)
	daemon.Stdout, daemon.Stderr = os.Stderr, os.Stderr
	daemon.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = daemon.Process.Kill() })
	var caPEM []byte
	for deadline := time.Now().Add(15 * time.Second); len(caPEM) == 0; time.Sleep(100 * time.Millisecond) {
		if caPEM, _ = os.ReadFile(caFile); time.Now().After(deadline) {
			t.Fatal("the daemon did not write its CA")
		}
	}
	if err := closeRunner(cfg, string(caPEM), uid); err != nil {
		t.Fatal(err)
	}

	// curl runs as root here: the rules exempt only the broker's user, so root is filtered like the job.
	curl := func(args ...string) (string, error) {
		out, err := exec.Command("curl", append([]string{"-sS", "--max-time", "20"}, args...)...).CombinedOutput()
		return string(out), err
	}

	if out, err := curl("https://example.com/"); err != nil || !strings.Contains(out, "Example Domain") {
		t.Errorf("an open host failed: %v: %s", err, out)
	}
	if out, err := curl("https://www.wikipedia.org/"); err == nil {
		t.Errorf("a closed host answered: %.80s", out)
	}
	if out, err := curl("--resolve", "www.wikipedia.org:443:1.1.1.1", "https://www.wikipedia.org/"); err == nil {
		t.Errorf("a closed host answered when its DNS lookup was skipped: %.80s", out)
	}
	// A false server name sent to another address must reach the real host, with the real certificate.
	if out, err := curl("--resolve", "example.com:443:1.1.1.1", "https://example.com/"); err != nil || !strings.Contains(out, "Example Domain") {
		t.Errorf("the broker did not connect by name: %v: %s", err, out)
	}
	if out, _ := curl("-o", "/dev/null", "-w", "%{http_code}", "http://1.1.1.1/"); out != "403" {
		t.Errorf("plain HTTP to a raw address returned %q, want 403", out)
	}
	started := time.Now()
	if out, err := curl("http://1.1.1.1:8080/"); err == nil || time.Since(started) > 5*time.Second {
		t.Errorf("another port: err %v after %s, want a fast refusal: %.80s", err, time.Since(started), out)
	}
	if exec.Command("getent", "ahostsv4", "www.wikipedia.org").Run() == nil {
		t.Error("a closed name resolved")
	}

	if out, err := curl("https://postman-echo.com/headers"); err != nil || !strings.Contains(out, "integration-secret") {
		t.Errorf("the secret was not set on the request: %v: %s", err, out)
	}
	if out, _ := curl("-o", "/dev/null", "-w", "%{http_code}", "https://postman-echo.com/get"); out != "403" {
		t.Errorf("a path outside the secret rule returned %q, want 403", out)
	}

	// With a Docker daemon on the machine: the daemon runs as root and containers leave through FORWARD,
	// and both must go through the broker.
	if os.Getenv("BROKER_TEST_DOCKER_AUTH") == "1" {
		// No docker login ran. Docker Hub can only refuse the credentials if the broker set them on the
		// daemon's anonymous token request, and the daemon trusts the broker's CA.
		out, err := exec.Command("docker", "pull", "-q", "busybox:1.36").CombinedOutput()
		if err == nil || !strings.Contains(string(out), "unauthorized") {
			t.Errorf("Docker Hub did not refuse the wrong credentials: %v: %s", err, out)
		}
	} else if exec.Command("docker", "info").Run() == nil {
		if out, err := exec.Command("docker", "pull", "-q", "busybox:1.36").CombinedOutput(); err != nil {
			t.Errorf("the Docker daemon could not pull through the broker: %v: %s", err, out)
		}
		inContainer := func(url string) ([]byte, error) {
			return exec.Command("docker", "run", "--rm", "busybox:1.36", "wget", "-q", "-T", "15", "-O", "-", url).CombinedOutput()
		}
		if out, err := inContainer("https://example.com/"); err != nil || !strings.Contains(string(out), "Example Domain") {
			t.Errorf("a container could not reach an open host: %v: %s", err, out)
		}
		if out, err := inContainer("https://www.wikipedia.org/"); err == nil {
			t.Errorf("a container reached a closed host: %.80s", out)
		}
		if out, err := inContainer("http://1.1.1.1:8080/"); err == nil {
			t.Errorf("a container reached another port: %.80s", out)
		}
	}

	if sudoers, _ := os.ReadFile("/etc/sudoers"); string(sudoers) != "root ALL=(ALL:ALL) ALL\n" {
		t.Errorf("sudoers was not replaced: %q", sudoers)
	}
}

func TestIntegrationDaemon(t *testing.T) {
	caFile := os.Getenv("BROKER_TEST_DAEMON")
	if caFile == "" {
		t.Skip("started by TestRunnerIntegration")
	}
	caPEM, run, err := listen(integrationCfg(t), integrationSecrets, os.Getenv("BROKER_TEST_UPSTREAM"), DefaultPorts, os.Stdout)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Fatal(run())
}
