package airlock

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The integration test runs the real `infisical secrets-manager airlock start` on its real ports, trusts its CA and points
// this machine's resolver at it. So it only runs when asked, as root, in a container that is thrown away.
// .github/scripts/airlock-test.sh runs it that way, with curl as the workload: the unit tests can't show what
// a system resolver does with Airlock's answers.
//
// Nothing here talks to a real Infisical: the Infisical API is a server in this test. The test does need the
// internet, for the hosts that the workload reaches.
//
// AIRLOCK_TEST_ALLOWLIST_ONLY=1 runs a config with no secrets block. AIRLOCK_TEST_DOCKER=1 is for a machine
// with a Docker daemon: Airlock then listens on the bridge address, which containers can reach.
// AIRLOCK_TEST_DOCKER_AUTH=1 adds a Docker Hub mapping with a wrong password, to prove that the header reaches
// the token endpoint.
func integrationConfig(proxyIP, infisicalURL string, files TLS) string {
	config := fmt.Sprintf(`
version: 1
dns:
  proxyIp: %s
tls:
  caCert: %s
  caKey: %s
allowedHosts:
  passthrough:
    - example.org
  domains:
    - example.com
    - registry-1.docker.io
    - auth.docker.io
    # Docker Hub serves image layers from a CDN host that differs by region.
    - production.cloudfront.docker.com
    - production.cloudflare.docker.com
    - "*.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com"
`, proxyIP, files.CACert, files.CAKey)
	if allowlistOnly() {
		return config
	}
	config += fmt.Sprintf(`secrets:
  infisical:
    domain: %s
    projectId: start-project
    environment: start-env
    auth:
      method: oidc
      oidc:
        identityId: start-identity
        jwt:
          env: %s
  mappings:
    - source:
        key: /ci/KEY
      replace:
        headers: [X-Airlock-Test, X-Airlock-Second]
      rules:
        - domain: postman-echo.com
          methods: [GET]
          paths: [/headers]
`, infisicalURL, startJWTVariable)
	if os.Getenv("AIRLOCK_TEST_DOCKER_AUTH") == "1" {
		config += `    - source:
        username: /ci/DOCKER_USER
        password: /ci/DOCKER_PASSWORD
      replace:
        headers: [Authorization]
        format: 'Basic {{ base64 .username ":" .password }}'
      rules:
        - domain: auth.docker.io
          methods: [GET]
          paths: [/token]
`
	}
	return config
}

func allowlistOnly() bool { return os.Getenv("AIRLOCK_TEST_ALLOWLIST_ONLY") == "1" }

func sh(t *testing.T, script string) string {
	t.Helper()
	out, err := exec.Command("sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", script, err, out)
	}
	return strings.TrimSpace(string(out))
}

type airlockProcess struct {
	cmd *exec.Cmd
	// The test reads these while the process writes them.
	stdout, stderr syncBuffer
	exited         chan error
}

// Each extra value is an argument when it starts with "--", and a variable for the process when it does not.
func startAirlockProcess(t *testing.T, config string, extra ...string) *airlockProcess {
	t.Helper()
	configFile := filepath.Join(t.TempDir(), "airlock.yaml")
	if err := os.WriteFile(configFile, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &airlockProcess{exited: make(chan error, 1)}
	p.cmd = exec.Command("infisical", "secrets-manager", "airlock", "start", "--config", configFile, "--telemetry=false")
	p.cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), startJWTVariable + "=start-jwt"}
	for _, value := range extra {
		if strings.HasPrefix(value, "--") {
			p.cmd.Args = append(p.cmd.Args, value)
		} else {
			p.cmd.Env = append(p.cmd.Env, value)
		}
	}
	p.cmd.Stdout, p.cmd.Stderr = &p.stdout, &p.stderr
	if err := p.cmd.Start(); err != nil {
		t.Fatalf("the integration test needs the infisical binary in PATH: %v", err)
	}
	go func() { p.exited <- p.cmd.Wait() }()
	t.Cleanup(func() { _ = p.cmd.Process.Kill() })
	return p
}

func requireThrowawayMachine(t *testing.T) {
	if os.Getenv("INFISICAL_AIRLOCK_INTEGRATION") != "1" {
		t.Skip("set INFISICAL_AIRLOCK_INTEGRATION=1 and run as root in a throwaway container")
	}
	// A skip here would let a CI job that asked for this test pass without it.
	if os.Geteuid() != 0 {
		t.Fatal("the integration test needs root")
	}
}

// A signal during the start must stop the process. Here Infisical takes the login request and never answers
// it, and the login does not watch a context.
func TestAirlockStopsDuringTheStart(t *testing.T) {
	requireThrowawayMachine(t)
	if allowlistOnly() {
		t.Skip("a config with no secrets block does not log in")
	}
	reached, release := make(chan struct{}, 1), make(chan struct{})
	infisical := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		select {
		case reached <- struct{}{}:
		default:
		}
		<-release
	}))
	t.Cleanup(infisical.Close)
	t.Cleanup(func() { close(release) })

	airlock := startAirlockProcess(t, integrationConfig("127.0.0.1", infisical.URL, caFiles(t.TempDir())))
	select {
	case <-reached:
	case err := <-airlock.exited:
		t.Fatalf("Airlock stopped before its login: %v\n%s", err, airlock.stderr.String())
	case <-time.After(30 * time.Second):
		t.Fatalf("Airlock did not log in\n%s", airlock.stderr.String())
	}
	if err := airlock.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-airlock.exited:
	case <-time.After(10 * time.Second):
		t.Error("Airlock did not stop on SIGTERM while it waited for Infisical")
	}
}

// Airlock takes the Infisical server from its config only. A flag or a variable that names another server
// must stop the start: with no error, the token would go to a server that the operator did not mean.
func TestAirlockRefusesAnotherServer(t *testing.T) {
	requireThrowawayMachine(t)
	if allowlistOnly() {
		t.Skip("a config with no secrets block has no Infisical server")
	}
	m := startInfisicalMock(t)
	config := integrationConfig("127.0.0.1", m.url, caFiles(t.TempDir()))
	for name, extra := range map[string]string{
		"the flag":            "--domain=https://other.example.com",
		"INFISICAL_DOMAIN":    "INFISICAL_DOMAIN=https://other.example.com",
		"INFISICAL_API_URL":   "INFISICAL_API_URL=https://other.example.com/api",
		"the default by name": "--domain=https://app.infisical.com",
	} {
		airlock := startAirlockProcess(t, config, extra)
		select {
		case err := <-airlock.exited:
			if err == nil || !strings.Contains(airlock.stderr.String(), "names another Infisical server") {
				t.Errorf("%s: exit %v, output %q", name, err, airlock.stderr.String())
			}
		case <-time.After(30 * time.Second):
			t.Errorf("%s: Airlock started with another server named", name)
		}
	}
	if got := m.logins.Load(); got != 0 {
		t.Errorf("%d logins, want none before the check", got)
	}

	// The same server in the variable and in the config is no conflict.
	airlock := startAirlockProcess(t, config, "INFISICAL_DOMAIN="+m.url+"/")
	for deadline := time.Now().Add(30 * time.Second); m.logins.Load() == 0; time.Sleep(50 * time.Millisecond) {
		select {
		case err := <-airlock.exited:
			t.Fatalf("Airlock stopped with the same server in the variable: %v\n%s", err, airlock.stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("Airlock did not log in\n%s", airlock.stderr.String())
		}
	}
	_ = airlock.cmd.Process.Kill()
	<-airlock.exited
}

// Not 1.36: its wget can fail the TLS handshake with a Go server (alert 47), also with no Airlock in between.
// The digest names the image for every platform.
const busyboxImage = "busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"

func TestAirlockIntegration(t *testing.T) {
	requireThrowawayMachine(t)
	docker, secrets := os.Getenv("AIRLOCK_TEST_DOCKER") == "1", !allowlistOnly()
	proxyIP := "127.0.0.1"
	if docker {
		// A container can't reach the machine's loopback address. It can reach the address of the bridge.
		proxyIP = sh(t, `ip -4 -o addr show docker0 | awk '{print $4}' | cut -d/ -f1`)
	}
	m := startInfisicalMock(t)
	files := caFiles(t.TempDir())
	// This machine uses Airlock as its resolver, so Airlock needs dns.upstream: with the system
	// resolver it would ask itself. The resolver points at Airlock before Airlock starts.
	upstream := net.JoinHostPort(sh(t, `awk '/^nameserver/ {print $2; exit}' /etc/resolv.conf`), "53")
	config := strings.Replace(integrationConfig(proxyIP, m.url, files), "dns:\n", "dns:\n  upstream: "+upstream+"\n", 1)
	if err := os.WriteFile("/etc/resolv.conf", []byte("nameserver "+proxyIP+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	airlock := startAirlockProcess(t, config)

	// An open port 443 means that Airlock is ready. The line that it prints counts every line of
	// allowedHosts, the passthrough host too.
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if conn, err := net.DialTimeout("tcp", net.JoinHostPort(proxyIP, "443"), time.Second); err == nil {
			conn.Close()
			break
		}
		select {
		case err := <-airlock.exited:
			t.Fatalf("Airlock stopped before it was ready: %v\n%s", err, airlock.stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("Airlock was not ready after a minute\n%s", airlock.stderr.String())
		}
	}
	wantLogins := int32(1)
	if !secrets {
		wantLogins = 0
	}
	if !strings.Contains(airlock.stderr.String(), "Airlock is ready") || !strings.Contains(airlock.stderr.String(), "7 open hosts") || m.logins.Load() != wantLogins {
		t.Errorf("start output %q, logins %d, want %d", airlock.stderr.String(), m.logins.Load(), wantLogins)
	}

	// The CA is the other thing that Airlock leaves to its operator. A copy of the public CAs from before
	// stands for a client that does not trust Airlock.
	const publicCAs = "/tmp/public-cas.crt"
	sh(t, "cp /etc/ssl/certs/ca-certificates.crt "+publicCAs)
	sh(t, "cp "+files.CACert+" /usr/local/share/ca-certificates/infisical-airlock.crt && update-ca-certificates")
	if docker {
		// The Docker daemon reads the system CAs once, so it needs a restart to trust Airlock's.
		sh(t, `kill "$(cat /var/run/docker.pid)"; while [ -e /var/run/docker.pid ]; do sleep 0.2; done
			(dockerd >/var/log/dockerd.log 2>&1 &); for i in $(seq 1 60); do docker info >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1`)
	}

	curl := func(args ...string) (string, error) {
		out, err := exec.Command("curl", append([]string{"-sS", "--max-time", "20"}, args...)...).CombinedOutput()
		return string(out), err
	}
	status := func(args ...string) string {
		out, _ := curl(append([]string{"-o", "/dev/null", "-w", "%{http_code}"}, args...)...)
		return out
	}

	// The system resolver sends every name to Airlock, and Airlock reaches the real host by name.
	if out, err := curl("-o", "/dev/null", "-w", "%{remote_ip}", "https://example.com/"); err != nil || out != proxyIP {
		t.Errorf("curl connected to %q for an open host, want Airlock at %s: %v", out, proxyIP, err)
	}
	if out, err := curl("https://example.com/"); err != nil || !strings.Contains(out, "Example Domain") {
		t.Errorf("an open host failed: %v: %s", err, out)
	}
	if out, err := curl("http://example.com/"); err != nil || !strings.Contains(out, "Example Domain") {
		t.Errorf("an open host failed on port 80: %v: %s", err, out)
	}
	if out, err := curl("https://www.wikipedia.org/"); err == nil {
		t.Errorf("a closed host answered: %.80s", out)
	}
	if got := status("http://www.wikipedia.org/"); got != "403" {
		t.Errorf("plain HTTP to a closed host returned %q, want 403", got)
	}
	// An open domain is decrypted: a client that trusts only the public CAs refuses the certificate. So
	// Airlock sees the Host header, and refuses a request for another site inside that connection.
	if out, err := curl("--cacert", publicCAs, "--capath", "/nonexistent", "https://example.com/"); err == nil {
		t.Errorf("a client that does not trust Airlock reached a decrypted domain: %.80s", out)
	}
	if got := status("-H", "Host: example.org", "https://example.com/"); got != "421" {
		t.Errorf("a request for another site in a connection for example.com returned %q, want 421", got)
	}
	// A passthrough host is copied as it is, so that client gets the host's own certificate.
	if out, err := curl("--cacert", publicCAs, "--capath", "/nonexistent", "https://example.org/"); err != nil || !strings.Contains(out, "Example Domain") {
		t.Errorf("a passthrough host failed for a client that does not trust Airlock: %v: %.200s", err, out)
	}
	// A false server name sent straight to Airlock's address reaches the real host of that name.
	if out, err := curl("--resolve", "example.com:443:"+proxyIP, "https://example.com/"); err != nil || !strings.Contains(out, "Example Domain") {
		t.Errorf("Airlock did not connect by name: %v: %s", err, out)
	}
	// Airlock has two ports. Every name is at Airlock, so a name on another port fails at once.
	started := time.Now()
	if out, err := curl("https://example.com:8443/"); err == nil || time.Since(started) > 5*time.Second {
		t.Errorf("another port: err %v after %s, want a fast refusal: %.80s", err, time.Since(started), out)
	}

	if secrets {
		// One mapping names two headers, so the secret is in the echo twice.
		if out, err := curl("https://postman-echo.com/headers"); err != nil || strings.Count(out, "start-secret") != 2 {
			t.Errorf("the secret was not set on both headers of the request: %v: %s", err, out)
		}
		// The mapping names GET and /headers. It opens that request and no other on this host.
		if got := status("https://postman-echo.com/headers-of-another-kind"); got != "403" {
			t.Errorf("a path that only shares a prefix with the rule returned %q, want 403", got)
		}
		if got := status("-X", "POST", "https://postman-echo.com/headers"); got != "403" {
			t.Errorf("a method outside the mapping returned %q, want 403", got)
		}
		// A framework could run this GET as a DELETE, so a host with a method rule refuses it.
		if got := status("-H", "X-HTTP-Method-Override: DELETE", "https://postman-echo.com/headers"); got != "400" {
			t.Errorf("a request with a method override returned %q, want 400", got)
		}
	} else if out, err := curl("https://postman-echo.com/headers"); err == nil {
		t.Errorf("a host that the allowlist does not name answered: %.80s", out)
	}

	if docker {
		if os.Getenv("AIRLOCK_TEST_DOCKER_AUTH") == "1" {
			// No docker login ran. Docker Hub can only refuse the credentials if Airlock set them on the
			// daemon's anonymous token request, and the daemon trusts Airlock's CA.
			out, err := exec.Command("docker", "pull", "-q", busyboxImage).CombinedOutput()
			if err == nil || !strings.Contains(string(out), "unauthorized") {
				t.Errorf("Docker Hub did not refuse the wrong credentials: %v: %s", err, out)
			}
		} else {
			if out, err := exec.Command("docker", "pull", "-q", busyboxImage).CombinedOutput(); err != nil {
				t.Errorf("the Docker daemon could not pull through Airlock: %v: %s", err, out)
			}
			sh(t, "docker network create airlock-test >/dev/null")
			// The default bridge gets the machine's resolver file. A user network has Docker's own DNS
			// server, which asks the machine's resolver.
			for _, network := range []string{"bridge", "airlock-test"} {
				inContainer := func(url string) ([]byte, error) {
					return exec.Command("docker", "run", "--rm", "--network", network, busyboxImage, "wget", "-q", "-T", "15", "-O", "-", url).CombinedOutput()
				}
				if out, err := inContainer("https://example.com/"); err != nil || !strings.Contains(string(out), "Example Domain") {
					t.Errorf("a container on the network %s could not reach an open host: %v: %s", network, err, out)
				}
				if out, err := inContainer("https://www.wikipedia.org/"); err == nil {
					t.Errorf("a container on the network %s reached a closed host: %.80s", network, out)
				}
			}
		}
	}

	// The log has one line for each decision and never a secret value.
	if log := airlock.stdout.String(); strings.Contains(log, "start-secret") || !strings.Contains(log, `"action":"allow"`) || !strings.Contains(log, `"action":"deny"`) || strings.Contains(log, `"action":"replace"`) != secrets {
		t.Errorf("the decision log: %.2000s", log)
	}

	if err := airlock.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-airlock.exited:
		if err != nil {
			t.Errorf("Airlock did not stop cleanly: %v\n%s", err, airlock.stderr.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Airlock did not stop on SIGTERM")
	}

	// A restart while the machine's resolver points at Airlock, with the same CA.
	restarted := startAirlockProcess(t, config)
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if conn, err := net.DialTimeout("tcp", net.JoinHostPort(proxyIP, "443"), time.Second); err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Airlock did not start again\n%s", restarted.stderr.String())
		}
	}
	if out, err := curl("https://example.com/"); err != nil || !strings.Contains(out, "Example Domain") {
		t.Errorf("after the restart, an open host failed: %v: %s", err, out)
	}
	if secrets {
		if out, err := curl("https://postman-echo.com/headers"); err != nil || strings.Count(out, "start-secret") != 2 {
			t.Errorf("after the restart, the client refused Airlock's certificate or got no secret: %v: %s", err, out)
		}
	}
}
