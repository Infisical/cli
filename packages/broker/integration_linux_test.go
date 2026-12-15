package broker

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The integration test runs the real `infisical broker start` on its real ports, trusts its CA and points
// this machine's resolver at it. So it only runs when asked, as root, in a container that is thrown away.
// .github/scripts/broker-test.sh runs it that way, with curl as the workload: the unit tests can't show what
// a system resolver does with the broker's answers.
//
// Nothing here talks to a real Infisical: the Infisical API is a server in this test. The test does need the
// internet, for the hosts that the workload reaches.
//
// BROKER_TEST_ALLOWLIST_ONLY=1 runs a config with no secrets block. BROKER_TEST_DOCKER=1 is for a machine
// with a Docker daemon: the broker then listens on the bridge address, which containers can reach.
// BROKER_TEST_DOCKER_AUTH=1 adds a Docker Hub mapping with a wrong password, to prove that the header reaches
// the token endpoint. BROKER_TEST_UPSTREAM=1 sets dns.upstream, and points the machine's resolver at the
// broker before the broker starts.
func integrationConfig(proxyIP, infisicalURL string, files TLS) string {
	config := fmt.Sprintf(`
version: 1
dns:
  proxyIp: %s
tls:
  caCert: %s
  caKey: %s
allowedHosts:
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
        headers: [X-Broker-Test, X-Broker-Second]
      rules:
        - domain: postman-echo.com
          methods: [GET]
          paths: [/headers]
`, infisicalURL, startJWTVariable)
	if os.Getenv("BROKER_TEST_DOCKER_AUTH") == "1" {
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

func allowlistOnly() bool { return os.Getenv("BROKER_TEST_ALLOWLIST_ONLY") == "1" }

func sh(t *testing.T, script string) string {
	t.Helper()
	out, err := exec.Command("sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", script, err, out)
	}
	return strings.TrimSpace(string(out))
}

type brokerProcess struct {
	cmd            *exec.Cmd
	stdout, stderr bytes.Buffer
	exited         chan error
}

func startBrokerProcess(t *testing.T, config string) *brokerProcess {
	t.Helper()
	configFile := filepath.Join(t.TempDir(), "broker.yaml")
	if err := os.WriteFile(configFile, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &brokerProcess{exited: make(chan error, 1)}
	p.cmd = exec.Command("infisical", "broker", "start", "--config", configFile, "--telemetry=false")
	p.cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), startJWTVariable + "=start-jwt"}
	p.cmd.Stdout, p.cmd.Stderr = &p.stdout, &p.stderr
	if err := p.cmd.Start(); err != nil {
		t.Fatalf("the integration test needs the infisical binary in PATH: %v", err)
	}
	go func() { p.exited <- p.cmd.Wait() }()
	t.Cleanup(func() { _ = p.cmd.Process.Kill() })
	return p
}

func TestBrokerIntegration(t *testing.T) {
	if os.Getenv("INFISICAL_BROKER_INTEGRATION") != "1" {
		t.Skip("set INFISICAL_BROKER_INTEGRATION=1 and run as root in a throwaway container")
	}
	// A skip here would let a CI job that asked for this test pass without it.
	if os.Geteuid() != 0 {
		t.Fatal("the integration test needs root")
	}
	docker, secrets, upstream := os.Getenv("BROKER_TEST_DOCKER") == "1", !allowlistOnly(), os.Getenv("BROKER_TEST_UPSTREAM") == "1"
	proxyIP := "127.0.0.1"
	if docker {
		// A container can't reach the machine's loopback address. It can reach the address of the bridge.
		proxyIP = sh(t, `ip -4 -o addr show docker0 | awk '{print $4}' | cut -d/ -f1`)
	}
	m := startInfisicalMock(t)
	files := caFiles(t.TempDir())
	config := integrationConfig(proxyIP, m.url, files)
	machineResolver, _ := os.ReadFile("/etc/resolv.conf")
	pointResolverAtBroker := func() {
		if err := os.WriteFile("/etc/resolv.conf", []byte("nameserver "+proxyIP+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if upstream {
		// With the key, the broker does not need this machine's resolver, so the order is free.
		server := net.JoinHostPort(sh(t, `awk '/^nameserver/ {print $2; exit}' /etc/resolv.conf`), "53")
		config = strings.Replace(config, "dns:\n", "dns:\n  upstream: "+server+"\n", 1)
		pointResolverAtBroker()
	}
	broker := startBrokerProcess(t, config)

	// An open port means that the broker is ready.
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if conn, err := net.DialTimeout("tcp", net.JoinHostPort(proxyIP, "443"), time.Second); err == nil {
			conn.Close()
			break
		}
		select {
		case err := <-broker.exited:
			t.Fatalf("the broker stopped before it was ready: %v\n%s", err, broker.stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the broker was not ready after a minute\n%s", broker.stderr.String())
		}
	}
	wantLogins := int32(1)
	if !secrets {
		wantLogins = 0
	}
	if !strings.Contains(broker.stderr.String(), "The broker is ready") || m.logins.Load() != wantLogins {
		t.Errorf("start output %q, logins %d, want %d", broker.stderr.String(), m.logins.Load(), wantLogins)
	}

	// From here, what the broker leaves to its operator. First the CA, then the resolver. With no
	// dns.upstream, the broker must start before the resolver points at it: it keeps the machine's real
	// DNS server for its own lookups.
	if secrets {
		sh(t, "cp "+files.CACert+" /usr/local/share/ca-certificates/infisical-broker.crt && update-ca-certificates")
	} else if _, err := os.Stat(files.CACert); err == nil {
		t.Error("the broker made a CA for a config that decrypts no host")
	}
	if docker && os.Getenv("BROKER_TEST_DOCKER_AUTH") == "1" {
		// The Docker daemon reads the system CAs once, so it needs a restart to trust the broker's.
		sh(t, `kill "$(cat /var/run/docker.pid)"; while [ -e /var/run/docker.pid ]; do sleep 0.2; done
			(dockerd >/var/log/dockerd.log 2>&1 &); for i in $(seq 1 60); do docker info >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1`)
	}
	if !upstream {
		pointResolverAtBroker()
	}

	curl := func(args ...string) (string, error) {
		out, err := exec.Command("curl", append([]string{"-sS", "--max-time", "20"}, args...)...).CombinedOutput()
		return string(out), err
	}
	status := func(args ...string) string {
		out, _ := curl(append([]string{"-o", "/dev/null", "-w", "%{http_code}"}, args...)...)
		return out
	}

	// The system resolver sends every name to the broker, and the broker reaches the real host by name.
	if out, err := curl("-o", "/dev/null", "-w", "%{remote_ip}", "https://example.com/"); err != nil || out != proxyIP {
		t.Errorf("curl connected to %q for an open host, want the broker at %s: %v", out, proxyIP, err)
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
	// A false server name sent straight to the broker's address reaches the real host of that name.
	if out, err := curl("--resolve", "example.com:443:"+proxyIP, "https://example.com/"); err != nil || !strings.Contains(out, "Example Domain") {
		t.Errorf("the broker did not connect by name: %v: %s", err, out)
	}
	// The broker has two ports. Every name is at the broker, so a name on another port fails at once.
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
		if os.Getenv("BROKER_TEST_DOCKER_AUTH") == "1" {
			// No docker login ran. Docker Hub can only refuse the credentials if the broker set them on the
			// daemon's anonymous token request, and the daemon trusts the broker's CA.
			out, err := exec.Command("docker", "pull", "-q", "busybox:1.36").CombinedOutput()
			if err == nil || !strings.Contains(string(out), "unauthorized") {
				t.Errorf("Docker Hub did not refuse the wrong credentials: %v: %s", err, out)
			}
		} else {
			if out, err := exec.Command("docker", "pull", "-q", "busybox:1.36").CombinedOutput(); err != nil {
				t.Errorf("the Docker daemon could not pull through the broker: %v: %s", err, out)
			}
			sh(t, "docker network create broker-test >/dev/null")
			// The default bridge gets the machine's resolver file. A user network has Docker's own DNS
			// server, which asks the machine's resolver.
			for _, network := range []string{"bridge", "broker-test"} {
				inContainer := func(url string) ([]byte, error) {
					return exec.Command("docker", "run", "--rm", "--network", network, "busybox:1.36", "wget", "-q", "-T", "15", "-O", "-", url).CombinedOutput()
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
	if log := broker.stdout.String(); strings.Contains(log, "start-secret") || !strings.Contains(log, `"action":"allow"`) || !strings.Contains(log, `"action":"deny"`) || strings.Contains(log, `"action":"replace"`) != secrets {
		t.Errorf("the decision log: %.2000s", log)
	}

	// With no dns.upstream, a second broker has no real DNS server to keep: the machine's resolver names
	// only the first one.
	if !upstream {
		second := startBrokerProcess(t, config)
		select {
		case <-second.exited:
			if !strings.Contains(second.stderr.String(), "already points at the broker") {
				t.Errorf("the second start failed with %q, want it to name the resolver", second.stderr.String())
			}
		case <-time.After(30 * time.Second):
			t.Error("a broker started while the machine's resolver points at the broker")
		}
		if m.logins.Load() != wantLogins {
			t.Errorf("the second start logged in: %d logins", m.logins.Load())
		}
	}

	if err := broker.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-broker.exited:
		if err != nil {
			t.Errorf("the broker did not stop cleanly: %v\n%s", err, broker.stderr.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the broker did not stop on SIGTERM")
	}

	// A restart while the machine's resolver points at the broker, with the same CA. It works with
	// dns.upstream, and on a machine with systemd-resolved, where another file holds the real DNS servers.
	if !upstream {
		sh(t, "mkdir -p /run/systemd/resolve")
		if err := os.WriteFile("/run/systemd/resolve/resolv.conf", machineResolver, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	restarted := startBrokerProcess(t, config)
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if conn, err := net.DialTimeout("tcp", net.JoinHostPort(proxyIP, "443"), time.Second); err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the broker did not start again\n%s", restarted.stderr.String())
		}
	}
	if out, err := curl("https://example.com/"); err != nil || !strings.Contains(out, "Example Domain") {
		t.Errorf("after the restart, an open host failed: %v: %s", err, out)
	}
	if secrets {
		if out, err := curl("https://postman-echo.com/headers"); err != nil || strings.Count(out, "start-secret") != 2 {
			t.Errorf("after the restart, the client refused the broker's certificate or got no secret: %v: %s", err, out)
		}
	}
}
