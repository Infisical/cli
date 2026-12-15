package broker

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The integration tests run the real `infisical ci-broker start`, which rewrites the firewall and removes
// sudo. So they only run when asked, as root, in a machine that is thrown away afterwards.
// .github/scripts/broker-firewall-test.sh runs them that way, in a container that has a Docker daemon.
//
// Nothing here talks to a real Infisical: GitHub's OIDC endpoint and the Infisical API are servers in this
// test. The tests do need the internet, for the hosts that the job opens.

var integrationSecrets = map[string]string{"KEY": "integration-secret", "DOCKER_USER": "infisical-broker-test", "DOCKER_PASSWORD": "wrong-password"}

// BROKER_TEST_WARN=1 runs in warn mode, which shows the hosts a job needs. BROKER_TEST_DOCKER_AUTH=1 adds a
// Docker Hub mapping with a wrong password, to prove the header reaches the token endpoint.
// BROKER_TEST_FIREWALL_ONLY=1 runs a config with no secrets block, for a job that has no OIDC permission.
func integrationConfig(infisicalURL string) string {
	config := fmt.Sprintf(`
version: 1
allowedHosts:
  warn: %v
  domains:
    - example.com
    - registry-1.docker.io
    - auth.docker.io
    # Docker Hub serves image layers from a CDN host that differs by region. Warn mode shows which one.
    - production.cloudfront.docker.com
    - production.cloudflare.docker.com
    - "*.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com"
`, os.Getenv("BROKER_TEST_WARN") == "1")
	if firewallOnly() {
		return config
	}
	config += fmt.Sprintf(`secrets:
  infisical:
    domain: %s
    projectId: integration-project
    environment: integration
    auth:
      method: oidc
      oidc:
        identityId: integration-identity
        audience: integration-audience
  mappings:
    - source:
        key: /ci/KEY
      replace:
        headers: [X-Broker-Test, X-Broker-Second]
      rules:
        - domain: postman-echo.com
          methods: [GET]
          paths: [/headers]
`, infisicalURL)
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

func firewallOnly() bool { return os.Getenv("BROKER_TEST_FIREWALL_ONLY") == "1" }

type mocks struct {
	oidcURL      string
	infisicalURL string
	logins       atomic.Int32
}

// startMocks stands in for GitHub's OIDC token endpoint and for the Infisical API. Each refuses a request
// that the real one would refuse, so a pass shows that `start` sent the right credentials to each.
func startMocks(t *testing.T) *mocks {
	m := &mocks{}
	oidc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer runtime-token" || r.URL.Query().Get("audience") != "integration-audience" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"value": "mock-jwt"})
	}))
	t.Cleanup(oidc.Close)

	api := http.NewServeMux()
	api.HandleFunc("/api/v1/auth/oidc-auth/login", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ IdentityID, JWT string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if body.IdentityID != "integration-identity" || body.JWT != "mock-jwt" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"statusCode":401,"error":"UnauthorizedError","message":"Access denied"}`)
			return
		}
		m.logins.Add(1)
		fmt.Fprint(w, `{"accessToken":"mock-access-token","expiresIn":7200,"accessTokenMaxTTL":7200,"tokenType":"Bearer"}`)
	})
	api.HandleFunc("/api/v4/secrets/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/api/v4/secrets/")
		value, found := integrationSecrets[name]
		query := r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer mock-access-token" || !found || query.Get("secretPath") != "/ci" ||
			query.Get("projectId") != "integration-project" || query.Get("environment") != "integration" {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"statusCode":404,"error":"NotFound","message":"Secret not found"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"secret": map[string]string{"secretKey": name, "secretValue": value, "secretPath": "/ci"}})
	})
	infisical := httptest.NewServer(api)
	t.Cleanup(infisical.Close)
	m.oidcURL, m.infisicalURL = oidc.URL, infisical.URL
	return m
}

// runStart runs the real command as a first job step would, with the variables the Actions runner sets.
func runStart(t *testing.T, m *mocks) (string, error) {
	binary, err := exec.LookPath("infisical")
	if err != nil {
		t.Fatal("the integration test needs the infisical binary in PATH")
	}
	configFile := filepath.Join(t.TempDir(), "ci-broker.yaml")
	if err := os.WriteFile(configFile, []byte(integrationConfig(m.infisicalURL)), 0o644); err != nil {
		t.Fatal(err)
	}
	start := exec.Command(binary, "ci-broker", "start", "--config", configFile, "--telemetry=false")
	start.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "GITHUB_ACTIONS=true", "GITHUB_EVENT_NAME=push"}
	// A job with no id-token permission has no token endpoint. A firewall-only start must not need one.
	if !firewallOnly() {
		start.Env = append(start.Env, "ACTIONS_ID_TOKEN_REQUEST_URL="+m.oidcURL+"/token?api-version=2.0", "ACTIONS_ID_TOKEN_REQUEST_TOKEN=runtime-token")
	}
	out, err := start.CombinedOutput()
	return string(out), err
}

func requireThrowawayMachine(t *testing.T) {
	if os.Getenv("INFISICAL_CI_BROKER_INTEGRATION") != "1" {
		t.Skip("set INFISICAL_CI_BROKER_INTEGRATION=1 and run as root in a throwaway container")
	}
	// A skip here would let a CI job that asked for this test pass without it.
	if os.Geteuid() != 0 {
		t.Fatal("the integration test needs root")
	}
}

func dnsProbe(name string, id uint16) []byte {
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	_ = builder.StartQuestions()
	_ = builder.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	query, _ := builder.Finish()
	return query
}

// staleFlowAnswers looks for a way around the DNS filter. Each lookup of an open name makes the broker ask
// the real resolver from a fresh local port, and the kernel keeps that flow for 30 seconds after the broker
// closes its socket. So this asks about a CLOSED name from every local port, straight at the real resolver.
// The filter refuses a closed name; any other answer came from the real resolver, past the filter.
func staleFlowAnswers(upstream string) (past, refused int64) {
	resolver, _ := net.ResolveUDPAddr("udp4", upstream)
	var wg sync.WaitGroup
	slots := make(chan struct{}, 30)
	for i := 0; i < 300; i++ {
		wg.Add(1)
		slots <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-slots }()
			conn, err := net.DialUDP("udp4", nil, resolver)
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = conn.Write(dnsProbe("example.com.", uint16(i)))
			_, _ = conn.Read(make([]byte, 1500))
		}(i)
	}
	wg.Wait()

	var low, high int
	ports, _ := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	fmt.Sscanf(string(ports), "%d %d", &low, &high)
	query := dnsProbe("www.wikipedia.org.", 4242)
	for port := low; port <= high; port++ {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: port})
		if err != nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer conn.Close()
			_, _ = conn.WriteToUDP(query, resolver)
			_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
			buf := make([]byte, 1500)
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var parser dnsmessage.Parser
			if header, err := parser.Start(buf[:n]); err == nil && header.RCode == dnsmessage.RCodeRefused {
				atomic.AddInt64(&refused, 1)
			} else {
				atomic.AddInt64(&past, 1)
			}
		}()
	}
	wg.Wait()
	return past, refused
}

func TestRunnerIntegration(t *testing.T) {
	requireThrowawayMachine(t)
	m := startMocks(t)
	out, err := runStart(t, m)
	if err != nil {
		daemonLog, _ := os.ReadFile(LogPath)
		t.Fatalf("start failed: %v\n%s\ndaemon log:\n%s", err, out, daemonLog)
	}
	warn, secrets := os.Getenv("BROKER_TEST_WARN") == "1", !firewallOnly()
	wantLogins := int32(1)
	if !secrets {
		wantLogins = 0
	}
	if !strings.Contains(out, "The CI broker is running") || m.logins.Load() != wantLogins {
		t.Errorf("start output %q, logins %d, want %d", out, m.logins.Load(), wantLogins)
	}

	// curl runs as root here: the rules exempt only the broker's user, so root is filtered like the job.
	curl := func(args ...string) (string, error) {
		out, err := exec.Command("curl", append([]string{"-sS", "--max-time", "20"}, args...)...).CombinedOutput()
		return string(out), err
	}

	if out, err := curl("https://example.com/"); err != nil || !strings.Contains(out, "Example Domain") {
		t.Errorf("an open host failed: %v: %s", err, out)
	}
	// A false server name sent to another address must reach the real host, with the real certificate.
	if out, err := curl("--resolve", "example.com:443:1.1.1.1", "https://example.com/"); err != nil || !strings.Contains(out, "Example Domain") {
		t.Errorf("the broker did not connect by name: %v: %s", err, out)
	}
	started := time.Now()
	if out, err := curl("http://1.1.1.1:8080/"); err == nil || time.Since(started) > 5*time.Second {
		t.Errorf("another port: err %v after %s, want a fast refusal: %.80s", err, time.Since(started), out)
	}
	status := func(args ...string) string {
		out, _ := curl(append([]string{"-o", "/dev/null", "-w", "%{http_code}"}, args...)...)
		return out
	}
	if secrets {
		// One mapping names two headers, so the secret is in the echo twice.
		if out, err := curl("https://postman-echo.com/headers"); err != nil || strings.Count(out, "integration-secret") != 2 {
			t.Errorf("the secret was not set on both headers of the request: %v: %s", err, out)
		}
		// The mapping names /headers. A plain prefix match would send the secret here too.
		if out, _ := curl("https://postman-echo.com/headers-of-another-kind"); strings.Contains(out, "integration-secret") {
			t.Errorf("the secret went to a path that only shares a prefix with the rule: %.200s", out)
		}
		// The mapping names GET. Another method gets no secret, in warn mode too.
		if out, _ := curl("-X", "POST", "https://postman-echo.com/headers"); strings.Contains(out, "integration-secret") {
			t.Errorf("the secret went out with a method the rule does not name: %.200s", out)
		}
		// A framework could run this GET as a DELETE, so a host with a method rule refuses it.
		if got := status("-H", "X-HTTP-Method-Override: DELETE", "https://postman-echo.com/headers"); got != "400" {
			t.Errorf("a request with a method override returned %q, want 400", got)
		}
	}

	if !warn {
		if out, err := curl("https://www.wikipedia.org/"); err == nil {
			t.Errorf("a closed host answered: %.80s", out)
		}
		if out, err := curl("--resolve", "www.wikipedia.org:443:1.1.1.1", "https://www.wikipedia.org/"); err == nil {
			t.Errorf("a closed host answered when its DNS lookup was skipped: %.80s", out)
		}
		if got := status("http://1.1.1.1/"); got != "403" {
			t.Errorf("plain HTTP to a raw address returned %q, want 403", got)
		}
		if exec.Command("getent", "ahostsv4", "www.wikipedia.org").Run() == nil {
			t.Error("a closed name resolved")
		}
		if secrets {
			if got := status("https://postman-echo.com/get"); got != "403" {
				t.Errorf("a path outside the mapping returned %q, want 403", got)
			}
			if got := status("-X", "POST", "https://postman-echo.com/headers"); got != "403" {
				t.Errorf("a method outside the mapping returned %q, want 403", got)
			}
		} else if out, err := curl("https://postman-echo.com/headers"); err == nil {
			t.Errorf("a host that the firewall-only config does not name answered: %.80s", out)
		}

		resolvConf, _ := os.ReadFile("/etc/resolv.conf")
		if past, refused := staleFlowAnswers(parseResolvConf(string(resolvConf))); past != 0 || refused == 0 {
			t.Errorf("%d questions about a closed name got past the DNS filter to the real resolver (%d were refused by the filter)", past, refused)
		}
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
		if !warn {
			if out, err := inContainer("https://www.wikipedia.org/"); err == nil {
				t.Errorf("a container reached a closed host: %.80s", out)
			}
		}
		if out, err := inContainer("http://1.1.1.1:8080/"); err == nil {
			t.Errorf("a container reached another port: %.80s", out)
		}
	}

	if sudoers, _ := os.ReadFile("/etc/sudoers"); string(sudoers) != "root ALL=(ALL:ALL) ALL\n" {
		t.Errorf("sudoers was not replaced: %q", sudoers)
	}

	// Last: the daemon stops, as it would if a job made it run out of memory. Another process can then take
	// its port, and the redirect would hand it the traffic of every process. Its answers must not get out.
	if err := exec.Command("pkill", "-9", "-u", brokerUser).Run(); err != nil {
		t.Fatalf("can't stop the daemon: %v", err)
	}
	var impostor net.Listener
	for deadline := time.Now().Add(5 * time.Second); impostor == nil; time.Sleep(100 * time.Millisecond) {
		if impostor, err = net.Listen("tcp4", fmt.Sprintf(":%d", DefaultPorts.HTTP)); err != nil && time.Now().After(deadline) {
			t.Fatalf("the daemon's port is still taken: %v", err)
		}
	}
	defer impostor.Close()
	go func() {
		_ = http.Serve(impostor, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "impostor") }))
	}()
	if out, _ := curl("--max-time", "5", "http://1.1.1.1/"); strings.Contains(out, "impostor") {
		t.Error("with the daemon stopped, another process answered on its port")
	}
	if out, err := curl("--max-time", "5", "https://example.com/"); err == nil {
		t.Errorf("with the daemon stopped, the network is open: %.80s", out)
	}
}

// The rules send container traffic by interface name. On a machine whose internet uplink has such a name,
// they would treat the uplink as a bridge, so `start` must refuse before it changes anything.
func TestStartRefusesABridgeUplink(t *testing.T) {
	requireThrowawayMachine(t)
	rename := `gw=$(ip -4 route show default | sed -n 's/.*via \([0-9.]*\).*/\1/p' | head -1)
ip link set eth0 down && ip link set eth0 name br-ext && ip link set br-ext up && ip route add default via "$gw" dev br-ext`
	if out, err := exec.Command("sh", "-c", rename).CombinedOutput(); err != nil {
		t.Fatalf("can't rename the uplink: %v: %s", err, out)
	}
	m := startMocks(t)
	out, err := runStart(t, m)
	if err == nil || !strings.Contains(out, "br-ext") {
		t.Fatalf("start on a machine with the uplink br-ext: err %v, output %q", err, out)
	}
	if exec.Command("iptables", "-w", "-S", "INFISICAL_FOUT").Run() == nil || exec.Command("iptables", "-w", "-S", "INFISICAL_IN").Run() == nil {
		t.Error("start refused, but it had already added rules")
	}
	if m.logins.Load() != 0 || exec.Command("pgrep", "-u", brokerUser).Run() == nil {
		t.Error("start refused, but it had already started the daemon")
	}
	// The refusal changes nothing, so the network still works.
	conn, err := net.DialTimeout("tcp4", "1.1.1.1:443", 6*time.Second)
	if err != nil {
		t.Fatalf("the network does not work after the refusal: %v", err)
	}
	conn.Close()
}
