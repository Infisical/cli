package diagnostics

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Infisical/infisical-merge/packages/util"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/http/httpproxy"
)

type CheckResult string

const (
	CheckPass CheckResult = "pass"
	CheckWarn CheckResult = "warn"
	CheckFail CheckResult = "fail"
	CheckSkip CheckResult = "skip"
)

const (
	DefaultRelaySSHPort  = 2222
	checkTimeout         = 5 * time.Second
	clockSkewWarnSeconds = 30
	// Infisical's connection certificates last 5 minutes and allow 2 minutes of skew each way.
	clockBehindFailSeconds = 2 * 60
	clockAheadFailSeconds  = 7 * 60
	// Certificates last a day and renew every 6 hours, so a healthy gateway always has more than this left.
	certExpiryWarnWindow = 12 * time.Hour
)

type Check struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Result     CheckResult `json:"result"`
	Detail     string      `json:"detail,omitempty"`
	Hint       string      `json:"hint,omitempty"`
	Kind       FailureKind `json:"kind,omitempty"`
	DurationMs int64       `json:"durationMs"`
}

type DoctorInput struct {
	APIURL         string
	APIURLSource   string
	RelayHost      string
	RelaySSHPort   int
	RequestedName  string
	Running        *StatusResponse
	RunningErr     string
	UnreadablePath string
}

type DoctorSummary struct {
	Passed   int `json:"passed"`
	Warnings int `json:"warnings"`
	Failed   int `json:"failed"`
	Skipped  int `json:"skipped"`
}

type DoctorReport struct {
	GeneratedAt time.Time     `json:"generatedAt"`
	APIURL      string        `json:"apiUrl"`
	Gateway     string        `json:"gateway,omitempty"`
	Summary     DoctorSummary `json:"summary"`
	Checks      []Check       `json:"checks"`
}

func (r DoctorReport) summarize() DoctorSummary {
	var s DoctorSummary
	for _, c := range r.Checks {
		switch c.Result {
		case CheckPass:
			s.Passed++
		case CheckWarn:
			s.Warnings++
		case CheckFail:
			s.Failed++
		case CheckSkip:
			s.Skipped++
		}
	}
	return s
}

func (r DoctorReport) Failed() bool {
	for _, c := range r.Checks {
		if c.Result == CheckFail {
			return true
		}
	}
	return false
}

func RunDoctor(ctx context.Context, in DoctorInput) (report DoctorReport) {
	report = DoctorReport{GeneratedAt: time.Now().UTC(), APIURL: in.APIURL}
	if in.Running != nil {
		report.Gateway = in.Running.Gateway.Name
	}
	defer func() { report.Summary = report.summarize() }()
	add := func(c Check) { report.Checks = append(report.Checks, c) }

	add(checkRunning(in))

	apiURL, err := url.Parse(strings.TrimSuffix(in.APIURL, "/"))
	if err != nil || apiURL.Host == "" {
		add(Check{ID: "infisical_url", Name: "Infisical URL", Result: CheckFail, Detail: fmt.Sprintf("%q is not a valid URL", in.APIURL), Hint: "Pass the instance URL with --domain, for example https://app.infisical.com."})
	} else {
		urlCheck := Check{ID: "infisical_url", Name: "Infisical URL", Result: CheckPass, Detail: "Checking " + in.APIURL}
		if in.APIURLSource != "" {
			urlCheck.Detail += ", from " + in.APIURLSource
		}
		add(urlCheck)
		proxyURL := proxyFor(apiURL)
		add(checkProxy(proxyURL))
		apiHost, apiPort := hostPort(apiURL)
		reachable := true
		if proxyURL != nil {
			add(skipped("infisical_dns", "Infisical DNS", "Requests go through the proxy, which resolves the name."))
		} else {
			dnsCheck := checkDNS(ctx, "infisical_dns", "Infisical DNS", apiHost)
			add(dnsCheck)
			reachable = dnsCheck.Result == CheckPass
			if reachable {
				tcpCheck := checkTCP(ctx, "infisical_tcp", "Infisical TCP", apiHost, apiPort, hopTCP)
				add(tcpCheck)
				reachable = tcpCheck.Result == CheckPass
			}
			if reachable && apiURL.Scheme == "https" {
				add(checkTLS(ctx, apiHost, apiPort))
			}
		}
		if reachable {
			apiCheck, skew := checkAPI(ctx, apiURL)
			add(apiCheck)
			add(checkClockSkew(skew))
		} else {
			add(skipped("infisical_api", "Infisical API", "Infisical is unreachable from this host."))
		}
	}

	if in.Running != nil {
		add(checkGatewayAPI(in.Running))
		add(checkInfisicalProbe(in.Running))
	}

	relayHost, relayPort := in.RelayHost, in.RelaySSHPort
	if relayHost == "" && in.Running != nil {
		relayHost, relayPort = in.Running.Gateway.RelayHost, in.Running.Gateway.RelaySSHPort
	}
	if relayPort == 0 {
		relayPort = DefaultRelaySSHPort
	}
	if host, port, splitErr := net.SplitHostPort(relayHost); splitErr == nil {
		relayHost = host
		if p, convErr := strconv.Atoi(port); convErr == nil {
			relayPort = p
		}
	}

	switch {
	case relayHost != "":
		relayDNS := checkDNS(ctx, "relay_dns", "Relay DNS", relayHost)
		add(relayDNS)
		if relayDNS.Result == CheckPass {
			relayTCP := checkTCP(ctx, "relay_tcp", "Relay TCP", relayHost, relayPort, hopGatewayToRelay)
			add(relayTCP)
			if relayTCP.Result == CheckPass {
				add(checkSSH(ctx, relayHost, relayPort))
			}
		}
		if in.Running != nil {
			add(checkRunningTransport("gateway_relay", "Gateway to relay", in.Running.Status.Transports[TransportRelay], hopGatewayToRelay))
		}
	case in.Running != nil && in.Running.Gateway.ListenAddress != "":
		add(Check{ID: "relay_dns", Name: "Relay", Result: CheckSkip, Detail: "This gateway accepts direct connections and has no relay."})
	case in.Running != nil:
		add(Check{ID: "relay_dns", Name: "Relay", Result: CheckSkip, Detail: "The running gateway has no relay assigned yet.", Hint: "Check the Gateway to Infisical result: the gateway gets its relay when it registers."})
	default:
		add(Check{ID: "relay_dns", Name: "Relay", Result: CheckSkip, Detail: "No relay host to check.", Hint: "Pass --relay-host, or run this on the host of a running gateway."})
	}

	if in.Running != nil && in.Running.Gateway.ListenAddress != "" {
		add(checkDirectListener(in.Running.Gateway))
		if c, mismatch := checkBindPort(in.Running.Gateway); mismatch {
			add(c)
		}
	}

	if in.Running != nil {
		add(checkCertExpiry("server_certificate", "Gateway certificate", in.Running.Gateway.ServerCertificateNotAfter))
		if in.Running.Gateway.RelaySSHCertificateNotAfter != nil {
			add(checkCertExpiry("relay_certificate", "Relay SSH certificate", in.Running.Gateway.RelaySSHCertificateNotAfter))
		}
	}

	return report
}

func checkRunning(in DoctorInput) Check {
	running := in.Running
	c := Check{ID: "gateway_running", Name: "Gateway process"}
	if running == nil && in.UnreadablePath != "" {
		c.Result = CheckWarn
		c.Detail = fmt.Sprintf("Can't read %s as this user, so the running gateway's status is unknown.", in.UnreadablePath)
		c.Hint = "Run doctor with sudo to see the running gateway."
		return c
	}
	if running == nil {
		c.Result = CheckSkip
		c.Detail = "No running gateway found on this host, so only network checks ran."
		c.Hint = "Run this on the gateway's host, or inside its container."
		if in.RequestedName != "" {
			c.Result = CheckWarn
			c.Detail = "No running gateway with that name found on this host"
			if shown := displayName(in.RequestedName); shown != "" {
				c.Detail = fmt.Sprintf("No running gateway named %s found on this host", shown)
			}
			c.Hint = "Check that the gateway is running and that the name matches the one it was started with. If you updated Infisical while this gateway was running, restart the gateway so doctor can read its status."
		}
		if in.RunningErr != "" {
			c.Detail += " (" + in.RunningErr + ")."
		} else {
			c.Detail += "."
		}
		return c
	}
	c.Result = CheckPass
	c.Detail = fmt.Sprintf("%s (%s, %s/%s, %s) up %s", running.Gateway.Name, running.Gateway.CLIVersion, running.Status.OS, running.Status.Arch, running.Status.DeployMode, (time.Duration(running.Status.UptimeSeconds) * time.Second).String())
	if r := running.Resources; r != nil {
		c.Detail += fmt.Sprintf(", using %d MB of memory, with %s and %s", r.MemoryBytes/(1024*1024), countOf(int(r.RelayConnections+r.DirectConnections), "open connection"), countOf(r.PAMSessions, "PAM session"))
	}
	return c
}

func proxyFor(target *url.URL) *url.URL {
	// Read fresh: http.ProxyFromEnvironment caches the environment of its first call.
	proxyURL, err := httpproxy.FromEnvironment().ProxyFunc()(target)
	if err != nil {
		return nil
	}
	return proxyURL
}

func checkProxy(proxyURL *url.URL) Check {
	c := Check{ID: "proxy", Name: "HTTP proxy", Result: CheckPass}
	if proxyURL == nil {
		c.Detail = "No proxy configured for Infisical."
		return c
	}
	c.Detail = fmt.Sprintf("Requests to Infisical go through %s.", RedactProxyURL(proxyURL.String()))
	return c
}

func hostPort(u *url.URL) (string, int) {
	port := u.Port()
	if port == "" {
		if u.Scheme == "http" {
			return u.Hostname(), 80
		}
		return u.Hostname(), 443
	}
	p, _ := strconv.Atoi(port)
	return u.Hostname(), p
}

func timed(c *Check, start time.Time) {
	c.DurationMs = time.Since(start).Milliseconds()
}

func checkDNS(ctx context.Context, id, name, host string) (c Check) {
	c = Check{ID: id, Name: name}
	start := time.Now()
	defer timed(&c, start)

	if net.ParseIP(host) != nil {
		c.Result = CheckPass
		c.Detail = host + " is an IP address."
		return c
	}
	lookupCtx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(lookupCtx, host)
	if err != nil {
		return failed(c, err, hopDNS, host)
	}
	c.Result = CheckPass
	c.Detail = fmt.Sprintf("%s resolves to %s", host, strings.Join(addrs, ", "))
	return c
}

func skipped(id, name, detail string) Check {
	return Check{ID: id, Name: name, Result: CheckSkip, Detail: detail}
}

func checkTCP(ctx context.Context, id, name, host string, port int, h hop) (c Check) {
	c = Check{ID: id, Name: name}
	start := time.Now()
	defer timed(&c, start)

	address := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := net.Dialer{Timeout: checkTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return failed(c, err, h, address)
	}
	_ = conn.Close()
	c.Result = CheckPass
	c.Detail = fmt.Sprintf("Connected to %s in %dms", address, time.Since(start).Milliseconds())
	return c
}

func checkTLS(ctx context.Context, host string, port int) (c Check) {
	c = Check{ID: "infisical_tls", Name: "Infisical TLS"}
	start := time.Now()
	defer timed(&c, start)

	address := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: checkTimeout}, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		c = failed(c, err, hopTLS, address)
		if issuer := peekIssuer(ctx, host, address); issuer != "" {
			c.Detail = strings.TrimSuffix(c.Detail, ".") + fmt.Sprintf(". The certificate presented was issued by %q.", issuer)
		}
		return c
	}
	defer conn.Close()

	state := conn.(*tls.Conn).ConnectionState()
	c.Result = CheckPass
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		c.Detail = fmt.Sprintf("Trusted certificate for %s issued by %q, valid until %s", host, cert.Issuer.CommonName, cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return c
}

// peekIssuer reads the presented certificate without trusting it, to name a TLS-inspecting proxy.
func peekIssuer(ctx context.Context, host, address string) string {
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: checkTimeout}, Config: &tls.Config{ServerName: host, InsecureSkipVerify: true}} //nolint:gosec
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return ""
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return ""
	}
	if certs[0].Issuer.CommonName != "" {
		return certs[0].Issuer.CommonName
	}
	return certs[0].Issuer.String()
}

func checkAPI(ctx context.Context, apiURL *url.URL) (c Check, skew *time.Duration) {
	c = Check{ID: "infisical_api", Name: "Infisical API"}
	start := time.Now()
	defer timed(&c, start)

	client, err := util.GetRestyClientWithPolicy(util.RetryPolicy{})
	if err != nil {
		// The parse error quotes the whole variable, header values included.
		c = failed(c, errors.New("invalid INFISICAL_CUSTOM_HEADERS configuration"), hopAPI, apiURL.Host)
		c.Hint = "INFISICAL_CUSTOM_HEADERS isn't valid. Use space-separated key=value pairs, such as X-Header=value."
		return c, nil
	}
	client.SetTimeout(2 * checkTimeout)

	statusURL := apiURL.String() + "/status"
	requestStart := time.Now()
	resp, err := client.R().SetContext(ctx).Get(statusURL)
	if err != nil {
		return failed(c, err, hopAPI, apiURL.Host), nil
	}
	elapsed := time.Since(requestStart)

	if serverDate, parseErr := http.ParseTime(resp.Header().Get("Date")); parseErr == nil {
		// The Date header has one-second resolution, so compare against the middle of the request.
		midpoint := requestStart.Add(elapsed / 2)
		value := midpoint.Sub(serverDate)
		skew = &value
	}

	if resp.IsError() {
		c.Result = CheckFail
		c.Kind = FailureKindHTTPStatus
		c.Detail = fmt.Sprintf("GET %s returned %s", statusURL, resp.Status())
		c.Hint = "Something between this host and Infisical answered with an error. Check that --domain points at your Infisical instance and that no proxy or firewall rewrites the request."
		return c, skew
	}
	c.Result = CheckPass
	c.Detail = fmt.Sprintf("GET %s returned %s in %dms", statusURL, resp.Status(), elapsed.Milliseconds())
	return c, skew
}

func checkClockSkew(skew *time.Duration) Check {
	c := Check{ID: "clock_skew", Name: "Clock"}
	if skew == nil {
		c.Result = CheckSkip
		c.Detail = "Infisical's time could not be read."
		return c
	}
	seconds := int64(skew.Round(time.Second) / time.Second)
	abs := seconds
	if abs < 0 {
		abs = -abs
	}
	direction := "ahead of"
	if seconds < 0 {
		direction = "behind"
	}
	if abs < clockSkewWarnSeconds {
		c.Result = CheckPass
		c.Detail = fmt.Sprintf("Within %ds of Infisical's clock.", clockSkewWarnSeconds)
		return c
	}
	c.Result = CheckWarn
	c.Kind = FailureKindClockSkew
	c.Detail = fmt.Sprintf("This host's clock is %ds %s Infisical's.", abs, direction)
	c.Hint = hints[FailureKindClockSkew]
	if (seconds < 0 && abs >= clockBehindFailSeconds) || (seconds > 0 && abs >= clockAheadFailSeconds) {
		c.Result = CheckFail
		c.Detail += " That is too far off for the gateway to accept Infisical's connections."
	}
	return c
}

func checkSSH(ctx context.Context, host string, port int) (c Check) {
	c = Check{ID: "relay_ssh", Name: "Relay SSH handshake"}
	start := time.Now()
	defer timed(&c, start)

	address := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := net.Dialer{Timeout: checkTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return failed(c, err, hopTCP, address)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(checkTimeout))

	var serverVersion string
	config := &ssh.ClientConfig{
		User: "infisical-gateway-doctor",
		HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error {
			return nil
		},
		BannerCallback: func(string) error { return nil },
		Timeout:        checkTimeout,
	}
	sshConn, _, _, err := ssh.NewClientConn(conn, address, config)
	if sshConn != nil {
		serverVersion = string(sshConn.ServerVersion())
		_ = sshConn.Close()
	}
	// No credentials are offered, so reaching the authentication step proves the relay speaks SSH.
	var authErr *ssh.ServerAuthError
	if err == nil || errors.As(err, &authErr) || strings.Contains(err.Error(), "unable to authenticate") {
		c.Result = CheckPass
		c.Detail = fmt.Sprintf("%s completed the SSH handshake in %dms", address, time.Since(start).Milliseconds())
		if serverVersion != "" {
			c.Detail += " (" + serverVersion + ")"
		}
		return c
	}
	return failed(c, err, hopSSH, address)
}

func checkRunningTransport(id, name string, state TransportState, hop hop) Check {
	c := Check{ID: id, Name: name}
	switch {
	case state.Connected:
		c.Result = CheckPass
		c.Detail = "Connected, as reported by the running gateway."
		if state.LastConnectedAt != nil {
			c.Detail = fmt.Sprintf("Connected since %s, as reported by the running gateway.", state.LastConnectedAt.Format(time.RFC3339))
		}
	case state.LastError != nil:
		c.Result = CheckFail
		c.Kind = state.LastError.Kind
		c.Detail = fmt.Sprintf("Not connected. Last error at %s: %s", state.LastError.At.Format(time.RFC3339), state.LastError.Message)
		c.Hint = hintFor(state.LastError.Kind, hop)
	default:
		c.Result = CheckWarn
		c.Detail = "Not connected yet, and the gateway has reported no error."
	}
	return c
}

func checkGatewayAPI(running *StatusResponse) Check {
	c := checkRunningTransport("gateway_api", "Gateway to Infisical", running.Status.Transports[TransportAPI], hopGatewayToInfisical)
	last := running.LastHeartbeat
	// A 400 means Infisical knows the gateway but couldn't connect back, which the Infisical to gateway check reports.
	if c.Result != CheckPass || last == nil || last.StatusCode < 400 || last.StatusCode == http.StatusBadRequest {
		return c
	}
	c.Detail = fmt.Sprintf("Infisical answered, but rejected the gateway's heartbeat at %s with status %d", last.At.Format(time.RFC3339), last.StatusCode)
	if last.Message != "" {
		c.Detail += ": " + last.Message
	}
	switch last.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
		c.Result = CheckFail
		c.Hint = "The gateway was deleted or its identity was revoked. Check that it still exists in Infisical, then enroll it again."
	default:
		c.Result = CheckWarn
		c.Hint = "The gateway keeps retrying. If this continues, check the Infisical instance's status and logs."
	}
	return c
}

func checkInfisicalProbe(running *StatusResponse) Check {
	c := Check{ID: "infisical_to_gateway", Name: "Infisical to gateway"}
	probeErr := running.Status.InfisicalProbeError
	last := running.LastHeartbeat
	switch {
	case last != nil && last.StatusCode != http.StatusOK && last.StatusCode != http.StatusBadRequest:
		c.Result = CheckSkip
		c.Detail = "The last heartbeat wasn't accepted, so this can't be checked right now."
	case probeErr != nil:
		c.Result = CheckFail
		c.Detail = fmt.Sprintf("At %s Infisical could not connect back to this gateway: %s", probeErr.At.Format(time.RFC3339), probeErr.Message)
		c.Hint = "This host can reach Infisical, but Infisical cannot reach the gateway."
		if running.Gateway.ListenAddress != "" {
			c.Hint += fmt.Sprintf(" Allow inbound connections from Infisical to %s, and check that the address resolves and routes to this host from Infisical.", running.Gateway.ListenAddress)
		} else {
			c.Hint += " Check the Gateway to relay result, and that Infisical can reach the relay."
		}
	case running.HeartbeatAcceptedAt != nil && time.Since(*running.HeartbeatAcceptedAt) > heartbeatFreshFor:
		c.Result = CheckWarn
		c.Detail = fmt.Sprintf("Infisical last accepted the gateway's heartbeat at %s, too long ago to tell whether it can still connect back.", running.HeartbeatAcceptedAt.Format(time.RFC3339))
		c.Hint = "Check the Gateway to Infisical result."
	case running.HeartbeatAcceptedAt != nil:
		c.Result = CheckPass
		c.Detail = fmt.Sprintf("Infisical accepted the gateway's heartbeat at %s, so it could connect back.", running.HeartbeatAcceptedAt.Format(time.RFC3339))
	default:
		c.Result = CheckSkip
		c.Detail = "Infisical has not accepted a heartbeat from the gateway yet."
	}
	return c
}

func checkBindPort(info GatewayInfo) (Check, bool) {
	_, advertised, err1 := net.SplitHostPort(info.ListenAddress)
	_, bound, err2 := net.SplitHostPort(info.BindAddress)
	if err1 != nil || err2 != nil || info.BindAddress == "" || advertised == bound {
		return Check{}, false
	}
	return Check{ID: "direct_bind_port", Name: "Direct listen port", Result: CheckWarn,
		Detail: fmt.Sprintf("Infisical dials port %s (--listen-address) but the gateway listens on port %s (--bind).", advertised, bound),
		Hint:   "Unless a load balancer or port forward maps one port to the other, use the same port in both flags."}, true
}

func checkDirectListener(info GatewayInfo) Check {
	c := Check{ID: "direct_listener", Name: "Direct listener"}
	if info.DirectListening {
		c.Result = CheckPass
		c.Detail = fmt.Sprintf("Listening for direct connections, advertised to Infisical as %s.", info.ListenAddress)
		return c
	}
	c.Result = CheckFail
	c.Detail = fmt.Sprintf("Not listening, although started with --listen-address %s.", info.ListenAddress)
	c.Hint = "Check the gateway's logs for a bind error, such as the port being in use or needing privileges."
	return c
}

func checkCertExpiry(id, name string, notAfter *time.Time) Check {
	c := Check{ID: id, Name: name}
	if notAfter == nil {
		c.Result = CheckSkip
		c.Detail = "The gateway has no certificate yet."
		return c
	}
	remaining := time.Until(*notAfter)
	switch {
	case remaining <= 0:
		c.Result = CheckFail
		c.Kind = FailureKindCertExpired
		c.Detail = fmt.Sprintf("Expired at %s.", notAfter.UTC().Format(time.RFC3339))
		c.Hint = hints[FailureKindCertExpired]
	case remaining < certExpiryWarnWindow:
		c.Result = CheckWarn
		c.Detail = fmt.Sprintf("Expires at %s.", notAfter.UTC().Format(time.RFC3339))
		c.Hint = "The gateway renews it automatically. If renewal keeps failing, check the Gateway to Infisical result."
	default:
		c.Result = CheckPass
		c.Detail = fmt.Sprintf("Valid until %s.", notAfter.UTC().Format(time.RFC3339))
	}
	return c
}

func failed(c Check, err error, h hop, target string) Check {
	c.Result = CheckFail
	c.Kind = Classify(err)
	c.Detail = err.Error()
	c.Hint = hintFor(c.Kind, h)
	if c.Hint == "" {
		c.Hint = fmt.Sprintf("Check that this host can reach %s.", target)
	}
	return c
}

// A name typed on the command line can be a pasted secret, so only a plain gateway name is echoed.
func displayName(name string) string {
	if len(name) == 0 || len(name) > 64 {
		return ""
	}
	for _, r := range name {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
			return ""
		}
	}
	return fmt.Sprintf("%q", name)
}

func countOf(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
