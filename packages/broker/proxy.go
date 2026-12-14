package broker

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"

	"github.com/Infisical/infisical-merge/packages/agentproxy"
	"github.com/Infisical/infisical-merge/packages/agentvault"
)

const (
	actionAllow  = "allow"
	actionInject = "inject"
	actionDeny   = "deny"
	actionWarn   = "warn"
	actionError  = "error"

	helloTimeout = 10 * time.Second
	dialTimeout  = 30 * time.Second
)

type event struct {
	Time   string `json:"time"`
	Action string `json:"action"`
	Host   string `json:"host,omitempty"`
	Port   string `json:"port,omitempty"`
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
	Rule   string `json:"rule,omitempty"`
	Header string `json:"header,omitempty"`
	Reason string `json:"reason,omitempty"`
}

type eventLog struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *eventLog) write(e event) {
	e.Time = time.Now().UTC().Format(time.RFC3339)
	l.mu.Lock()
	defer l.mu.Unlock()
	_ = json.NewEncoder(l.w).Encode(e)
}

type rule struct {
	raw     string
	host    agentproxy.HostPattern
	path    string // a prefix that ends on a segment boundary; empty: every path
	hasPath bool   // the rule names a path, so the host is intercepted and its paths are judged
	header  string // empty: the rule only opens the host
	value   string
}

func newRule(raw string) rule {
	host, path, hasPath := splitRule(raw)
	pattern, _ := agentproxy.ParseHostPattern(host)
	return rule{raw: raw, host: pattern, path: path, hasPath: hasPath && path != ""}
}

// matchesPath compares the escaped path byte for byte, and only on a segment boundary: /v1/users covers
// /v1/users/7 and never /v1/users-export.
func (r *rule) matchesPath(escaped string) bool {
	if r.path == "" {
		return true
	}
	if !strings.HasPrefix(escaped, r.path) {
		return false
	}
	rest := escaped[len(r.path):]
	return rest == "" || rest[0] == '/'
}

type decision struct {
	action string
	allow  *rule
	inject []*rule
	host   string
	scheme string
}

type decisionKey struct{}

type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Server is the data plane. It decides from the TLS server name or the Host header only, never from the
// address the client connected to, so it works behind a redirect and behind a DNS answer alike.
type Server struct {
	rules []rule
	warn  bool
	// Warn mode lets a closed host through, but never this one: a step can get an OIDC token of its own,
	// and Infisical is the one place where that token is worth something.
	infisicalHost string
	ca            *agentproxy.LocalCA
	dial          DialFunc
	log           *eventLog
	proxy         *httputil.ReverseProxy
	https         *http.Server
	plain         *http.Server
	intercepted   chan net.Conn
}

// NewServer builds the rules from the config and the fetched secret values. upstreamTLS is nil outside tests.
func NewServer(cfg *Config, secrets map[string]string, dial DialFunc, upstreamTLS *tls.Config, logWriter io.Writer) (*Server, error) {
	ca, err := agentproxy.NewLocalCA()
	if err != nil {
		return nil, err
	}
	infisicalHost, err := cfg.infisicalHost()
	if err != nil {
		return nil, err
	}
	s := &Server{warn: cfg.Warn, infisicalHost: infisicalHost, ca: ca, dial: dial, log: &eventLog{w: logWriter}, intercepted: make(chan net.Conn)}

	for _, entry := range cfg.SecretMap {
		value, err := headerValue(entry.Header, secrets)
		if err != nil {
			return nil, err
		}
		r := newRule(entry.Host)
		r.header, r.value = entry.Header.Name, value
		s.rules = append(s.rules, r)
	}
	for _, host := range cfg.AllowedHosts {
		s.rules = append(s.rules, newRule(host))
	}

	s.proxy = &httputil.ReverseProxy{
		// A custom dialer keeps the transport on HTTP/1.1, and no Proxy means the environment can't reroute it.
		Transport: &http.Transport{
			DialContext:         dial,
			TLSClientConfig:     upstreamTLS,
			TLSHandshakeTimeout: 15 * time.Second,
			IdleConnTimeout:     90 * time.Second,
			MaxIdleConnsPerHost: 16,
		},
		// ReverseProxy strips hop-by-hop headers before Rewrite, so `Connection: Authorization` from the
		// client can't remove the header set here.
		Rewrite: func(pr *httputil.ProxyRequest) {
			d := pr.In.Context().Value(decisionKey{}).(decision)
			pr.Out.URL.Scheme = d.scheme
			pr.Out.URL.Host = d.host
			pr.Out.Host = d.host
			for _, rule := range d.inject {
				pr.Out.Header.Set(rule.header, rule.value)
			}
			// ReverseProxy puts the client's Upgrade headers back and, after a 101, copies bytes that this
			// handler never sees. A WebSocket only talks to the endpoint its handshake named. Any other
			// upgrade, such as h2c, would carry new requests past the path rules.
			if !strings.EqualFold(pr.Out.Header.Get("Upgrade"), "websocket") {
				pr.Out.Header.Del("Upgrade")
				pr.Out.Header.Del("Connection")
			}
			pr.Out.Header.Del("HTTP2-Settings")
			// Some servers and frameworks route on these headers and not on the path, so a request for an
			// open path could ask for a closed one.
			pr.Out.Header.Del("X-Original-URL")
			pr.Out.Header.Del("X-Rewrite-URL")
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s.log.write(event{Action: actionError, Host: hostOnly(r.Host), Method: r.Method, Path: r.URL.Path, Reason: err.Error()})
			http.Error(w, "The Infisical CI broker can't reach this host.", http.StatusBadGateway)
		},
	}
	s.https = &http.Server{Handler: s.handler(true), ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	s.plain = &http.Server{Handler: s.handler(false), ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() { _ = s.https.Serve(chanListener(s.intercepted)) }()
	return s, nil
}

func (s *Server) RootPEM() []byte { return s.ca.RootPEM() }

// Open reports whether any rule names the host. The DNS filter answers only for these.
func (s *Server) Open(host string) bool { return len(s.hostRules(host)) > 0 }

// ServeTLS takes the connections that were meant for port 443.
func (s *Server) ServeTLS(l net.Listener) error { return acceptLoop(l, s.handleTLS) }

// acceptLoop keeps accepting through errors such as "too many open files", which a job can cause with many
// idle connections. If it returned, the daemon would exit and leave its ports to any other process.
func acceptLoop(l net.Listener, handle func(net.Conn)) error {
	var delay time.Duration
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			time.Sleep(delay)
			continue
		}
		delay = 0
		go handle(conn)
	}
}

// ServeHTTP takes the connections that were meant for port 80.
func (s *Server) ServeHTTP(l net.Listener) error { return s.plain.Serve(l) }

func (s *Server) hostRules(host string) []*rule {
	var matched []*rule
	for i := range s.rules {
		if s.rules[i].host.MatchHost(host, "") {
			matched = append(matched, &s.rules[i])
		}
	}
	return matched
}

func (s *Server) handleTLS(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(helloTimeout))
	serverName, hello := peekClientHello(conn)
	_ = conn.SetReadDeadline(time.Time{})

	host := normalizeHost(serverName)
	if !validHostName(host) {
		s.log.write(event{Action: actionDeny, Port: "443", Reason: "no TLS server name, or one that is not a host name"})
		conn.Close()
		return
	}
	rules := s.hostRules(host)
	intercept := false
	for _, r := range rules {
		intercept = intercept || r.header != "" || r.hasPath
	}
	switch {
	case intercept:
		replay := &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(hello), conn)}
		s.intercepted <- tls.Server(replay, &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				leaf, err := s.ca.Leaf(host)
				return &leaf, err
			},
		})
	case len(rules) > 0:
		s.log.write(event{Action: actionAllow, Host: host, Port: "443", Rule: rules[0].raw})
		s.splice(conn, hello, host)
	case s.warn && host != s.infisicalHost:
		s.log.write(event{Action: actionWarn, Host: host, Port: "443"})
		s.splice(conn, hello, host)
	default:
		s.log.write(event{Action: actionDeny, Host: host, Port: "443"})
		conn.Close()
	}
}

// splice connects by name, not to the address the client chose: a false server name sent to an attacker's
// address reaches the real host.
func (s *Server) splice(client net.Conn, hello []byte, host string) {
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	upstream, err := s.dial(ctx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		s.log.write(event{Action: actionError, Host: host, Port: "443", Reason: err.Error()})
		return
	}
	defer upstream.Close()
	if _, err := upstream.Write(hello); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if half, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go pipe(upstream, client)
	go pipe(client, upstream)
	<-done
	<-done
}

func (s *Server) handler(secure bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		host, port, scheme := hostOnly(r.Host), "80", "http"
		refuse := func(status int, reason string) {
			s.log.write(event{Action: actionDeny, Host: host, Port: port, Method: r.Method, Path: r.URL.Path, Reason: reason})
			http.Error(w, "Blocked by the Infisical CI broker: "+reason+".", status)
		}
		if secure {
			port, scheme = "443", "https"
			// Without this, a request for an open server name could carry another site's Host header.
			if serverName := normalizeHost(r.TLS.ServerName); host != serverName {
				host = serverName
				refuse(http.StatusMisdirectedRequest, "the Host header differs from the TLS server name")
				return
			}
		}
		// TRACE and TRACK make the upstream echo the request, which would hand the set header back to the job.
		// Upper-cased first, as Agent Vault does: some servers match the method without case, so a lowercase
		// "trace" would walk past an exact comparison.
		method := strings.ToUpper(r.Method)
		if !validHostName(host) || method == http.MethodTrace || method == "TRACK" || !strings.HasPrefix(r.RequestURI, "/") {
			refuse(http.StatusBadRequest, "the request is not one the broker forwards")
			return
		}
		// The path is judged in the escaped form that goes upstream, not as the job wrote it: Go escapes
		// some raw bytes on the way out, and a check of the request line would never see that form.
		escaped, ambiguous := agentvault.NormalizedRequestPath(r)
		rules := s.hostRules(host)
		for _, rule := range rules {
			if rule.hasPath && ambiguous {
				refuse(http.StatusBadRequest, "the path has dot segments or encoded separators, which a path rule can't judge")
				return
			}
		}

		d := decision{action: actionDeny, host: host, scheme: scheme}
		if s.warn && host != s.infisicalHost {
			d.action = actionWarn
		}
		// Every matching secret rule applies, so one host can get several headers. When two rules name the
		// same header (their host patterns overlap), the first one in the config wins.
		set := map[string]bool{}
		for _, rule := range rules {
			if !rule.matchesPath(escaped) {
				continue
			}
			switch name := http.CanonicalHeaderKey(rule.header); {
			case rule.header == "":
				if d.allow == nil {
					d.allow = rule
				}
			// A secret is never set on plain HTTP, and a secretMap rule alone does not open port 80.
			case secure && !set[name]:
				set[name] = true
				d.inject = append(d.inject, rule)
			}
		}
		e := event{Action: d.action, Host: host, Port: port, Method: r.Method, Path: r.URL.Path}
		var matched, headers []string
		for _, rule := range d.inject {
			matched, headers = append(matched, rule.raw), append(headers, rule.header)
		}
		switch {
		case len(d.inject) > 0:
			d.action = actionInject
		case d.allow != nil:
			d.action = actionAllow
			matched = []string{d.allow.raw}
		}
		e.Action, e.Rule, e.Header = d.action, strings.Join(matched, ","), strings.Join(headers, ",")
		s.log.write(e)
		if d.action == actionDeny {
			http.Error(w, "Blocked by the Infisical CI broker: "+host+r.URL.Path+" is not open.", http.StatusForbidden)
			return
		}
		s.proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), decisionKey{}, d)))
	}
}

func normalizeHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func hostOnly(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		hostport = host
	}
	return normalizeHost(hostport)
}

var errHelloRead = errors.New("client hello read")

// peekClientHello reads the ClientHello without answering it and returns the server name with every byte
// it took from the connection, so the handshake can be replayed to the real host or to the interceptor.
func peekClientHello(conn net.Conn) (serverName string, read []byte) {
	var buf bytes.Buffer
	_ = tls.Server(readOnlyConn{Conn: conn, r: io.TeeReader(conn, &buf)}, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			serverName = hello.ServerName
			return nil, errHelloRead
		},
	}).Handshake()
	return serverName, buf.Bytes()
}

type readOnlyConn struct {
	net.Conn
	r io.Reader
}

func (c readOnlyConn) Read(p []byte) (int, error)     { return c.r.Read(p) }
func (readOnlyConn) Write(p []byte) (int, error)      { return 0, io.ErrClosedPipe }
func (readOnlyConn) Close() error                     { return nil }
func (readOnlyConn) SetWriteDeadline(time.Time) error { return nil }

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }

type chanListener chan net.Conn

func (l chanListener) Accept() (net.Conn, error) {
	conn, ok := <-l
	if !ok {
		return nil, net.ErrClosed
	}
	return conn, nil
}
func (chanListener) Close() error   { return nil }
func (chanListener) Addr() net.Addr { return &net.TCPAddr{} }
