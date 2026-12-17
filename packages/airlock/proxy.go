package airlock

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Infisical/infisical-merge/packages/agentproxy"
	"github.com/Infisical/infisical-merge/packages/agentvault"
	"golang.org/x/net/http/httpguts"
)

const (
	actionAllow   = "allow"
	actionReplace = "replace"
	actionDeny    = "deny"
	actionWarn    = "warn"
	actionError   = "error"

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

// The workload chooses the host, the method and the path, so without a limit it would choose the size of every
// log line too.
const maxLoggedField = 1024

func (l *eventLog) write(e event) {
	e.Time = time.Now().UTC().Format(time.RFC3339)
	for _, field := range []*string{&e.Host, &e.Method, &e.Path} {
		if len(*field) > maxLoggedField {
			*field = (*field)[:maxLoggedField] + "..."
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_ = json.NewEncoder(l.w).Encode(e)
}

// rule is one compiled line of the config: an entry of allowedHosts.domains, of allowedHosts.passthrough, of
// allowedHosts.rules, or a rule of a mapping.
type rule struct {
	name    string // where the config has it, for the log
	host    agentproxy.HostPattern
	methods map[string]bool // nil: every method
	paths   []string        // prefixes that end on a segment boundary; empty: every path
	// From allowedHosts.rules. When one names a host, only such rules open that host: the stricter line wins
	// over allowedHosts.domains and over a mapping.
	limit bool
	// From allowedHosts.passthrough: the host is not decrypted, unless a limit or a mapping also names it.
	passthrough bool
	mapping     *mapping // set for a rule of a mapping; nil: the rule only opens
}

type mapping struct {
	headers []string
	value   string
}

func newRule(name string, cfg RequestRule, limit bool, m *mapping) rule {
	host, _ := agentproxy.ParseHostPattern(cfg.Domain)
	r := rule{name: name, host: host, limit: limit, mapping: m}
	for _, method := range cfg.Methods {
		if r.methods == nil {
			r.methods = map[string]bool{}
		}
		r.methods[strings.ToUpper(method)] = true
	}
	for _, raw := range cfg.Paths {
		prefix, _ := cleanPath(raw)
		if prefix == "" {
			r.paths = nil
			break
		}
		r.paths = append(r.paths, prefix)
	}
	return r
}

// matches takes the method in upper case and the path in the escaped form that goes upstream. It compares
// the path byte for byte, and only on a segment boundary: /v1/users covers /v1/users/7 and never
// /v1/users-export.
func (r *rule) matches(method, escaped string) bool {
	if r.methods != nil && !r.methods[method] {
		return false
	}
	if len(r.paths) == 0 {
		return true
	}
	for _, prefix := range r.paths {
		if strings.HasPrefix(escaped, prefix) {
			if rest := escaped[len(prefix):]; rest == "" || rest[0] == '/' {
				return true
			}
		}
	}
	return false
}

type headerValue struct{ name, value string }

type decision struct {
	action  string
	headers []headerValue
	host    string
	scheme  string
}

type decisionKey struct{}

type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Server is the data plane. Every client connects to Airlock's own address, so it decides from the TLS
// server name or the Host header only.
type Server struct {
	rules []rule
	warn  bool
	// Warn mode lets a closed host through, but never these: a workload can get an OIDC token of its
	// own, and Infisical is the one place where that token is worth something.
	infisicalHosts []string
	ca             *certAuthority
	dial           DialFunc
	log            *eventLog
	proxy          *httputil.ReverseProxy
	https          *http.Server
	plain          *http.Server
	intercepted    *chanListener
	// Ends with the server, and every request in flight ends with it.
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	// The connections that Airlock copies. No http.Server holds them, so Close ends them. nil after Close.
	copied map[net.Conn]struct{}
}

// NewServer builds the rules from the config and the fetched secret values. ca is nil when the config
// decrypts no host, and upstreamTLS is nil outside tests.
func NewServer(cfg *Config, secrets map[string]string, ca *certAuthority, dial DialFunc, upstreamTLS *tls.Config, logWriter io.Writer) (*Server, error) {
	if ca == nil && cfg.intercepts() {
		return nil, errors.New("tls.caCert and tls.caKey are required")
	}
	infisicalHosts, err := cfg.infisicalHosts()
	if err != nil {
		return nil, err
	}
	s := &Server{warn: cfg.AllowedHosts.Warn, infisicalHosts: infisicalHosts, ca: ca, dial: dial, log: &eventLog{w: logWriter},
		intercepted: &chanListener{conns: make(chan net.Conn), done: make(chan struct{})}, copied: map[net.Conn]struct{}{}}
	s.ctx, s.cancel = context.WithCancel(context.Background())

	// The order is the order of the decision: for one header name, the first mapping in the config wins.
	if cfg.Secrets != nil {
		for i, entry := range cfg.Secrets.Mappings {
			values := map[string]string{}
			for _, source := range entry.Source {
				values[source.Name] = secrets[source.Ref]
			}
			value, err := entry.render(values)
			if err != nil {
				return nil, fmt.Errorf("secrets.mappings[%d].replace.format %w", i, err)
			}
			// A line break in the value would let it add headers of its own.
			if !httpguts.ValidHeaderFieldValue(value) {
				return nil, fmt.Errorf("the value for secrets.mappings[%d] has a character a header can't hold, such as a line break", i)
			}
			m := &mapping{value: value}
			for _, name := range entry.Replace.Headers {
				m.headers = append(m.headers, http.CanonicalHeaderKey(name))
			}
			for j, r := range entry.Rules {
				s.rules = append(s.rules, newRule(fmt.Sprintf("secrets.mappings[%d].rules[%d]", i, j), r, false, m))
			}
		}
	}
	for i, r := range cfg.AllowedHosts.Rules {
		s.rules = append(s.rules, newRule(fmt.Sprintf("allowedHosts.rules[%d]", i), r, true, nil))
	}
	for i, domain := range cfg.AllowedHosts.Passthrough {
		r := newRule(fmt.Sprintf("allowedHosts.passthrough[%d]", i), RequestRule{Domain: domain}, false, nil)
		r.passthrough = true
		s.rules = append(s.rules, r)
	}
	for i, domain := range cfg.AllowedHosts.Domains {
		s.rules = append(s.rules, newRule(fmt.Sprintf("allowedHosts.domains[%d]", i), RequestRule{Domain: domain}, false, nil))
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
			// The query as the workload sent it. The proxy drops every parameter that it can't parse, such as
			// one with a ";", and no rule reads the query.
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			for _, header := range d.headers {
				pr.Out.Header.Set(header.name, header.value)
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
			// open path could ask for a closed one. Some read a name with "_" as the name with "-".
			for name := range pr.Out.Header {
				switch http.CanonicalHeaderKey(strings.ReplaceAll(name, "_", "-")) {
				case "X-Original-Url", "X-Rewrite-Url":
					delete(pr.Out.Header, name)
				}
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s.log.write(event{Action: actionError, Host: hostOnly(r.Host), Method: r.Method, Path: r.URL.Path, Reason: err.Error()})
			http.Error(w, "Infisical Airlock can't reach this host.", http.StatusBadGateway)
		},
	}
	// The base context ends a WebSocket too: http.Server.Close does not close a connection that a handler took over.
	base := func(net.Listener) context.Context { return s.ctx }
	s.https = &http.Server{Handler: s.handler(true), ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, BaseContext: base}
	s.plain = &http.Server{Handler: s.handler(false), ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, BaseContext: base}
	go func() { _ = s.https.Serve(s.intercepted) }()
	return s, nil
}

// Close ends every connection of the server. Closed listeners alone would leave a client with an open
// connection in a position to go on through an Airlock that was stopped.
func (s *Server) Close() {
	s.cancel()
	s.mu.Lock()
	for conn := range s.copied {
		conn.Close()
	}
	s.copied = nil
	s.mu.Unlock()
	s.intercepted.Close()
	_ = s.https.Close()
	_ = s.plain.Close()
}

// hold takes a connection that Airlock copies. It reports false after Close.
func (s *Server) hold(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.copied == nil {
		return false
	}
	s.copied[conn] = struct{}{}
	return true
}

func (s *Server) release(conns ...net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, conn := range conns {
		delete(s.copied, conn)
	}
}

// ServeTLS takes the connections that were meant for port 443.
func (s *Server) ServeTLS(l net.Listener) error { return acceptLoop(l, s.handleTLS) }

// retryListener keeps accepting through errors such as "too many open files", which a workload can cause
// with many idle connections. A loop that returned on them would stop Airlock and leave its ports to any
// other process. The standard server loop returns on some of them.
type retryListener struct{ net.Listener }

func (l retryListener) Accept() (net.Conn, error) {
	var delay time.Duration
	for {
		conn, err := l.Listener.Accept()
		if err == nil || errors.Is(err, net.ErrClosed) {
			return conn, err
		}
		delay = min(max(2*delay, 5*time.Millisecond), time.Second)
		time.Sleep(delay)
	}
}

func acceptLoop(l net.Listener, handle func(net.Conn)) error {
	l = retryListener{l}
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		go handle(conn)
	}
}

// ServeHTTP takes the connections that were meant for port 80.
func (s *Server) ServeHTTP(l net.Listener) error { return s.plain.Serve(retryListener{l}) }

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
	// An open host is decrypted: inside the connection, a client can ask for another site than the server
	// name says, and many servers hold more than one site. Only a host that allowedHosts.passthrough names
	// is copied as it is, and only when no limit and no mapping names it too: those decide by the request.
	var open, strict bool
	var passthrough *rule
	for _, r := range s.hostRules(host) {
		open = true
		switch {
		case r.limit || r.mapping != nil:
			strict = true
		case r.passthrough && passthrough == nil:
			passthrough = r
		}
	}
	switch {
	case open && (strict || passthrough == nil):
		replay := &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(hello), conn)}
		decrypted := tls.Server(replay, &tls.Config{
			MinVersion:     tls.VersionTLS12,
			NextProtos:     []string{"http/1.1"},
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.ca.leaf(host) },
		})
		select {
		case s.intercepted.conns <- decrypted:
		case <-s.intercepted.done:
			conn.Close()
		}
	case passthrough != nil:
		s.log.write(event{Action: actionAllow, Host: host, Port: "443", Rule: passthrough.name})
		s.splice(conn, hello, host)
	case s.warn && !slices.Contains(s.infisicalHosts, host):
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
	ctx, cancel := context.WithTimeout(s.ctx, dialTimeout)
	defer cancel()
	upstream, err := s.dial(ctx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		s.log.write(event{Action: actionError, Host: host, Port: "443", Reason: err.Error()})
		return
	}
	defer upstream.Close()
	if !s.hold(client) || !s.hold(upstream) {
		return
	}
	defer s.release(client, upstream)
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
			http.Error(w, "Blocked by Infisical Airlock: "+reason+".", status)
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
		// TRACE and TRACK make the upstream echo the request, which would hand the set header back to the workload.
		// Upper-cased first, as Agent Vault does: some servers match the method without case, so a lowercase
		// "trace" would walk past an exact comparison.
		method := strings.ToUpper(r.Method)
		if !validHostName(host) || method == http.MethodTrace || method == "TRACK" || !strings.HasPrefix(r.RequestURI, "/") {
			refuse(http.StatusBadRequest, "the request is not one Airlock forwards")
			return
		}
		// The path is judged in the escaped form that goes upstream, not as the workload wrote it: Go escapes
		// some raw bytes on the way out, and a check of the request line would never see that form.
		escaped, ambiguous := agentvault.NormalizedRequestPath(r)
		rules := s.hostRules(host)
		limited := false
		for _, rule := range rules {
			limited = limited || rule.limit
			if len(rule.paths) > 0 && ambiguous {
				refuse(http.StatusBadRequest, "the path has dot segments or encoded separators, which a path rule can't judge")
				return
			}
			// Some frameworks perform the method that a header or the query names, not the one on the wire.
			if rule.methods != nil && agentvault.HasMethodOverride(r) {
				refuse(http.StatusBadRequest, "the request names another method in a header or in its query, or has a query that can't be read, so a method rule can't judge it")
				return
			}
		}

		// Every matching mapping applies, so one request can get several headers. When two mappings name
		// the same header, the first one in the config wins.
		var opened *rule
		var mapped []*rule
		for _, rule := range rules {
			switch {
			case !rule.matches(method, escaped):
			// A secret is never set on plain HTTP, and a mapping alone does not open port 80.
			case rule.mapping != nil:
				if secure {
					mapped = append(mapped, rule)
				}
			case opened == nil && (rule.limit || !limited):
				opened = rule
			}
		}
		// The stricter line wins: on a host with a limit, a mapping only sets its secret on a request that a
		// limit opens.
		if opened == nil && limited {
			mapped = nil
		}
		d := decision{action: actionDeny, host: host, scheme: scheme}
		var matched, names []string
		set := map[string]bool{}
		for _, rule := range mapped {
			used := false
			for _, name := range rule.mapping.headers {
				if !set[name] {
					set[name], used = true, true
					d.headers = append(d.headers, headerValue{name, rule.mapping.value})
					names = append(names, name)
				}
			}
			if used {
				matched = append(matched, rule.name)
			}
		}
		switch {
		case len(mapped) > 0:
			d.action = actionReplace
		case opened != nil:
			d.action = actionAllow
			matched = []string{opened.name}
		case s.warn && !slices.Contains(s.infisicalHosts, host):
			d.action = actionWarn
		}
		s.log.write(event{Action: d.action, Host: host, Port: port, Method: r.Method, Path: r.URL.Path, Rule: strings.Join(matched, ","), Header: strings.Join(names, ",")})
		if d.action == actionDeny {
			http.Error(w, "Blocked by Infisical Airlock: "+host+r.URL.Path+" is not open.", http.StatusForbidden)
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

// chanListener gives the decrypted connections to the http.Server.
type chanListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		// A connection that arrives in the same moment as Close would be served by a server that is closed.
		select {
		case <-l.done:
			conn.Close()
			return nil, net.ErrClosed
		default:
			return conn, nil
		}
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (*chanListener) Addr() net.Addr { return &net.TCPAddr{} }
