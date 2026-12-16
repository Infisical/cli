package agentvault

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// undici, urllib, requests and libcurl only send Proxy-Authorization when both halves are present, and
// git refuses to start without a password at all, so the token has to ride in one of a filled pair. It
// is the password half: tools mask that one and print the username, and a token containing a colon
// survives there because the split takes the first one only.
func TestRequestSessionTokenReadsThePasswordHalf(t *testing.T) {
	basic := func(user, pass string) *http.Request {
		r, _ := http.NewRequest(http.MethodConnect, "https://example.com/", nil)
		r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
		return r
	}

	for _, tc := range []struct {
		name, user, pass, want string
	}{
		{"the shape agent-vault run hands out", ProxyAuthUsername, "agv_tok", "agv_tok"},
		{"a token carrying a colon", ProxyAuthUsername, "agv_a:b", "agv_a:b"},
		{"the username is ignored", "someone-else", "agv_tok", "agv_tok"},
	} {
		got, ok := requestSessionToken(basic(tc.user, tc.pass))
		if !ok || got != tc.want {
			t.Fatalf("%s: got %q ok=%v, want %q", tc.name, got, ok, tc.want)
		}
	}

	if _, ok := requestSessionToken(basic("agv_tok", "")); ok {
		t.Fatal("an empty password half must not authenticate")
	}
}

// An app's MCP access token pasted as the proxy password used to reach resolve, whose validation error read as an
// outage (502). It is a wrong credential, so it gets the challenge without asking Infisical, as on the SOCKS5 port.
func TestTheHTTPDoorChallengesATokenThatIsNoSessionToken(t *testing.T) {
	resolver := &stubResolver{err: errors.New("must not be asked")}
	ps := &proxyServer{transport: newUpstreamTransport()}
	ps.setConfig(ProxyConfig{TrafficPolicy: TrafficPolicyAnyHost})
	ps.cache = newSessionCache(resolver, ps.pollInterval)
	front := httptest.NewServer(http.HandlerFunc(ps.dispatch))
	t.Cleanup(front.Close)

	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(ProxyAuthUsername+":"+testAccessToken("https://mcp.example.com/mcp", time.Now().Add(time.Hour), "s")))
	for _, request := range []string{
		"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n",
		"GET http://api.example.com/thing HTTP/1.1\r\nHost: api.example.com\r\n",
	} {
		conn, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(conn, "%sProxy-Authorization: %s\r\nConnection: close\r\n\r\n", request, auth)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("%q = %d, want 407", strings.SplitN(request, " ", 2)[0], resp.StatusCode)
		}
	}
	if resolver.calls != 0 {
		t.Fatalf("resolve was asked %d times", resolver.calls)
	}
}
