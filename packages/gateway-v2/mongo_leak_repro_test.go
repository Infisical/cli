package gatewayv2

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/handlers/mongodb"
	"github.com/Infisical/infisical-merge/packages/pam/session"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// Checks that a PAM session's MongoDB topology closes after the session ends.
// Needs a real MongoDB, so it skips unless MONGO_LEAK_HOSTS is set. Gateway connections are
// compared with what each node already had at the start, so other Go clients on a shared
// cluster don't count, as long as their connections stay put during the run.
//
//	MONGO_LEAK_HOSTS=h:27017,h:27018,h:27019 MONGO_LEAK_RS=rs0 MONGO_LEAK_USER=pam MONGO_LEAK_PASS=... \
//	MONGO_LEAK_SESSIONS=10 go test ./packages/gateway-v2 -run TestMongoLeakRepro -v -count=1

type nopSessionLogger struct{}

func (nopSessionLogger) LogEntry(session.SessionLogEntry) error     { return nil }
func (nopSessionLogger) LogSessionEvent(session.SessionEvent) error { return nil }
func (nopSessionLogger) LogHttpEvent(session.HttpEvent) error       { return nil }
func (nopSessionLogger) Close() error                               { return nil }

// pamMongoConnection mirrors gateway.go's ForwardModePAM branch and pam-proxy.go's
// MongoDB case for one client TCP connection arriving at the gateway.
func pamMongoConnection(g *Gateway, sessionID string, cfg mongodb.MongoDBProxyConfig, gatewaySide net.Conn) {
	tlsConn := tls.Client(gatewaySide, &tls.Config{InsecureSkipVerify: true})
	sessionCtx, sessionCancel := context.WithCancel(context.Background())
	g.RegisterPAMSession(sessionID, sessionCancel, tlsConn)
	defer func() {
		sessionCancel()
		g.DeregisterPAMSession(sessionID, tlsConn)
	}()

	proxy, release, err := g.GetOrCreateMongoProxy(sessionCtx, sessionID, cfg)
	if err != nil {
		gatewaySide.Close()
		return
	}
	defer release()
	_ = proxy.HandleConnection(sessionCtx, gatewaySide, nopSessionLogger{})
}

// runPAMSession acts as a user's mongo client: every TCP dial becomes a PAM connection
// through the gateway, it runs a few commands, then exits.
func runPAMSession(t *testing.T, g *Gateway, sessionID string, cfg mongodb.MongoDBProxyConfig) {
	var handlers sync.WaitGroup
	dialer := dialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		clientSide, gatewaySide := net.Pipe()
		handlers.Add(1)
		go func() {
			defer handlers.Done()
			pamMongoConnection(g, sessionID, cfg, gatewaySide)
		}()
		return clientSide, nil
	})

	opts := options.Client().
		SetHosts([]string{"pam-proxy:27017"}).
		SetDirect(true).
		SetAppName("pam-user-client").
		SetDialer(dialer)
	client, err := mongo.Connect(opts)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := client.Ping(ctx, nil); err != nil {
		t.Fatalf("ping through proxy: %v", err)
	}
	if _, err := client.Database("leaktest").Collection("c").InsertOne(ctx, bson.M{"s": sessionID}); err != nil {
		t.Fatalf("insert through proxy: %v", err)
	}
	_ = client.Disconnect(ctx)

	done := make(chan struct{})
	go func() { handlers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Logf("session %s: handlers still running after client exit", sessionID)
	}
}

type dialerFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

// countGatewayConns returns, per node, connections whose client metadata is the
// Go driver without an app name, which is how the gateway's topology identifies itself.
func countGatewayConns(t *testing.T, hosts []string, user, pass string) map[string]int {
	out := map[string]int{}
	for _, h := range hosts {
		opts := options.Client().
			SetHosts([]string{h}).
			SetDirect(true).
			SetAppName("leak-probe").
			SetAuth(options.Credential{Username: user, Password: pass})
		c, err := mongo.Connect(opts)
		if err != nil {
			t.Fatalf("probe connect %s: %v", h, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cur, err := c.Database("admin").Aggregate(ctx, mongo.Pipeline{
			{{Key: "$currentOp", Value: bson.M{"allUsers": true, "idleConnections": true}}},
			{{Key: "$match", Value: bson.M{
				"clientMetadata.driver.name": "mongo-go-driver",
				"clientMetadata.application": bson.M{"$exists": false},
			}}},
		})
		if err != nil {
			t.Fatalf("currentOp %s: %v", h, err)
		}
		var docs []bson.M
		// All only fills docs on success, so an ignored error would read as zero connections.
		if err := cur.All(ctx, &docs); err != nil {
			t.Fatalf("read currentOp %s: %v", h, err)
		}
		out[h] = len(docs)
		cancel()
		_ = c.Disconnect(context.Background())
	}
	return out
}

func TestMongoLeakRepro(t *testing.T) {
	hostsEnv := os.Getenv("MONGO_LEAK_HOSTS")
	if hostsEnv == "" {
		t.Skip("MONGO_LEAK_HOSTS not set")
	}
	user, pass := os.Getenv("MONGO_LEAK_USER"), os.Getenv("MONGO_LEAK_PASS")
	n, _ := strconv.Atoi(os.Getenv("MONGO_LEAK_SESSIONS"))
	if n == 0 {
		n = 10
	}
	hosts := strings.Split(hostsEnv, ",")

	g := &Gateway{
		pamSessions:  make(map[string][]*pamSessionEntry),
		mongoProxies: make(map[string]*mongoProxyEntry),
	}
	cfg := mongodb.MongoDBProxyConfig{
		Host:           hostsEnv,
		InjectUsername: user,
		InjectPassword: pass,
		InjectDatabase: "admin",
	}
	if rs := os.Getenv("MONGO_LEAK_RS"); rs != "" {
		cfg.Host = "mongodb://" + hostsEnv + "/?replicaSet=" + rs
	}

	report := func(label string) (counts map[string]int, live int) {
		counts = countGatewayConns(t, hosts, user, pass)
		g.mongoProxiesMu.Lock()
		live = len(g.mongoProxies)
		g.mongoProxiesMu.Unlock()
		g.pamSessionsMu.Lock()
		sessions := len(g.pamSessions)
		g.pamSessionsMu.Unlock()
		t.Logf("%-38s gateway conns per node %v | pamSessions=%d mongoProxies=%d", label, counts, sessions, live)
		return counts, live
	}

	baseline, _ := report("baseline")
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("leak-session-%d", i)
		runPAMSession(t, g, id, cfg)
		// Half the sessions also get the platform's termination message after the client left,
		// as when a user ends the session or it is cleaned up after expiry.
		if i%2 == 1 {
			g.CancelPAMSession(id)
		}
	}
	report(fmt.Sprintf("after %d sessions ended", n))

	wait := mongoProxyIdleGrace + 15*time.Second
	if w := os.Getenv("MONGO_LEAK_WAIT"); w != "" {
		wait, _ = time.ParseDuration(w)
	}
	time.Sleep(wait)
	counts, live := report(fmt.Sprintf("%s later", wait))
	extra := 0
	for h, c := range counts {
		if c > baseline[h] {
			extra += c - baseline[h]
		}
	}
	if extra > 0 || live > 0 {
		t.Fatalf("%d gateway connections above baseline and %d topologies still open %s after every session ended", extra, live, wait)
	}
}
