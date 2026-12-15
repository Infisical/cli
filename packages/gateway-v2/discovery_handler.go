package gatewayv2

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime/debug"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

const (
	discoveryRequestDeadline = 15 * time.Minute
	maxSweepRequestBytes     = 1 * 1024 * 1024
	maxSweepTargets          = 65536
	sweepConcurrency         = 512
	maxSweepTimeout          = 30 * time.Second
)

type rpcTarget struct {
	host string
	port int
	// Empty when the certificate named only port, which is what an older platform produces.
	ports []int
}

func (t rpcTarget) allows(port int) bool {
	if port == t.port {
		return true
	}
	for _, allowed := range t.ports {
		if port == allowed {
			return true
		}
	}
	return false
}

type rpcTargetContextKey struct{}

// rpcRoutes are the routes of one RPC server. Each is registered with the largest body it reads, so none can be
// added without one.
type rpcRoutes struct {
	mux          *http.ServeMux
	maxBodyBytes map[string]int64
}

func newRPCRoutes() *rpcRoutes {
	return &rpcRoutes{mux: http.NewServeMux(), maxBodyBytes: map[string]int64{}}
}

func (r *rpcRoutes) handle(path string, maxBodyBytes int64, handler http.HandlerFunc) {
	r.mux.HandleFunc(path, handler)
	r.maxBodyBytes[path] = maxBodyBytes
}

// serveRPCOverTLS reads one HTTP request off the relay connection, dispatches it to routes with the cert-bound
// target in context, and writes the response back. The target host/port come from the signed gateway certificate.
func serveRPCOverTLS(
	ctx context.Context,
	conn *tls.Conn,
	reader *bufio.Reader,
	forwardConfig *ForwardConfig,
	routes *rpcRoutes,
	requestDeadline time.Duration,
	logLabel string,
) error {
	reqCh := make(chan *http.Request, 1)
	errCh := make(chan error, 1)
	go func() {
		req, err := http.ReadRequest(reader)
		if err != nil {
			errCh <- err
			return
		}
		reqCh <- req
	}()

	var req *http.Request
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-errCh:
		return fmt.Errorf("failed to read HTTP request: %w", err)
	case req = <-reqCh:
	}

	// Read here, within a time limit, because cancelling the request's context can't interrupt a read on the
	// connection. Handlers then read the body from memory with their own, smaller, size limits. A path with no
	// route reads none.
	body, err := readBodyWithin(req.Body, routes.maxBodyBytes[req.URL.Path], conn.Close, rpcRequestReadTimeout)
	if err != nil {
		return fmt.Errorf("failed to read HTTP request body: %w", err)
	}
	req.Body = io.NopCloser(bytes.NewReader(body))

	opCtx, cancel := context.WithTimeout(ctx, requestDeadline)
	defer cancel()
	opCtx = context.WithValue(opCtx, rpcTargetContextKey{},
		rpcTarget{forwardConfig.TargetHost, forwardConfig.TargetPort, forwardConfig.TargetPorts})
	after := &afterResponse{}
	defer after.run()
	opCtx = context.WithValue(opCtx, afterResponseContextKey{}, after)
	req = req.WithContext(opCtx)

	rw := newBufferedResponseWriter()
	dispatchRPC(routes.mux, rw, req, logLabel)
	if err := writeResponseWithin(conn, rw, rpcResponseWriteTimeout); err != nil {
		return fmt.Errorf("failed to write response: %w", err)
	}
	log.Debug().Str("path", req.URL.Path).Int("status", rw.status).Msg(logLabel + ": response written")
	return nil
}

func dispatchRPC(handler http.Handler, rw *bufferedResponseWriter, req *http.Request, logLabel string) {
	defer func() {
		if recovered := recover(); recovered != nil {
			log.Error().Str("panic", fmt.Sprint(recovered)).Bytes("stack", debug.Stack()).Str("path", req.URL.Path).Msg(logLabel + ": recovered from panic")
			if !rw.wroteStart {
				writeRPCError(rw, http.StatusInternalServerError, "The request failed unexpectedly")
			}
		}
	}()
	handler.ServeHTTP(rw, req)
}

const (
	// Generous for the largest response over a slow relay, but a caller that stops reading can't hold the response,
	// or what is released after it, forever.
	rpcResponseWriteTimeout = 2 * time.Minute
	rpcRequestReadTimeout   = 2 * time.Minute
)

func readBodyWithin(body io.Reader, limit int64, abort func() error, timeout time.Duration) ([]byte, error) {
	var read []byte
	err := runWithin(func() error {
		var err error
		read, err = io.ReadAll(io.LimitReader(body, limit))
		return err
	}, abort, timeout)
	if err != nil && !errors.Is(err, errRPCTimedOut) {
		// A read error can quote the request's bytes, such as a malformed chunked trailer, and the body can hold
		// credentials.
		return nil, errors.New("the request body could not be read")
	}
	return read, err
}

func writeResponseWithin(conn *tls.Conn, rw *bufferedResponseWriter, timeout time.Duration) error {
	return runWithin(func() error { return rw.writeTo(conn) }, conn.Close, timeout)
}

var errRPCTimedOut = errors.New("timed out")

// runWithin runs work and, if it is still running after timeout, calls abort and waits for work to return.
// Closing the connection is the abort that unblocks a read or write on any transport, relay included.
func runWithin(work func() error, abort func() error, timeout time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- work() }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		_ = abort()
		<-done
		return errRPCTimedOut
	}
}

type afterResponseContextKey struct{}

// afterResponse holds what a handler releases only once its response is written, such as a scan slot, so the
// response still counts against the limit while it waits in memory.
type afterResponse struct{ releases []func() }

func (a *afterResponse) run() {
	for _, release := range a.releases {
		release()
	}
}

// releaseAfterResponse returns what a handler defers: nothing when serveRPCOverTLS runs release after writing the
// response, and release itself when the handler was called some other way.
func releaseAfterResponse(ctx context.Context, release func()) func() {
	if after, ok := ctx.Value(afterResponseContextKey{}).(*afterResponse); ok {
		after.releases = append(after.releases, release)
		return func() {}
	}
	return release
}

func serveDiscoveryOverTLS(ctx context.Context, conn *tls.Conn, reader *bufio.Reader, forwardConfig *ForwardConfig) error {
	return serveRPCOverTLS(ctx, conn, reader, forwardConfig, discoveryRoutes(), discoveryRequestDeadline, "discovery")
}

var discoveryRoutes = sync.OnceValue(func() *rpcRoutes {
	routes := newRPCRoutes()
	routes.handle("/v1/exec", maxSshExecRequestBytes, handleDiscoveryExec)
	routes.handle("/v1/sweep", maxSweepRequestBytes, handleDiscoverySweep)
	routes.handle("/v1/scan-certificates", maxCertScanRequestBytes, handleDiscoveryScanCertificates)
	routes.handle("/v1/scan-kubernetes-certificates", maxKubernetesCertScanRequestBytes, handleDiscoveryScanKubernetesCertificates)
	return routes
})

func handleDiscoveryExec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeRPCError(w, http.StatusMethodNotAllowed, "Only POST is supported")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxSshExecRequestBytes))
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	var env sshExecEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		writeRPCError(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	target, _ := r.Context().Value(rpcTargetContextKey{}).(rpcTarget)
	result, execErr := doSSHExec(r.Context(), target.host, target.port, env)
	if execErr != nil {
		writeRPCError(w, http.StatusBadGateway, execErr.Error())
		return
	}
	writeRPCJSON(w, http.StatusOK, sshExecResponse{Result: result})
}

func handleDiscoverySweep(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeRPCError(w, http.StatusMethodNotAllowed, "Only POST is supported")
		return
	}
	var req struct {
		Targets   []string `json:"targets"`
		TimeoutMs int      `json:"timeoutMs"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxSweepRequestBytes)).Decode(&req); err != nil {
		writeRPCError(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if len(req.Targets) > maxSweepTargets {
		writeRPCError(w, http.StatusBadRequest, fmt.Sprintf("target count %d exceeds limit %d", len(req.Targets), maxSweepTargets))
		return
	}
	writeRPCJSON(w, http.StatusOK, map[string][]string{"open": sweepReachable(r.Context(), req.Targets, req.TimeoutMs)})
}

// sweepReachable TCP-probes each host:port concurrently in-network and returns the reachable ones
func sweepReachable(ctx context.Context, targets []string, timeoutMs int) []string {
	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	} else if timeout > maxSweepTimeout {
		timeout = maxSweepTimeout
	}

	sem := make(chan struct{}, sweepConcurrency)
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		open []string
	)
	for _, target := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(t string) {
			defer wg.Done()
			defer func() { <-sem }()
			dialer := net.Dialer{Timeout: timeout}
			c, dialErr := dialer.DialContext(ctx, "tcp", t)
			if dialErr != nil {
				return
			}
			_ = c.Close()
			mu.Lock()
			open = append(open, t)
			mu.Unlock()
		}(target)
	}
	wg.Wait()
	return open
}

func writeRPCJSON(w http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, "failed to marshal response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeRPCError(w http.ResponseWriter, status int, message string) {
	writeRPCJSON(w, status, sshExecErrorResponse{Error: sshExecErrorBody{Message: message}})
}

func writeRPCErrorWithKind(w http.ResponseWriter, status int, message string, kind string) {
	writeRPCJSON(w, status, sshExecErrorResponse{Error: sshExecErrorBody{Message: message, Kind: kind}})
}
