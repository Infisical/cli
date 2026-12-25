package pam

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/pam/handlers"
	"github.com/Infisical/infisical-merge/packages/pam/handlers/aws"
	"github.com/Infisical/infisical-merge/packages/pam/handlers/azure"
	"github.com/Infisical/infisical-merge/packages/pam/handlers/clickhouse"
	"github.com/Infisical/infisical-merge/packages/pam/handlers/gcp"
	"github.com/Infisical/infisical-merge/packages/pam/handlers/kubernetes"
	"github.com/Infisical/infisical-merge/packages/pam/handlers/mongodb"
	"github.com/Infisical/infisical-merge/packages/pam/handlers/mssql"
	"github.com/Infisical/infisical-merge/packages/pam/handlers/mysql"
	"github.com/Infisical/infisical-merge/packages/pam/handlers/oracle"
	"github.com/Infisical/infisical-merge/packages/pam/handlers/rdp"
	"github.com/Infisical/infisical-merge/packages/pam/handlers/redis"
	"github.com/Infisical/infisical-merge/packages/pam/handlers/snowflake"
	"github.com/Infisical/infisical-merge/packages/pam/handlers/ssh"
	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/session/masking"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/worker"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/go-resty/resty/v2"
	"github.com/rs/zerolog/log"
)

// MongoProxyGetter returns a session-level MongoDBProxy, creating it on first call.
// This allows the topology to be shared across multiple client connections in the same session.
// The caller must call release when its connection ends, so the topology closes once no connection uses it.
type MongoProxyGetter func(ctx context.Context, sessionID string, config mongodb.MongoDBProxyConfig) (proxy *mongodb.MongoDBProxy, release func(), err error)

type GatewayPAMConfig struct {
	SessionId          string
	ResourceType       string
	ExpiryTime         time.Time
	CredentialsManager *session.CredentialsManager
	SessionUploader    *session.SessionUploader
	GetMongoProxy      MongoProxyGetter // Session-level MongoDB proxy sharing
	OnActivity         func()           // Called on data flow
	// Runs browser sessions in a sandboxed process
	WebAccessWorker *worker.Supervisor
}

type PAMCapabilitiesResponse struct {
	GatewayName            string   `json:"gatewayName"`
	SupportedResourceTypes []string `json:"supportedResourceTypes"`
}

func GetSupportedResourceTypes() []string {
	types := []string{
		session.ResourceTypePostgres,
		session.ResourceTypeMysql,
		session.ResourceTypeMssql,
		session.ResourceTypeSSH,
		session.ResourceTypeKubernetes,
		session.ResourceTypeRedis,
		session.ResourceTypeMongodb,
		session.ResourceTypeOracledb,
		session.ResourceTypeGcpServiceAccount,
		session.ResourceTypeAzureCli,
		session.ResourceTypeSnowflake,
		session.ResourceTypeClickhouse,
		session.ResourceTypeAwsIam,
	}
	// Only advertise RDP when the real bridge is compiled in. A stub
	// build would otherwise accept RDP session routing and fail every
	// session at connect time with ErrRdpUnavailable.
	if rdp.IsSupported() {
		types = append(types, session.ResourceTypeWindows)
	}
	return types
}

// HandlePAMCapabilities handles the capabilities request from the client
func HandlePAMCapabilities(ctx context.Context, conn *tls.Conn, gatewayName string) error {
	response := PAMCapabilitiesResponse{
		GatewayName:            gatewayName,
		SupportedResourceTypes: GetSupportedResourceTypes(),
	}

	data, err := json.Marshal(response)
	if err != nil {
		log.Error().Err(err).Msg("Failed to marshal capabilities response")
		return fmt.Errorf("failed to marshal capabilities response: %w", err)
	}

	// Write length prefix (4 bytes) followed by JSON data
	length := uint32(len(data))
	lengthBytes := []byte{
		byte(length >> 24),
		byte(length >> 16),
		byte(length >> 8),
		byte(length),
	}

	if _, err := conn.Write(lengthBytes); err != nil {
		return fmt.Errorf("failed to write length prefix: %w", err)
	}

	if _, err := conn.Write(data); err != nil {
		return fmt.Errorf("failed to write capabilities response: %w", err)
	}

	log.Debug().Strs("supportedTypes", response.SupportedResourceTypes).Msg("Sent PAM capabilities to client")
	return nil
}

func HandlePAMCancellation(ctx context.Context, conn *tls.Conn, pamConfig *GatewayPAMConfig, httpClient *resty.Client, cancelSession func(string) bool) error {
	log.Info().Str("sessionId", pamConfig.SessionId).Msg("Received session termination message")

	// Before the connections close, so a client that reconnects has to ask Infisical rather than reuse the cache
	pamConfig.CredentialsManager.EvictSessionCredentials(pamConfig.SessionId)

	// Kill the active proxy connection if it exists in the registry
	if cancelled := cancelSession(pamConfig.SessionId); cancelled {
		log.Info().Str("sessionId", pamConfig.SessionId).Msg("Active proxy session cancelled via registry")
	} else {
		log.Info().Str("sessionId", pamConfig.SessionId).Msg("No active proxy session found in registry (may have already ended)")
	}

	// Always run cleanup on explicit cancellation. RDP keeps sessions alive
	// across client disconnects to support .rdp-file reconnects, so when the
	// CLI ctrl-C arrives the registry is already empty but the platform-side
	// session is still active and needs to be terminated.
	if err := pamConfig.SessionUploader.CleanupPAMSession(pamConfig.SessionId, "cancellation"); err != nil {
		log.Error().Err(err).Str("sessionId", pamConfig.SessionId).Msg("Failed to cleanup PAM session")
	}

	conn.Close()

	return nil
}

// activityConn wraps a net.Conn and calls onActivity on every successful read or write
type activityConn struct {
	net.Conn
	onActivity func()
}

func (c *activityConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.onActivity()
	}
	return n, err
}

func (c *activityConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.onActivity()
	}
	return n, err
}

// Only the fields that are secret. Host, username, database and the like appear throughout normal
// output, so redacting them would gut the recording without protecting anything.
func credentialValues(c *session.PAMCredentials) []string {
	if c == nil {
		return nil
	}
	values := []string{
		c.Password,
		c.PrivateKey,
		c.PrivateKeyPassphrase,
		c.Token,
		c.ServiceAccountToken,
		c.ConnectionString,
		c.SecretAccessKey,
		c.SessionToken,
	}
	for _, token := range c.Tokens {
		values = append(values, token)
	}
	return values
}

func rulePatterns(rule *api.PAMPolicyRuleConfig) []string {
	if rule == nil {
		return nil
	}
	return rule.Patterns
}

// Infisical answers 400 or 404 when it won't serve the session any more, such as after an admin terminates it
func awsCredentialsError(err error) error {
	var apiErr *api.APIError
	if errors.As(err, &apiErr) && apiErr.ErrorMessage != "" &&
		(apiErr.StatusCode == http.StatusBadRequest || apiErr.StatusCode == http.StatusNotFound) {
		return &aws.RefusalError{Reason: apiErr.ErrorMessage}
	}
	return err
}

// webAccessSetupError is what the browser shows for a session the gateway couldn't prepare. Infisical's own errors name
// the gateway's request to it, so the browser only gets the reason Infisical gave for refusing the session, which it
// answers with 400 or 404.
func webAccessSetupError(err error) error {
	var apiErr *api.APIError
	if errors.As(err, &apiErr) {
		if apiErr.ErrorMessage != "" && (apiErr.StatusCode == http.StatusBadRequest || apiErr.StatusCode == http.StatusNotFound) {
			return errors.New(apiErr.ErrorMessage)
		}
		return errors.New("the gateway couldn't get the session from Infisical")
	}
	var requestErr *api.GenericRequestError
	if errors.As(err, &requestErr) {
		return errors.New("the gateway couldn't reach Infisical")
	}
	return err
}

// compilePolicyPatterns compiles regex pattern strings, logging warnings for any that fail.
func compilePolicyPatterns(patterns []string, sessionID string, ruleType string) []*regexp.Regexp {
	if len(patterns) == 0 {
		return nil
	}
	var compiled []*regexp.Regexp
	for _, pattern := range patterns {
		re, err := regexp.Compile(pattern)
		if err != nil {
			log.Warn().
				Err(err).
				Str("sessionID", sessionID).
				Str("ruleType", ruleType).
				Str("pattern", pattern).
				Msg("Failed to compile policy pattern, skipping")
			continue
		}
		compiled = append(compiled, re)
	}
	return compiled
}

type ProxyMode int

const (
	ProxyModeStandard ProxyMode = iota
	// The browser RDP flow (RDCleanPath over the inbound stream); Windows resources only
	ProxyModeRDPBrowser
	// A browser session the gateway runs itself, with the platform relaying its messages
	ProxyModeWebAccess
)

// HandlePAMProxy handles a PAM session connection.
func HandlePAMProxy(ctx context.Context, conn *tls.Conn, pamConfig *GatewayPAMConfig, httpClient *resty.Client, mode ProxyMode) (err error) {
	// Once serveWebAccess has the session it tells the browser why it fails, but before then the browser would only
	// see the tunnel close
	handedToWebAccess := false
	if mode == ProxyModeWebAccess {
		defer func() {
			if err != nil && !handedToWebAccess {
				_ = webaccess.WriteSetupFailure(conn, webAccessSetupError(err))
			}
		}()
	}

	credentialExpiryTime := pamConfig.ExpiryTime
	if pamConfig.ResourceType == session.ResourceTypeGcpServiceAccount ||
		pamConfig.ResourceType == session.ResourceTypeAzureCli {
		cloudTokenMaxLifetime := time.Now().Add(1 * time.Hour)
		if cloudTokenMaxLifetime.Before(credentialExpiryTime) {
			credentialExpiryTime = cloudTokenMaxLifetime
		}
	}

	credentials, err := pamConfig.CredentialsManager.GetPAMSessionCredentials(pamConfig.SessionId, credentialExpiryTime)
	if err != nil {
		log.Error().Err(err).Str("sessionId", pamConfig.SessionId).Msg("Failed to retrieve PAM session credentials")
		if pamConfig.ResourceType == session.ResourceTypeAwsIam {
			// The AWS client is waiting on its CONNECT, and a dropped connection would tell it nothing
			refusal := awsCredentialsError(err)
			_ = aws.NewAWSProxy(aws.AWSProxyConfig{
				SessionID:      pamConfig.SessionId,
				GetCredentials: func() (aws.Credentials, error) { return aws.Credentials{}, refusal },
			}).HandleConnection(ctx, conn)
		}
		return fmt.Errorf("failed to retrieve PAM session credentials: %w", err)
	}

	// Start a goroutine to monitor session expiry and close connection when exceeded
	go func() {
		timeUntilExpiry := time.Until(pamConfig.ExpiryTime)
		if timeUntilExpiry > 0 {
			timer := time.NewTimer(timeUntilExpiry)
			defer timer.Stop()

			select {
			case <-timer.C:
				log.Info().
					Str("sessionId", pamConfig.SessionId).
					Str("resourceType", pamConfig.ResourceType).
					Time("expiryTime", pamConfig.ExpiryTime).
					Msg("PAM session expired, closing connection")

				conn.Close()
			case <-ctx.Done():
				// Context cancelled, exit gracefully
				return
			}
		} else {
			log.Info().
				Str("sessionId", pamConfig.SessionId).
				Str("resourceType", pamConfig.ResourceType).
				Time("expiryTime", pamConfig.ExpiryTime).
				Msg("PAM session already expired, closing connection immediately")

			conn.Close()
		}
	}()

	encryptionKey, err := pamConfig.CredentialsManager.GetPAMSessionEncryptionKey()
	if err != nil {
		return fmt.Errorf("failed to get PAM session encryption key: %w", err)
	}

	masker := masking.Nop()
	if credentials.PolicyRules != nil && credentials.PolicyRules.SessionLogMasking != nil {
		rule := credentials.PolicyRules.SessionLogMasking
		masker = masking.New(
			compilePolicyPatterns(rule.Patterns, pamConfig.SessionId, "session-log-masking"),
			rule.BuiltInDetection,
			credentialValues(credentials),
			pamConfig.SessionId,
		)
	}

	var outputMatchers []masking.Matcher
	var outputMasker masking.Masker
	var columnRules *masking.ColumnRules
	if credentials.PolicyRules != nil && credentials.PolicyRules.OutputMasking != nil {
		rule := credentials.PolicyRules.OutputMasking
		for i, pattern := range rule.Patterns {
			re, err := regexp.Compile(pattern)
			if err != nil {
				// Fail closed, and keep the pattern out of the error since it can hold the value it masks.
				return fmt.Errorf("output masking pattern %d does not compile", i+1)
			}
			outputMatchers = append(outputMatchers, re)
		}
		if rule.AccountCredentials {
			outputMatchers = append(outputMatchers, masking.CredentialMatchers(credentialValues(credentials))...)
		}
		if rule.CreditCards {
			outputMatchers = append(outputMatchers, masking.CardNumbers())
		}
		if len(outputMatchers) > 0 {
			outputMasker = masking.NewMatcherMasker(outputMatchers)
		}
		if rule.Columns != nil {
			if columnRules, err = masking.NewColumnRules(rule.Columns.Mode, rule.Columns.Rules); err != nil {
				return fmt.Errorf("output masking column rules: %w", err)
			}
		}
	}

	maxRows := 0
	if credentials.PolicyRules != nil && credentials.PolicyRules.MaxRowsReturned != nil {
		if maxRows = credentials.PolicyRules.MaxRowsReturned.MaxRows; maxRows <= 0 {
			return fmt.Errorf("max rows returned must be positive")
		}
	}

	sessionLogger, err := session.NewSessionLogger(pamConfig.SessionId, encryptionKey, pamConfig.ExpiryTime, pamConfig.ResourceType, masker)
	if err != nil {
		return fmt.Errorf("failed to create session logger: %w", err)
	}
	defer func() {
		if err := sessionLogger.Close(); err != nil {
			log.Error().Err(err).Str("sessionId", pamConfig.SessionId).Msg("Failed to close session logger")
		}
	}()
	pamConfig.SessionUploader.RegisterSession(pamConfig.SessionId)

	serverName := credentials.Host
	switch pamConfig.ResourceType {
	case session.ResourceTypeKubernetes:
		parsed, err := url.Parse(credentials.Url)
		if err != nil {
			return fmt.Errorf("failed to parse URL: %w", err)
		}
		serverName = parsed.Hostname()
	case session.ResourceTypeMongodb:
		// For MongoDB, don't set ServerName — the driver's topology sets it
		// correctly per server (each replica set member has its own hostname).
		// The Host field may be a URI, a bare SRV hostname, or host:port,
		// none of which are valid TLS server names.
		serverName = ""
	}

	tlsConfig := &tls.Config{
		InsecureSkipVerify: !credentials.SSLRejectUnauthorized,
		ServerName:         serverName,
	}
	// If a server certificate is provided, add it to the root CA pool
	if credentials.SSLCertificate != "" {
		certPool := x509.NewCertPool()
		if certPool.AppendCertsFromPEM([]byte(credentials.SSLCertificate)) {
			tlsConfig.RootCAs = certPool
			log.Debug().
				Str("sessionId", pamConfig.SessionId).
				Msg("Using provided server certificate for TLS connection")
		} else {
			log.Warn().
				Str("sessionId", pamConfig.SessionId).
				Msg("Failed to parse provided server certificate, falling back to default behavior")
		}
	}

	resource := &resourceSession{
		pamConfig:      pamConfig,
		credentials:    credentials,
		sessionLogger:  sessionLogger,
		tlsConfig:      tlsConfig,
		outputMatchers: outputMatchers,
		outputMasker:   outputMasker,
		columnRules:    columnRules,
		maxRows:        maxRows,
	}

	if mode == ProxyModeWebAccess {
		handedToWebAccess = true
		return serveWebAccess(ctx, conn, resource)
	}

	// Wrap the connection so every read/write resets the idle reaper timer
	var handlerConn net.Conn = conn
	if pamConfig.OnActivity != nil {
		handlerConn = &activityConn{Conn: conn, onActivity: pamConfig.OnActivity}
	}

	return resource.serve(ctx, conn, handlerConn, mode == ProxyModeRDPBrowser)
}

// resourceSession is what one session's proxies share: its credentials, policies and recording.
type resourceSession struct {
	pamConfig      *GatewayPAMConfig
	credentials    *session.PAMCredentials
	sessionLogger  session.SessionLogger
	tlsConfig      *tls.Config
	outputMatchers []masking.Matcher
	outputMasker   masking.Masker
	columnRules    *masking.ColumnRules
	maxRows        int
}

// serve runs the resource's proxy for one client connection.
func (r *resourceSession) serve(ctx context.Context, conn net.Conn, handlerConn net.Conn, browserRDP bool) error {
	pamConfig, credentials, sessionLogger, tlsConfig := r.pamConfig, r.credentials, r.sessionLogger, r.tlsConfig
	outputMatchers, outputMasker := r.outputMatchers, r.outputMasker
	columnRules, maxRows := r.columnRules, r.maxRows

	switch pamConfig.ResourceType {
	case session.ResourceTypePostgres:
		proxyConfig := handlers.PostgresProxyConfig{
			TargetAddr:     fmt.Sprintf("%s:%d", credentials.Host, credentials.Port),
			InjectUsername: credentials.Username,
			InjectPassword: credentials.Password,
			InjectDatabase: credentials.Database,
			EnableTLS:      credentials.SSLEnabled,
			TLSConfig:      tlsConfig,
			SessionID:      pamConfig.SessionId,
			SessionLogger:  sessionLogger,
			OutputMasker:   outputMasker,
			ColumnRules:    columnRules,
			MaxRows:        maxRows,
		}
		proxy := handlers.NewPostgresProxy(proxyConfig)
		log.Info().
			Str("sessionId", pamConfig.SessionId).
			Str("target", proxyConfig.TargetAddr).
			Bool("sslEnabled", credentials.SSLEnabled).
			Msg("Starting PostgreSQL PAM proxy")
		return proxy.HandleConnection(ctx, handlerConn)
	case session.ResourceTypeMysql:
		mysqlConfig := mysql.MysqlProxyConfig{
			TargetAddr:     fmt.Sprintf("%s:%d", credentials.Host, credentials.Port),
			InjectUsername: credentials.Username,
			InjectPassword: credentials.Password,
			InjectDatabase: credentials.Database,
			EnableTLS:      credentials.SSLEnabled,
			TLSConfig:      tlsConfig,
			SessionID:      pamConfig.SessionId,
			SessionLogger:  sessionLogger,
		}

		proxy := mysql.NewMysqlProxy(mysqlConfig)
		log.Info().
			Str("sessionId", pamConfig.SessionId).
			Str("target", mysqlConfig.TargetAddr).
			Bool("sslEnabled", credentials.SSLEnabled).
			Msg("Starting MySQL PAM proxy")
		return proxy.HandleConnection(ctx, handlerConn)
	case session.ResourceTypeMssql:
		mssqlConfig := mssql.MssqlProxyConfig{
			TargetAddr:     fmt.Sprintf("%s:%d", credentials.Host, credentials.Port),
			InjectUsername: credentials.Username,
			InjectPassword: credentials.Password,
			InjectDatabase: credentials.Database,
			InjectDomain:   credentials.Domain,
			InjectRealm:    credentials.Realm,
			InjectKDCAddr:  credentials.KDCAddress,
			InjectSPN:      credentials.SPN,
			AuthMethod:     credentials.AuthMethod,
			EnableTLS:      credentials.SSLEnabled,
			TLSConfig:      tlsConfig,
			SessionID:      pamConfig.SessionId,
			SessionLogger:  sessionLogger,
		}

		proxy := mssql.NewMssqlProxy(mssqlConfig)
		log.Info().
			Str("sessionId", pamConfig.SessionId).
			Str("target", mssqlConfig.TargetAddr).
			Bool("sslEnabled", credentials.SSLEnabled).
			Msg("Starting MSSQL PAM proxy")
		return proxy.HandleConnection(ctx, handlerConn)
	case session.ResourceTypeRedis:
		redisConfig := redis.RedisProxyConfig{
			TargetAddr:     fmt.Sprintf("%s:%d", credentials.Host, credentials.Port),
			InjectUsername: credentials.Username,
			InjectPassword: credentials.Password,
			EnableTLS:      credentials.SSLEnabled,
			TLSConfig:      tlsConfig,
			SessionID:      pamConfig.SessionId,
			SessionLogger:  sessionLogger,
		}

		proxy := redis.NewRedisProxy(redisConfig)
		log.Info().
			Str("sessionId", pamConfig.SessionId).
			Str("target", redisConfig.TargetAddr).
			Bool("sslEnabled", credentials.SSLEnabled).
			Msg("Starting Redis PAM proxy")
		return proxy.HandleConnection(ctx, handlerConn)
	case session.ResourceTypeSSH:
		// Compile command blocking patterns from policy rules
		var blockedCommandPatterns []*regexp.Regexp
		if credentials.PolicyRules != nil {
			blockedCommandPatterns = compilePolicyPatterns(rulePatterns(credentials.PolicyRules.CommandBlocking), pamConfig.SessionId, "command-blocking")
		}

		sshConfig := ssh.SSHProxyConfig{
			TargetAddr:             fmt.Sprintf("%s:%d", credentials.Host, credentials.Port),
			AuthMethod:             credentials.AuthMethod,
			InjectUsername:         credentials.Username,
			InjectPassword:         credentials.Password,
			InjectPrivateKey:       credentials.PrivateKey,
			InjectCertificate:      credentials.Certificate,
			SessionID:              pamConfig.SessionId,
			SessionLogger:          sessionLogger,
			BlockedCommandPatterns: blockedCommandPatterns,
			OutputMaskingPatterns:  outputMatchers,
			OnActivity:             pamConfig.OnActivity,
		}
		proxy := ssh.NewSSHProxy(sshConfig)
		log.Info().
			Str("sessionId", pamConfig.SessionId).
			Str("target", sshConfig.TargetAddr).
			Msg("Starting SSH PAM proxy")

		return proxy.HandleConnection(ctx, conn)
	case session.ResourceTypeKubernetes:
		kubernetesConfig := kubernetes.KubernetesProxyConfig{
			AuthMethod:                credentials.AuthMethod,
			InjectServiceAccountToken: credentials.ServiceAccountToken,
			TargetApiServer:           credentials.Url,
			TLSConfig:                 tlsConfig,
			SessionID:                 pamConfig.SessionId,
			SessionLogger:             sessionLogger,
		}

		// For gateway-kubernetes-auth, override target URL and TLS with pod's in-cluster credentials
		if credentials.AuthMethod == "gateway-kubernetes-auth" {
			kubernetesConfig.ImpersonateNamespace = credentials.Namespace
			kubernetesConfig.ImpersonateServiceAccount = credentials.ServiceAccountName
			if credentials.Namespace == "" || credentials.ServiceAccountName == "" {
				return fmt.Errorf("gateway-kubernetes-auth requires non-empty namespace and service account name")
			}

			// Auto-discover K8s API URL from env vars
			host, port := os.Getenv(util.KUBERNETES_SERVICE_HOST_ENV_NAME), os.Getenv(util.KUBERNETES_SERVICE_PORT_HTTPS_ENV_NAME)
			if host == "" || port == "" {
				return fmt.Errorf("gateway-kubernetes-auth requires KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT_HTTPS to be set; gateway must run inside a Kubernetes pod")
			}
			kubernetesConfig.TargetApiServer = fmt.Sprintf("https://%s", net.JoinHostPort(host, port))

			// Use pod's in-cluster CA cert with strict TLS (ignore resource SSL settings)
			caCert, err := os.ReadFile(util.KUBERNETES_SERVICE_ACCOUNT_CA_CERT_PATH)
			if err != nil {
				return fmt.Errorf("gateway-kubernetes-auth: failed to read pod CA cert for strict TLS: %w", err)
			}
			caCertPool := x509.NewCertPool()
			if !caCertPool.AppendCertsFromPEM(caCert) {
				return fmt.Errorf("gateway-kubernetes-auth: pod CA cert PEM is invalid or empty; cannot establish strict TLS")
			}
			kubernetesConfig.TLSConfig = &tls.Config{
				RootCAs: caCertPool,
			}
		}

		proxy := kubernetes.NewKubernetesProxy(kubernetesConfig)
		log.Info().
			Str("sessionId", pamConfig.SessionId).
			Str("target", kubernetesConfig.TargetApiServer).
			Str("authMethod", credentials.AuthMethod).
			Msg("Starting Kubernetes PAM proxy")
		return proxy.HandleConnection(ctx, handlerConn)
	case session.ResourceTypeOracledb:
		oracleConfig := oracle.OracleProxyConfig{
			TargetAddr:     fmt.Sprintf("%s:%d", credentials.Host, credentials.Port),
			InjectUsername: credentials.Username,
			InjectPassword: credentials.Password,
			InjectDatabase: credentials.Database,
			EnableTLS:      credentials.SSLEnabled,
			TLSConfig:      tlsConfig,
			SessionID:      pamConfig.SessionId,
			SessionLogger:  sessionLogger,
		}
		proxy := oracle.NewOracleProxy(oracleConfig)
		log.Info().
			Str("sessionId", pamConfig.SessionId).
			Str("target", oracleConfig.TargetAddr).
			Bool("sslEnabled", credentials.SSLEnabled).
			Msg("Starting Oracle PAM proxy")
		return proxy.HandleConnection(ctx, handlerConn)
	case session.ResourceTypeMongodb:
		mongoConfig := mongodb.MongoDBProxyConfig{
			Host:           credentials.ConnectionString,
			InjectUsername: credentials.Username,
			InjectPassword: credentials.Password,
			InjectDatabase: credentials.Database,
			EnableTLS:      credentials.SSLEnabled,
			TLSConfig:      tlsConfig,
			SessionID:      pamConfig.SessionId,
			OutputMasker:   outputMasker,
			ColumnRules:    columnRules,
			MaxRows:        maxRows,
		}
		log.Info().
			Str("sessionId", pamConfig.SessionId).
			Str("connectionString", credentials.ConnectionString).
			Bool("sslEnabled", credentials.SSLEnabled).
			Msg("Starting MongoDB PAM proxy")

		// Get or create session-level proxy (shared across connections).
		// The topology is created once on the first connection and reused
		// for subsequent connections, avoiding per-connection SRV/TLS/SCRAM overhead.
		proxy, release, err := pamConfig.GetMongoProxy(ctx, pamConfig.SessionId, mongoConfig)
		if err != nil {
			return fmt.Errorf("MongoDB proxy init: %w", err)
		}
		defer release()

		return proxy.HandleConnection(ctx, handlerConn, sessionLogger)
	case session.ResourceTypeWindows:
		if credentials.Port <= 0 || credentials.Port > 65535 {
			return fmt.Errorf("rdp: target port %d out of range", credentials.Port)
		}
		rdpConfig := rdp.RDPProxyConfig{
			TargetHost:      credentials.Host,
			TargetPort:      uint16(credentials.Port),
			InjectUsername:  credentials.Username,
			InjectPassword:  credentials.Password,
			InjectDomain:    credentials.Domain,
			SessionID:       pamConfig.SessionId,
			SessionLogger:   sessionLogger,
			PriorElapsedNs:  pamConfig.SessionUploader.GetPriorElapsedNs(pamConfig.SessionId),
			SessionUploader: pamConfig.SessionUploader,
		}
		proxy := rdp.NewRDPProxy(rdpConfig)
		log.Info().
			Str("sessionId", pamConfig.SessionId).
			Str("target", fmt.Sprintf("%s:%d", credentials.Host, credentials.Port)).
			Bool("browser", browserRDP).
			Msg("Starting RDP PAM proxy")
		if browserRDP {
			return proxy.HandleConnectionRDCleanPath(ctx, handlerConn)
		}
		return proxy.HandleConnection(ctx, handlerConn)
	case session.ResourceTypeGcpServiceAccount:
		gcpConfig := gcp.GCPProxyConfig{
			Token:         credentials.Token,
			SessionID:     pamConfig.SessionId,
			SessionLogger: sessionLogger,
		}
		proxy := gcp.NewGCPProxy(gcpConfig)
		log.Info().
			Str("sessionId", pamConfig.SessionId).
			Str("serviceAccountEmail", credentials.ServiceAccountEmail).
			Msg("Starting GCP Service Account PAM proxy")
		return proxy.HandleConnection(ctx, handlerConn)
	case session.ResourceTypeSnowflake:
		var blockedCommands []*regexp.Regexp
		if credentials.PolicyRules != nil {
			blockedCommands = compilePolicyPatterns(rulePatterns(credentials.PolicyRules.CommandBlocking), pamConfig.SessionId, "command-blocking")
		}

		proxy := snowflake.NewSnowflakeProxy(snowflake.SnowflakeProxyConfig{
			Account:         credentials.Account,
			Username:        credentials.Username,
			AuthMethod:      credentials.AuthMethod,
			Password:        credentials.Password,
			Token:           credentials.Token,
			PrivateKey:      credentials.PrivateKey,
			PrivateKeyPass:  credentials.PrivateKeyPassphrase,
			Warehouse:       credentials.Warehouse,
			Database:        credentials.Database,
			Schema:          credentials.Schema,
			Role:            credentials.Role,
			SessionID:       pamConfig.SessionId,
			SessionExpiry:   pamConfig.ExpiryTime,
			SessionLogger:   sessionLogger,
			BlockedCommands: blockedCommands,
			OutputMasker:    outputMasker,
			ColumnRules:     columnRules,
			MaxRows:         maxRows,
		})
		if err := proxy.Connect(ctx); err != nil {
			return err
		}
		defer proxy.Close()

		log.Info().
			Str("sessionId", pamConfig.SessionId).
			Str("account", credentials.Account).
			Msg("Starting Snowflake PAM proxy")
		return proxy.HandleConnection(ctx, handlerConn)
	case session.ResourceTypeClickhouse:
		var blockedCommands []*regexp.Regexp
		if credentials.PolicyRules != nil {
			blockedCommands = compilePolicyPatterns(rulePatterns(credentials.PolicyRules.CommandBlocking), pamConfig.SessionId, "command-blocking")
		}

		// An empty address is what tells the handler an interface is not served.
		nativeAddr := ""
		if credentials.NativePort > 0 {
			nativeAddr = net.JoinHostPort(credentials.Host, strconv.Itoa(credentials.NativePort))
		}
		httpAddr := ""
		if credentials.Port > 0 {
			httpAddr = net.JoinHostPort(credentials.Host, strconv.Itoa(credentials.Port))
		}
		if httpAddr == "" && nativeAddr == "" {
			return fmt.Errorf("clickhouse account has neither a HTTP port nor a native port configured")
		}

		proxy := clickhouse.NewClickHouseProxy(clickhouse.ClickHouseProxyConfig{
			TargetAddr:      httpAddr,
			NativeAddr:      nativeAddr,
			Username:        credentials.Username,
			Password:        credentials.Password,
			Database:        credentials.Database,
			EnableTLS:       credentials.SSLEnabled,
			TLSConfig:       tlsConfig,
			SessionID:       pamConfig.SessionId,
			SessionLogger:   sessionLogger,
			BlockedCommands: blockedCommands,
		})
		log.Info().
			Str("sessionId", pamConfig.SessionId).
			Str("target", httpAddr).
			Str("nativeTarget", nativeAddr).
			Bool("sslEnabled", credentials.SSLEnabled).
			Msg("Starting ClickHouse PAM proxy")
		return proxy.HandleConnection(ctx, handlerConn)
	case session.ResourceTypeAzureCli:
		azureConfig := azure.AzureProxyConfig{
			Tokens:        credentials.Tokens,
			SessionID:     pamConfig.SessionId,
			SessionLogger: sessionLogger,
		}
		proxy := azure.NewAzureProxy(azureConfig)
		log.Info().
			Str("sessionId", pamConfig.SessionId).
			Msg("Starting Azure CLI PAM proxy")
		return proxy.HandleConnection(ctx, handlerConn)
	case session.ResourceTypeAwsIam:
		proxy := aws.NewAWSProxy(aws.AWSProxyConfig{
			SessionID:     pamConfig.SessionId,
			SessionLogger: sessionLogger,
			GetCredentials: func() (aws.Credentials, error) {
				current, err := pamConfig.CredentialsManager.GetPAMSessionCredentials(pamConfig.SessionId, pamConfig.ExpiryTime)
				if err != nil {
					return aws.Credentials{}, awsCredentialsError(err)
				}
				return aws.Credentials{
					AccessKeyID:     current.AccessKeyId,
					SecretAccessKey: current.SecretAccessKey,
					SessionToken:    current.SessionToken,
				}, nil
			},
		})
		log.Info().
			Str("sessionId", pamConfig.SessionId).
			Msg("Starting AWS IAM PAM proxy")
		return proxy.HandleConnection(ctx, handlerConn)
	default:
		return fmt.Errorf("unsupported resource type: %s", pamConfig.ResourceType)
	}
}
