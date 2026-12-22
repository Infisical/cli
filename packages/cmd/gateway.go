package cmd

import (
	"context"
	"fmt"
	"github.com/Infisical/infisical-merge/packages/iac"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/config"
	gatewayv2 "github.com/Infisical/infisical-merge/packages/gateway-v2"
	"github.com/Infisical/infisical-merge/packages/gateway-v2/diagnostics"
	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/go-resty/resty/v2"
	infisicalSdk "github.com/infisical/go-sdk"
	"github.com/pkg/errors"
	"github.com/posthog/posthog-go"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

func getInfisicalSdkInstance(cmd *cobra.Command) (infisicalSdk.InfisicalClientInterface, context.CancelFunc, error) {

	ctx, cancel := context.WithCancel(cmd.Context())
	infisicalClient := infisicalSdk.NewInfisicalClient(ctx, infisicalSdk.Config{
		SiteUrl:   config.INFISICAL_URL,
		UserAgent: api.USER_AGENT,
	})

	token, err := util.GetInfisicalToken(cmd)
	if err != nil {
		cancel()
		return nil, nil, err
	}

	// if the --token param is set, we use it directly for authentication
	if token != nil {
		infisicalClient.Auth().SetAccessToken(token.Token)
		return infisicalClient, cancel, nil
	}

	// if the --token param is not set, we use the auth-method flag to determine the authentication method, and perform the appropriate login flow based on that
	authMethod, err := util.GetCmdFlagOrEnv(cmd, "auth-method", []string{util.INFISICAL_AUTH_METHOD_NAME})

	if err != nil {
		cancel()
		return nil, nil, err
	}

	authMethodValid, strategy := util.IsAuthMethodValid(authMethod, false)
	if !authMethodValid {
		util.PrintErrorMessageAndExit(fmt.Sprintf("Invalid login method: %s", authMethod))
	}

	sdkAuthenticator := util.NewSdkAuthenticator(infisicalClient, cmd)

	authStrategies := map[util.AuthStrategyType]func() (credential infisicalSdk.MachineIdentityCredential, e error){
		util.AuthStrategy.UNIVERSAL_AUTH:    sdkAuthenticator.HandleUniversalAuthLogin,
		util.AuthStrategy.KUBERNETES_AUTH:   sdkAuthenticator.HandleKubernetesAuthLogin,
		util.AuthStrategy.AZURE_AUTH:        sdkAuthenticator.HandleAzureAuthLogin,
		util.AuthStrategy.GCP_ID_TOKEN_AUTH: sdkAuthenticator.HandleGcpIdTokenAuthLogin,
		util.AuthStrategy.GCP_IAM_AUTH:      sdkAuthenticator.HandleGcpIamAuthLogin,
		util.AuthStrategy.AWS_IAM_AUTH:      sdkAuthenticator.HandleAwsIamAuthLogin,
		util.AuthStrategy.OIDC_AUTH:         sdkAuthenticator.HandleOidcAuthLogin,
		util.AuthStrategy.JWT_AUTH:          sdkAuthenticator.HandleJwtAuthLogin,
	}

	_, err = authStrategies[strategy]()

	if err != nil {
		cancel()
		return nil, nil, err
	}

	return infisicalClient, cancel, nil
}

var gatewayCmd = &cobra.Command{
	Use:   "gateway",
	Short: "Manage the Infisical gateway",
	Long:  "Run the Infisical gateway in the foreground or manage its systemd service installation. Use 'gateway start' to run it and 'gateway systemd install' to set up the systemd service.",
	Example: `infisical gateway start my-gateway --token=<token>
  sudo infisical gateway systemd install my-gateway --token=<token> --domain=<domain>`,
	DisableFlagsInUseLine: true,
	Args:                  cobra.NoArgs,
}

var gatewayStartCmd = &cobra.Command{
	Use:   "start [name]",
	Short: "Start the Infisical gateway",
	Long:  "Start the Infisical gateway component.",
	Example: `infisical gateway start my-gateway --token=<token>
  infisical gateway start my-gateway --enroll-method=kubernetes --gateway-id=<gateway-id>`,
	DisableFlagsInUseLine: true,
	Args:                  cobra.MaximumNArgs(1),
	PreRunE: func(cmd *cobra.Command, args []string) error {
		pkcs11ModulePath, _ := util.GetCmdFlagOrEnv(cmd, "pkcs11-module", []string{gatewayv2.INFISICAL_PKCS11_MODULE_ENV_NAME})
		if pkcs11ModulePath == "" {
			return nil
		}
		if !filepath.IsAbs(pkcs11ModulePath) {
			return fmt.Errorf("--pkcs11-module must be an absolute path (got %q)", pkcs11ModulePath)
		}
		info, err := os.Stat(pkcs11ModulePath)
		if err != nil {
			return fmt.Errorf("PKCS#11 driver not found at %q: %w", pkcs11ModulePath, err)
		}
		if info.IsDir() {
			return fmt.Errorf("--pkcs11-module path is a directory, expected a driver file: %q", pkcs11ModulePath)
		}
		return gatewayv2.MaybeExecPkcs11Launcher(pkcs11ModulePath, os.Args)
	},
	Run: func(cmd *cobra.Command, args []string) {
		logBuffer := diagnostics.NewLogBuffer(diagnostics.DefaultLogBufferLines)
		teeLogs(logBuffer)
		util.BeforeErrorExit = func(err error, messages []string) {
			exitLogger := zerolog.New(logBuffer)
			event := exitLogger.Error().Timestamp()
			if err != nil {
				event = event.Err(err)
			}
			message := strings.Join(messages, "; ")
			if message == "" {
				message = "The gateway exited with an error"
			}
			event.Msg(message)
		}

		enrollMethod, _ := cmd.Flags().GetString("enroll-method")
		// Fall back to env var for systemd-managed runs where flags aren't set.
		if enrollMethod == "" {
			enrollMethod = os.Getenv(gatewayv2.ENROLL_METHOD_ENV_NAME)
		}
		if enrollMethod != "" &&
			enrollMethod != gatewayv2.EnrollMethodToken &&
			enrollMethod != gatewayv2.EnrollMethodAws &&
			enrollMethod != gatewayv2.EnrollMethodGcp &&
			enrollMethod != gatewayv2.EnrollMethodKubernetes {
			util.PrintErrorMessageAndExit(fmt.Sprintf("Invalid enroll method: %s. Valid values are '%s', '%s', '%s', and '%s'",
				enrollMethod, gatewayv2.EnrollMethodToken, gatewayv2.EnrollMethodAws, gatewayv2.EnrollMethodGcp, gatewayv2.EnrollMethodKubernetes))
		}
		var alreadyEnrolled bool
		var enrolledAccessToken string // set during fresh enrollment, used directly to avoid env var interference

		// Resolve gateway name early so config files can be scoped per gateway.
		// Positional arg > --name flag (deprecated) > env var
		var gatewayName string
		if len(args) > 0 {
			gatewayName = args[0]
		} else {
			gatewayName, _ = util.GetCmdFlagOrEnv(cmd, "name", []string{gatewayv2.GATEWAY_NAME_ENV_NAME})
		}
		if gatewayName == "" {
			util.HandleError(errors.New("gateway name is required (provide as positional argument)"))
		}

		logFileMaxSize, _ := cmd.Flags().GetInt("diagnostics-log-max-size")
		if envValue := strings.TrimSpace(os.Getenv(gatewayv2.DIAGNOSTICS_LOG_MAX_SIZE_ENV_NAME)); envValue != "" && !cmd.Flags().Changed("diagnostics-log-max-size") {
			if size, err := strconv.Atoi(envValue); err == nil && size >= 0 {
				logFileMaxSize = size
			} else {
				log.Warn().Msgf("Ignoring %s=%q: it must be a whole number of MB, 0 or more", gatewayv2.DIAGNOSTICS_LOG_MAX_SIZE_ENV_NAME, envValue)
			}
		}
		if logFilePath, err := logBuffer.PersistTo(gatewayName, logFileMaxSize); err != nil && logFilePath != "" {
			log.Warn().Err(err).Msgf("Unable to write %s for infisical gateway diagnostics; the gateway keeps trying", logFilePath)
		} else if err != nil {
			log.Warn().Err(err).Msg("Unable to keep a log file for infisical gateway diagnostics; it will only see this gateway's logs while it runs")
		} else if logFilePath != "" {
			log.Debug().Msgf("Keeping recent logs for infisical gateway diagnostics in %s", logFilePath)
		}

		if flagDomain, _ := cmd.Flags().GetString("domain"); flagDomain != "" {
			config.INFISICAL_URL = util.AppendAPIEndpoint(flagDomain)
		} else if storedDomain, _ := gatewayv2.LoadStoredDomain(gatewayName); storedDomain != "" {
			config.INFISICAL_URL = util.AppendAPIEndpoint(storedDomain)
		} else if profileDomain := util.ActiveProfileDomain(); profileDomain != "" {
			config.INFISICAL_URL = util.AppendAPIEndpoint(profileDomain)
		}

		// --- AWS Auth path ---
		if enrollMethod == gatewayv2.EnrollMethodAws {
			gatewayID, _ := cmd.Flags().GetString("gateway-id")
			if gatewayID == "" {
				gatewayID = os.Getenv(gatewayv2.INFISICAL_GATEWAY_ID_KEY)
			}
			if gatewayID == "" {
				stored, _ := gatewayv2.LoadStoredGatewayID(gatewayName)
				gatewayID = stored
			}
			if gatewayID == "" {
				util.HandleError(errors.New("--gateway-id is required when --enroll-method=aws"))
			}

			httpClient, err := util.GetRestyClientWithCustomHeaders()
			if err != nil {
				util.HandleError(err, "unable to create HTTP client")
			}

			log.Info().Msg("Authenticating gateway via AWS Auth (STS GetCallerIdentity)...")
			accessTokenStr, err := gatewayv2.LoginGatewayWithAws(cmd.Context(), httpClient, gatewayID)
			if err != nil {
				util.HandleError(err, "AWS Auth login failed")
			}

			enrolledAccessToken = accessTokenStr
			alreadyEnrolled = true // skip the stored-token branch below; we have a fresh one in hand

			// Don't persist the JWT — AWS-auth re-mints a fresh one on every start, so any
			// on-disk copy would be stale and is never read back. enrolledAccessToken (in
			// memory) is what downstream code uses.
			if err := gatewayv2.SaveGatewayID(gatewayName, gatewayID); err != nil {
				util.HandleError(err, "failed to save gateway id to config")
			}

			if err := gatewayv2.SaveDomain(gatewayName, config.INFISICAL_URL); err != nil {
				util.HandleError(err, "failed to save domain to config")
			}

			log.Info().Msgf("Gateway authenticated via AWS Auth. State saved to %s", gatewayv2.GetConfPathDisplay(gatewayName))
			log.Info().Msg("Starting gateway...")
		}

		// --- GCP Auth path ---
		if enrollMethod == gatewayv2.EnrollMethodGcp {
			gatewayID, _ := cmd.Flags().GetString("gateway-id")
			if gatewayID == "" {
				gatewayID = os.Getenv(gatewayv2.INFISICAL_GATEWAY_ID_KEY)
			}
			if gatewayID == "" {
				stored, _ := gatewayv2.LoadStoredGatewayID(gatewayName)
				gatewayID = stored
			}
			if gatewayID == "" {
				util.HandleError(errors.New("--gateway-id is required when --enroll-method=gcp"))
			}

			gcpAuthType, _ := util.GetCmdFlagOrEnvWithDefaultValue(cmd, "gcp-auth-type", []string{gatewayv2.GCP_AUTH_TYPE_ENV_NAME}, gatewayv2.GcpAuthTypeGce)
			if gcpAuthType != gatewayv2.GcpAuthTypeGce && gcpAuthType != gatewayv2.GcpAuthTypeIam {
				util.PrintErrorMessageAndExit(fmt.Sprintf("Invalid gcp auth type: %s. Valid values are '%s' and '%s'",
					gcpAuthType, gatewayv2.GcpAuthTypeGce, gatewayv2.GcpAuthTypeIam))
			}

			var serviceAccountKeyPath string
			if gcpAuthType == gatewayv2.GcpAuthTypeIam {
				serviceAccountKeyPath, _ = util.GetCmdFlagOrEnv(cmd, "service-account-key-file-path", []string{util.INFISICAL_GCP_IAM_SERVICE_ACCOUNT_KEY_FILE_PATH_NAME})
			} else if keyPath, _ := cmd.Flags().GetString("service-account-key-file-path"); keyPath != "" {
				util.PrintErrorMessageAndExit(fmt.Sprintf("--service-account-key-file-path only applies to --gcp-auth-type=%s", gatewayv2.GcpAuthTypeIam))
			}

			httpClient, err := util.GetRestyClientWithCustomHeaders()
			if err != nil {
				util.HandleError(err, "unable to create HTTP client")
			}

			log.Info().Msgf("Authenticating gateway via GCP Auth (%s)...", gcpAuthType)
			accessTokenStr, err := gatewayv2.LoginGatewayWithGcp(cmd.Context(), httpClient, gatewayID, gcpAuthType, serviceAccountKeyPath)
			if err != nil {
				util.HandleError(err, "GCP Auth login failed")
			}

			enrolledAccessToken = accessTokenStr
			alreadyEnrolled = true

			if err := gatewayv2.SaveGatewayID(gatewayName, gatewayID); err != nil {
				util.HandleError(err, "failed to save gateway id to config")
			}

			if err := gatewayv2.SaveDomain(gatewayName, config.INFISICAL_URL); err != nil {
				util.HandleError(err, "failed to save domain to config")
			}

			log.Info().Msgf("Gateway authenticated via GCP Auth. State saved to %s", gatewayv2.GetConfPathDisplay(gatewayName))
			log.Info().Msg("Starting gateway...")
		}

		// --- Kubernetes Auth path ---
		if enrollMethod == gatewayv2.EnrollMethodKubernetes {
			gatewayID, _ := cmd.Flags().GetString("gateway-id")
			if gatewayID == "" {
				gatewayID = os.Getenv(gatewayv2.INFISICAL_GATEWAY_ID_KEY)
			}
			if gatewayID == "" {
				stored, _ := gatewayv2.LoadStoredGatewayID(gatewayName)
				gatewayID = stored
			}
			if gatewayID == "" {
				util.HandleError(errors.New("--gateway-id is required when --enroll-method=kubernetes"))
			}

			tokenPath, _ := util.GetCmdFlagOrEnv(cmd, "service-account-token-path", []string{util.INFISICAL_KUBERNETES_SERVICE_ACCOUNT_TOKEN_NAME})

			httpClient, err := util.GetRestyClientWithCustomHeaders()
			if err != nil {
				util.HandleError(err, "unable to create HTTP client")
			}

			log.Info().Msg("Authenticating gateway via Kubernetes Auth (service account token review)...")
			accessTokenStr, err := gatewayv2.LoginGatewayWithKubernetes(httpClient, gatewayID, tokenPath)
			if err != nil {
				util.HandleError(err, "Kubernetes Auth login failed")
			}

			enrolledAccessToken = accessTokenStr
			alreadyEnrolled = true // skip the stored-token branch below; we have a fresh one in hand

			// No SaveAccessToken here: a fresh JWT is minted on every start, so an on-disk copy
			// would only ever be stale.
			if err := gatewayv2.SaveGatewayID(gatewayName, gatewayID); err != nil {
				util.HandleError(err, "failed to save gateway id to config")
			}

			if err := gatewayv2.SaveDomain(gatewayName, config.INFISICAL_URL); err != nil {
				util.HandleError(err, "failed to save domain to config")
			}

			log.Info().Msgf("Gateway authenticated via Kubernetes Auth. State saved to %s", gatewayv2.GetConfPathDisplay(gatewayName))
			log.Info().Msg("Starting gateway...")
		}

		// --- Enrollment token path ---
		if enrollMethod == gatewayv2.EnrollMethodToken {
			enrollToken, err := cmd.Flags().GetString("token")
			if err != nil || enrollToken == "" {
				util.HandleError(errors.New("--token is required when --enroll-method=token"))
			}

			// Check if this is the same token we already enrolled with.
			// If so, skip enrollment and just start the gateway.
			storedEnrollToken, _ := gatewayv2.LoadStoredEnrollmentToken(gatewayName)
			alreadyEnrolled = storedEnrollToken != "" && storedEnrollToken == enrollToken

			if alreadyEnrolled {
				log.Info().Msg("Enrollment token matches stored token. Skipping enrollment.")
			} else {
				httpClient, err := util.GetRestyClientWithCustomHeaders()
				if err != nil {
					util.HandleError(err, "unable to create HTTP client")
				}

				log.Info().Msg("Enrolling gateway with enrollment token...")
				enrollResp, err := api.CallEnrollGateway(httpClient, api.EnrollGatewayRequest{
					Token: enrollToken,
				})
				if err != nil {
					util.HandleError(err, "enrollment failed")
				}

				enrolledAccessToken = enrollResp.AccessToken
				if err := gatewayv2.SaveAccessToken(gatewayName, enrollResp.AccessToken); err != nil {
					util.HandleError(err, "failed to save gateway access token")
				}

				if err := gatewayv2.SaveEnrollmentToken(gatewayName, enrollToken); err != nil {
					util.HandleError(err, "failed to save enrollment token to config")
				}

				if err := gatewayv2.SaveDomain(gatewayName, config.INFISICAL_URL); err != nil {
					util.HandleError(err, "failed to save domain to config")
				}

				log.Info().Msgf("Gateway enrolled successfully. Access token saved to %s", gatewayv2.GetConfPathDisplay(gatewayName))
			}

			log.Info().Msg("Starting gateway...")
		}

		isResourceAuth := enrollMethod == gatewayv2.EnrollMethodToken ||
			enrollMethod == gatewayv2.EnrollMethodAws ||
			enrollMethod == gatewayv2.EnrollMethodGcp ||
			enrollMethod == gatewayv2.EnrollMethodKubernetes

		// Only use the stored token when no explicit identity credentials are provided.
		// If --token or --auth-method is set, the user wants the identity-based path.
		var runningWithStoredToken bool
		if isResourceAuth {
			// Just enrolled / logged-in above; use the freshly saved token.
			runningWithStoredToken = true
		} else {
			hasExplicitCreds := cmd.Flags().Changed("token") || cmd.Flags().Changed("auth-method")

			if !hasExplicitCreds {
				storedToken, loadErr := gatewayv2.LoadStoredAccessToken(gatewayName)
				if loadErr != nil {
					util.HandleError(loadErr, "failed to load stored gateway access token")
				}

				if storedToken != "" {
					log.Info().Msg("Using stored gateway access token")
					runningWithStoredToken = true
				}
			}
		}

		var err error

		pamSessionRecordingPath, err := util.GetCmdFlagOrEnv(cmd, "pam-session-recording-path", []string{gatewayv2.INFISICAL_PAM_SESSION_RECORDING_PATH_ENV_NAME})
		if err == nil && pamSessionRecordingPath != "" {
			session.SetSessionRecordingPath(pamSessionRecordingPath)
		}

		var accessToken atomic.Value
		cancelSdk := func() {}           // noop by default
		var sdkTokenGetter func() string // nil when using stored token
		if runningWithStoredToken {
			if enrolledAccessToken != "" {
				// Fresh enrollment: use the token directly to avoid env var interference
				accessToken.Store(enrolledAccessToken)
			} else {
				loadedToken, loadErr := gatewayv2.LoadStoredAccessToken(gatewayName)
				if loadErr != nil || loadedToken == "" {
					util.HandleError(errors.New("no stored access token found"))
				}
				accessToken.Store(loadedToken)
			}
		} else {
			infisicalClient, sdkCancel, sdkErr := getInfisicalSdkInstance(cmd)
			if sdkErr != nil {
				util.HandleError(sdkErr, "unable to get infisical client")
			}
			cancelSdk = sdkCancel
			defer cancelSdk()
			accessToken.Store(infisicalClient.Auth().GetAccessToken())
			sdkTokenGetter = infisicalClient.Auth().GetAccessToken
		}

		if accessToken.Load().(string) == "" {
			util.HandleError(errors.New("no access token found"))
		}

		listenAddress, _ := util.GetCmdFlagOrEnv(cmd, "listen-address", []string{gatewayv2.LISTEN_ADDRESS_ENV_NAME})

		// Determine if relay was explicitly selected (flag or env var).
		explicitRelay, _ := util.GetCmdFlagOrEnvWithDefaultValue(cmd, "target-relay-name", nil, "")
		if explicitRelay == "" {
			explicitRelay, _ = util.GetCmdFlagOrEnvWithDefaultValue(cmd, "relay", []string{gatewayv2.RELAY_NAME_ENV_NAME}, "")
		}

		// Failover picks a relay on its own, so a direct-listen gateway must not have it enabled.
		var relaySelector func(httpClient *resty.Client) (string, error)
		switch {
		case explicitRelay != "":
			log.Info().Msg("Relay explicitly selected; automatic failover is disabled")
		case listenAddress != "":
			log.Info().Msg("Gateway is listening for direct connections; relay failover is disabled")
		default:
			relaySelector = func(httpClient *resty.Client) (string, error) {
				return util.SelectRelay(httpClient, true)
			}
		}
		relayName := explicitRelay
		if relayName == "" && listenAddress == "" {
			relayName, err = util.GetRelayName(cmd, false, accessToken.Load().(string))
			if err != nil {
				util.HandleError(err, "unable to get relay name")
			}
		}

		pkcs11ModulePath, _ := util.GetCmdFlagOrEnv(cmd, "pkcs11-module", []string{gatewayv2.INFISICAL_PKCS11_MODULE_ENV_NAME})
		bindAddress, _ := util.GetCmdFlagOrEnv(cmd, "bind", []string{gatewayv2.BIND_ADDRESS_ENV_NAME})

		iacWorker, err := iacWorkerConfigFromFlags(cmd, gatewayName)
		if err != nil {
			util.HandleError(err)
		}

		gatewayInstance, err := gatewayv2.NewGateway(&gatewayv2.GatewayConfig{
			IacWorker:        iacWorker,
			Name:             gatewayName,
			RelayName:        relayName,
			ReconnectDelay:   10 * time.Second,
			UseV3Connect:     runningWithStoredToken,
			Pkcs11ModulePath: pkcs11ModulePath,
			ListenAddress:    listenAddress,
			BindAddress:      bindAddress,
			RelaySelector:    relaySelector,
		})

		if err != nil {
			util.HandleError(err, "unable to create gateway instance")
		}

		gatewayInstance.SetToken(accessToken.Load().(string))

		Telemetry.CaptureEventAsync("cli-command:gateway-v2", posthog.NewProperties().Set("version", util.CLI_VERSION))

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

		ctx, cancelCmd := context.WithCancel(cmd.Context())
		defer cancelCmd()

		go diagnostics.ServeSocket(ctx, gatewayName, gatewayInstance.DiagnosticsStatus, logBuffer)

		go func() {
			<-sigCh
			log.Info().Msg("Received shutdown signal, shutting down gateway...")
			cancelCmd()
			cancelSdk()

			// Give graceful shutdown 10 seconds, then force exit on second signal
			select {
			case <-sigCh:
				log.Warn().Msg("Second signal received, force exit triggered")
				os.Exit(1)
			case <-time.After(10 * time.Second):
				log.Info().Msg("Graceful shutdown completed")
				os.Exit(0)
			}
		}()

		// Token refresh goroutine - runs every 10 seconds (SDK-managed tokens only)
		if sdkTokenGetter != nil {
			go func() {
				tokenRefreshTicker := time.NewTicker(10 * time.Second)
				defer tokenRefreshTicker.Stop()

				for {
					select {
					case <-tokenRefreshTicker.C:
						if ctx.Err() != nil {
							return
						}

						newToken := sdkTokenGetter()
						if newToken != "" && newToken != accessToken.Load().(string) {
							accessToken.Store(newToken)
							gatewayInstance.SetToken(newToken)
						}

					case <-ctx.Done():
						return
					}
				}
			}()
		}

		err = gatewayInstance.Start(ctx)
		if err != nil {
			util.HandleError(err, "unable to start gateway instance")
		}
	},
}

var gatewaySystemdCmd = &cobra.Command{
	Use:   "systemd",
	Short: "Manage systemd service for Infisical gateway",
	Long:  "Manage systemd service for Infisical gateway. Use 'systemd install' to install and enable the service.",
	Example: `sudo infisical gateway systemd install my-gateway --token=<token> --domain=<domain>
  sudo infisical gateway systemd uninstall my-gateway`,
	DisableFlagsInUseLine: true,
	Args:                  cobra.NoArgs,
}

var gatewaySystemdInstallCmd = &cobra.Command{
	Use:                   "install [name]",
	Short:                 "Install and enable systemd service for the gateway (requires sudo)",
	Long:                  "Install and enable systemd service for the gateway. Must be run with sudo on Linux.",
	Example:               "sudo infisical gateway systemd install my-gateway --token=<token> --domain=<domain>",
	DisableFlagsInUseLine: true,
	Args:                  cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		if runtime.GOOS != "linux" {
			util.HandleError(fmt.Errorf("systemd service installation is only supported on Linux"))
		}

		if os.Geteuid() != 0 {
			util.HandleError(fmt.Errorf("systemd service installation requires root/sudo privileges"))
		}

		domain, err := cmd.Flags().GetString("domain")
		if err != nil {
			util.HandleError(err, "Unable to parse domain flag")
		}

		if domain != "" {
			config.INFISICAL_URL = util.AppendAPIEndpoint(domain)
		}

		// Resolve gateway name: positional arg > --name flag (deprecated) > env var
		var gatewayName string
		if len(args) > 0 {
			gatewayName = args[0]
		} else {
			gatewayName, _ = cmd.Flags().GetString("name")
		}
		if gatewayName == "" {
			util.HandleError(errors.New("gateway name is required (provide as positional argument or --name flag)"))
		}

		serviceLogFile, err := cmd.Flags().GetString("log-file")
		if err != nil {
			util.HandleError(err, "Unable to parse log-file flag")
		}

		enrollMethod, _ := cmd.Flags().GetString("enroll-method")
		if enrollMethod == gatewayv2.EnrollMethodKubernetes {
			util.HandleError(errors.New("--enroll-method=kubernetes is only supported for in-cluster gateways, which are not managed by systemd. Deploy the gateway as a Kubernetes workload and run 'infisical gateway start' with --enroll-method=kubernetes instead"))
		}

		pkcs11ModulePath, _ := cmd.Flags().GetString("pkcs11-module")
		if pkcs11ModulePath != "" && !filepath.IsAbs(pkcs11ModulePath) {
			util.HandleError(fmt.Errorf("--pkcs11-module must be an absolute path (got %q)", pkcs11ModulePath))
		}
		listenAddress, _ := util.GetCmdFlagOrEnv(cmd, "listen-address", []string{gatewayv2.LISTEN_ADDRESS_ENV_NAME})
		bindAddress, _ := util.GetCmdFlagOrEnv(cmd, "bind", []string{gatewayv2.BIND_ADDRESS_ENV_NAME})
		resolveRelayName := func(accessToken string) (string, error) {
			if listenAddress == "" {
				return util.GetRelayName(cmd, false, accessToken)
			}
			relayName, _ := util.GetCmdFlagOrEnvWithDefaultValue(cmd, "target-relay-name", nil, "")
			if relayName == "" {
				relayName, _ = util.GetCmdFlagOrEnvWithDefaultValue(cmd, "relay", []string{gatewayv2.RELAY_NAME_ENV_NAME}, "")
			}
			return relayName, nil
		}

		var installedServiceName string

		if enrollMethod == gatewayv2.EnrollMethodToken {
			// --- Enrollment token path ---
			enrollToken, flagErr := cmd.Flags().GetString("token")
			if flagErr != nil || enrollToken == "" {
				util.HandleError(errors.New("--token is required when --enroll-method=token"))
			}

			relayName, _ := resolveRelayName("")

			httpClient, clientErr := util.GetRestyClientWithCustomHeaders()
			if clientErr != nil {
				util.HandleError(clientErr, "unable to create HTTP client")
			}

			log.Info().Msg("Enrolling gateway with enrollment token...")
			enrollResp, enrollErr := api.CallEnrollGateway(httpClient, api.EnrollGatewayRequest{
				Token: enrollToken,
			})
			if enrollErr != nil {
				util.HandleError(enrollErr, "enrollment failed")
			}

			// Install systemd service using the long-lived access token
			svcName, installErr := gatewayv2.InstallEnrolledGatewaySystemdService(enrollResp.AccessToken, domain, gatewayName, relayName, listenAddress, bindAddress, serviceLogFile, pkcs11ModulePath)
			if installErr != nil {
				util.HandleError(installErr, "Unable to install systemd service")
			}
			installedServiceName = svcName
		} else if enrollMethod == gatewayv2.EnrollMethodAws {
			// --- AWS Auth path ---
			// Don't perform the AWS login at install time — the gateway does it on each service
			// start (so a fresh JWT is minted every restart, matching server-side tokenVersion).
			gatewayID, _ := cmd.Flags().GetString("gateway-id")
			if gatewayID == "" {
				util.HandleError(errors.New("--gateway-id is required when --enroll-method=aws"))
			}

			relayName, _ := resolveRelayName("")

			svcName, installErr := gatewayv2.InstallAwsAuthGatewaySystemdService(gatewayID, domain, gatewayName, relayName, listenAddress, bindAddress, serviceLogFile, pkcs11ModulePath)
			if installErr != nil {
				util.HandleError(installErr, "Unable to install systemd service")
			}
			installedServiceName = svcName
		} else if enrollMethod == gatewayv2.EnrollMethodGcp {
			// --- GCP Auth path ---
			gatewayID, _ := cmd.Flags().GetString("gateway-id")
			if gatewayID == "" {
				util.HandleError(errors.New("--gateway-id is required when --enroll-method=gcp"))
			}

			gcpAuthType, _ := util.GetCmdFlagOrEnvWithDefaultValue(cmd, "gcp-auth-type", []string{gatewayv2.GCP_AUTH_TYPE_ENV_NAME}, gatewayv2.GcpAuthTypeGce)
			if gcpAuthType != gatewayv2.GcpAuthTypeGce && gcpAuthType != gatewayv2.GcpAuthTypeIam {
				util.PrintErrorMessageAndExit(fmt.Sprintf("Invalid gcp auth type: %s. Valid values are '%s' and '%s'",
					gcpAuthType, gatewayv2.GcpAuthTypeGce, gatewayv2.GcpAuthTypeIam))
			}

			var serviceAccountKeyPath string
			if gcpAuthType == gatewayv2.GcpAuthTypeIam {
				serviceAccountKeyPath, _ = util.GetCmdFlagOrEnv(cmd, "service-account-key-file-path", []string{util.INFISICAL_GCP_IAM_SERVICE_ACCOUNT_KEY_FILE_PATH_NAME})
			} else if keyPath, _ := cmd.Flags().GetString("service-account-key-file-path"); keyPath != "" {
				util.PrintErrorMessageAndExit(fmt.Sprintf("--service-account-key-file-path only applies to --gcp-auth-type=%s", gatewayv2.GcpAuthTypeIam))
			}
			if serviceAccountKeyPath != "" {
				// The unit sets InaccessibleDirectories=/home with no working directory.
				if !filepath.IsAbs(serviceAccountKeyPath) {
					util.HandleError(fmt.Errorf("--service-account-key-file-path must be an absolute path (got %q)", serviceAccountKeyPath))
				}
				cleaned := filepath.Clean(serviceAccountKeyPath)
				for _, dir := range []string{"/home/", "/tmp/"} {
					if strings.HasPrefix(cleaned, dir) {
						util.HandleError(fmt.Errorf("--service-account-key-file-path must not be under %s: the systemd service cannot read it there. Move the key somewhere like /etc/infisical (got %q)", strings.TrimSuffix(dir, "/"), serviceAccountKeyPath))
					}
				}
				if _, statErr := os.Stat(serviceAccountKeyPath); statErr != nil {
					util.HandleError(fmt.Errorf("GCP service account key not found at %q: %w", serviceAccountKeyPath, statErr))
				}
			}

			relayName, _ := resolveRelayName("")

			svcName, installErr := gatewayv2.InstallGcpAuthGatewaySystemdService(gatewayID, gcpAuthType, serviceAccountKeyPath, domain, gatewayName, relayName, listenAddress, bindAddress, serviceLogFile, pkcs11ModulePath)
			if installErr != nil {
				util.HandleError(installErr, "Unable to install systemd service")
			}
			installedServiceName = svcName
		} else {
			// --- Machine identity token path ---
			token, tokenErr := util.GetInfisicalToken(cmd)
			if tokenErr != nil {
				util.HandleError(tokenErr, "Unable to parse flag")
			}

			if token == nil {
				util.HandleError(errors.New("Token not found"))
			}

			relayName, relayErr := resolveRelayName(token.Token)
			if relayErr != nil {
				util.HandleError(relayErr, "unable to get relay name")
			}

			svcName, installErr := gatewayv2.InstallGatewaySystemdService(token.Token, domain, gatewayName, relayName, listenAddress, bindAddress, serviceLogFile, pkcs11ModulePath)
			if installErr != nil {
				util.HandleError(installErr, "Unable to install systemd service")
			}
			installedServiceName = svcName
		}

		if installedServiceName == "" {
			return
		}

		enableCmd := exec.Command("systemctl", "enable", installedServiceName)
		if err := enableCmd.Run(); err != nil {
			util.HandleError(err, "Failed to enable systemd service")
		}

		log.Info().Msgf("Successfully installed and enabled %s service", installedServiceName)
		log.Info().Msgf("To start the service, run: sudo systemctl start %s", installedServiceName)
	},
}

var gatewaySystemdUninstallCmd = &cobra.Command{
	Use:                   "uninstall [name]",
	Short:                 "Uninstall and remove systemd service for the gateway (requires sudo)",
	Long:                  "Uninstall and remove systemd service for the gateway. Must be run with sudo on Linux.",
	Example:               "sudo infisical gateway systemd uninstall my-gateway",
	DisableFlagsInUseLine: true,
	Args:                  cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		if runtime.GOOS != "linux" {
			util.HandleError(fmt.Errorf("systemd service uninstallation is only supported on Linux"))
		}

		if os.Geteuid() != 0 {
			util.HandleError(fmt.Errorf("systemd service uninstallation requires root/sudo privileges"))
		}

		if len(args) == 0 {
			if err := gatewayv2.UninstallLegacyGatewaySystemdService(); err != nil {
				util.HandleError(err, "Failed to uninstall systemd service")
			}
			return
		}

		if err := gatewayv2.UninstallGatewaySystemdService(args[0]); err != nil {
			util.HandleError(err, "Failed to uninstall systemd service")
		}
	},
}

func init() {
	// Gateway start command flags
	gatewayStartCmd.Flags().String("relay", "", "name of the relay to connect to (deprecated, use --target-relay-name)") // Deprecated, use --target-relay-name instead
	gatewayStartCmd.Flags().String("target-relay-name", "", "name of the relay to connect to")
	gatewayStartCmd.Flags().String("name", "", "name of the gateway (deprecated, use positional argument instead)")
	_ = gatewayStartCmd.Flags().MarkDeprecated("name", "use positional argument instead: infisical gateway start <name>")
	gatewayStartCmd.Flags().String("token", "", "enrollment token or access token for authenticating with Infisical")
	gatewayStartCmd.Flags().String("enroll-method", "", "gateway auth method [token, aws, gcp, kubernetes]. when set to 'token', uses --token as a one-time enrollment token. when set to 'aws', authenticates via signed STS GetCallerIdentity using --gateway-id. when set to 'gcp', authenticates with a GCP identity token using --gateway-id. when set to 'kubernetes', authenticates with the pod's service account token using --gateway-id")
	gatewayStartCmd.Flags().String("gateway-id", "", "gateway id (required when --enroll-method=aws, --enroll-method=gcp or --enroll-method=kubernetes)")
	gatewayStartCmd.Flags().String("gcp-auth-type", "", "how the gateway proves its GCP identity when --enroll-method=gcp [gce, iam]. 'gce' reads an identity token from the instance metadata server, which covers Compute Engine VMs and GKE workload identity. 'iam' signs a JWT through the IAM Credentials API. defaults to gce")
	gatewayStartCmd.Flags().String("domain", "", "domain of your self-hosted Infisical instance (used with --enroll-method=token, --enroll-method=aws, --enroll-method=gcp, or --enroll-method=kubernetes)")
	gatewayStartCmd.Flags().String("auth-method", "", "login method [universal-auth, kubernetes, azure, gcp-id-token, gcp-iam, aws-iam, oidc-auth]. if not provided, you must set the token flag")
	gatewayStartCmd.Flags().String("organization-slug", "", "When set, this will scope the login session to the specified sub-organization the machine identity has access to. If left empty, the session defaults to the organization where the machine identity was created in.")
	gatewayStartCmd.Flags().String("client-id", "", "client id for universal auth")
	gatewayStartCmd.Flags().String("client-secret", "", "client secret for universal auth")
	gatewayStartCmd.Flags().String("machine-identity-id", "", "machine identity id for kubernetes, azure, gcp-id-token, gcp-iam, and aws-iam auth methods")
	gatewayStartCmd.Flags().String("service-account-token-path", "", "service account token path for kubernetes auth (defaults to /var/run/secrets/kubernetes.io/serviceaccount/token)")
	gatewayStartCmd.Flags().String("service-account-key-file-path", "", "service account key file path for GCP IAM auth")
	gatewayStartCmd.Flags().String("jwt", "", "JWT for jwt-based auth methods [oidc-auth, jwt-auth]")
	gatewayStartCmd.Flags().String("pam-session-recording-path", "", "directory path for PAM session recordings (defaults to /var/lib/infisical/session_recordings)")
	gatewayStartCmd.Flags().String("pkcs11-module", "", "absolute path to a PKCS#11 driver (e.g. /opt/fortanix/pkcs11/fortanix_pkcs11.so). When set, the gateway loads the driver and serves HSM operations through it.")
	gatewayStartCmd.Flags().String("iac-runtime", "", "run infrastructure-as-code jobs on this gateway using the given runtime (docker). Use a gateway dedicated to this: runs execute code from your repositories.")
	gatewayStartCmd.Flags().String("iac-image", "", "container image infrastructure runs start from when the project sets none (default "+iac.DefaultImage+")")
	gatewayStartCmd.Flags().Int("iac-concurrency", 1, "how many infrastructure runs this gateway executes at once")
	gatewayStartCmd.Flags().String("iac-memory", "", "memory each infrastructure run may use, such as 4g or 2048m (default "+iac.DefaultMemory+")")
	gatewayStartCmd.Flags().String("iac-cpus", "", "CPUs each infrastructure run may use, such as 2 or 1.5 (default "+iac.DefaultCPUs+")")
	gatewayStartCmd.Flags().String("iac-docker-network", "", "Docker bridge network infrastructure runs are attached to (defaults to one the gateway creates, named "+iac.DefaultRunNetwork+", or "+iac.MetadataRunNetwork+" with --iac-allow-metadata-access)")
	gatewayStartCmd.Flags().Bool("iac-allow-metadata-access", false, "let infrastructure runs reach the cloud metadata address (169.254.169.254) and with it this host's cloud credentials. Without it the gateway blocks that address with firewall rules, and takes no runs when it cannot add them. With it the gateway never removes those rules, which other gateways' runs on the same network rely on: its runs use a network of their own, and it takes no runs on a network named with --iac-docker-network that blocks the address")
	gatewayStartCmd.Flags().String("iac-cli-binary", "", "path to a Linux build of the Infisical CLI to copy into infrastructure runs. Required when the gateway runs on macOS or Windows, where its own binary cannot run in a Linux container")
	gatewayStartCmd.Flags().String("iac-api-url", "", "address infrastructure runs use to reach the Infisical API, when it differs from the gateway's (e.g. https://infisical.internal/api)")
	gatewayStartCmd.Flags().String("listen-address", "", "stable host:port advertised for direct gateway connections")
	gatewayStartCmd.Flags().Int("diagnostics-log-max-size", diagnostics.DefaultLogFileMaxSizeMB, "size in MB at which the log file read by infisical gateway diagnostics rotates; one rotated file is kept, and 0 turns the file off")
	gatewayStartCmd.Flags().String("bind", "", "local host:port to bind for a direct gateway (defaults to all interfaces on the configured direct port)")

	// Systemd install command flags
	gatewaySystemdInstallCmd.Flags().String("token", "", "enrollment token or access token for authenticating with Infisical")
	gatewaySystemdInstallCmd.Flags().String("enroll-method", "", "gateway auth method [token, aws, gcp]. when set to 'token', uses --token as a one-time enrollment token. when set to 'aws', the gateway authenticates via AWS STS on each service start (requires --gateway-id). when set to 'gcp', it authenticates with a GCP identity token on each service start (requires --gateway-id). 'kubernetes' is not available here: in-cluster gateways are not managed by systemd")
	gatewaySystemdInstallCmd.Flags().String("gateway-id", "", "gateway id (required when --enroll-method=aws or --enroll-method=gcp)")
	gatewaySystemdInstallCmd.Flags().String("gcp-auth-type", "", "how the gateway proves its GCP identity when --enroll-method=gcp [gce, iam]. defaults to gce")
	gatewaySystemdInstallCmd.Flags().String("service-account-key-file-path", "", "service account key file path for GCP IAM auth")
	gatewaySystemdInstallCmd.Flags().String("domain", "", "Domain of your self-hosted Infisical instance")
	gatewaySystemdInstallCmd.Flags().String("name", "", "The name of the gateway (deprecated, use positional argument instead)")
	_ = gatewaySystemdInstallCmd.Flags().MarkDeprecated("name", "use positional argument instead: infisical gateway systemd install <name>")
	gatewaySystemdInstallCmd.Flags().String("relay", "", "The name of the relay (deprecated, use --target-relay-name)") // Deprecated, use --target-relay-name instead
	gatewaySystemdInstallCmd.Flags().String("target-relay-name", "", "The name of the relay")
	gatewaySystemdInstallCmd.Flags().String("log-file", "", "The file to write the service logs to. Example: /var/log/infisical/gateway.log. If not provided, logs will not be written to a file.")
	gatewaySystemdInstallCmd.Flags().String("pkcs11-module", "", "absolute path to a PKCS#11 driver (e.g. /opt/fortanix/pkcs11/fortanix_pkcs11.so). When set, the systemd service starts the gateway with the PKCS#11 driver loaded for HSM operations.")
	gatewaySystemdInstallCmd.Flags().String("listen-address", "", "stable host:port advertised for direct gateway connections")
	gatewaySystemdInstallCmd.Flags().String("bind", "", "local host:port to bind for a direct gateway (defaults to all interfaces on the configured direct port)")

	// Wire up command hierarchy
	gatewaySystemdCmd.AddCommand(gatewaySystemdInstallCmd)
	gatewaySystemdCmd.AddCommand(gatewaySystemdUninstallCmd)

	gatewayCmd.AddCommand(gatewayStartCmd)
	gatewayCmd.AddCommand(gatewaySystemdCmd)
	RootCmd.AddCommand(gatewayCmd)
}

// iacWorkerConfigFromFlags returns nil when no runtime is configured: the gateway then takes no infrastructure runs.
func iacWorkerConfigFromFlags(cmd *cobra.Command, gatewayName string) (*gatewayv2.IacWorkerConfig, error) {
	runtimeName, _ := util.GetCmdFlagOrEnv(cmd, "iac-runtime", []string{iac.RuntimeEnvName})
	if runtimeName == "" {
		return nil, nil
	}
	if runtimeName != iac.RuntimeDocker {
		return nil, fmt.Errorf("the value of --iac-runtime is not supported. The available runtime is %q", iac.RuntimeDocker)
	}
	network, _ := util.GetCmdFlagOrEnv(cmd, "iac-docker-network", []string{iac.DockerNetworkEnvName})
	cliBinary, _ := util.GetCmdFlagOrEnv(cmd, "iac-cli-binary", []string{iac.CLIBinaryEnvName})
	memory, _ := util.GetCmdFlagOrEnvWithDefaultValue(cmd, "iac-memory", []string{iac.MemoryEnvName}, iac.DefaultMemory)
	cpus, _ := util.GetCmdFlagOrEnvWithDefaultValue(cmd, "iac-cpus", []string{iac.CPUsEnvName}, iac.DefaultCPUs)
	limits, err := iac.ParseResourceLimits(memory, cpus)
	if err != nil {
		return nil, err
	}
	allowMetadataAccess, _ := cmd.Flags().GetBool("iac-allow-metadata-access")
	if !cmd.Flags().Changed("iac-allow-metadata-access") {
		if value := os.Getenv(iac.AllowMetadataEnvName); value != "" {
			parsed, parseErr := strconv.ParseBool(value)
			if parseErr != nil {
				return nil, fmt.Errorf("%s must be true or false", iac.AllowMetadataEnvName)
			}
			allowMetadataAccess = parsed
		}
	}
	runtime, err := iac.NewDockerRuntime(gatewayName, network, cliBinary, limits, allowMetadataAccess)
	if err != nil {
		return nil, err
	}
	image, _ := util.GetCmdFlagOrEnv(cmd, "iac-image", []string{iac.ImageEnvName})
	runAPIURL, _ := util.GetCmdFlagOrEnv(cmd, "iac-api-url", []string{iac.APIURLEnvName})
	concurrency, _ := cmd.Flags().GetInt("iac-concurrency")
	if !cmd.Flags().Changed("iac-concurrency") {
		if value := os.Getenv(iac.ConcurrencyEnvName); value != "" {
			parsed, parseErr := strconv.Atoi(value)
			if parseErr != nil {
				return nil, fmt.Errorf("%s must be a number", iac.ConcurrencyEnvName)
			}
			concurrency = parsed
		}
	}
	if concurrency < 1 || concurrency > 64 {
		return nil, fmt.Errorf("--iac-concurrency must be between 1 and 64 (got %d)", concurrency)
	}
	return &gatewayv2.IacWorkerConfig{Runtime: runtime, RunAPIURL: runAPIURL, DefaultImage: image, Concurrency: concurrency}, nil
}
