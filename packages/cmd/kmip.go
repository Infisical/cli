/*
Copyright (c) 2023 Infisical Inc.
*/
package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/config"
	localkmip "github.com/Infisical/infisical-merge/packages/kmip"
	"github.com/Infisical/infisical-merge/packages/util"
	kmip "github.com/infisical/infisical-kmip"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

// resolveKmipServerName resolves the KMIP server name from (in order) the positional argument,
// the --server-name flag, or the INFISICAL_KMIP_SERVER_NAME env var. The name is required.
func resolveKmipServerName(cmd *cobra.Command, args []string) string {
	if len(args) > 0 && args[0] != "" {
		return args[0]
	}

	serverName, err := util.GetCmdFlagOrEnvWithDefaultValue(cmd, "server-name", []string{INFISICAL_KMIP_SERVER_NAME_ENV_NAME}, "")
	if err != nil {
		util.HandleError(err, "Unable to parse server name")
	}

	if serverName == "" {
		util.HandleError(errors.New("KMIP server name is required: pass it as an argument (e.g. 'infisical kms kmip start my-server') or via --server-name / INFISICAL_KMIP_SERVER_NAME"))
	}

	return serverName
}

// resolveEnrollMethod reads the enroll method from --enroll-method, falling back to the env var for
// systemd-managed runs, and validates it. An empty result means the legacy machine-identity path.
func resolveEnrollMethod(cmd *cobra.Command) string {
	enrollMethod, _ := cmd.Flags().GetString("enroll-method")
	if enrollMethod == "" {
		enrollMethod = os.Getenv(localkmip.INFISICAL_KMIP_ENROLL_METHOD_KEY)
	}
	if enrollMethod != "" && enrollMethod != localkmip.EnrollMethodToken && enrollMethod != localkmip.EnrollMethodAws {
		util.HandleError(fmt.Errorf("invalid --enroll-method %q: supported values are %q and %q",
			enrollMethod, localkmip.EnrollMethodToken, localkmip.EnrollMethodAws))
	}
	return enrollMethod
}

func resolveKmipDomain(cmd *cobra.Command, serverName string) string {
	if flagDomain, _ := cmd.Flags().GetString("domain"); flagDomain != "" {
		return flagDomain
	}
	if storedDomain, _ := localkmip.LoadStoredDomain(serverName); storedDomain != "" {
		return storedDomain
	}
	if profileDomain := util.ActiveProfileDomain(); profileDomain != "" {
		return profileDomain
	}
	if envDomain, ok := util.GetEnvDomain(); ok {
		return envDomain
	}
	return ""
}

const (
	INFISICAL_KMIP_LISTEN_ADDRESS_ENV_NAME   = "INFISICAL_KMIP_LISTEN_ADDRESS"
	INFISICAL_KMIP_SERVER_NAME_ENV_NAME      = "INFISICAL_KMIP_SERVER_NAME"
	INFISICAL_KMIP_CERTIFICATE_TTL_ENV_NAME  = "INFISICAL_KMIP_CERTIFICATE_TTL"
	INFISICAL_KMIP_HOSTNAMES_OR_IPS_ENV_NAME = "INFISICAL_KMIP_HOSTNAMES_OR_IPS"
)

func startKmipServer(cmd *cobra.Command, args []string) {
	listenAddr, err := util.GetCmdFlagOrEnvWithDefaultValue(cmd, "listen-address", []string{INFISICAL_KMIP_LISTEN_ADDRESS_ENV_NAME}, "localhost:5696")
	if err != nil {
		util.HandleError(err, "Unable to parse listen address")
	}

	serverName := resolveKmipServerName(cmd, args)

	certificateTTL, err := util.GetCmdFlagOrEnvWithDefaultValue(cmd, "certificate-ttl", []string{INFISICAL_KMIP_CERTIFICATE_TTL_ENV_NAME}, "1y")
	if err != nil {
		util.HandleError(err, "Unable to parse certificate TTL")
	}

	hostnamesOrIps, err := util.GetCmdFlagOrEnvWithDefaultValue(cmd, "hostnames-or-ips", []string{INFISICAL_KMIP_HOSTNAMES_OR_IPS_ENV_NAME}, "")
	if err != nil {
		util.HandleError(err, "Unable to parse hostnames or IPs")
	}

	enrollMethod := resolveEnrollMethod(cmd)

	if domain := resolveKmipDomain(cmd, serverName); domain != "" {
		config.INFISICAL_URL = util.AppendAPIEndpoint(domain)
	}

	serverConfig := kmip.ServerConfig{
		Addr:                listenAddr,
		InfisicalBaseAPIURL: config.INFISICAL_URL,
		ServerName:          serverName,
		CertificateTTL:      certificateTTL,
		HostnamesOrIps:      hostnamesOrIps,
	}

	isResourceAuth := enrollMethod == localkmip.EnrollMethodToken || enrollMethod == localkmip.EnrollMethodAws
	if isResourceAuth {
		serverConfig.AccessToken, serverConfig.RefreshAccessToken = enrollKmipServer(cmd, enrollMethod, serverName)
	} else {
		// No enroll method given: reuse the stored enrollment access token unless explicit identity
		// credentials were passed. This keeps a manual restart of an enrolled server from silently
		// falling back to legacy machine-identity auth. Mirrors the gateway's start behavior.
		hasExplicitCreds := cmd.Flags().Changed("identity-client-id") || cmd.Flags().Changed("identity-client-secret")
		if !hasExplicitCreds {
			if storedToken, _ := localkmip.LoadStoredAccessToken(serverName); storedToken != "" {
				log.Info().Msg("Using stored KMIP server access token")
				serverConfig.AccessToken = storedToken
				if serverID, canRefresh := localkmip.ResolveAwsRefreshServerID(serverName); canRefresh {
					serverConfig.RefreshAccessToken = newAwsRefreshAccessTokenFunc(serverName, serverID)
				}
			}
		}
		if serverConfig.AccessToken == "" {
			serverConfig.IdentityClientId, serverConfig.IdentityClientSecret = resolveKmipIdentityCredentials(cmd)
		}
	}

	kmip.StartServer(serverConfig)
}

// newAwsRefreshAccessTokenFunc returns a function that re-authenticates the KMIP server via
// AWS STS and persists the new access token, used by the renewal loop when the current token
// is rejected. Bounded timeouts so a hung API call cannot stall renewal indefinitely.
func newAwsRefreshAccessTokenFunc(serverName, kmipServerID string) func() (string, error) {
	return func() (string, error) {
		refreshClient, err := util.GetRestyClientWithCustomHeaders()
		if err != nil {
			return "", fmt.Errorf("unable to create HTTP client: %w", err)
		}
		refreshClient.SetTimeout(30 * time.Second)

		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()

		newToken, err := localkmip.LoginKmipServerWithAws(ctx, refreshClient, kmipServerID)
		if err != nil {
			return "", fmt.Errorf("AWS Auth re-login failed: %w", err)
		}

		if err := localkmip.SaveAccessToken(serverName, newToken); err != nil {
			log.Warn().Msgf("failed to persist refreshed KMIP access token: %v", err)
		}

		return newToken, nil
	}
}

// enrollKmipServer obtains a KMIP server access token via token or AWS enrollment,
// persisting the relevant state under the KMIP server's config file. For AWS enrollment it
// also returns a refresh function so the server can re-authenticate when its access token
// expires before its certificate does; token enrollment is single-use, so no refresh exists.
func enrollKmipServer(cmd *cobra.Command, enrollMethod, serverName string) (string, func() (string, error)) {
	httpClient, err := util.GetRestyClientWithCustomHeaders()
	if err != nil {
		util.HandleError(err, "unable to create HTTP client")
	}

	if enrollMethod == localkmip.EnrollMethodAws {
		kmipServerID, _ := cmd.Flags().GetString("kmip-server-id")
		if kmipServerID == "" {
			kmipServerID = os.Getenv(localkmip.INFISICAL_KMIP_SERVER_ID_KEY)
		}
		if kmipServerID == "" {
			stored, _ := localkmip.LoadStoredServerID(serverName)
			kmipServerID = stored
		}
		if kmipServerID == "" {
			util.HandleError(errors.New("--kmip-server-id is required when --enroll-method=aws"))
		}

		log.Info().Msg("Authenticating KMIP server via AWS Auth (STS GetCallerIdentity)...")
		accessToken, err := localkmip.LoginKmipServerWithAws(cmd.Context(), httpClient, kmipServerID)
		if err != nil {
			util.HandleError(err, "AWS Auth login failed")
		}

		if err := localkmip.SaveServerID(serverName, kmipServerID); err != nil {
			util.HandleError(err, "failed to save KMIP server id to config")
		}
		if err := localkmip.SaveEnrollMethod(serverName, localkmip.EnrollMethodAws); err != nil {
			util.HandleError(err, "failed to save KMIP enroll method to config")
		}
		if err := localkmip.SaveDomain(serverName, config.INFISICAL_URL); err != nil {
			util.HandleError(err, "failed to save domain to config")
		}

		log.Info().Msgf("KMIP server authenticated via AWS Auth. State saved to %s", localkmip.GetConfPathDisplay(serverName))

		return accessToken, newAwsRefreshAccessTokenFunc(serverName, kmipServerID)
	}

	// Enrollment token path
	enrollToken, _ := cmd.Flags().GetString("token")

	// Reuse the stored access token when no new token is supplied, or when the supplied token
	// matches the one we already enrolled with. Enrollment tokens are single-use and short-lived,
	// so a restarting server relies on the long-lived access token persisted at enrollment.
	storedEnrollToken, _ := localkmip.LoadStoredEnrollmentToken(serverName)
	if enrollToken == "" || (storedEnrollToken != "" && storedEnrollToken == enrollToken) {
		storedAccessToken, err := localkmip.LoadStoredAccessToken(serverName)
		if err == nil && storedAccessToken != "" {
			log.Info().Msg("Reusing stored KMIP server access token.")
			return storedAccessToken, nil
		}
		if enrollToken == "" {
			util.HandleError(errors.New("--token is required when --enroll-method=token and no access token is stored"))
		}
		// We're here because the supplied token matches the one already enrolled with, but no
		// access token was persisted. Enrollment tokens are single-use, so re-submitting it would
		// fail with an opaque error — surface a clear, actionable message instead of falling through.
		util.HandleError(errors.New("this enrollment token has already been used and no access token is stored locally; generate a new enrollment token from the KMIP server's deploy command and retry"))
	}

	log.Info().Msg("Enrolling KMIP server with enrollment token...")
	enrollResp, err := api.CallKmipServerLogin(httpClient, api.KmipServerLoginRequest{
		Method: localkmip.EnrollMethodToken,
		Token:  enrollToken,
	})
	if err != nil {
		util.HandleError(err, "enrollment failed")
	}

	if err := localkmip.SaveAccessToken(serverName, enrollResp.AccessToken); err != nil {
		util.HandleError(err, "failed to save KMIP server access token")
	}
	if err := localkmip.SaveEnrollMethod(serverName, localkmip.EnrollMethodToken); err != nil {
		util.HandleError(err, "failed to save KMIP enroll method to config")
	}
	if err := localkmip.SaveEnrollmentToken(serverName, enrollToken); err != nil {
		util.HandleError(err, "failed to save enrollment token to config")
	}
	if err := localkmip.SaveDomain(serverName, config.INFISICAL_URL); err != nil {
		util.HandleError(err, "failed to save domain to config")
	}

	log.Info().Msgf("KMIP server enrolled successfully. Access token saved to %s", localkmip.GetConfPathDisplay(serverName))
	return enrollResp.AccessToken, nil
}

// resolveKmipIdentityCredentials parses the legacy machine-identity credentials.
func resolveKmipIdentityCredentials(cmd *cobra.Command) (string, string) {
	identityAuthMethod, err := cmd.Flags().GetString("identity-auth-method")
	if err != nil {
		util.HandleError(err, "Unable to parse flag")
	}

	authMethodValid, strategy := util.IsAuthMethodValid(identityAuthMethod, false)
	if !authMethodValid {
		util.PrintErrorMessageAndExit(fmt.Sprintf("Invalid login method: %s", identityAuthMethod))
	}

	if strategy != util.AuthStrategy.UNIVERSAL_AUTH {
		util.PrintErrorMessageAndExit(fmt.Sprintf("Unsupported login method: %s", identityAuthMethod))
	}

	identityClientId, err := util.GetCmdFlagOrEnv(cmd, "identity-client-id", []string{util.INFISICAL_UNIVERSAL_AUTH_CLIENT_ID_NAME})
	if err != nil {
		util.HandleError(err, "Unable to parse identity client ID")
	}

	identityClientSecret, err := util.GetCmdFlagOrEnv(cmd, "identity-client-secret", []string{util.INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET_NAME})
	if err != nil {
		util.HandleError(err, "Unable to parse identity client secret")
	}

	return identityClientId, identityClientSecret
}

func runKmipSystemdInstall(cmd *cobra.Command, args []string) {
	if runtime.GOOS != "linux" {
		util.HandleError(fmt.Errorf("systemd service installation is only supported on Linux"))
	}

	if os.Geteuid() != 0 {
		util.HandleError(fmt.Errorf("systemd service installation requires root/sudo privileges"))
	}

	serverName := resolveKmipServerName(cmd, args)

	domain := resolveKmipDomain(cmd, serverName)
	if domain != "" {
		config.INFISICAL_URL = util.AppendAPIEndpoint(domain)
	}

	listenAddress, err := util.GetCmdFlagOrEnvWithDefaultValue(cmd, "listen-address", []string{INFISICAL_KMIP_LISTEN_ADDRESS_ENV_NAME}, "localhost:5696")
	if err != nil {
		util.HandleError(err, "Unable to parse listen address")
	}

	certificateTTL, err := util.GetCmdFlagOrEnvWithDefaultValue(cmd, "certificate-ttl", []string{INFISICAL_KMIP_CERTIFICATE_TTL_ENV_NAME}, "1y")
	if err != nil {
		util.HandleError(err, "Unable to parse certificate TTL")
	}

	hostnamesOrIps, err := util.GetCmdFlagOrEnvWithDefaultValue(cmd, "hostnames-or-ips", []string{INFISICAL_KMIP_HOSTNAMES_OR_IPS_ENV_NAME}, "")
	if err != nil {
		util.HandleError(err, "Unable to parse hostnames or IPs")
	}

	enrollMethod := resolveEnrollMethod(cmd)

	switch enrollMethod {
	case localkmip.EnrollMethodToken:
		enrollToken, _ := cmd.Flags().GetString("token")
		if enrollToken == "" {
			util.HandleError(errors.New("--token is required when --enroll-method=token"))
		}

		httpClient, clientErr := util.GetRestyClientWithCustomHeaders()
		if clientErr != nil {
			util.HandleError(clientErr, "unable to create HTTP client")
		}

		log.Info().Msg("Enrolling KMIP server with enrollment token...")
		enrollResp, enrollErr := api.CallKmipServerLogin(httpClient, api.KmipServerLoginRequest{
			Method: localkmip.EnrollMethodToken,
			Token:  enrollToken,
		})
		if enrollErr != nil {
			util.HandleError(enrollErr, "enrollment failed")
		}

		if err := localkmip.InstallEnrolledKmipSystemdService(enrollResp.AccessToken, domain, listenAddress, serverName, certificateTTL, hostnamesOrIps); err != nil {
			util.HandleError(err, "Failed to install systemd service")
		}
	case localkmip.EnrollMethodAws:
		kmipServerID, _ := cmd.Flags().GetString("kmip-server-id")
		if kmipServerID == "" {
			kmipServerID = os.Getenv(localkmip.INFISICAL_KMIP_SERVER_ID_KEY)
		}
		if kmipServerID == "" {
			util.HandleError(errors.New("--kmip-server-id is required when --enroll-method=aws"))
		}

		if err := localkmip.InstallAwsAuthKmipSystemdService(kmipServerID, domain, listenAddress, serverName, certificateTTL, hostnamesOrIps); err != nil {
			util.HandleError(err, "Failed to install systemd service")
		}
	default:
		identityClientId, idErr := util.GetCmdFlagOrEnv(cmd, "identity-client-id", []string{util.INFISICAL_UNIVERSAL_AUTH_CLIENT_ID_NAME})
		if idErr != nil {
			util.HandleError(idErr, "Unable to parse identity client ID")
		}

		identityClientSecret, secretErr := util.GetCmdFlagOrEnv(cmd, "identity-client-secret", []string{util.INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET_NAME})
		if secretErr != nil {
			util.HandleError(secretErr, "Unable to parse identity client secret")
		}

		if err := localkmip.InstallKmipSystemdService(identityClientId, identityClientSecret, domain, listenAddress, serverName, certificateTTL, hostnamesOrIps); err != nil {
			util.HandleError(err, "Failed to install systemd service")
		}
	}

	enableCmd := exec.Command("systemctl", "enable", "infisical-kmip")
	if err := enableCmd.Run(); err != nil {
		util.HandleError(err, "Failed to enable systemd service")
	}

	log.Info().Msg("Successfully installed and enabled infisical-kmip service")
	log.Info().Msg("To start the service, run: sudo systemctl start infisical-kmip")
}

func runKmipSystemdUninstall(cmd *cobra.Command, args []string) {
	if runtime.GOOS != "linux" {
		util.HandleError(fmt.Errorf("systemd service installation is only supported on Linux"))
	}

	if os.Geteuid() != 0 {
		util.HandleError(fmt.Errorf("systemd service uninstallation requires root/sudo privileges"))
	}

	if err := localkmip.UninstallKmipSystemdService(); err != nil {
		util.HandleError(err, "Failed to uninstall systemd service")
	}
}

// buildKmipCmd builds the kmip command tree. It is registered twice, as `kms kmip` and as the hidden
// top-level `kmip` that older scripts and installed systemd units run, and prefix is the command
// path its examples show. `kms kmip` has install and uninstall directly under it, as CLI.md sets for
// a service; the legacy tree keeps them under `systemd`.
func buildKmipCmd(prefix string, legacy bool) *cobra.Command {
	// CLI.md wants examples to start with infisical, so the new path's examples leave out sudo and
	// carry a comment line saying to run them as root.
	servicePath, sudo, asRoot := prefix, "", "# Run as root on Linux\n"
	if legacy {
		servicePath, sudo, asRoot = prefix+" systemd", "sudo ", ""
	}
	kmipCmd := &cobra.Command{
		Use:   "kmip",
		Short: "Run and install a KMIP server",
		Example: prefix + ` start <server-name> --enroll-method=token --token=<enrollment-token> --domain=<your-infisical-domain>
` + asRoot + sudo + servicePath + ` install <server-name> --enroll-method=token --token=<enrollment-token> --domain=<your-infisical-domain>`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.NoArgs,
	}

	startCmd := &cobra.Command{
		Use:                   "start [server-name]",
		Short:                 "Start a KMIP server",
		Example:               prefix + ` start <server-name> --enroll-method=token --token=<enrollment-token> --domain=<your-infisical-domain>`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.MaximumNArgs(1),
		Run:                   startKmipServer,
	}
	// Defaults are applied in startKmipServer so the corresponding env vars (set by the systemd
	// EnvironmentFile) take precedence; a non-empty flag default here would always shadow them.
	startCmd.Flags().String("listen-address", "", "The address for the KMIP server to listen on. Defaults to localhost:5696")
	startCmd.Flags().String("enroll-method", "", "Enrollment method for the KMIP server: 'token' or 'aws'. When set, machine-identity flags are ignored.")
	startCmd.Flags().String("token", "", "Enrollment token (when --enroll-method=token)")
	startCmd.Flags().String("kmip-server-id", "", "KMIP server ID (when --enroll-method=aws)")
	startCmd.Flags().String("domain", "", "Domain of your self-hosted Infisical instance")
	startCmd.Flags().String("identity-auth-method", string(util.AuthStrategy.UNIVERSAL_AUTH), "The auth method to use for authenticating the machine identity. Defaults to universal-auth.")
	startCmd.Flags().String("identity-client-id", "", "Universal auth client ID of machine identity")
	startCmd.Flags().String("identity-client-secret", "", "Universal auth client secret of machine identity")
	startCmd.Flags().String("server-name", "", "The name of the KMIP server. Alternative to passing it as a positional argument; required if not passed positionally")
	startCmd.Flags().String("certificate-ttl", "", "The TTL duration for the server certificate. Defaults to 1y")
	startCmd.Flags().String("hostnames-or-ips", "", "Comma-separated list of hostnames or IPs")

	systemdCmd := &cobra.Command{
		Use:   "systemd",
		Short: "Manage systemd service for Infisical KMIP server",
		Long:  "Manage systemd service for Infisical KMIP server. Use 'systemd install' to install and enable the service.",
		Example: `sudo ` + prefix + ` systemd install <server-name> --enroll-method=token --token=<enrollment-token> --domain=<your-infisical-domain>
sudo ` + prefix + ` systemd uninstall`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.NoArgs,
	}

	installCmd := &cobra.Command{
		Use:                   "install [server-name]",
		Short:                 "Install and enable systemd service for the KMIP server (requires sudo)",
		Long:                  "Install and enable systemd service for the KMIP server. Must be run with sudo on Linux.",
		Example:               asRoot + sudo + servicePath + " install <server-name> --enroll-method=token --token=<enrollment-token> --domain=<your-infisical-domain>",
		DisableFlagsInUseLine: true,
		Args:                  cobra.MaximumNArgs(1),
		Run:                   runKmipSystemdInstall,
	}
	installCmd.Flags().String("enroll-method", "", "Enrollment method for the KMIP server: 'token' or 'aws'. When set, machine-identity flags are ignored.")
	installCmd.Flags().String("token", "", "Enrollment token (when --enroll-method=token)")
	installCmd.Flags().String("kmip-server-id", "", "KMIP server ID (when --enroll-method=aws)")
	installCmd.Flags().String("identity-client-id", "", "Universal auth client ID of machine identity")
	installCmd.Flags().String("identity-client-secret", "", "Universal auth client secret of machine identity")
	installCmd.Flags().String("domain", "", "Domain of your self-hosted Infisical instance")
	installCmd.Flags().String("listen-address", "", "The address for the KMIP server to listen on")
	installCmd.Flags().String("server-name", "", "The name of the KMIP server. Alternative to passing it as a positional argument; required if not passed positionally")
	installCmd.Flags().String("certificate-ttl", "", "The TTL duration for the server certificate")
	installCmd.Flags().String("hostnames-or-ips", "", "Comma-separated list of hostnames or IPs")

	uninstallCmd := &cobra.Command{
		Use:                   "uninstall",
		Short:                 "Uninstall and remove systemd service for the KMIP server (requires sudo)",
		Long:                  "Uninstall and remove systemd service for the KMIP server. Must be run with sudo on Linux.",
		Example:               asRoot + sudo + servicePath + " uninstall",
		DisableFlagsInUseLine: true,
		Args:                  cobra.NoArgs,
		Run:                   runKmipSystemdUninstall,
	}

	kmipCmd.AddCommand(startCmd)
	if legacy {
		systemdCmd.AddCommand(installCmd)
		systemdCmd.AddCommand(uninstallCmd)
		kmipCmd.AddCommand(systemdCmd)
	} else {
		kmipCmd.AddCommand(installCmd)
		kmipCmd.AddCommand(uninstallCmd)
	}
	return kmipCmd
}
