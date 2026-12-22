package gatewayv2

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/rs/zerolog/log"
)

const (
	legacyServiceName = "infisical-gateway"
	legacyConfigPath  = "/etc/infisical/gateway.conf"
	legacyServicePath = "/etc/systemd/system/infisical-gateway.service"
	gatewaysConfigDir = "/etc/infisical/gateways"
)

func serviceFilePath(name string) string {
	return fmt.Sprintf("/etc/systemd/system/%s.service", name)
}

func gatewayConfigPath(name string) string {
	return filepath.Join(gatewaysConfigDir, name+".conf")
}

type legacyInfo struct {
	exists      bool
	gatewayName string
}

func detectLegacyService() legacyInfo {
	if _, err := os.Stat(legacyServicePath); os.IsNotExist(err) {
		return legacyInfo{}
	}

	name, _ := readKeyFromConfFile(legacyConfigPath, GATEWAY_NAME_ENV_NAME)
	return legacyInfo{exists: true, gatewayName: name}
}

func logLegacyWarning(svcName string) {
	log.Warn().Msgf("Using legacy service name '%s'. To migrate to the new naming format, run: sudo infisical gateway systemd uninstall %s, then get a fresh install command from the Infisical dashboard.", legacyServiceName, svcName)
}

type installResult struct {
	serviceName string
	configPath  string
	isLegacy    bool
}

func resolveInstallPaths(name string) (installResult, error) {
	legacy := detectLegacyService()

	if legacy.exists && legacy.gatewayName == name {
		return installResult{
			serviceName: legacyServiceName,
			configPath:  legacyConfigPath,
			isLegacy:    true,
		}, nil
	}

	if legacy.exists && name == legacyServiceName {
		return installResult{}, fmt.Errorf("cannot use '%s' as a gateway name because it conflicts with the legacy gateway service", legacyServiceName)
	}

	if legacy.exists {
		log.Warn().Msgf("A legacy gateway service '%s' was found for gateway '%s'. The new gateway '%s' will be installed alongside it.", legacyServiceName, legacy.gatewayName, name)
	}

	return installResult{
		serviceName: name,
		configPath:  gatewayConfigPath(name),
		isLegacy:    false,
	}, nil
}

func InstallGatewaySystemdService(token string, domain string, name string, relayName string, listenAddress string, bindAddress string, serviceLogFile string, pkcs11ModulePath string) (string, error) {
	if runtime.GOOS != "linux" {
		log.Info().Msg("Skipping systemd service installation - not on Linux")
		return "", nil
	}

	if os.Geteuid() != 0 {
		log.Info().Msg("Skipping systemd service installation - not running as root/sudo")
		return "", nil
	}

	paths, err := resolveInstallPaths(name)
	if err != nil {
		return "", err
	}

	if err := os.MkdirAll(filepath.Dir(paths.configPath), 0755); err != nil {
		return "", fmt.Errorf("failed to create config directory: %v", err)
	}

	configContent := fmt.Sprintf("INFISICAL_TOKEN=%s\n", token)
	if domain != "" {
		configContent += fmt.Sprintf("INFISICAL_API_URL=%s\n", domain)
	}

	if name != "" {
		configContent += fmt.Sprintf("%s=%s\n", GATEWAY_NAME_ENV_NAME, name)
	}
	if relayName != "" {
		configContent += fmt.Sprintf("%s=%s\n", RELAY_NAME_ENV_NAME, relayName)
	}
	if listenAddress != "" {
		configContent += fmt.Sprintf("%s=%s\n", LISTEN_ADDRESS_ENV_NAME, listenAddress)
	}
	if bindAddress != "" {
		configContent += fmt.Sprintf("%s=%s\n", BIND_ADDRESS_ENV_NAME, bindAddress)
	}
	if pkcs11ModulePath != "" {
		configContent += fmt.Sprintf("%s=%s\n", INFISICAL_PKCS11_MODULE_ENV_NAME, pkcs11ModulePath)
	}

	if err := os.WriteFile(paths.configPath, []byte(configContent), 0600); err != nil {
		return "", fmt.Errorf("failed to write environment file: %v", err)
	}

	if err := util.WriteSystemdServiceFile(serviceLogFile, paths.configPath, paths.serviceName, "gateway", fmt.Sprintf("Infisical Gateway Service (%s)", name)); err != nil {
		return "", fmt.Errorf("failed to write systemd service file: %v", err)
	}

	if err := util.WriteLogrotateFile(serviceLogFile, paths.serviceName); err != nil {
		return "", fmt.Errorf("failed to write logrotate file: %v", err)
	}

	reloadCmd := exec.Command("systemctl", "daemon-reload")
	if err := reloadCmd.Run(); err != nil {
		return "", fmt.Errorf("failed to reload systemd: %v", err)
	}

	if paths.isLegacy {
		logLegacyWarning(name)
	}

	log.Info().Msgf("Successfully installed systemd service '%s'", paths.serviceName)
	log.Info().Msgf("To start the service, run: sudo systemctl start %s", paths.serviceName)
	log.Info().Msgf("To enable the service on boot, run: sudo systemctl enable %s", paths.serviceName)

	return paths.serviceName, nil
}

// InstallEnrolledGatewaySystemdService installs the systemd service for a gateway that was
// enrolled via the enrollment token flow. It writes the long-lived gateway access token
// (not a machine identity token) into the environment file.
func InstallEnrolledGatewaySystemdService(accessToken string, domain string, name string, relayName string, listenAddress string, bindAddress string, serviceLogFile string, pkcs11ModulePath string) (string, error) {
	if runtime.GOOS != "linux" {
		log.Info().Msg("Skipping systemd service installation - not on Linux")
		return "", nil
	}

	if os.Geteuid() != 0 {
		log.Info().Msg("Skipping systemd service installation - not running as root/sudo")
		return "", nil
	}

	paths, err := resolveInstallPaths(name)
	if err != nil {
		return "", err
	}

	if err := os.MkdirAll(filepath.Dir(paths.configPath), 0755); err != nil {
		return "", fmt.Errorf("failed to create config directory: %v", err)
	}

	configContent := fmt.Sprintf("%s=%s\n", INFISICAL_GATEWAY_ACCESS_TOKEN_KEY, accessToken)
	if domain != "" {
		configContent += fmt.Sprintf("INFISICAL_API_URL=%s\n", domain)
	}
	if name != "" {
		configContent += fmt.Sprintf("%s=%s\n", GATEWAY_NAME_ENV_NAME, name)
	}
	if relayName != "" {
		configContent += fmt.Sprintf("%s=%s\n", RELAY_NAME_ENV_NAME, relayName)
	}
	if listenAddress != "" {
		configContent += fmt.Sprintf("%s=%s\n", LISTEN_ADDRESS_ENV_NAME, listenAddress)
	}
	if bindAddress != "" {
		configContent += fmt.Sprintf("%s=%s\n", BIND_ADDRESS_ENV_NAME, bindAddress)
	}
	if pkcs11ModulePath != "" {
		configContent += fmt.Sprintf("%s=%s\n", INFISICAL_PKCS11_MODULE_ENV_NAME, pkcs11ModulePath)
	}

	if err := os.WriteFile(paths.configPath, []byte(configContent), 0600); err != nil {
		return "", fmt.Errorf("failed to write environment file: %v", err)
	}

	if err := util.WriteSystemdServiceFile(serviceLogFile, paths.configPath, paths.serviceName, "gateway", fmt.Sprintf("Infisical Gateway Service (%s)", name)); err != nil {
		return "", fmt.Errorf("failed to write systemd service file: %v", err)
	}

	if err := util.WriteLogrotateFile(serviceLogFile, paths.serviceName); err != nil {
		return "", fmt.Errorf("failed to write logrotate file: %v", err)
	}

	reloadCmd := exec.Command("systemctl", "daemon-reload")
	if err := reloadCmd.Run(); err != nil {
		return "", fmt.Errorf("failed to reload systemd: %v", err)
	}

	if paths.isLegacy {
		logLegacyWarning(name)
	}

	log.Info().Msgf("Successfully installed systemd service '%s'", paths.serviceName)
	log.Info().Msgf("To start the service, run: sudo systemctl start %s", paths.serviceName)
	log.Info().Msgf("To enable the service on boot, run: sudo systemctl enable %s", paths.serviceName)

	return paths.serviceName, nil
}

// InstallAwsAuthGatewaySystemdService installs the systemd service for a gateway using AWS Auth.
// Unlike the token-auth flow, no JWT is written into the env file — the gateway performs a
// fresh STS-signed login on each service start using whatever AWS credentials it can resolve
// (instance role, env vars, shared profile). We just persist the gateway id, domain, and name
// so `gateway start` can re-authenticate.
func InstallAwsAuthGatewaySystemdService(gatewayID string, domain string, name string, relayName string, listenAddress string, bindAddress string, serviceLogFile string, pkcs11ModulePath string) (string, error) {
	return installResourceAuthGatewaySystemdService(EnrollMethodAws, gatewayID, nil, domain, name, relayName, listenAddress, bindAddress, serviceLogFile, pkcs11ModulePath)
}

// InstallGcpAuthGatewaySystemdService is the GCP equivalent: the gateway mints a fresh identity
// token on each service start, so only the gateway id and the token type are persisted.
func InstallGcpAuthGatewaySystemdService(gatewayID string, gcpAuthType string, serviceAccountKeyPath string, domain string, name string, relayName string, listenAddress string, bindAddress string, serviceLogFile string, pkcs11ModulePath string) (string, error) {
	extraEnv := [][2]string{{GCP_AUTH_TYPE_ENV_NAME, gcpAuthType}}
	if serviceAccountKeyPath != "" {
		extraEnv = append(extraEnv, [2]string{util.INFISICAL_GCP_IAM_SERVICE_ACCOUNT_KEY_FILE_PATH_NAME, serviceAccountKeyPath})
	}
	return installResourceAuthGatewaySystemdService(EnrollMethodGcp, gatewayID, extraEnv, domain, name, relayName, listenAddress, bindAddress, serviceLogFile, pkcs11ModulePath)
}

func installResourceAuthGatewaySystemdService(enrollMethod string, gatewayID string, extraEnv [][2]string, domain string, name string, relayName string, listenAddress string, bindAddress string, serviceLogFile string, pkcs11ModulePath string) (string, error) {
	if runtime.GOOS != "linux" {
		log.Info().Msg("Skipping systemd service installation - not on Linux")
		return "", nil
	}

	if os.Geteuid() != 0 {
		log.Info().Msg("Skipping systemd service installation - not running as root/sudo")
		return "", nil
	}

	paths, err := resolveInstallPaths(name)
	if err != nil {
		return "", err
	}

	if err := os.MkdirAll(filepath.Dir(paths.configPath), 0755); err != nil {
		return "", fmt.Errorf("failed to create config directory: %v", err)
	}

	configContent := fmt.Sprintf("%s=%s\n", INFISICAL_GATEWAY_ID_KEY, gatewayID)
	configContent += fmt.Sprintf("%s=%s\n", ENROLL_METHOD_ENV_NAME, enrollMethod)
	for _, entry := range extraEnv {
		configContent += fmt.Sprintf("%s=%s\n", entry[0], entry[1])
	}
	if domain != "" {
		configContent += fmt.Sprintf("INFISICAL_API_URL=%s\n", domain)
	}
	if name != "" {
		configContent += fmt.Sprintf("%s=%s\n", GATEWAY_NAME_ENV_NAME, name)
	}
	if relayName != "" {
		configContent += fmt.Sprintf("%s=%s\n", RELAY_NAME_ENV_NAME, relayName)
	}
	if listenAddress != "" {
		configContent += fmt.Sprintf("%s=%s\n", LISTEN_ADDRESS_ENV_NAME, listenAddress)
	}
	if bindAddress != "" {
		configContent += fmt.Sprintf("%s=%s\n", BIND_ADDRESS_ENV_NAME, bindAddress)
	}
	if pkcs11ModulePath != "" {
		configContent += fmt.Sprintf("%s=%s\n", INFISICAL_PKCS11_MODULE_ENV_NAME, pkcs11ModulePath)
	}

	if err := os.WriteFile(paths.configPath, []byte(configContent), 0600); err != nil {
		return "", fmt.Errorf("failed to write environment file: %v", err)
	}

	if err := util.WriteSystemdServiceFile(serviceLogFile, paths.configPath, paths.serviceName, "gateway", fmt.Sprintf("Infisical Gateway Service (%s)", name)); err != nil {
		return "", fmt.Errorf("failed to write systemd service file: %v", err)
	}

	if err := util.WriteLogrotateFile(serviceLogFile, paths.serviceName); err != nil {
		return "", fmt.Errorf("failed to write logrotate file: %v", err)
	}

	reloadCmd := exec.Command("systemctl", "daemon-reload")
	if err := reloadCmd.Run(); err != nil {
		return "", fmt.Errorf("failed to reload systemd: %v", err)
	}

	if paths.isLegacy {
		logLegacyWarning(name)
	}

	log.Info().Msgf("Successfully installed systemd service '%s'", paths.serviceName)
	log.Info().Msgf("To start the service, run: sudo systemctl start %s", paths.serviceName)
	log.Info().Msgf("To enable the service on boot, run: sudo systemctl enable %s", paths.serviceName)

	return paths.serviceName, nil
}

func UninstallGatewaySystemdService(name string) error {
	if runtime.GOOS != "linux" {
		log.Info().Msg("Skipping systemd service uninstallation - not on Linux")
		return nil
	}

	if os.Geteuid() != 0 {
		log.Info().Msg("Skipping systemd service uninstallation - not running as root/sudo")
		return nil
	}

	namedServicePath := serviceFilePath(name)
	svcName := name
	configPath := gatewayConfigPath(name)
	isLegacy := false

	if _, err := os.Stat(namedServicePath); os.IsNotExist(err) {
		legacy := detectLegacyService()
		if !legacy.exists || legacy.gatewayName != name {
			return fmt.Errorf("no gateway service found for '%s'", name)
		}
		svcName = legacyServiceName
		configPath = legacyConfigPath
		isLegacy = true
		log.Warn().Msgf("Removing legacy service '%s' for gateway '%s'", legacyServiceName, name)
	}

	stopCmd := exec.Command("systemctl", "stop", svcName)
	if err := stopCmd.Run(); err != nil {
		log.Warn().Msgf("Failed to stop service: %v", err)
	}

	disableCmd := exec.Command("systemctl", "disable", svcName)
	if err := disableCmd.Run(); err != nil {
		log.Warn().Msgf("Failed to disable service: %v", err)
	}

	svcFilePath := namedServicePath
	if isLegacy {
		svcFilePath = legacyServicePath
	}
	if err := os.Remove(svcFilePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove systemd service file: %v", err)
	}

	if err := os.Remove(configPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove config file: %v", err)
	}

	reloadCmd := exec.Command("systemctl", "daemon-reload")
	if err := reloadCmd.Run(); err != nil {
		return fmt.Errorf("failed to reload systemd: %v", err)
	}

	log.Info().Msgf("Successfully uninstalled gateway service '%s'", svcName)
	return nil
}

func UninstallLegacyGatewaySystemdService() error {
	legacy := detectLegacyService()
	if !legacy.exists {
		return fmt.Errorf("no legacy gateway service found. Please provide a gateway name: sudo infisical gateway systemd uninstall <name>")
	}
	if legacy.gatewayName == "" {
		return fmt.Errorf("legacy gateway service found but has no gateway name in config")
	}
	return UninstallGatewaySystemdService(legacy.gatewayName)
}

// LoadConfiguredDomain reads a gateway's domain under every key an install method has written it as.
func LoadConfiguredDomain(name string) string {
	var paths []string
	if path, err := gatewayConfPath(name); err == nil {
		paths = append(paths, path)
	}
	if legacy := detectLegacyService(); legacy.exists && legacy.gatewayName == name {
		paths = append(paths, legacyConfigPath)
	}
	keys := append([]string{INFISICAL_GATEWAY_DOMAIN_KEY}, util.DomainEnvNames...)
	for _, path := range paths {
		for _, key := range keys {
			if value, _ := readKeyFromConfFile(path, key); strings.TrimSpace(value) != "" {
				return strings.TrimSpace(value)
			}
		}
	}
	return ""
}
