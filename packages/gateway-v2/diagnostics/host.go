package diagnostics

import (
	"os"
	"runtime"

	"github.com/Infisical/infisical-merge/packages/util"
)

type DeployMode string

const (
	DeployModeKubernetes DeployMode = "kubernetes"
	DeployModeContainer  DeployMode = "container"
	DeployModeSystemd    DeployMode = "systemd"
	DeployModeProcess    DeployMode = "process"
)

type HostInfo struct {
	OS         string     `json:"os"`
	OSVersion  string     `json:"osVersion,omitempty"`
	Arch       string     `json:"arch"`
	Hostname   string     `json:"hostname"`
	CPUs       int        `json:"cpus"`
	GoVersion  string     `json:"goVersion"`
	CLIVersion string     `json:"cliVersion"`
	DeployMode DeployMode `json:"deployMode"`
	UID        int        `json:"uid"`
}

func DetectDeployMode() DeployMode {
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return DeployModeKubernetes
	}
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(marker); err == nil {
			return DeployModeContainer
		}
	}
	// systemd sets INVOCATION_ID for every unit it starts.
	if os.Getenv("INVOCATION_ID") != "" {
		return DeployModeSystemd
	}
	return DeployModeProcess
}

func CurrentHost() HostInfo {
	hostname, _ := os.Hostname()
	return HostInfo{
		OS:         runtime.GOOS,
		OSVersion:  osVersion(),
		Arch:       runtime.GOARCH,
		Hostname:   hostname,
		CPUs:       runtime.NumCPU(),
		GoVersion:  runtime.Version(),
		CLIVersion: util.CLI_VERSION,
		DeployMode: DetectDeployMode(),
		UID:        os.Getuid(),
	}
}
