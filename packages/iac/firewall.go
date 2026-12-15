package iac

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

// AWS, GCP and Azure hand the host's cloud credentials to anything that asks their metadata address. A run executes
// repository code, so it must not reach it: anyone who can push to the repository would get the host's role, and on
// a gateway enrolled with that role (--enroll-method aws or gcp), the gateway's own identity.
var metadataDestinations = []struct {
	command string
	cidr    string
	ipv6    bool
}{
	{command: "iptables", cidr: "169.254.0.0/16"},
	{command: "ip6tables", cidr: "fd00:ec2::254/128", ipv6: true},
}

// DOCKER-USER sees what a run sends off the host. INPUT sees what reaches the host itself, as a metadata proxy on the
// host does (GKE redirects 169.254.169.254 to one). Matching the destination before any redirect covers both.
var metadataChains = []string{"DOCKER-USER", "INPUT"}

const networkSetupTimeout = time.Minute

const firewallComment = "infisical-iac: runs may not reach the cloud metadata address"

// prepareNetwork makes sure the runs' network exists and, unless the operator allowed it, that runs on it cannot reach
// the cloud metadata address.
func (d *DockerRuntime) prepareNetwork(ctx context.Context) error {
	// Bounded, and the wait for the lock gives up with the caller, so a stalled Docker or firewall call cannot hold up
	// the readiness check the gateway's heartbeat waits on.
	ctx, cancel := context.WithTimeout(ctx, networkSetupTimeout)
	defer cancel()
	d.networkOnce.Do(func() { d.networkLock = make(chan struct{}, 1) })
	select {
	case d.networkLock <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("the runs' network is still being set up by an earlier call: %w", ctx.Err())
	}
	defer func() { <-d.networkLock }()
	if d.ownsNetwork {
		if err := d.ensureNetwork(ctx); err != nil {
			return err
		}
	}
	if d.AllowMetadataAccess {
		// Rules a start without the flag added would otherwise keep blocking the role the operator now wants runs to use.
		d.unblockMetadata(ctx)
		return nil
	}
	if err := d.blockMetadata(ctx); err != nil {
		return fmt.Errorf("runs could reach this host's cloud metadata address (169.254.169.254), which hands out the host's cloud credentials, and the gateway could not block it: %w. Run the gateway as root on the Docker host so it can add the firewall rules, or start it with --iac-allow-metadata-access to let runs reach that address", err)
	}
	return nil
}

func (d *DockerRuntime) ensureNetwork(ctx context.Context) error {
	if _, err := d.run(ctx, "network", "inspect", "--format", "{{.Id}}", d.Network); err == nil {
		return nil
	}
	_, err := d.run(ctx, "network", "create", "--driver", "bridge", "--opt", "com.docker.network.bridge.name="+runBridgeName, d.Network)
	if err == nil {
		return nil
	}
	// Another gateway on the same host may have created it first.
	if _, inspectErr := d.run(ctx, "network", "inspect", "--format", "{{.Id}}", d.Network); inspectErr == nil {
		return nil
	}
	return fmt.Errorf("could not create the %s network for runs: %w", d.Network, err)
}

func (d *DockerRuntime) blockMetadata(ctx context.Context) error {
	bridge, ipv6, err := d.runsBridge(ctx)
	if err != nil {
		return err
	}
	for _, destination := range metadataDestinations {
		// A network without IPv6 cannot route to an IPv6 address.
		if destination.ipv6 && !ipv6 {
			continue
		}
		for _, chain := range metadataChains {
			rule := metadataRule(bridge, destination.cidr)
			if firewall(ctx, destination.command, append([]string{"-C", chain}, rule...)...) == nil {
				continue
			}
			// First in the chain, so no earlier rule can accept the traffic.
			if err := firewall(ctx, destination.command, append([]string{"-I", chain, "1"}, rule...)...); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *DockerRuntime) unblockMetadata(ctx context.Context) {
	bridge, _, err := d.runsBridge(ctx)
	if err != nil {
		return
	}
	for _, destination := range metadataDestinations {
		for _, chain := range metadataChains {
			rule := metadataRule(bridge, destination.cidr)
			for firewall(ctx, destination.command, append([]string{"-C", chain}, rule...)...) == nil {
				if err := firewall(ctx, destination.command, append([]string{"-D", chain}, rule...)...); err != nil {
					log.Warn().Err(err).Msg("IaC: could not remove the firewall rule that keeps runs from the cloud metadata address")
					break
				}
			}
		}
	}
}

func metadataRule(bridge, cidr string) []string {
	return []string{"-i", bridge, "-m", "conntrack", "--ctorigdst", cidr, "-m", "comment", "--comment", firewallComment, "-j", "DROP"}
}

// runsBridge finds the host interface the runs' traffic leaves through. Only a bridge network's traffic passes
// through this host's firewall, and only when the gateway shares the host's network namespace.
func (d *DockerRuntime) runsBridge(ctx context.Context) (name string, ipv6 bool, err error) {
	out, err := d.run(ctx, "network", "inspect", "--format", "{{json .}}", d.Network)
	if err != nil {
		return "", false, err
	}
	var network struct {
		ID         string `json:"Id"`
		Driver     string
		EnableIPv6 bool
		Options    map[string]string
	}
	if err := json.Unmarshal([]byte(out), &network); err != nil {
		return "", false, fmt.Errorf("could not read the %s network: %w", d.Network, err)
	}
	if network.Driver != "bridge" {
		return "", false, fmt.Errorf("the %s network uses the %s driver, and only a bridge network's traffic passes through this host's firewall", d.Network, network.Driver)
	}
	name = network.Options["com.docker.network.bridge.name"]
	if name == "" && len(network.ID) >= 12 {
		name = "br-" + network.ID[:12]
	}
	if _, err := net.InterfaceByName(name); err != nil {
		return "", false, fmt.Errorf("the %s network's interface %q is not visible to the gateway, so it is running in a container or on another host than Docker", d.Network, name)
	}
	return name, network.EnableIPv6, nil
}

func firewall(ctx context.Context, command string, args ...string) error {
	var stderr bytes.Buffer
	// -w waits for the lock Docker also takes while it changes its own rules.
	cmd := exec.CommandContext(ctx, command, append([]string{"-w", "5"}, args...)...)
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if output := strings.TrimSpace(stderr.String()); output != "" {
			return fmt.Errorf("%s %s: %w: %s", command, strings.Join(args[:2], " "), err, output)
		}
		return fmt.Errorf("%s %s: %w", command, strings.Join(args[:2], " "), err)
	}
	return nil
}
