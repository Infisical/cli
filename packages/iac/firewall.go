package iac

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"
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

// Runs execute repository code side by side on one network, and one run has no reason to reach another.
const interContainerOption = "com.docker.network.bridge.enable_icc"

// prepareNetwork makes sure the runs' network exists, that runs on it cannot reach each other and, unless the operator
// allowed it, that they cannot reach the cloud metadata address.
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
	if err := d.refuseConnectedRuns(ctx); err != nil {
		return err
	}
	if d.AllowMetadataAccess {
		// The gateway never removes these rules: another gateway's runs on the same network may rely on them. Its own
		// network has none, and a network the operator named is refused while it has some.
		if d.ownsNetwork {
			return nil
		}
		return d.refuseBlockedNetwork(ctx)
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
	_, err := d.run(ctx, "network", "create", "--driver", "bridge", "--opt", "com.docker.network.bridge.name="+d.bridgeName, "--opt", interContainerOption+"=false", d.Network)
	if err == nil {
		return nil
	}
	// Another gateway on the same host may have created it first.
	if _, inspectErr := d.run(ctx, "network", "inspect", "--format", "{{.Id}}", d.Network); inspectErr == nil {
		return nil
	}
	return fmt.Errorf("could not create the %s network for runs: %w", d.Network, err)
}

func (d *DockerRuntime) refuseConnectedRuns(ctx context.Context) error {
	network, err := d.inspectNetwork(ctx)
	if err != nil {
		return err
	}
	// Docker keeps the option as it was written, and reads 0 and False as false too.
	if allowed, err := strconv.ParseBool(network.Options[interContainerOption]); network.Driver == "bridge" && err == nil && !allowed {
		return nil
	}
	return fmt.Errorf("runs on the %s network could reach each other, so this gateway takes no runs on it. Leave --iac-docker-network unset for the gateway to create a network, or name a bridge network created with:\n  docker network create --driver bridge --opt %s=false <name>", d.Network, interContainerOption)
}

type runNetwork struct {
	ID         string `json:"Id"`
	Driver     string
	EnableIPv6 bool
	Options    map[string]string
}

func (d *DockerRuntime) inspectNetwork(ctx context.Context) (runNetwork, error) {
	var network runNetwork
	out, err := d.run(ctx, "network", "inspect", "--format", "{{json .}}", d.Network)
	if err != nil {
		return network, err
	}
	if err := json.Unmarshal([]byte(out), &network); err != nil {
		return network, fmt.Errorf("could not read the %s network: %w", d.Network, err)
	}
	return network, nil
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

// refuseBlockedNetwork stops a gateway that allows metadata access from using a network the operator named while that
// network blocks the address. Another gateway on the host may have blocked it for its own runs, and only the operator
// knows whether any still needs the rules, so the error gives the commands that remove them instead of running them.
func (d *DockerRuntime) refuseBlockedNetwork(ctx context.Context) error {
	bridge, _, err := d.runsBridge(ctx)
	if err != nil {
		// Traffic that does not pass through this host's firewall cannot be held back by rules in it.
		return nil
	}
	var removals []string
	for _, destination := range metadataDestinations {
		for _, chain := range metadataChains {
			rule := metadataRule(bridge, destination.cidr)
			if firewall(ctx, destination.command, append([]string{"-C", chain}, rule...)...) == nil {
				removals = append(removals, "  "+shellCommand(append([]string{destination.command, "-w", "5", "-D", chain}, rule...)))
			}
		}
	}
	if len(removals) == 0 {
		return nil
	}
	return fmt.Errorf("the %s network blocks the cloud metadata address, which another gateway on this host may rely on to keep its runs from this host's cloud credentials, so this gateway, started with --iac-allow-metadata-access, takes no runs on it. Name a network no gateway blocks with --iac-docker-network, or leave it unset for the gateway to use its own (%s). If no gateway on this host needs the block, remove it with:\n%s", d.Network, MetadataRunNetwork, strings.Join(removals, "\n"))
}

func shellCommand(args []string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		if strings.ContainsAny(arg, " :'\"") {
			arg = "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
		}
		quoted[i] = arg
	}
	return strings.Join(quoted, " ")
}

func metadataRule(bridge, cidr string) []string {
	return []string{"-i", bridge, "-m", "conntrack", "--ctorigdst", cidr, "-m", "comment", "--comment", firewallComment, "-j", "DROP"}
}

// runsBridge finds the host interface the runs' traffic leaves through. Only a bridge network's traffic passes
// through this host's firewall, and only when the gateway shares the host's network namespace.
func (d *DockerRuntime) runsBridge(ctx context.Context) (name string, ipv6 bool, err error) {
	network, err := d.inspectNetwork(ctx)
	if err != nil {
		return "", false, err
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
