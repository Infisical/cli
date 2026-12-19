package iac

import (
	"archive/tar"
	"runtime"

	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeDocker writes a docker command that records its arguments, keeps the tar it is given on `cp -` and the env
// file it is given on `create`, and answers `network inspect` with network.
func fakeDocker(t *testing.T, network string) (command, dir string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "network.json"), []byte(network), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
echo "$@" >> "` + dir + `/calls"
case "$1 $2" in
  "network inspect") cat "` + dir + `/network.json" ;;
  "cp -") cat > "` + dir + `/token.tar" ;;
esac
if [ "$1" = create ]; then
  while [ $# -gt 0 ]; do
    if [ "$1" = --env-file ]; then cp "$2" "` + dir + `/env"; fi
    if [ "$1" = --label-file ]; then cp "$2" "` + dir + `/labels"; fi
    shift
  done
  echo container-id
fi
`
	command = filepath.Join(dir, "docker")
	if err := os.WriteFile(command, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return command, dir
}

// fakeFirewall puts iptables and ip6tables on PATH that record their arguments. A rule is reported present once added,
// and every call fails when failWith is set.
func fakeFirewall(t *testing.T, failWith string) (calls string) {
	t.Helper()
	dir := t.TempDir()
	calls = filepath.Join(dir, "calls")
	script := `#!/bin/sh
echo "$(basename "$0") $@" >> "` + calls + `"
if [ -n "` + failWith + `" ]; then echo "` + failWith + `" >&2; exit 4; fi
rule=$(echo "$@" | sed -e 's/^-w 5 -[CID] \([A-Z-]*\)\( 1\)\{0,1\} /\1 /')
if [ "$3" = -C ]; then grep -qxF "$(basename "$0") $rule" "` + dir + `/rules" 2>/dev/null; exit $?; fi
if [ "$3" = -D ]; then grep -vxF "$(basename "$0") $rule" "` + dir + `/rules" > "` + dir + `/rules.new"; mv "` + dir + `/rules.new" "` + dir + `/rules"; exit 0; fi
echo "$(basename "$0") $rule" >> "` + dir + `/rules"
`
	for _, name := range []string{"iptables", "ip6tables"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return calls
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func TestDockerRuntimeHandsTheJobTokenOverAsAFileNotAnEnvironmentVariable(t *testing.T) {
	docker, dir := fakeDocker(t, loopbackBridgeNetwork)
	runtime := &DockerRuntime{GatewayName: "gw", BinaryPath: "/bin/true", AllowMetadataAccess: true, command: docker}

	_, err := runtime.Start(context.Background(), RunSpec{
		JobID: jid("a"), Image: "alpine", Env: map[string]string{JobSpecEnvName: "{}"}, Token: "iacjob.a.secret",
	})
	if err != nil {
		t.Fatal(err)
	}

	env, err := os.ReadFile(filepath.Join(dir, "env"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(env), "iacjob.a.secret") {
		t.Fatalf("the token was passed in the run's environment: %s", env)
	}
	calls := strings.Join(readLines(t, filepath.Join(dir, "calls")), "\n")
	if strings.Contains(calls, "iacjob.a.secret") {
		t.Fatalf("the token was passed on the command line:\n%s", calls)
	}
	labels, err := os.ReadFile(filepath.Join(dir, "labels"))
	if err != nil || string(labels) != jobTokenLabel+"=iacjob.a.secret\n" {
		t.Fatalf("the token is not kept where the gateway can read it back after a restart: %q (%v)", labels, err)
	}
	if !strings.Contains(calls, "cp - container-id:/") {
		t.Fatalf("the token file was not copied in:\n%s", calls)
	}

	archive, err := os.Open(filepath.Join(dir, "token.tar"))
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	reader := tar.NewReader(archive)
	entries := map[string]int64{}
	var content []byte
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		entries[header.Name] = header.Mode
		if header.Typeflag == tar.TypeReg {
			content, _ = io.ReadAll(reader)
		}
	}
	// Any run user must be able to delete the file, so the directory is writable by all.
	if entries["infisical-iac-job/"] != 0o777 || entries["infisical-iac-job/token"] != 0o444 {
		t.Fatalf("entries = %v", entries)
	}
	if string(content) != "iacjob.a.secret" {
		t.Fatalf("token file holds %q", content)
	}
}

func TestDockerRuntimeReadsTheTokenBackFromTheContainerLabel(t *testing.T) {
	dir := t.TempDir()
	docker := filepath.Join(dir, "docker")
	script := "#!/bin/sh\necho '{\"" + jobTokenLabel + "\":\"iacjob.a.secret\",\"other\":\"x\"}'\n"
	if err := os.WriteFile(docker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	runtime := &DockerRuntime{command: docker}

	token, err := runtime.Token(context.Background(), RunHandle{ID: "container-id"})

	if err != nil || token != "iacjob.a.secret" {
		t.Fatalf("token=%q err=%v", token, err)
	}
	if err := os.WriteFile(docker, []byte("#!/bin/sh\necho '{}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Token(context.Background(), RunHandle{ID: "container-id"}); !errors.Is(err, ErrNotRecorded) {
		t.Fatalf("a run without a token label gave %v", err)
	}
}

func TestTakeJobTokenDeletesTheFileBeforeAnythingElseCanReadIt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "infisical-iac-job")
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("iacjob.a.secret"), 0o444); err != nil {
		t.Fatal(err)
	}

	token, err := takeJobToken(path)

	if err != nil || token != "iacjob.a.secret" {
		t.Fatalf("token=%q err=%v", token, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the token file is still there: %v", err)
	}
	if _, err := takeJobToken(path); err == nil || !strings.Contains(err.Error(), "without a job token") {
		t.Fatalf("a missing token file gave %v", err)
	}
}

func TestNewDockerRuntimeRefusesNetworksSharedWithTheHostOrAnotherContainer(t *testing.T) {
	for _, network := range []string{"host", "container:gateway"} {
		if _, err := NewDockerRuntime("gw", network, "", ResourceLimits{}, false); err == nil || !strings.Contains(err.Error(), "cannot be") || strings.Contains(err.Error(), "gateway\"") {
			t.Errorf("network %q: got %v", network, err)
		}
	}
	if runtime.GOOS != "linux" {
		t.Skip("with no --iac-cli-binary the runtime copies the running binary, which is only possible on Linux")
	}
	dockerRuntime, err := NewDockerRuntime("gw", "", "", ResourceLimits{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if dockerRuntime.Network != DefaultRunNetwork || !dockerRuntime.ownsNetwork {
		t.Fatalf("with no network named, runs join %q (owned: %v)", dockerRuntime.Network, dockerRuntime.ownsNetwork)
	}
}

// lo stands in for the runs' bridge: it is the one interface every test host has.
const loopbackBridgeNetwork = `{"Id":"0123456789abcdef","Driver":"bridge","EnableIPv6":false,"Options":{"com.docker.network.bridge.name":"lo","com.docker.network.bridge.enable_icc":"false"}}`

func TestDockerRuntimeBlocksTheMetadataAddressForItsRunsOnce(t *testing.T) {
	docker, _ := fakeDocker(t, loopbackBridgeNetwork)
	calls := fakeFirewall(t, "")
	runtime := &DockerRuntime{GatewayName: "gw", Network: "runs", BinaryPath: "/bin/true", command: docker}

	for range 2 {
		if _, err := runtime.Start(context.Background(), RunSpec{JobID: jid("a"), Image: "alpine", Token: "t"}); err != nil {
			t.Fatal(err)
		}
	}

	var inserted []string
	for _, call := range readLines(t, calls) {
		if strings.Contains(call, " -I ") {
			inserted = append(inserted, call)
		}
	}
	want := []string{
		"iptables -w 5 -I DOCKER-USER 1 -i lo -m conntrack --ctorigdst 169.254.0.0/16 -m comment --comment " + firewallComment + " -j DROP",
		"iptables -w 5 -I INPUT 1 -i lo -m conntrack --ctorigdst 169.254.0.0/16 -m comment --comment " + firewallComment + " -j DROP",
	}
	// The second run finds the rules in place; IPv6 rules are skipped on a network without IPv6.
	if strings.Join(inserted, "\n") != strings.Join(want, "\n") {
		t.Fatalf("inserted:\n%s", strings.Join(inserted, "\n"))
	}
}

func TestDockerRuntimeAlsoBlocksTheIPv6MetadataAddressOnAnIPv6Network(t *testing.T) {
	docker, _ := fakeDocker(t, strings.Replace(loopbackBridgeNetwork, `"EnableIPv6":false`, `"EnableIPv6":true`, 1))
	calls := fakeFirewall(t, "")
	runtime := &DockerRuntime{Network: "runs", command: docker}

	if err := runtime.prepareNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}

	log := strings.Join(readLines(t, calls), "\n")
	for _, chain := range metadataChains {
		if !strings.Contains(log, "ip6tables -w 5 -I "+chain+" 1 -i lo -m conntrack --ctorigdst fd00:ec2::254/128") {
			t.Fatalf("no IPv6 rule in %s:\n%s", chain, log)
		}
	}
}

func TestDockerRuntimeTakesNoRunsWhenItCannotBlockTheMetadataAddress(t *testing.T) {
	for name, setup := range map[string]struct {
		network  string
		failWith string
	}{
		"no firewall access": {network: loopbackBridgeNetwork, failWith: "Permission denied (you must be root)"},
		"bridge not visible": {network: `{"Id":"0123456789abcdef","Driver":"bridge","Options":{"com.docker.network.bridge.name":"not-on-this-host","com.docker.network.bridge.enable_icc":"false"}}`},
	} {
		t.Run(name, func(t *testing.T) {
			docker, dir := fakeDocker(t, setup.network)
			fakeFirewall(t, setup.failWith)
			runtime := &DockerRuntime{GatewayName: "gw", Network: "runs", BinaryPath: "/bin/true", command: docker}

			_, err := runtime.Start(context.Background(), RunSpec{JobID: jid("a"), Image: "alpine", Token: "t"})

			if err == nil || !strings.Contains(err.Error(), "--iac-allow-metadata-access") {
				t.Fatalf("got %v", err)
			}
			if strings.Contains(strings.Join(readLines(t, filepath.Join(dir, "calls")), "\n"), "create ") {
				t.Fatal("a run was created anyway")
			}
		})
	}
}

func TestDockerRuntimeTakesRunsOnANetworkThatSpellsTheOptionAsDockerAccepts(t *testing.T) {
	for _, value := range []string{"false", "False", "0", "f"} {
		docker, _ := fakeDocker(t, strings.Replace(loopbackBridgeNetwork, `"enable_icc":"false"`, `"enable_icc":"`+value+`"`, 1))
		fakeFirewall(t, "")
		runtime := &DockerRuntime{Network: "runs", command: docker}

		if err := runtime.prepareNetwork(context.Background()); err != nil {
			t.Fatalf("%q: %v", value, err)
		}
	}
}

func TestDockerRuntimeTakesNoRunsOnANetworkWhereRunsReachEachOther(t *testing.T) {
	for name, network := range map[string]string{
		"traffic between containers left on": `{"Id":"0123456789abcdef","Driver":"bridge","Options":{"com.docker.network.bridge.name":"lo"}}`,
		"traffic between containers enabled": `{"Id":"0123456789abcdef","Driver":"bridge","Options":{"com.docker.network.bridge.name":"lo","com.docker.network.bridge.enable_icc":"true"}}`,
		"not a bridge":                       `{"Id":"0123456789abcdef","Driver":"macvlan","Options":{}}`,
	} {
		for _, allowMetadataAccess := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				docker, dir := fakeDocker(t, network)
				fakeFirewall(t, "")
				runtime := &DockerRuntime{GatewayName: "gw", Network: "runs", BinaryPath: "/bin/true", AllowMetadataAccess: allowMetadataAccess, command: docker}

				_, err := runtime.Start(context.Background(), RunSpec{JobID: jid("a"), Image: "alpine", Token: "t"})

				if err == nil || !strings.Contains(err.Error(), "com.docker.network.bridge.enable_icc=false") {
					t.Fatalf("got %v", err)
				}
				if strings.Contains(strings.Join(readLines(t, filepath.Join(dir, "calls")), "\n"), "create ") {
					t.Fatal("a run was created anyway")
				}
				if err := runtime.Ready(context.Background()); err == nil {
					t.Fatal("the gateway reported itself ready to take runs")
				}
			})
		}
	}
}

func firewallCalls(t *testing.T, calls, flag string) []string {
	t.Helper()
	var matching []string
	for _, call := range readLines(t, calls) {
		if strings.Contains(call, " "+flag+" ") {
			matching = append(matching, call)
		}
	}
	return matching
}

func TestDockerRuntimeGivesGatewaysThatAllowMetadataAccessANetworkOfTheirOwn(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("with no --iac-cli-binary the runtime copies the running binary, which is only possible on Linux")
	}
	blocking, err := NewDockerRuntime("gw-a", "", "", ResourceLimits{}, false)
	if err != nil {
		t.Fatal(err)
	}
	allowing, err := NewDockerRuntime("gw-b", "", "", ResourceLimits{}, true)
	if err != nil {
		t.Fatal(err)
	}

	if blocking.Network != DefaultRunNetwork || blocking.bridgeName != runBridgeName {
		t.Fatalf("a gateway that blocks the address uses %q on %q", blocking.Network, blocking.bridgeName)
	}
	if allowing.Network != MetadataRunNetwork || allowing.bridgeName != metadataBridgeName {
		t.Fatalf("a gateway that allows the address uses %q on %q", allowing.Network, allowing.bridgeName)
	}
	named, err := NewDockerRuntime("gw-c", "runs", "", ResourceLimits{}, true)
	if err != nil {
		t.Fatal(err)
	}
	if named.Network != "runs" || named.ownsNetwork {
		t.Fatalf("a named network became %q (owned: %v)", named.Network, named.ownsNetwork)
	}
}

func TestDockerRuntimeCreatesItsOwnNetworkWithItsBridgeName(t *testing.T) {
	dir := t.TempDir()
	script := `#!/bin/sh
echo "$@" >> "` + dir + `/calls"
if [ "$1 $2" = "network create" ]; then touch "` + dir + `/created"; fi
if [ "$1 $2" = "network inspect" ]; then
  [ -f "` + dir + `/created" ] || exit 1
  echo '` + loopbackBridgeNetwork + `'
fi
`
	docker := filepath.Join(dir, "docker")
	if err := os.WriteFile(docker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeFirewall(t, "")
	runtime := &DockerRuntime{Network: MetadataRunNetwork, bridgeName: metadataBridgeName, ownsNetwork: true, AllowMetadataAccess: true, command: docker}

	if err := runtime.prepareNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(strings.Join(readLines(t, filepath.Join(dir, "calls")), "\n"), "network create --driver bridge --opt com.docker.network.bridge.name="+metadataBridgeName+" --opt com.docker.network.bridge.enable_icc=false "+MetadataRunNetwork) {
		t.Fatalf("calls:\n%s", strings.Join(readLines(t, filepath.Join(dir, "calls")), "\n"))
	}
}

func TestDockerRuntimeThatAllowsMetadataAccessNeverTouchesTheFirewallOnItsOwnNetwork(t *testing.T) {
	docker, _ := fakeDocker(t, loopbackBridgeNetwork)
	calls := fakeFirewall(t, "")
	blocking := &DockerRuntime{Network: DefaultRunNetwork, bridgeName: runBridgeName, ownsNetwork: true, command: docker}
	if err := blocking.prepareNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := len(readLines(t, calls))
	allowing := &DockerRuntime{Network: MetadataRunNetwork, bridgeName: metadataBridgeName, ownsNetwork: true, AllowMetadataAccess: true, command: docker}

	for range 3 {
		if err := allowing.prepareNetwork(context.Background()); err != nil {
			t.Fatal(err)
		}
	}

	if after := readLines(t, calls); len(after) != before {
		t.Fatalf("the gateway that allows the address called the firewall:\n%s", strings.Join(after[before:], "\n"))
	}
	if err := blocking.prepareNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	if inserted := firewallCalls(t, calls, "-I"); len(inserted) != 2 {
		t.Fatalf("the blocking gateway's rules were removed and added again:\n%s", strings.Join(inserted, "\n"))
	}
}

func TestDockerRuntimeThatAllowsMetadataAccessRefusesANamedNetworkThatBlocksIt(t *testing.T) {
	docker, dir := fakeDocker(t, loopbackBridgeNetwork)
	calls := fakeFirewall(t, "")
	blocking := &DockerRuntime{Network: "runs", command: docker}
	if err := blocking.prepareNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	allowing := &DockerRuntime{GatewayName: "gw", Network: "runs", BinaryPath: "/bin/true", AllowMetadataAccess: true, command: docker}

	_, err := allowing.Start(context.Background(), RunSpec{JobID: jid("a"), Image: "alpine", Token: "t"})

	if err == nil || !strings.Contains(err.Error(), "--iac-docker-network") || !strings.Contains(err.Error(), MetadataRunNetwork) {
		t.Fatalf("got %v", err)
	}
	if removed := firewallCalls(t, calls, "-D"); len(removed) != 0 {
		t.Fatalf("the gateway removed rules itself:\n%s", strings.Join(removed, "\n"))
	}
	if strings.Contains(strings.Join(readLines(t, filepath.Join(dir, "calls")), "\n"), "create ") {
		t.Fatal("a run was created anyway")
	}
	if err := allowing.Ready(context.Background()); err == nil {
		t.Fatal("the gateway reported itself ready to take runs")
	}

	// The commands in the error remove exactly the block, so the operator can paste them.
	_, commands, _ := strings.Cut(err.Error(), "remove it with:\n")
	for _, command := range strings.Split(commands, "\n") {
		if output, runErr := exec.Command("sh", "-c", strings.TrimSpace(command)).CombinedOutput(); runErr != nil {
			t.Fatalf("%s: %v: %s", command, runErr, output)
		}
	}
	if err := allowing.prepareNetwork(context.Background()); err != nil {
		t.Fatalf("the network still blocks the address after the commands ran: %v", err)
	}
}

func TestDockerRuntimeThatAllowsMetadataAccessUsesANamedNetworkThatDoesNotBlockIt(t *testing.T) {
	docker, _ := fakeDocker(t, loopbackBridgeNetwork)
	calls := fakeFirewall(t, "")
	allowing := &DockerRuntime{Network: "runs", AllowMetadataAccess: true, command: docker}

	if err := allowing.prepareNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}

	if changed := append(firewallCalls(t, calls, "-I"), firewallCalls(t, calls, "-D")...); len(changed) != 0 {
		t.Fatalf("the firewall was changed:\n%s", strings.Join(changed, "\n"))
	}
}

func TestWorkerWaitsBetweenClaimsThatComeBackEmptyEarly(t *testing.T) {
	minEmptyClaimInterval = 200 * time.Millisecond
	t.Cleanup(func() { minEmptyClaimInterval = 5 * time.Second })
	// Answers every claim with no job after 20ms instead of holding it open.
	platform := newFakePlatform(t)
	startWorker(t, platform, newFakeRuntime(), WorkerConfig{})

	time.Sleep(time.Second)
	platform.mu.Lock()
	claims := len(platform.claimAuth)
	platform.mu.Unlock()

	if claims > 7 {
		t.Fatalf("the worker asked for a job %d times in one second", claims)
	}
}

func TestDockerRuntimeStopsWaitingForTheNetworkWhenItsCallerGivesUp(t *testing.T) {
	runtime := &DockerRuntime{Network: "runs", AllowMetadataAccess: true, command: "/bin/false"}
	runtime.networkOnce.Do(func() { runtime.networkLock = make(chan struct{}, 1) })
	runtime.networkLock <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	started := time.Now()
	err := runtime.prepareNetwork(ctx)

	if err == nil || time.Since(started) > 5*time.Second {
		t.Fatalf("waited %v for a held network lock, err=%v", time.Since(started), err)
	}
}

func TestNewDockerRuntimeNeverRepeatsTheBinaryPathItWasGiven(t *testing.T) {
	dir := t.TempDir()
	secret := "sk_live_pasted_by_mistake"
	notExecutable := filepath.Join(dir, secret+"-plain")
	notElf := filepath.Join(dir, secret+"-script")
	if err := os.WriteFile(notExecutable, []byte("\x7fELF"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(notElf, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	paths := []string{filepath.Join(dir, secret), notElf}
	if runtime.GOOS != "windows" {
		paths = append(paths, notExecutable)
	}
	for _, path := range paths {
		_, err := NewDockerRuntime("gw", "", path, ResourceLimits{}, false)
		if err == nil {
			t.Fatalf("%s: expected an error", path)
		}
		if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "--iac-cli-binary") {
			t.Fatalf("the error should name the flag but not its value: %v", err)
		}
	}
}
