package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/Infisical/infisical-merge/packages/airlock"
	"github.com/spf13/cobra"
)

// Airlock takes the Infisical server from its own config. A .infisical.yaml can arrive with a cloned repo, so
// it is not read, and the root command prints no line that says requests go to the server it names.
func TestAirlockDoesNotReadTheProjectFile(t *testing.T) {
	useRepoFileDomain(t, "https://file.example.com")
	const flagDefault = "https://app.infisical.com/api"
	for _, cmd := range []*cobra.Command{airlockCmd, airlockStartCmd} {
		var stderr bytes.Buffer
		cmd.SetErr(&stderr)
		got, err := resolveDomain(cmd, flagDefault)
		cmd.SetErr(nil)
		if err != nil || got != flagDefault || stderr.Len() != 0 {
			t.Errorf("%s: domain %q, err %v, printed %q; want the default and no line", cmd.CommandPath(), got, err, stderr.String())
		}
	}
}

// No command repairs a failed start, so each message must say what does (CLI.md). Each step of the start has
// its own repair. The hint about ports is only for a port: a CA file that can't be read is a permission error
// too, and that hint would send the user the wrong way.
func TestAirlockStartErrorsSayWhatToDo(t *testing.T) {
	step := func(name string, err error) error { return &airlock.StartError{Step: name, Err: err} }
	port := func(errno syscall.Errno) error {
		return &net.OpError{Op: "listen", Net: "tcp4", Err: os.NewSyscallError("bind", errno)}
	}
	cases := map[string]struct {
		cause error
		want  string
	}{
		"a port without the right":     {step(airlock.StepListen, port(syscall.EACCES)), "Ports 53, 80 and 443 need root"},
		"a port that is in use":        {step(airlock.StepListen, port(syscall.EADDRINUSE)), "no other program holds it"},
		"a CA file that can't be read": {step(airlock.StepCA, fmt.Errorf("tls.caKey can't be read (%w)", syscall.EACCES)), "at two paths with no files"},
		"no token":                     {step(airlock.StepToken, errors.New("the variable is not set")), "Set INFISICAL_TOKEN to an access token"},
		"a login that failed":          {step(airlock.StepLogin, errors.New("the OIDC login to Infisical failed")), "set dns.upstream"},
		"a secret that can't be read":  {step(airlock.StepSecrets, errors.New("can't read the secret")), "the identity can read it"},
		"another error":                {errors.New("can't read this machine's network addresses"), "Fix what the message names"},
	}
	for name, tc := range cases {
		message := errAirlockStartFailed(tc.cause).Message
		if !strings.Contains(message, tc.want) || !strings.Contains(strings.ToLower(message), "start airlock again") || !strings.HasSuffix(message, ".") {
			t.Errorf("%s: %q, want it to say %q and to start Airlock again", name, message, tc.want)
		}
		if name != "a port without the right" && strings.Contains(message, "Ports 53") {
			t.Errorf("%s: %q has the hint about ports", name, message)
		}
	}
	if message := errAirlockStopped(errors.New("accept failed")).Message; !strings.Contains(message, "Start Airlock again") {
		t.Errorf("a stopped Airlock: %q, want what to do next", message)
	}
}
