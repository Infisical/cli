package cmd

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"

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

// The hint about ports is for a port that can't be opened. A CA file that can't be read is a permission error
// too, and that hint would send the user the wrong way.
func TestAirlockPortHintIsOnlyForPorts(t *testing.T) {
	port := &net.OpError{Op: "listen", Net: "tcp4", Err: os.NewSyscallError("bind", syscall.EACCES)}
	if message := errAirlockStartFailed(port).Message; !strings.Contains(message, "Ports 53, 80 and 443 need root") {
		t.Errorf("a port that can't be opened: %q, want the hint", message)
	}
	file := fmt.Errorf("tls.caKey can't be read (%w)", syscall.EACCES)
	if message := errAirlockStartFailed(file).Message; strings.Contains(message, "Ports") {
		t.Errorf("a file that can't be read: %q, want no hint about ports", message)
	}
}
