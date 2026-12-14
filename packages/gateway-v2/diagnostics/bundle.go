package diagnostics

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

type BundleInput struct {
	Doctor     DoctorReport
	Running    *StatusResponse
	RunningErr string
	Logs       []byte
	Environ    []string
}

type bundleFile struct {
	name        string
	description string
	content     []byte
}

// Every log line is scrubbed again here, so a bundle never depends on the gateway having scrubbed it.
func WriteBundle(w io.Writer, in BundleInput) (BundleSummary, error) {
	var files []bundleFile
	summary := BundleSummary{}

	doctor := in.Doctor
	doctor.APIURL = Scrub(doctor.APIURL)
	doctor.Checks = make([]Check, len(in.Doctor.Checks))
	for i, c := range in.Doctor.Checks {
		c.Detail = Scrub(c.Detail)
		doctor.Checks[i] = c
	}
	files = append(files, jsonFile("doctor.json", "Results of infisical gateway doctor.", doctor))
	files = append(files, bundleFile{name: "doctor.txt", description: "The same results, as printed by infisical gateway doctor.", content: []byte(RenderDoctor(doctor))})
	files = append(files, jsonFile("host.json", "Operating system, architecture, CPU count, hostname, CLI and Go versions.", CurrentHost()))
	files = append(files, jsonFile("env.json", "Environment variables of the diagnostics command that a gateway reads (INFISICAL_*, LOG_*, proxy). A gateway run by systemd or Kubernetes can have a different environment. Values of secret-named variables are replaced, and proxy credentials removed.", RedactEnv(in.Environ)))

	if in.Running != nil {
		status := *in.Running
		status.Gateway.Pkcs11ModulePath = Scrub(status.Gateway.Pkcs11ModulePath)
		status.Gateway.Domain = Scrub(status.Gateway.Domain)
		status.Status = status.Status.Scrubbed()
		files = append(files, jsonFile("status.json", "The running gateway's configuration (an allowlist of non-secret fields) and its view of each connection.", status))

		logs, kept, dropped := scrubLogs(in.Logs)
		summary.LogLines = kept
		summary.DroppedLogLines = dropped
		files = append(files, bundleFile{name: "logs.jsonl", description: fmt.Sprintf("The gateway's last %d log lines, one JSON event per line, with tokens, keys, passwords, credentials in URLs, and the queries, commands and target error messages from sessions replaced by [REDACTED]. %d lines that were not JSON were dropped.", kept, dropped), content: logs})
	}

	manifest := buildManifest(in, files)
	files = append([]bundleFile{{name: "MANIFEST.txt", content: []byte(manifest)}}, files...)

	zw := zip.NewWriter(w)
	modified := time.Now()
	for _, f := range files {
		header := &zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: modified}
		header.SetMode(0o600)
		fw, err := zw.CreateHeader(header)
		if err != nil {
			return summary, err
		}
		if _, err := fw.Write(f.content); err != nil {
			return summary, err
		}
		summary.Files = append(summary.Files, f.name)
	}
	return summary, zw.Close()
}

type BundleSummary struct {
	Files           []string
	LogLines        int
	DroppedLogLines int
}

func jsonFile(name, description string, v any) bundleFile {
	content, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		content = []byte(fmt.Sprintf(`{"error": %q}`, err.Error()))
	}
	return bundleFile{name: name, description: description, content: append(content, '\n')}
}

func scrubLogs(raw []byte) ([]byte, int, int) {
	var out bytes.Buffer
	kept, dropped := 0, 0
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), maxLogLineBytes*2)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		scrubbed, ok := ScrubLogLine(line)
		if !ok {
			dropped++
			continue
		}
		out.Write(scrubbed)
		out.WriteByte('\n')
		kept++
	}
	return out.Bytes(), kept, dropped
}

func buildManifest(in BundleInput, files []bundleFile) string {
	var b strings.Builder
	b.WriteString("Infisical gateway diagnostics bundle\n")
	fmt.Fprintf(&b, "Created: %s\n", time.Now().UTC().Format(time.RFC3339))
	if in.Running != nil {
		fmt.Fprintf(&b, "Gateway: %s (%s)\n", in.Running.Gateway.Name, in.Running.Gateway.ID)
	} else {
		fmt.Fprintf(&b, "Gateway: none running (%s). The bundle has no logs or live status.\n", in.RunningErr)
	}
	b.WriteString("\nFiles:\n")
	for _, f := range files {
		fmt.Fprintf(&b, "  %s\n      %s\n", f.name, f.description)
	}
	b.WriteString("\nNever included: enrollment and access tokens, client secrets, JWTs, the contents of service account files, the PKCS#11 PIN, private keys, session recordings, and any data from target resources.\n")
	b.WriteString("Review the files before sharing them. Error messages from databases and other targets can still name users, schemas or hosts.\n")
	return b.String()
}

func RenderDoctor(report DoctorReport) string {
	var b strings.Builder
	symbols := map[CheckResult]string{CheckPass: "PASS", CheckWarn: "WARN", CheckFail: "FAIL", CheckSkip: "SKIP"}
	for _, c := range report.Checks {
		fmt.Fprintf(&b, "[%s] %s", symbols[c.Result], c.Name)
		if c.Detail != "" {
			fmt.Fprintf(&b, ": %s", c.Detail)
		}
		b.WriteString("\n")
		if c.Hint != "" && c.Result != CheckPass {
			fmt.Fprintf(&b, "       %s\n", c.Hint)
		}
	}
	summary := report.summarize()
	warnings := "warnings"
	if summary.Warnings == 1 {
		warnings = "warning"
	}
	fmt.Fprintf(&b, "\n%d passed, %d %s, %d failed, %d skipped.\n", summary.Passed, summary.Warnings, warnings, summary.Failed, summary.Skipped)
	return b.String()
}

func DefaultBundleName(gatewayName string) string {
	name := "gateway"
	if gatewayName != "" {
		name = strings.TrimSuffix(strings.TrimPrefix(socketName(gatewayName), socketPrefix), socketSuffix)
	}
	return fmt.Sprintf("infisical-gateway-diagnostics-%s-%s.zip", name, time.Now().UTC().Format("20060102-150405"))
}

func CreateBundleFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}
