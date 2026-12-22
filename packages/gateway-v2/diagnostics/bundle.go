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
	Doctor    DoctorReport
	Running   *StatusResponse
	Logs      []byte
	LogSource string
}

type bundleFile struct {
	name    string
	content []byte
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
	files = append(files, jsonFile("doctor.json", doctor))
	files = append(files, jsonFile("host.json", CurrentHost()))

	if in.Running != nil {
		status := *in.Running
		status.Gateway.Pkcs11ModulePath = Scrub(status.Gateway.Pkcs11ModulePath)
		status.Gateway.Domain = Scrub(status.Gateway.Domain)
		status.LogFileError = Scrub(status.LogFileError)
		status.Status = status.Status.Scrubbed()
		if status.LastHeartbeat != nil {
			heartbeat := *status.LastHeartbeat
			heartbeat.Message = Scrub(heartbeat.Message)
			status.LastHeartbeat = &heartbeat
		}
		files = append(files, jsonFile("status.json", status))
	}

	if in.LogSource != "" {
		logs, kept, dropped := scrubLogs(in.Logs)
		summary.LogLines = kept
		summary.DroppedLogLines = dropped
		files = append(files, bundleFile{name: "logs.jsonl", content: logs})
	}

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

func jsonFile(name string, v any) bundleFile {
	content, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		content = []byte(fmt.Sprintf(`{"error": %q}`, err.Error()))
	}
	return bundleFile{name: name, content: append(content, '\n')}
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

func RenderDoctor(report DoctorReport) string {
	var b strings.Builder
	symbols := map[CheckResult]string{CheckPass: "PASS", CheckWarn: "WARN", CheckFail: "FAIL", CheckSkip: "SKIP"}
	for _, c := range report.Checks {
		fmt.Fprintf(&b, "[%s] %s", symbols[c.Result], c.Name)
		if c.Detail != "" {
			fmt.Fprintf(&b, ": %s", printable(c.Detail))
		}
		b.WriteString("\n")
		if c.Hint != "" && c.Result != CheckPass {
			fmt.Fprintf(&b, "       %s\n", printable(c.Hint))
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

// Details quote what a relay or proxy sent, which could hold terminal escape sequences.
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return '?'
		}
		return r
	}, text)
}
