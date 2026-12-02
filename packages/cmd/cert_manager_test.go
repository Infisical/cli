package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/spf13/cobra"
)

const testCertificateID = "0b9e4f1a-2c3d-4e5f-8a7b-6c5d4e3f2a1b"

func certManagerConstructedErrors() []*util.CLIError {
	cause := errors.New("cause")
	return []*util.CLIError{
		errApplicationRequired(),
		errApplicationNotFound("payments-api", cause),
		errProfileNotFound("devices", "payments-api", []string{"web"}),
		errProfileNotAPIEnabled("devices", "payments-api"),
		errProfileRequired("payments-api", []string{"web", "internal"}),
		errProfileRequired("payments-api", nil),
		errCertificateNotFound(testCertificateID, "payments-api", cause),
		errCertificateRequestNotFound(testCertificateID, "payments-api", cause),
		errCertificateRequestPending(testCertificateID, "pending_approval", "payments-api", "", "Infisical reports: DigiCert order 123 is awaiting validation."),
		errCertificateRequestPending(testCertificateID, "pending_validation", "payments-api", "", ""),
		errCertificateRequestRejected(testCertificateID, "rejected", "Rejected by an approver.", "issue"),
		errCertificateRevocationPending(testCertificateID, testProjectID, "payments-api", "", false, ""),
		errCertificateRevocationRejected(testCertificateID, testProjectID, "expired"),
		errCertificateRevocationUndecidable(testCertificateID, testProjectID),
		errCertificateRequestRejected(testCertificateID, "failed", "The CA is unreachable.", "renew"),
		errCertificateRequestWithoutApplication(testCertificateID, "payments-api"),
		errPrivateKeyUnavailable(testCertificateID),
		errCertificateUnavailable(testCertificateID),
		errCertificateNotRenewable("Certificate is not eligible for renewal: ACME certificates cannot be renewed", cause),
		errCertificateNotWritten(testCertificateID, "infisical cert-manager certificates get "+testCertificateID, cause),
		errCertificateRevocationPending(testCertificateID, testProjectID, "payments-api", " --domain https://example.com", true, "The last check failed: 503."),
		errInvalidChoice("key-usage", "signing", certKeyUsages),
		errInvalidFlag("timeout", "must be a positive duration, such as 5m"),
		errFlagsConflict("ttl", "not-after", "pass either a TTL or a validity range"),
		errOutputFileExists("output-certificate-file", "cert.pem"),
		errNotAnID("certificate", "abc"),
	}
}

func certSubcommand(t *testing.T, name string) *cobra.Command {
	t.Helper()
	cmd, _, err := buildCertManagerCertificatesCmd().Find([]string{name})
	if err != nil || cmd.Name() != name {
		t.Fatalf("no certificates %s command: %v", name, err)
	}
	return cmd
}

func setFlags(t *testing.T, cmd *cobra.Command, flags ...string) {
	t.Helper()
	for i := 0; i < len(flags); i += 2 {
		if err := cmd.Flags().Set(flags[i], flags[i+1]); err != nil {
			t.Fatalf("set --%s: %v", flags[i], err)
		}
	}
}

func TestSubjectAlternativeNameType(t *testing.T) {
	for value, want := range map[string]string{
		"app.example.com":          "dns_name",
		"*.example.com":            "dns_name",
		"10.0.0.5":                 "ip_address",
		"2001:db8::1":              "ip_address",
		"ops@example.com":          "email",
		"spiffe://example.com/svc": "uri",
		"https://user@example.com": "uri",
		"urn:uuid:1234":            "uri",
		"mailto:ops@example.com":   "uri",
	} {
		if got := subjectAlternativeName(value); got.Type != want || got.Value != value {
			t.Errorf("subjectAlternativeName(%q) = %+v, want type %s", value, got, want)
		}
	}
}

func TestSelectIssuanceProfile(t *testing.T) {
	apiConfig := "c0ffee00-0000-4000-8000-000000000000"
	web := api.PkiApplicationProfile{ProfileID: "p-web", ProfileSlug: "web", APIConfigID: &apiConfig}
	internal := api.PkiApplicationProfile{ProfileID: "p-internal", ProfileSlug: "internal", APIConfigID: &apiConfig}
	devices := api.PkiApplicationProfile{ProfileID: "p-devices", ProfileSlug: "devices"}

	cases := []struct {
		name     string
		profiles []api.PkiApplicationProfile
		flag     string
		wantID   string
		wantCode string
	}{
		{"only API profile picked", []api.PkiApplicationProfile{web, devices}, "", "p-web", ""},
		{"several API profiles", []api.PkiApplicationProfile{web, internal}, "", "", errCodeProfileRequired},
		{"no API profile", []api.PkiApplicationProfile{devices}, "", "", errCodeProfileRequired},
		{"named API profile", []api.PkiApplicationProfile{web, internal}, "internal", "p-internal", ""},
		{"named profile without API enrollment", []api.PkiApplicationProfile{web, devices}, "devices", "", errCodeProfileNotAPIEnabled},
		{"named profile not attached", []api.PkiApplicationProfile{web}, "other", "", errCodeProfileNotFound},
	}
	for _, c := range cases {
		profile, err := selectIssuanceProfile(c.profiles, c.flag, "payments-api")
		if c.wantCode != "" {
			if err == nil || err.Code != c.wantCode {
				t.Errorf("%s: got %v, want %s", c.name, err, c.wantCode)
			}
			continue
		}
		if err != nil || profile.ProfileID != c.wantID {
			t.Errorf("%s: got %q, %v; want %q", c.name, profile.ProfileID, err, c.wantID)
		}
	}
}

func TestParseRevocationReason(t *testing.T) {
	for input, want := range map[string]string{"key_compromise": "KEY_COMPROMISE", "KEY_COMPROMISE": "KEY_COMPROMISE", " Superseded ": "SUPERSEDED"} {
		if got, err := parseRevocationReason(input); err != nil || got != want {
			t.Errorf("parseRevocationReason(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"", "bogus"} {
		if _, err := parseRevocationReason(input); err == nil || err.Code != errCodeInvalidFlagValue {
			t.Errorf("parseRevocationReason(%q) = %v, want invalid_flag_value", input, err)
		}
	}
}

func TestReadCertRequestInputBuildsAttributes(t *testing.T) {
	cmd := certSubcommand(t, "issue")
	setFlags(t, cmd,
		"common-name", "app.example.com",
		"subject-alternative-name", "app.example.com",
		"subject-alternative-name", "10.0.0.5",
		"key-usage", "digital_signature",
		"extended-key-usage", "server_auth",
		"ttl", "30d",
		"is-ca", "true",
		"path-length", "0",
		"custom-extension", "1.3.6.1.4.1.311.25.2=S-1-5-21-1",
		"critical-extension", " 1.3.6.1.4.1.311.25.2 ",
		"critical-extension", "1.2.3.4",
		"critical-extension", "1.2.3.4 ",
		"remove-roots-from-chain", "true",
	)
	input, err := readCertRequestInput(cmd)
	if err != nil {
		t.Fatal(err)
	}
	a := input.Attributes
	if a == nil || a.CommonName != "app.example.com" || a.TTL != "30d" || !input.RemoveRoot {
		t.Fatalf("attributes = %+v, removeRoot = %v", a, input.RemoveRoot)
	}
	if len(a.AltNames) != 2 || a.AltNames[1].Type != "ip_address" {
		t.Errorf("altNames = %+v", a.AltNames)
	}
	if a.BasicConstraints == nil || !a.BasicConstraints.IsCA || a.BasicConstraints.PathLength == nil || *a.BasicConstraints.PathLength != 0 {
		t.Errorf("basicConstraints = %+v", a.BasicConstraints)
	}
	want := []api.CertificateCustomExtension{{OID: "1.3.6.1.4.1.311.25.2", Value: "S-1-5-21-1", Critical: true}, {OID: "1.2.3.4", Critical: true}}
	if len(a.CustomExtensions) != 2 || a.CustomExtensions[0] != want[0] || a.CustomExtensions[1] != want[1] {
		t.Errorf("customExtensions = %+v, want %+v", a.CustomExtensions, want)
	}
}

func TestReadCertRequestInputWithoutFlagsSendsNoAttributes(t *testing.T) {
	input, err := readCertRequestInput(certSubcommand(t, "renew"))
	if err != nil || input.Attributes != nil || input.CSR != "" {
		t.Errorf("got %+v, %v; want no attributes", input, err)
	}
}

func TestReadCertRequestInputRejects(t *testing.T) {
	dir := t.TempDir()
	csrPath := filepath.Join(dir, "req.csr")
	if err := os.WriteFile(csrPath, []byte("-----BEGIN CERTIFICATE REQUEST-----\nMAA=\n-----END CERTIFICATE REQUEST-----\n"), 0600); err != nil {
		t.Fatal(err)
	}
	csrBlock := "-----BEGIN CERTIFICATE REQUEST-----\nMAA=\n-----END CERTIFICATE REQUEST-----\n"
	csrWithKey := filepath.Join(dir, "with-key.pem")
	csrAfterText := filepath.Join(dir, "after-text.pem")
	largeCSR := filepath.Join(dir, "large.csr")
	for path, contents := range map[string]string{
		csrWithKey:   csrBlock + "-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----\n",
		csrAfterText: "secret=hunter2\n" + csrBlock,
		largeCSR:     csrBlock + strings.Repeat(" ", certCSRMaxBytes),
	} {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	notCSR := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(notCSR, []byte(testCertificatePEM), 0600); err != nil {
		t.Fatal(err)
	}

	cases := map[string][]string{
		"csr with common name":     {"csr", csrPath, "common-name", "a.example.com"},
		"csr with key file":        {"csr", csrPath, "output-private-key-file", "k.pem"},
		"csr with custom ext":      {"csr", csrPath, "custom-extension", "1.2.3=x"},
		"missing csr":              {"csr", filepath.Join(dir, "missing.csr")},
		"not a csr":                {"csr", notCSR},
		"ttl and not-after":        {"ttl", "30d", "not-after", "2030-01-01T00:00:00Z"},
		"bad not-before":           {"not-before", "tomorrow"},
		"unknown key usage":        {"key-usage", "signing"},
		"unknown eku":              {"extended-key-usage", "serverAuth"},
		"path length without ca":   {"path-length", "1"},
		"custom ext without value": {"custom-extension", "1.2.3"},
		"empty common name":        {"common-name", " "},
		"empty csr":                {"csr", "", "common-name", "a.example.com"},
		"unknown key algorithm":    {"key-algorithm", "RSA-2048"},
		"unknown sig algorithm":    {"signature-algorithm", "SHA256"},
		"csr with a private key":   {"csr", csrWithKey},
		"csr after other text":     {"csr", csrAfterText},
		"csr that is a directory":  {"csr", dir},
		"csr too large":            {"csr", largeCSR},
	}
	for name, flags := range cases {
		cmd := certSubcommand(t, "issue")
		setFlags(t, cmd, flags...)
		if _, err := readCertRequestInput(cmd); err == nil || err.Code != errCodeInvalidFlagValue {
			t.Errorf("%s: got %v, want invalid_flag_value", name, err)
		}
	}

	cmd := certSubcommand(t, "issue")
	setFlags(t, cmd, "csr", csrPath, "ttl", "30d")
	if input, err := readCertRequestInput(cmd); err != nil || input.CSR != csrBlock || input.Attributes.TTL != "30d" {
		t.Errorf("csr with ttl: got %+v, %v", input, err)
	}
}

func TestReadCertRequestInputReportsTheFirstInvalidFlag(t *testing.T) {
	for range 20 {
		cmd := certSubcommand(t, "issue")
		setFlags(t, cmd, "key-algorithm", "bogus", "signature-algorithm", "bogus", "common-name", " ")
		if _, err := readCertRequestInput(cmd); err == nil || !strings.Contains(err.Message, "--common-name") {
			t.Fatalf("got %v, want the --common-name error first", err)
		}
	}
}

func TestBlankCertFlagsSayWhatToDo(t *testing.T) {
	cmd := certSubcommand(t, "issue")
	setFlags(t, cmd, "csr", " ")
	want := "--csr can't be empty: pass a value, or leave out --csr. Nothing was sent."
	if _, err := readCertRequestInput(cmd); err == nil || err.Message != want {
		t.Errorf("blank --csr: got %v, want %q", err, want)
	}
}

func TestWrittenFileLabelHidesUnsafePaths(t *testing.T) {
	for path, want := range map[string]string{
		"cert.pem":                       "cert.pem",
		"./certs/key.pem":                "./certs/key.pem",
		"/etc/ssl/cert.pem":              "/etc/ssl/cert.pem",
		"DB_PASSWORD=hunter2!":           "--output-certificate-file",
		"my cert.pem":                    "--output-certificate-file",
		"st.abc.def":                     "--output-certificate-file",
		strings.Repeat("a", 65):          "--output-certificate-file",
		"ghp_" + strings.Repeat("a", 36): "--output-certificate-file",
	} {
		if got := writtenFileLabel(certOutputFile{"output-certificate-file", path}); got != want {
			t.Errorf("writtenFileLabel(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestCertOutputFilesRejectBlankAndDirectoryPaths(t *testing.T) {
	cmd := certSubcommand(t, "issue")
	setFlags(t, cmd, "output-private-key-file", " ")
	if _, err := readCertOutputFiles(cmd); err == nil || err.Code != errCodeInvalidFlagValue {
		t.Errorf("blank --output-private-key-file: got %v, want invalid_flag_value", err)
	}
	if err := (certOutputFiles{Cert: t.TempDir(), Force: true}).checkOverwrite(); err == nil {
		t.Error("a directory was accepted as --output-certificate-file")
	}
}

func TestCertOutputFilesSeeThroughSymlinkedDirectories(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(dir, "link")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	files := certOutputFiles{Key: filepath.Join(real, "pair.pem"), Cert: filepath.Join(dir, "link", "pair.pem"), Force: true}
	if err := files.checkOverwrite(); err == nil {
		t.Error("two flags naming one file through a symlink were accepted")
	}
}

func TestCertOutputFilesKeepTheDeployedPairWhenAWriteFails(t *testing.T) {
	dir := t.TempDir()
	keyPath, certPath := filepath.Join(dir, "key.pem"), filepath.Join(dir, "blocked", "cert.pem")
	if err := os.WriteFile(keyPath, []byte("OLD KEY\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// A regular file where the certificate's directory should be makes its staging fail.
	if err := os.WriteFile(filepath.Join(dir, "blocked"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	err := (certOutputFiles{Key: keyPath, Cert: certPath, Force: true}).write(api.CertificateData{Certificate: "CERT", PrivateKey: "NEW KEY"})
	if err == nil || !strings.Contains(err.Error(), "--output-certificate-file") {
		t.Fatalf("got %v, want a --output-certificate-file write error", err)
	}
	if contents, _ := os.ReadFile(keyPath); string(contents) != "OLD KEY\n" {
		t.Errorf("key = %q after a failed write, want the old key", contents)
	}
}

func TestCurrentCertificateStatus(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	later, earlier := now.Add(time.Hour), now.Add(-time.Hour)
	cases := []struct {
		certificate api.RetrievedCertificate
		want        string
	}{
		{api.RetrievedCertificate{Status: "active", NotAfter: later}, "active"},
		{api.RetrievedCertificate{Status: "active", NotAfter: earlier}, "expired"},
		{api.RetrievedCertificate{Status: "active", NotAfter: later, RenewedByCertificateID: testCertificateID}, "renewed"},
		{api.RetrievedCertificate{Status: "active", NotAfter: earlier, RenewedByCertificateID: testCertificateID}, "expired"},
		{api.RetrievedCertificate{Status: "revoked", NotAfter: earlier}, "revoked"},
	}
	for _, c := range cases {
		if got := currentCertificateStatus(c.certificate, now); got != c.want {
			t.Errorf("currentCertificateStatus(%+v) = %q, want %q", c.certificate, got, c.want)
		}
	}
}

func TestCertUsageFlagsUseTheFlagSpelling(t *testing.T) {
	got := certUsageFlags([]string{"digitalSignature", "cRLSign", "serverAuth", "anyExtendedKeyUsage", "digital_signature"})
	want := []string{"digital_signature", "crl_sign", "server_auth", "any_purpose", "digital_signature"}
	if !slices.Equal(got, want) {
		t.Errorf("certUsageFlags = %v, want %v", got, want)
	}
	for _, value := range got {
		if !slices.Contains(certKeyUsages, value) && !slices.Contains(certExtendedKeyUsages, value) {
			t.Errorf("%q isn't a value --key-usage or --extended-key-usage takes", value)
		}
	}
}

func TestApplicationLookupErrorHidesApplicationsTheCallerCantAccess(t *testing.T) {
	for _, apiErr := range []*api.APIError{{StatusCode: 403, Name: "ForbiddenError"}, {StatusCode: 404, Name: "NotFound"}} {
		var cliErr *util.CLIError
		if err := applicationLookupError(apiErr, "payments-api"); !errors.As(err, &cliErr) || cliErr.Code != errCodeApplicationNotFound {
			t.Errorf("%d %s: got %v, want application_not_found", apiErr.StatusCode, apiErr.Name, err)
		}
	}
}

func TestIsTransientPollError(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{errors.New("connection reset"), true},
		{&api.APIError{StatusCode: 503}, true},
		{&api.APIError{StatusCode: 429}, true},
		{&api.APIError{StatusCode: 401, Name: "TokenError"}, false},
		{&api.APIError{StatusCode: 403, Name: "ForbiddenError"}, false},
		{&api.APIError{StatusCode: 404}, false},
	} {
		if got := isTransientPollError(c.err); got != c.want {
			t.Errorf("isTransientPollError(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

func TestCertOutputFilesRefuseOverwriteAndWritePrivately(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(certPath, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	// The umask can narrow the mode WriteFile asked for.
	if err := os.Chmod(certPath, 0644); err != nil {
		t.Fatal(err)
	}

	cmd := certSubcommand(t, "issue")
	setFlags(t, cmd, "output-certificate-file", certPath)
	if _, err := readCertOutputFiles(cmd); err == nil || err.Code != errCodeInvalidFlagValue || !strings.Contains(err.Message, "--force") {
		t.Fatalf("existing file: got %v, want a refusal naming --force", err)
	}

	setFlags(t, cmd, "force", "true", "output-private-key-file", filepath.Join(dir, "nested", "key.pem"))
	files, err := readCertOutputFiles(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := files.write(api.CertificateData{Certificate: "CERT", PrivateKey: "KEY"}); writeErr != nil {
		t.Fatalf("write: %v", writeErr)
	}
	// A replaced certificate keeps its deployed mode, so a service reading it still can; a key is private.
	for path, want := range map[string]struct {
		contents string
		mode     os.FileMode
	}{certPath: {"CERT\n", 0644}, files.Key: {"KEY\n", 0600}} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != want.mode {
			t.Errorf("%s mode = %v, want %v", path, info.Mode().Perm(), want.mode)
		}
		if contents, _ := os.ReadFile(path); string(contents) != want.contents {
			t.Errorf("%s = %q, want %q", path, contents, want.contents)
		}
	}

	if err := (certOutputFiles{Cert: certPath, Key: "key.pem", Chain: "./key.pem", Force: true}).checkOverwrite(); err == nil {
		t.Error("two flags naming the same file were accepted")
	}

	if err := (certOutputFiles{Cert: certPath}).write(api.CertificateData{Certificate: "NEW"}); err == nil {
		t.Error("write without --force replaced a file created after the check")
	}
	if contents, _ := os.ReadFile(certPath); string(contents) != "CERT\n" {
		t.Errorf("%s = %q after a refused write", certPath, contents)
	}
}

func TestPkiIDAcceptsAnyCase(t *testing.T) {
	upper := strings.ToUpper(testCertificateID)
	if id, ok := pkiID(upper); !ok || id != strings.ToLower(testCertificateID) {
		t.Errorf("pkiID(%q) = %q, %v", upper, id, ok)
	}
	for _, value := range []string{"payments-api", strings.ReplaceAll(testCertificateID, "-", "")} {
		if _, ok := pkiID(value); ok {
			t.Errorf("pkiID(%q) accepted a non-ID", value)
		}
	}
}

func TestCollectPagesStopsOnTotalOrEmptyPage(t *testing.T) {
	calls := 0
	items, err := collectPages(func(offset int) ([]int, int, error) {
		calls++
		if offset >= 3 {
			return nil, 10, nil
		}
		return []int{offset, offset + 1, offset + 2}, 10, nil
	})
	if err != nil || len(items) != 3 || calls != 2 {
		t.Errorf("got %v, %v after %d calls", items, err, calls)
	}
}

func TestRevokeRerunKeepsTimeoutAndSuggestionsKeepOrg(t *testing.T) {
	cmd := certSubcommand(t, "revoke")
	setFlags(t, cmd, "application", "payments-api", "reason", "superseded", "timeout", "30s")
	if rerun := rerunWithYes(cmd, []string{testCertificateID}, nil); !strings.Contains(rerun, "--timeout 30s") {
		t.Errorf("rerun = %q, want --timeout 30s", rerun)
	}

	cmd.Flags().String("org", "", "")
	setFlags(t, cmd, "org", "staging")
	if flags := instanceFlags(cmd); !strings.Contains(flags, "--org staging") {
		t.Errorf("instanceFlags = %q, want --org staging", flags)
	}

	t.Setenv(util.INFISICAL_PROFILE_ENV_NAME, "globex")
	if flags := instanceFlags(cmd); !strings.Contains(flags, "--profile globex") {
		t.Errorf("instanceFlags = %q, want --profile globex from %s", flags, util.INFISICAL_PROFILE_ENV_NAME)
	}

	// An empty --profile= or --org=, such as an unset variable in a script, falls back to the
	// environment, as in root.go.
	cmd.Flags().String("profile", "", "")
	setFlags(t, cmd, "profile", "", "org", "")
	t.Setenv(util.INFISICAL_ORG_ENV_NAME, "staging")
	if flags := instanceFlags(cmd); !strings.Contains(flags, "--profile globex") || !strings.Contains(flags, "--org staging") {
		t.Errorf("instanceFlags = %q, want --profile globex and --org staging from the environment", flags)
	}

	for _, profile := range []string{"ops.prod", "scott@example.com--acme-x4k2"} {
		t.Setenv(util.INFISICAL_PROFILE_ENV_NAME, profile)
		if flags := instanceFlags(cmd); !strings.Contains(flags, "--profile "+profile) {
			t.Errorf("instanceFlags = %q, want --profile %s", flags, profile)
		}
	}
}

func TestRevokeRerunFallsBackToTheEnvironmentForAnEmptyProfileOrOrg(t *testing.T) {
	cmd := certSubcommand(t, "revoke")
	cmd.Flags().String("profile", "", "")
	cmd.Flags().String("org", "", "")
	setFlags(t, cmd, "application", "payments-api", "reason", "superseded", "profile", "", "org", "")
	scope := []scopeFlag{{Name: "profile", Value: "globex"}, {Name: "org", Value: "staging"}}

	rerun := rerunWithYes(cmd, []string{testCertificateID}, scope)
	if !strings.Contains(rerun, "--profile globex") || !strings.Contains(rerun, "--org staging") {
		t.Errorf("rerun = %q, want --profile globex and --org staging from the environment", rerun)
	}
	if strings.Contains(rerun, "<profile>") || strings.Contains(rerun, "<org>") {
		t.Errorf("rerun = %q, want no placeholder for a flag passed empty", rerun)
	}

	setFlags(t, cmd, "org", "acme")
	if rerun := rerunWithYes(cmd, []string{testCertificateID}, scope); strings.Count(rerun, "--org") != 1 || strings.Contains(rerun, "--org staging") {
		t.Errorf("rerun = %q, want one --org for the value that was typed, not the environment's", rerun)
	}
}

func TestSuggestedPathQuotesALeadingTilde(t *testing.T) {
	if got := suggestedPath(certOutputFile{"output-private-key-file", "~/tls/key.pem"}); got != "'~/tls/key.pem'" {
		t.Errorf("suggestedPath = %s, want the path quoted so the shell doesn't expand ~", got)
	}
}

func TestQuotedPathShowsOnlyPlainPaths(t *testing.T) {
	for path, want := range map[string]string{
		"cert.pem":                         `"cert.pem"`,
		"/etc/ssl/private/key.pem":         `"/etc/ssl/private/key.pem"`,
		".tmp-3829104":                     `".tmp-3829104"`,
		"./my certs/key.pem":               "<file>",
		"DB_PASSWORD=hunter2!":             "<file>",
		"/" + strings.Repeat("a", 64):      "<file>",
		"ghp_" + strings.Repeat("a1B2", 9): "<file>",
	} {
		if got := quotedPath(path); got != want {
			t.Errorf("quotedPath(%q) = %s, want %s", path, got, want)
		}
	}
}

func TestRenewTakesExtensionsWithACSR(t *testing.T) {
	csrPath := filepath.Join(t.TempDir(), "req.csr")
	if err := os.WriteFile(csrPath, []byte("-----BEGIN CERTIFICATE REQUEST-----\nMAA=\n-----END CERTIFICATE REQUEST-----\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := certSubcommand(t, "renew")
	setFlags(t, cmd, "csr", csrPath, "custom-extension", "1.2.3=x", "critical-extension", "1.2.3")
	if input, err := readCertRequestInput(cmd); err != nil || len(input.Attributes.CustomExtensions) != 1 {
		t.Errorf("renew --csr with a custom extension: got %+v, %v", input, err)
	}
}

func TestRenewKeepsTheCAPathLength(t *testing.T) {
	two := 2
	ca := api.RetrievedCertificate{BasicConstraints: &api.CertificateBasicConstraints{IsCA: true, PathLength: &two}}

	cmd := certSubcommand(t, "renew")
	setFlags(t, cmd, "is-ca", "true")
	input, err := readCertRequestInput(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if invalid := keepPathLength(cmd, input.Attributes, ca); invalid != nil || input.Attributes.BasicConstraints.PathLength == nil || *input.Attributes.BasicConstraints.PathLength != 2 {
		t.Errorf("--is-ca alone: got %+v, %v; want path length 2 kept", input.Attributes.BasicConstraints, invalid)
	}

	cmd = certSubcommand(t, "renew")
	setFlags(t, cmd, "path-length", "0")
	if input, err = readCertRequestInput(cmd); err != nil {
		t.Fatal(err)
	}
	if invalid := keepPathLength(cmd, input.Attributes, ca); invalid != nil || !input.Attributes.BasicConstraints.IsCA || *input.Attributes.BasicConstraints.PathLength != 0 {
		t.Errorf("--path-length alone on a CA: got %+v, %v", input.Attributes.BasicConstraints, invalid)
	}
	if invalid := keepPathLength(cmd, input.Attributes, api.RetrievedCertificate{}); invalid == nil {
		t.Error("--path-length alone on a leaf certificate was accepted")
	}
}

func TestCertOutputFilesCatchEverySpellingOfOneFile(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(dir, "link")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	files := certOutputFiles{Key: filepath.Join(real, "new", "pair.pem"), Cert: filepath.Join(dir, "link", "new", "pair.pem"), Force: true}
	if err := files.checkOverwrite(); err == nil {
		t.Error("through a symlink into a new directory: two flags naming one file were accepted")
	}
	// Whether these spellings are one file is the volume's call: one on macOS, two on Linux.
	for name, pair := range map[string][2]string{
		"in another letter case":                 {"Pair.pem", "pair.pem"},
		"in another Unicode normal form":         {"caf\u00e9.pem", "cafe\u0301.pem"},
		"as a dotted capital I, composed or not": {"\u0130.pem", "I\u0307.pem"},
		"as a final or medial sigma":             {"\u03c3.pem", "\u03c2.pem"},
	} {
		key, cert := filepath.Join(dir, pair[0]), filepath.Join(dir, pair[1])
		if err := os.WriteFile(key, nil, 0600); err != nil {
			t.Fatal(err)
		}
		keyInfo, _ := os.Stat(key)
		certInfo, err := os.Stat(cert)
		oneFile := err == nil && os.SameFile(keyInfo, certInfo)
		if err := os.Remove(key); err != nil {
			t.Fatal(err)
		}
		if !oneFile {
			err := (certOutputFiles{Key: key, Cert: cert, Force: true}).checkOverwrite()
			// macOS and Windows compare missing names without letter case even on a case-sensitive volume.
			if sameMissingPath(pair[0], pair[1]) {
				if err == nil || !strings.Contains(err.Message, "same file") {
					t.Errorf("%s: got %v, want the names refused as one file", name, err)
				}
			} else if err != nil {
				t.Errorf("%s: got %v, want two files the volume keeps apart accepted", name, err)
			}
			continue
		}
		// The check compares missing names as text, folding only letter case, so a Unicode alias gets
		// through it and the write stops before the certificate replaces the key.
		fresh := filepath.Join(t.TempDir(), "new")
		for _, parent := range []string{dir, fresh} {
			files := certOutputFiles{Key: filepath.Join(parent, pair[0]), Cert: filepath.Join(parent, pair[1]), Force: true}
			if err := files.checkOverwrite(); err != nil && !strings.Contains(err.Message, "same file") {
				t.Errorf("%s in %s: got %v, want acceptance or a same-file refusal", name, parent, err)
			}
			if err := files.write(api.CertificateData{PrivateKey: "KEY", Certificate: "CERT"}); err == nil || !strings.Contains(err.Error(), "same file") {
				t.Errorf("%s in %s: write got %v, want the two flags refused as one file", name, parent, err)
			}
			if _, err := os.Lstat(files.Key); err == nil {
				t.Errorf("%s in %s: a file was written although both flags name it", name, parent)
			}
		}
	}
}

// From a working directory reached through a link, the OS applies "../" to the directory the link
// leads to, while the shell's PWD still spells the link.
func TestCertOutputFilesApplyDotDotFromALinkedWorkingDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows applies \"..\" before following the link")
	}
	dir := t.TempDir()
	releases := filepath.Join(dir, "releases")
	if err := os.MkdirAll(filepath.Join(releases, "v1"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("releases", "v1"), filepath.Join(dir, "current")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	t.Chdir(filepath.Join(dir, "current"))
	key := ".." + string(filepath.Separator) + "key.pem"

	if err := (certOutputFiles{Key: key, Cert: filepath.Join(releases, "key.pem")}).checkOverwrite(); err == nil || !strings.Contains(err.Message, "same file") {
		t.Errorf("got %v, want the two flags refused as one file", err)
	}
	if err := (certOutputFiles{Key: key}).write(api.CertificateData{PrivateKey: "KEY"}); err != nil {
		t.Fatal(err)
	}
	if contents, _ := os.ReadFile(filepath.Join(releases, "key.pem")); string(contents) != "KEY\n" {
		t.Errorf("releases/key.pem = %q, want the key", contents)
	}
	if _, err := os.Lstat(filepath.Join(dir, "key.pem")); err == nil {
		t.Error("the key was written beside the link")
	}
}

// A certificate directory named like the key fails after the key is written, and the rollback leaves
// the key's name free.
func TestCertOutputFilesLeaveNoDirectoryAtTheKeyName(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	key := filepath.Join(out, "tls")
	files := certOutputFiles{Key: key, Cert: filepath.Join(key, "cert.pem")}
	if err := files.checkOverwrite(); err != nil {
		t.Fatal(err)
	}
	if err := files.write(api.CertificateData{PrivateKey: "KEY", Certificate: "CERT"}); err == nil {
		t.Fatal("the write succeeded")
	}
	if _, err := os.Lstat(key); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("something was left at the key's name: %v", err)
	}
}

func TestCertOutputFilesRefuseADanglingSymlink(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "cert.pem")
	if err := os.Symlink(filepath.Join(dir, "missing.pem"), link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	for _, force := range []bool{false, true} {
		files := certOutputFiles{Cert: link, Force: force}
		if err := files.checkOverwrite(); err == nil || !strings.Contains(err.Message, "target doesn't exist") {
			t.Errorf("force=%v: got %v, want a refusal naming the missing target", force, err)
		}
		if err := files.write(api.CertificateData{Certificate: "NEW"}); err == nil {
			t.Errorf("force=%v: write replaced or followed a dangling link", force)
		}
		if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("force=%v: the symlink was replaced: %v, %v", force, info, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "missing.pem")); err == nil {
			t.Errorf("force=%v: the link's target was created", force)
		}
	}
}

func TestCertOutputFilesForceWritesThroughASymlink(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "cert1.pem"), filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(target, []byte("OLD\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := (certOutputFiles{Cert: link, Force: true}).write(api.CertificateData{Certificate: "NEW"}); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the symlink was replaced: %v, %v", info, err)
	}
	if contents, _ := os.ReadFile(target); string(contents) != "NEW\n" {
		t.Errorf("target = %q, want the new certificate", contents)
	}
}

// The layout of certbot's live/ directory reached through a symlinked directory: the leaf's ".." is
// taken from where the directory link points, not from the link itself.
func TestCertOutputFilesForceFollowsARelativeLinkInsideALinkedDirectory(t *testing.T) {
	dir := t.TempDir()
	live, archive := filepath.Join(dir, "le", "live", "ex"), filepath.Join(dir, "le", "archive", "ex")
	for _, d := range []string{live, archive} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(archive, "cert1.pem"), []byte("OLD\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "..", "archive", "ex", "cert1.pem"), filepath.Join(live, "cert.pem")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := os.Symlink(live, filepath.Join(dir, "certs")); err != nil {
		t.Fatal(err)
	}
	if err := (certOutputFiles{Cert: filepath.Join(dir, "certs", "cert.pem"), Force: true}).write(api.CertificateData{Certificate: "NEW"}); err != nil {
		t.Fatal(err)
	}
	if contents, _ := os.ReadFile(filepath.Join(archive, "cert1.pem")); string(contents) != "NEW\n" {
		t.Errorf("target = %q, want the new certificate", contents)
	}
	if _, err := os.Stat(filepath.Join(dir, "archive")); err == nil {
		t.Error("wrote beside the directory link instead of through it")
	}
}

// Creating the directories would fail at a link to a missing directory, after the certificate is issued.
func TestCertOutputFilesRefuseADanglingDirectoryLink(t *testing.T) {
	dir := t.TempDir()
	danglingDirectoryLink(t, dir, "v1")
	for _, force := range []bool{false, true} {
		files := certOutputFiles{Cert: filepath.Join(dir, "current", "pair.pem"), Force: force}
		if err := files.checkOverwrite(); err == nil || !strings.Contains(err.Message, "can't be written") {
			t.Errorf("force=%v: got %v, want a refusal before anything is sent", force, err)
		}
	}
}

// danglingDirectoryLink makes dir/current a directory link to the missing dir/releases/<version>.
// Windows picks a link's kind when it is created, so the target exists until then.
func danglingDirectoryLink(t *testing.T, dir, version string) {
	t.Helper()
	release := filepath.Join(dir, "releases", version)
	if err := os.MkdirAll(release, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("releases", version), filepath.Join(dir, "current")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := os.Remove(release); err != nil {
		t.Fatal(err)
	}
}

// The OS applies a ".." after the directory link before it, so current/../cert.pem is releases/cert.pem,
// never the cert.pem beside current.
func TestCertOutputFilesForceAppliesDotDotAfterADirectoryLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows applies \"..\" before following the link")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "releases", "v1"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("releases", "v1"), filepath.Join(dir, "current")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	sibling := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(sibling, []byte("OTHER\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sep := string(filepath.Separator)
	files := certOutputFiles{Cert: dir + sep + "current" + sep + ".." + sep + "cert.pem", Force: true}
	if err := files.checkOverwrite(); err != nil {
		t.Fatal(err)
	}
	if err := files.write(api.CertificateData{Certificate: "NEW"}); err != nil {
		t.Fatal(err)
	}
	if contents, _ := os.ReadFile(filepath.Join(dir, "releases", "cert.pem")); string(contents) != "NEW\n" {
		t.Errorf("requested file = %q, want the new certificate", contents)
	}
	if contents, _ := os.ReadFile(sibling); string(contents) != "OTHER\n" {
		t.Errorf("unrelated file = %q, want it untouched", contents)
	}

	// Both now exist and their cleaned paths match, yet they are two files, so --force writes both.
	files = certOutputFiles{Cert: files.Cert, Chain: sibling, Force: true}
	if err := files.checkOverwrite(); err != nil {
		t.Fatalf("refused two distinct files: %v", err)
	}
	if err := files.write(api.CertificateData{Certificate: "CERT", CertificateChain: "CHAIN"}); err != nil {
		t.Fatal(err)
	}
	if contents, _ := os.ReadFile(filepath.Join(dir, "releases", "cert.pem")); string(contents) != "CERT\n" {
		t.Errorf("requested file = %q, want the certificate", contents)
	}
	if contents, _ := os.ReadFile(sibling); string(contents) != "CHAIN\n" {
		t.Errorf("sibling = %q, want the chain", contents)
	}
}

// A directory link repointed at the key's directory while a request waits for approval must not let
// the certificate replace the new key.
func TestCertOutputFilesForceRecheckTargetsBeforeWriting(t *testing.T) {
	dir := t.TempDir()
	for _, release := range []string{"v1", "v2"} {
		if err := os.MkdirAll(filepath.Join(dir, "releases", release), 0755); err != nil {
			t.Fatal(err)
		}
	}
	current := filepath.Join(dir, "current")
	if err := os.Symlink(filepath.Join("releases", "v1"), current); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	key := filepath.Join(dir, "releases", "v2", "pair.pem")
	files := certOutputFiles{Key: key, Cert: filepath.Join(current, "pair.pem"), Force: true}
	if err := files.checkOverwrite(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("releases", "v2"), current); err != nil {
		t.Fatal(err)
	}
	if err := files.write(api.CertificateData{PrivateKey: "KEY", Certificate: "CERT"}); err == nil || !strings.Contains(err.Error(), "same file") {
		t.Errorf("got %v, want the converged destinations refused", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "releases", "v2")); len(entries) > 0 {
		t.Error("a file was written although the destinations converged")
	}
}

// A symlink planted at the output name while a request waits for approval must not redirect a write
// without --force.
func TestCertOutputFilesRefuseALinkPlantedAfterTheCheck(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cert.pem")
	files := certOutputFiles{Cert: path}
	if err := files.checkOverwrite(); err != nil {
		t.Fatal(err)
	}
	elsewhere := filepath.Join(dir, "elsewhere.pem")
	if err := os.Symlink(elsewhere, path); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := files.write(api.CertificateData{Certificate: "CERT"}); err == nil {
		t.Error("the write followed a link planted after the check")
	}
	if _, err := os.Lstat(elsewhere); err == nil {
		t.Error("the link's target was created")
	}
}

func TestCertOutputFilesRejectAPathEndingInASeparator(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out") + string(filepath.Separator)
	if err := (certOutputFiles{Cert: path, Force: true}).checkOverwrite(); err == nil || !strings.Contains(err.Message, "separator") {
		t.Errorf("got %v, want a path ending in a separator refused", err)
	}
}

// A destination swapped for a pipe while a request waited for approval must fail, not hang.
func TestCertOutputFilesForceRefusesAPipeAfterTheCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no named pipes")
	}
	pipe := filepath.Join(t.TempDir(), "cert.pem")
	if err := exec.Command("mkfifo", pipe).Run(); err != nil {
		t.Skip("mkfifo unavailable:", err)
	}
	done := make(chan error, 1)
	go func() {
		err := (certOutputFiles{Cert: pipe, Force: true}).write(api.CertificateData{Certificate: "NEW"})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("got %v, want a refusal", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked reading the pipe")
	}
}

func TestCertOutputFilesRefuseAFileThatIsntRegular(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no device file to point at")
	}
	err := (certOutputFiles{Cert: os.DevNull, Force: true}).checkOverwrite()
	if err == nil || !strings.Contains(err.Message, "not a regular file") {
		t.Errorf("got %v, want a refusal before anything is sent", err)
	}
}

func TestCertOutputFilesRemoveWhatAFailedWriteCreated(t *testing.T) {
	dir := t.TempDir()
	keyPath, certPath := filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem")
	files := certOutputFiles{Key: keyPath, Cert: certPath}
	if err := files.checkOverwrite(); err != nil {
		t.Fatal(err)
	}
	// A certificate that appears after the check makes its exclusive create fail once the key is written.
	if err := os.WriteFile(certPath, []byte("OLD"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := files.write(api.CertificateData{Certificate: "CERT", PrivateKey: "KEY"}); err == nil {
		t.Fatal("the write succeeded")
	}
	if _, err := os.Stat(keyPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the key file was left behind: %v", err)
	}
	if contents, _ := os.ReadFile(certPath); string(contents) != "OLD" {
		t.Errorf("certificate = %q, want the existing file untouched", contents)
	}
}

func TestPickupFlagsRepeatTheFileDelivery(t *testing.T) {
	options := issuanceOptions{files: certOutputFiles{Cert: "cert.pem", Key: "./certs/key.pem", Chain: "my certs/chain.pem", Force: true}, removeRoot: true}
	got := options.pickupFlags(certSubcommand(t, "issue"))
	for _, want := range []string{"--remove-roots-from-chain", "--output-private-key-file ./certs/key.pem", "--output-certificate-file cert.pem", "--output-chain-file <output-chain-file>", "--force"} {
		if !strings.Contains(got, want) {
			t.Errorf("pickup flags %q lack %q", got, want)
		}
	}
}

func TestWaitDetailReportsTheMessageAndTheLastFailure(t *testing.T) {
	got := waitDetail("Order 42 awaits DNS validation.", errors.New("connection refused"))
	if got != "Infisical reports: Order 42 awaits DNS validation. The last check failed: connection refused." {
		t.Errorf("got %q", got)
	}
	if waitDetail(" ", nil) != "" {
		t.Error("an empty wait detail isn't empty")
	}
}

func TestRevocationApprovalOutcome(t *testing.T) {
	for _, c := range []struct {
		body         string
		wantApproved bool
		wantErr      string
	}{
		{`{"request":{"status":"pending"}}`, false, ""},
		{`{"request":{"status":"pending","approversCanNoLongerApprove":true}}`, false, "too few of the approvers"},
		{`{"request":{"status":"approved","approversCanNoLongerApprove":true}}`, true, ""},
		{`{"request":{"status":"rejected"}}`, false, "was rejected"},
		{`{"request":{"status":"pending","expiresAt":"2020-01-01T00:00:00Z"}}`, false, "was expired"},
	} {
		var response api.GetApprovalRequestResponse
		if err := json.Unmarshal([]byte(c.body), &response); err != nil {
			t.Fatal(err)
		}
		approved, err := revocationApprovalOutcome(response.Request, testCertificateID, testProjectID, time.Now())
		if approved != c.wantApproved {
			t.Errorf("%s: approved = %v, want %v", c.body, approved, c.wantApproved)
		}
		if c.wantErr == "" {
			if err != nil {
				t.Errorf("%s: unexpected error %v", c.body, err)
			}
			continue
		}
		var cliErr *util.CLIError
		if !errors.As(err, &cliErr) || cliErr.Code != errCodeCertificateRevocationRejected || !strings.Contains(cliErr.Message, c.wantErr) {
			t.Errorf("%s: error = %v, want certificate_revocation_rejected containing %q", c.body, err, c.wantErr)
		}
	}
}

func TestCertificateDetailsDomainComponentsAndMetadata(t *testing.T) {
	for _, c := range []struct {
		body           string
		wantComponents []string
		wantMetadata   []api.CertificateMetadataEntry
	}{
		{`{"certificate":{"id":"c1","subject":{"domainComponents":["example","com"]},"metadata":[{"key":"team","value":"payments"}]}}`,
			[]string{"example", "com"}, []api.CertificateMetadataEntry{{Key: "team", Value: "payments"}}},
		{`{"certificate":{"id":"c1"}}`, []string{}, []api.CertificateMetadataEntry{}},
	} {
		var response api.RetrieveCertificateResponse
		if err := json.Unmarshal([]byte(c.body), &response); err != nil {
			t.Fatal(err)
		}
		details := certificateDetailsFrom(response.Certificate, api.CertificateData{}, false, time.Now())
		if !slices.Equal(details.DomainComponents, c.wantComponents) || details.DomainComponents == nil {
			t.Errorf("%s: domainComponents = %#v, want %#v", c.body, details.DomainComponents, c.wantComponents)
		}
		if !slices.Equal(details.Metadata, c.wantMetadata) || details.Metadata == nil {
			t.Errorf("%s: metadata = %#v, want %#v", c.body, details.Metadata, c.wantMetadata)
		}
	}
}

// A new output that is already gone when a later rename fails counts as removed, so the error doesn't
// claim it still holds the new file.
func TestCertOutputFilesRollbackCountsAGoneNewFileAsRemoved(t *testing.T) {
	dir := t.TempDir()
	files := certOutputFiles{Key: filepath.Join(dir, "key.pem"), Cert: filepath.Join(dir, "cert.pem"), Force: true}
	renames := 0
	renameCertFile = func(from, to string) error {
		if renames++; renames == 2 {
			_ = os.Remove(files.Key)
			return &os.LinkError{Op: "rename", Old: from, New: to, Err: errors.New("disk full")}
		}
		return os.Rename(from, to)
	}
	t.Cleanup(func() { renameCertFile = os.Rename })

	err := files.write(api.CertificateData{PrivateKey: "NEW", Certificate: "NEW"})
	if err == nil || !strings.Contains(err.Error(), "disk full") || strings.Contains(err.Error(), "put back") {
		t.Fatalf("got %v, want only the failed rename", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("files left behind: %v", entries)
	}
}

// A failure on a later rename puts back the files already replaced, so the deployed key and certificate
// still match.
func TestCertOutputFilesPutBackWhatAnEarlierRenameReplaced(t *testing.T) {
	dir := t.TempDir()
	files := certOutputFiles{Key: filepath.Join(dir, "key.pem"), Cert: filepath.Join(dir, "cert.pem"), Chain: filepath.Join(dir, "chain.pem"), Force: true}
	for _, path := range []string{files.Key, files.Cert, files.Chain} {
		if err := os.WriteFile(path, []byte("OLD\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	renames := 0
	staged := ""
	renameCertFile = func(from, to string) error {
		if renames++; renames == 2 {
			staged = from
			return &os.LinkError{Op: "rename", Old: from, New: to, Err: errors.New("disk full")}
		}
		return os.Rename(from, to)
	}
	t.Cleanup(func() { renameCertFile = os.Rename })

	err := files.write(api.CertificateData{PrivateKey: "NEW", Certificate: "NEW", CertificateChain: "NEW"})
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("got %v, want the failed rename", err)
	}
	if strings.Contains(err.Error(), filepath.Base(staged)) || strings.Contains(err.Error(), "rename ") {
		t.Errorf("got %q, want the reason without the rename's paths", err)
	}
	for _, path := range []string{files.Key, files.Cert, files.Chain} {
		if contents, _ := os.ReadFile(path); string(contents) != "OLD\n" {
			t.Errorf("%s = %q, want the old contents", path, contents)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 3 {
		t.Errorf("staged files left behind: %v", entries)
	}
}

func TestCertOutputFilesForceRefusesALinkLoopBeforeSending(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	loop := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	if err := (certOutputFiles{Cert: loop, Force: true}).checkOverwrite(); err == nil || !strings.Contains(err.Message, "can't be written") {
		t.Errorf("got %v, want a refusal before anything is sent", err)
	}
}

func TestCertOutputFilesForceKeepsALinkItCantFollow(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	link := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.Symlink("missing/../target.pem", link); err != nil {
		t.Fatal(err)
	}
	files := certOutputFiles{Cert: link, Force: true}
	if err := files.checkOverwrite(); err == nil || !strings.Contains(err.Message, "can't be written") {
		t.Errorf("checkOverwrite: got %v, want a refusal before anything is sent", err)
	}
	if err := files.write(api.CertificateData{Certificate: "CERT"}); err == nil {
		t.Error("write: replaced a link it couldn't follow")
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was replaced: %v", err)
	}
}

func TestCertOutputFilesCreateNoDirectoryForAPathThatStoppedResolving(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows applies \"..\" before looking up the missing directory")
	}
	dir := t.TempDir()
	sep := string(filepath.Separator)
	files := certOutputFiles{Cert: dir + sep + "previous" + sep + ".." + sep + "new" + sep + "cert.pem"}
	if err := files.write(api.CertificateData{Certificate: "CERT"}); err == nil {
		t.Fatal("write: wrote through a missing directory")
	}
	if _, err := os.Stat(filepath.Join(dir, "new")); !os.IsNotExist(err) {
		t.Errorf("created a directory for a path that can't be written: %v", err)
	}
}

func TestClassifyCertErrorNeverMentionsProjects(t *testing.T) {
	notFound := func(cause error) *util.CLIError { return errApplicationNotFound("payments-api", cause) }
	forbidden := &api.APIError{StatusCode: 403, Name: "ForbiddenError", ErrorMessage: "Only application admins can revoke."}
	denied := &api.APIError{StatusCode: 403, Name: "PermissionDenied", ErrorMessage: "You are not allowed to list on Application."}
	notMember := &api.APIError{StatusCode: 403, Name: "ProjectMembershipNotFound", ErrorMessage: "You are not a member of this project."}
	for _, tc := range []struct {
		name string
		err  error
		code string
		says string
	}{
		{"application denial", classifyCertError(forbidden, nil), errCodePermissionDenied, "Ask an admin of the application"},
		{"application CASL denial", classifyCertError(denied, nil), errCodePermissionDenied, "Ask an admin of the application"},
		{"no Certificate Manager access", classifyCertError(notMember, nil), errCodePermissionDenied, "access to Certificate Manager in this organization"},
		{"membership miss with a not-found", classifyCertError(notMember, notFound), errCodeApplicationNotFound, "payments-api"},
		{"404", classifyCertError(&api.APIError{StatusCode: 404, Name: "NotFound"}, notFound), errCodeApplicationNotFound, "payments-api"},
		{"401", classifyCertError(&api.APIError{StatusCode: 401, Name: "UnauthorizedError"}, nil), errCodeAuthRequired, ""},
		{"listing denied", classifyCertManagerError(denied), errCodePermissionDenied, "Ask a Certificate Manager admin"},
		{"listing without access", classifyCertManagerError(notMember), errCodePermissionDenied, "access to Certificate Manager in this organization"},
	} {
		var cliErr *util.CLIError
		if !errors.As(tc.err, &cliErr) || cliErr.Code != tc.code || !strings.Contains(cliErr.Message, tc.says) ||
			strings.Contains(strings.ToLower(cliErr.Message), "project") {
			t.Errorf("%s: got %+v, want %s saying %q, without projects", tc.name, cliErr, tc.code, tc.says)
		}
	}
}

// current/../pair.pem is releases/pair.pem once current points into releases, so the certificate must
// not be written over the key there, whether current pointed there at the check or only at the write.
func TestCertOutputFilesForceComparesExistingFilesAfterFollowingLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows applies \"..\" before following the link")
	}
	sep := string(filepath.Separator)
	for _, repoint := range []bool{false, true} {
		dir := t.TempDir()
		for _, release := range []string{filepath.Join("old", "v1"), filepath.Join("releases", "v1")} {
			if err := os.MkdirAll(filepath.Join(dir, release), 0755); err != nil {
				t.Fatal(err)
			}
		}
		for _, existing := range []string{filepath.Join(dir, "old", "pair.pem"), filepath.Join(dir, "releases", "pair.pem")} {
			if err := os.WriteFile(existing, []byte("OLD\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		first := filepath.Join("releases", "v1")
		if repoint {
			first = filepath.Join("old", "v1")
		}
		if err := os.Symlink(first, filepath.Join(dir, "current")); err != nil {
			t.Skip("symlinks unavailable:", err)
		}
		key := filepath.Join(dir, "releases", "pair.pem")
		files := certOutputFiles{Key: key, Cert: dir + sep + "current" + sep + ".." + sep + "pair.pem", Force: true}
		err := files.checkOverwrite()
		if !repoint {
			if err == nil || !strings.Contains(err.Message, "same file") {
				t.Errorf("check: got %v, want the two flags refused as one file", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, "current")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("releases", "v1"), filepath.Join(dir, "current")); err != nil {
			t.Fatal(err)
		}
		if err := files.write(api.CertificateData{PrivateKey: "KEY", Certificate: "CERT"}); err == nil || !strings.Contains(err.Error(), "same file") {
			t.Errorf("write: got %v, want the converged destinations refused", err)
		}
		if contents, _ := os.ReadFile(key); string(contents) != "OLD\n" {
			t.Errorf("key file = %q, want it untouched", contents)
		}
	}
}

// A file path the OS can't open must be refused before anything is sent, not written somewhere else.
func TestCertOutputFilesRejectAPathThatNamesNoFile(t *testing.T) {
	dir := t.TempDir()
	sep := string(filepath.Separator)
	paths := []string{dir + sep + "out" + sep + ".", dir + sep + "out" + sep + ".."}
	// Windows applies ".." to the text first, so these name a file there.
	if runtime.GOOS != "windows" {
		linked := t.TempDir()
		danglingDirectoryLink(t, linked, "v1")
		paths = append(paths, dir+sep+"missing"+sep+".."+sep+"cert.pem", linked+sep+"current"+sep+".."+sep+"cert.pem")
	}
	for _, path := range paths {
		if err := (certOutputFiles{Cert: path, Force: true}).checkOverwrite(); err == nil {
			t.Errorf("%s: accepted", path)
		}
	}
}
