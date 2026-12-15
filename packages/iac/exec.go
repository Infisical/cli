package iac

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	engineOpenTofu  = "opentofu"
	engineTerraform = "terraform"
	engineCustom    = "custom"

	jobTypePlan  = "plan"
	jobTypeApply = "apply"

	categoryTerraform = "terraform"

	planFileName = "infisical.tfplan"
	// Infisical refuses a plan whose saved file and JSON together are larger, so nothing past it is read into memory.
	maxPlanBytes = 64 * 1024 * 1024
	// Largest file accepted out of a source archive or an engine download.
	maxExtractedFileBytes = 512 * 1024 * 1024
	maxSourceBytes        = 1024 * 1024 * 1024
	// Every entry costs an inode on the host's Docker disk whatever its size, so empty files count too.
	maxSourceEntries = 200_000
	// Shorter values would mask ordinary words in the output.
	minMaskedValueLength = 4

	backendOverrideSuffix = "_infisical_backend_override.tf"
	maxFileNameBytes      = 255
)

var engineVersionPattern = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$`)

// Exec runs one job from inside its container: it fetches the source and variables with the job token, runs the
// engine against Infisical's state backend, and uploads the plan. Its exit status is the job's.
func Exec(ctx context.Context, stdout io.Writer) error {
	apiURL := os.Getenv(APIURLEnvName)
	if apiURL == "" {
		return errors.New("this command runs inside an Infisical infrastructure run and cannot be started by hand")
	}
	// Before anything else: everything this process starts runs as the same user, and could otherwise read its memory.
	if err := isolateFromChildren(); err != nil {
		return err
	}
	token, err := takeJobToken(JobTokenPath)
	if err != nil {
		return err
	}
	var spec JobSpec
	if err := json.Unmarshal([]byte(os.Getenv(JobSpecEnvName)), &spec); err != nil {
		return fmt.Errorf("the job description is not readable: %w", err)
	}
	os.Unsetenv(JobSpecEnvName)

	ctx, stopSignals := signal.NotifyContext(ctx, syscall.SIGTERM, syscall.SIGINT)
	defer stopSignals()

	client := NewJobClient(apiURL, token)
	root, err := os.MkdirTemp("", "infisical-iac-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)

	fmt.Fprintf(stdout, "Fetching source for %s...\n", spec.Type)
	sourceURL, err := client.SourceURL(ctx)
	if err != nil {
		return fmt.Errorf("could not find the source: %w", err)
	}
	// Unpacked as it arrives, so the archive is never held in memory. What is written to disk is what is bounded.
	source, err := openDownload(ctx, sourceURL)
	if err != nil {
		return fmt.Errorf("could not download the source: %w", err)
	}
	sourceDir := filepath.Join(root, "source")
	err = extractTarGz(source, sourceDir)
	source.Close()
	if err != nil {
		return fmt.Errorf("could not unpack the source: %w", err)
	}
	workDir, err := resolveInside(sourceDir, spec.WorkingDirectory)
	if err != nil {
		return err
	}
	if info, statErr := os.Stat(workDir); statErr != nil || !info.IsDir() {
		return fmt.Errorf("%s does not exist in the repository", describeDirectory(spec.WorkingDirectory))
	}

	variables, err := client.Variables(ctx)
	if err != nil {
		return fmt.Errorf("could not load the project's variables: %w", err)
	}
	env, err := writeVariables(workDir, variables)
	if err != nil {
		return err
	}
	masked := newMaskingWriter(stdout, variables, token)
	defer masked.Flush()

	backend, err := startStateProxy(apiURL, token)
	if err != nil {
		return err
	}
	defer backend.Close()
	env = append(env,
		"TF_HTTP_ADDRESS="+backend.URL+"/state",
		"TF_HTTP_LOCK_ADDRESS="+backend.URL+"/state/lock",
		"TF_HTTP_UNLOCK_ADDRESS="+backend.URL+"/state/unlock",
		"TF_HTTP_LOCK_METHOD=POST",
		"TF_HTTP_UNLOCK_METHOD=POST",
		"TF_IN_AUTOMATION=1",
		"TF_INPUT=0",
	)

	run := func(name string, args ...string) error {
		cmd := exec.Command(name, args...)
		cmd.Dir = workDir
		cmd.Env = append(os.Environ(), env...)
		cmd.Stdout = masked
		cmd.Stderr = masked
		if err := cmd.Start(); err != nil {
			return err
		}
		// Repository code can leave a process behind that rewrites the plan file or the engine once the engine exits.
		defer endStrays()
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			// The engine releases its state lock on an interrupt; a kill would leave it for the platform to clear.
			_ = cmd.Process.Signal(os.Interrupt)
			return <-done
		}
	}

	if spec.Engine == engineCustom {
		if spec.CustomCommand == nil || strings.TrimSpace(*spec.CustomCommand) == "" {
			return errors.New("this project uses a custom engine but has no command configured")
		}
		return run("/bin/sh", "-c", *spec.CustomCommand)
	}

	engine, err := resolveEngine(ctx, spec, filepath.Join(root, "bin"), masked)
	if err != nil {
		return err
	}
	// The engine file is writable by the run's code, which could make `show` describe a plan other than the one saved.
	engineDigest, err := fileDigest(engine)
	if err != nil {
		return err
	}
	// With no configuration the backend override would be the only file, and the engine would plan nothing and succeed.
	// A destroy run needs none: it plans from the state alone. An apply runs a plan that already passed this.
	if spec.Type == jobTypePlan && !spec.IsDestroy && !hasConfiguration(workDir, spec.Engine) {
		return fmt.Errorf("no Terraform configuration files (.tf) found in %s; set the project's working directory to the folder that contains them", describeDirectory(spec.WorkingDirectory))
	}
	if err := writeBackendOverride(workDir); err != nil {
		return err
	}

	if err := run(engine, "init", "-input=false", "-no-color"); err != nil {
		return err
	}
	planPath := filepath.Join(workDir, planFileName)

	switch spec.Type {
	case jobTypePlan:
		args := []string{"plan", "-input=false", "-no-color", "-out=" + planFileName}
		if spec.IsDestroy {
			args = append(args, "-destroy")
		}
		// A speculative plan never holds the project lock, so it cannot take the engine's either.
		if spec.IsSpeculative {
			args = append(args, "-lock=false")
		}
		if err := run(engine, args...); err != nil {
			return err
		}
		info, err := os.Stat(planPath)
		if err != nil {
			return err
		}
		if info.Size() > maxPlanBytes {
			return errPlanTooLarge
		}
		planFile, err := os.ReadFile(planPath)
		if err != nil {
			return err
		}
		if digest, err := fileDigest(engine); err != nil || digest != engineDigest {
			return errors.New("the engine binary changed during the run, so its description of the plan cannot be trusted")
		}
		showCtx, stopShow := context.WithCancel(ctx)
		defer stopShow()
		planJSON := &cappedBuffer{limit: maxPlanBytes - len(planFile), onExceeded: stopShow}
		show := exec.CommandContext(showCtx, engine, "show", "-json", planFileName)
		show.Dir = workDir
		show.Env = append(os.Environ(), env...)
		show.Stdout = planJSON
		show.Stderr = masked
		err = show.Run()
		// Checked first: the engine is killed, so its own error says nothing about why.
		if planJSON.exceeded {
			return errPlanTooLarge
		}
		if err != nil {
			return fmt.Errorf("could not render the plan: %w", err)
		}
		if err := client.UploadPlan(ctx, planFile, planJSON.Bytes()); err != nil {
			return fmt.Errorf("could not upload the plan: %w", err)
		}
		return nil
	case jobTypeApply:
		planFile, err := client.PlanFile(ctx)
		if err != nil {
			return fmt.Errorf("could not download the plan to apply: %w", err)
		}
		if err := os.WriteFile(planPath, planFile, 0o600); err != nil {
			return err
		}
		return run(engine, "apply", "-input=false", "-no-color", planFileName)
	default:
		return fmt.Errorf("unknown job type %q", spec.Type)
	}
}

func fileDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

// takeJobToken reads the token the gateway copied in and deletes it. It runs before this process starts anything, so
// nothing else in the container sees the file.
func takeJobToken(path string) (string, error) {
	token, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", errors.New("this run was started without a job token. The gateway and the Infisical CLI copied into runs (--iac-cli-binary) must be the same version")
	}
	if err != nil {
		return "", fmt.Errorf("could not read the job token: %w", err)
	}
	if err := os.Remove(path); err != nil {
		return "", fmt.Errorf("could not delete the job token file, so the run's code could read it: %w", err)
	}
	// The directory sits at the root, which a non-root run user cannot remove entries from; an empty one is harmless.
	_ = os.Remove(filepath.Dir(path))
	if len(token) == 0 {
		return "", errors.New("this run was started with an empty job token")
	}
	return string(token), nil
}

// ExitCode maps an Exec error to the process exit status, passing the engine's own through.
func ExitCode(err error) int {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if code := exitErr.ExitCode(); code > 0 {
			return code
		}
	}
	return 1
}

func resolveInside(root, relative string) (string, error) {
	joined := filepath.Join(root, relative)
	if joined != root && !strings.HasPrefix(joined, root+string(os.PathSeparator)) {
		return "", fmt.Errorf("the path %q leaves the repository", relative)
	}
	return joined, nil
}

// extractTarGz unpacks a repository archive, dropping the single top-level directory hosts wrap it in. Links and
// anything that would land outside dest are skipped.
func extractTarGz(archive io.Reader, dest string) error {
	gz, err := gzip.NewReader(archive)
	if err != nil {
		return err
	}
	defer gz.Close()
	reader := tar.NewReader(gz)
	var total int64
	entries := 0
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		entries++
		if entries > maxSourceEntries {
			return fmt.Errorf("the repository has more than %d files and directories", maxSourceEntries)
		}
		_, name, hasTop := strings.Cut(filepath.ToSlash(header.Name), "/")
		if !hasTop || name == "" {
			continue
		}
		target, err := resolveInside(dest, filepath.FromSlash(name))
		if err != nil {
			continue
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if header.Size > maxExtractedFileBytes {
				return fmt.Errorf("%s is too large", name)
			}
			total += header.Size
			if total > maxSourceBytes {
				return errors.New("the repository is too large")
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(0o644)
			if header.Mode&0o111 != 0 {
				mode = 0o755
			}
			file, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
			if err != nil {
				return err
			}
			_, copyErr := io.CopyN(file, reader, header.Size)
			closeErr := file.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		}
	}
}

// writeVariables puts Terraform variables in auto-loaded files and returns the environment variables as KEY=VALUE.
func writeVariables(workDir string, variables []Variable) ([]string, error) {
	values := map[string]string{}
	var hcl strings.Builder
	var env []string
	for _, variable := range variables {
		switch {
		case variable.Category != categoryTerraform:
			env = append(env, variable.Key+"="+variable.Value)
		case variable.IsHcl:
			fmt.Fprintf(&hcl, "%s = %s\n", variable.Key, variable.Value)
		default:
			values[variable.Key] = variable.Value
		}
	}
	if len(values) > 0 {
		data, err := json.Marshal(values)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(workDir, "infisical.auto.tfvars.json"), data, 0o600); err != nil {
			return nil, err
		}
	}
	if hcl.Len() > 0 {
		if err := os.WriteFile(filepath.Join(workDir, "infisical_hcl.auto.tfvars"), []byte(hcl.String()), 0o600); err != nil {
			return nil, err
		}
	}
	return env, nil
}

// hasConfiguration reports whether the engine would load any file from the directory. Both engines skip dotfiles, and
// only OpenTofu reads .tofu files.
var plainDirectoryPattern = regexp.MustCompile(`^[A-Za-z0-9._/\-]{1,200}$`)

// describeDirectory names the working directory in an error, which ends up in the run's log. A value that is not
// a plain path is not repeated, in case something else was pasted into the setting.
func describeDirectory(directory string) string {
	if directory == "" || directory == "." {
		return "the repository root"
	}
	if !plainDirectoryPattern.MatchString(directory) {
		return "the project's working directory"
	}
	return "the working directory " + directory
}

func hasConfiguration(workDir, engine string) bool {
	entries, err := os.ReadDir(workDir)
	if err != nil {
		return false
	}
	suffixes := []string{".tf", ".tf.json"}
	if engine == engineOpenTofu {
		suffixes = append(suffixes, ".tofu", ".tofu.json")
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		for _, suffix := range suffixes {
			if strings.HasSuffix(entry.Name(), suffix) {
				return true
			}
		}
	}
	return false
}

// writeBackendOverride makes the engine use Infisical's state whatever backend the repository declares. Override
// files are merged in name order and the last wins, so this one is named to sort after any the repository has.
func writeBackendOverride(workDir string) error {
	entries, err := os.ReadDir(workDir)
	if err != nil {
		return err
	}
	last := ""
	for _, entry := range entries {
		// The engine skips dotfiles, so an override named after one would be skipped too.
		if strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		if entry.Name() > last {
			last = entry.Name()
		}
	}
	name := last + backendOverrideSuffix
	if len(name) > maxFileNameBytes {
		// The start of the longest name followed by the highest code point still sorts after it.
		prefix := last[:maxFileNameBytes/2]
		for !utf8.ValidString(prefix) {
			prefix = prefix[:len(prefix)-1]
		}
		name = prefix + string(utf8.MaxRune) + backendOverrideSuffix
		if name <= last {
			return errors.New("a file name in the working directory is too long to add the state configuration after it")
		}
	}
	override := "terraform {\n  backend \"http\" {}\n}\n"
	return os.WriteFile(filepath.Join(workDir, name), []byte(override), 0o600)
}

type stateProxy struct {
	URL    string
	server *http.Server
}

func (p *stateProxy) Close() { _ = p.server.Close() }

// startStateProxy serves the engine's http backend on loopback and forwards to Infisical with the job token. The
// engine's http backend can only send basic credentials, which Infisical's API does not take.
func startStateProxy(apiURL, token string) (*stateProxy, error) {
	target, err := url.Parse(strings.TrimRight(apiURL, "/") + "/v1/iac/executor/job")
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	// On a shared network namespace (--iac-docker-network=host) other runs can reach this port, so the address
	// carries a secret only this run's engine is given.
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	prefix := "/" + hex.EncodeToString(secret)
	proxy := &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			request.Out.URL.Scheme = target.Scheme
			request.Out.URL.Host = target.Host
			path := strings.TrimPrefix(request.In.URL.Path, prefix)
			request.Out.URL.Path = target.Path + path
			request.Out.Host = target.Host
			request.Out.Header.Del("Authorization")
			request.Out.Header.Set(jobTokenHeader, token)
			// State is sent as JSON but stored byte for byte.
			if request.In.Method == http.MethodPost && path == "/state" {
				request.Out.Header.Set("Content-Type", "application/octet-stream")
			}
		},
	}
	mux := http.NewServeMux()
	for _, path := range []string{"/state", "/state/lock", "/state/unlock"} {
		mux.Handle(prefix+path, proxy)
	}
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = server.Serve(listener) }()
	return &stateProxy{URL: "http://" + listener.Addr().String() + prefix, server: server}, nil
}

// resolveEngine uses the engine already in the image when its version matches, and otherwise downloads the
// official release and checks it against the publisher's checksum list.
func resolveEngine(ctx context.Context, spec JobSpec, binDir string, out io.Writer) (string, error) {
	if !engineVersionPattern.MatchString(spec.EngineVersion) {
		return "", errors.New("the project's engine version is not a version number such as 1.10.6")
	}
	binary, product := "tofu", "tofu"
	base := fmt.Sprintf("https://github.com/opentofu/opentofu/releases/download/v%s/", spec.EngineVersion)
	if spec.Engine == engineTerraform {
		binary, product = "terraform", "terraform"
		base = fmt.Sprintf("https://releases.hashicorp.com/terraform/%s/", spec.EngineVersion)
	} else if spec.Engine != engineOpenTofu {
		return "", fmt.Errorf("unknown engine %q", spec.Engine)
	}

	if installed, err := exec.LookPath(binary); err == nil {
		version, _ := exec.CommandContext(ctx, installed, "version", "-json").Output()
		var parsed struct {
			Version string `json:"terraform_version"`
		}
		if json.Unmarshal(version, &parsed) == nil && parsed.Version == spec.EngineVersion {
			return installed, nil
		}
	}

	fmt.Fprintf(out, "Downloading %s %s...\n", binary, spec.EngineVersion)
	archiveName := fmt.Sprintf("%s_%s_%s_%s.zip", product, spec.EngineVersion, runtime.GOOS, runtime.GOARCH)
	sums, err := download(ctx, base+fmt.Sprintf("%s_%s_SHA256SUMS", product, spec.EngineVersion), 1024*1024)
	if err != nil {
		return "", fmt.Errorf("could not download the checksums for %s %s: %w", binary, spec.EngineVersion, err)
	}
	expected := ""
	scanner := bufio.NewScanner(bytes.NewReader(sums))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == archiveName {
			expected = fields[0]
		}
	}
	if expected == "" {
		return "", fmt.Errorf("%s %s has no release for %s/%s", binary, spec.EngineVersion, runtime.GOOS, runtime.GOARCH)
	}
	archive, err := download(ctx, base+archiveName, maxExtractedFileBytes)
	if err != nil {
		return "", fmt.Errorf("could not download %s %s: %w", binary, spec.EngineVersion, err)
	}
	sum := sha256.Sum256(archive)
	if hex.EncodeToString(sum[:]) != expected {
		return "", fmt.Errorf("the %s %s download does not match its published checksum", binary, spec.EngineVersion)
	}

	files, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return "", err
	}
	for _, file := range files.File {
		if file.Name != binary {
			continue
		}
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			return "", err
		}
		source, err := file.Open()
		if err != nil {
			return "", err
		}
		defer source.Close()
		target := filepath.Join(binDir, binary)
		dest, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
		if err != nil {
			return "", err
		}
		if _, err := io.Copy(dest, io.LimitReader(source, maxExtractedFileBytes)); err != nil {
			dest.Close()
			return "", err
		}
		return target, dest.Close()
	}
	return "", fmt.Errorf("the %s %s download does not contain the %s binary", binary, spec.EngineVersion, binary)
}

// openDownload starts a download and leaves reading it to the caller, who closes it.
func openDownload(ctx context.Context, address string) (io.ReadCloser, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	response, err := (&http.Client{Timeout: 5 * time.Minute}).Do(request)
	if err != nil {
		// The client's error repeats the address, and a source address carries a download token in its query.
		var failure *url.Error
		if errors.As(err, &failure) {
			return nil, fmt.Errorf("%s could not be reached: %w", request.URL.Host, failure.Err)
		}
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, fmt.Errorf("%s answered %d", request.URL.Host, response.StatusCode)
	}
	return response.Body, nil
}

func download(ctx context.Context, address string, limit int64) ([]byte, error) {
	body, err := openDownload(ctx, address)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("the download is larger than expected")
	}
	return data, nil
}

var hclStringPattern = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)

// maskingWriter replaces sensitive variable values and the job token in the engine's output. It holds back output
// that could be the start of a value, so one split across writes or lines is still caught. It is a safety net, not
// a boundary: an encoded value passes through.
type maskingWriter struct {
	out     io.Writer
	secrets []string
	pending []byte
	// covered is how many of the next bytes belong to a value whose mask is already written.
	covered int
}

func newMaskingWriter(out io.Writer, variables []Variable, credentials ...string) *maskingWriter {
	secrets := append([]string{}, credentials...)
	for _, variable := range variables {
		if !variable.IsSensitive {
			continue
		}
		if len(variable.Value) >= minMaskedValueLength {
			secrets = append(secrets, variable.Value)
		}
		// The engine prints a member of a collection by itself, never the expression it was written in.
		if variable.IsHcl {
			for _, match := range hclStringPattern.FindAllStringSubmatch(variable.Value, -1) {
				if member, err := strconv.Unquote(`"` + match[1] + `"`); err == nil && len(member) >= minMaskedValueLength {
					secrets = append(secrets, member)
				}
				if len(match[1]) >= minMaskedValueLength {
					secrets = append(secrets, match[1])
				}
			}
		}
	}
	// Longest first, so a value containing another is replaced whole.
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	return &maskingWriter{out: out, secrets: secrets}
}

// scan masks every complete value in data, overlapping ones under one mask, and returns it with how much of data it
// covers. It stops at the first
// position where what remains could still grow into a value, unless final.
func (m *maskingWriter) scan(data []byte, final bool) (masked []byte, consumed int) {
	longest := 0
	if len(m.secrets) > 0 {
		longest = len(m.secrets[0])
	}
	for at := 0; at < len(data); {
		rest := data[at:]
		if !final && len(rest) < longest {
			held := false
			for _, secret := range m.secrets {
				if len(rest) < len(secret) && strings.HasPrefix(secret, string(rest)) {
					held = true
					break
				}
			}
			if held {
				return masked, at
			}
		}
		for _, secret := range m.secrets {
			if bytes.HasPrefix(rest, []byte(secret)) {
				if m.covered == 0 {
					masked = append(masked, "***"...)
				}
				m.covered = max(m.covered, len(secret))
				break
			}
		}
		// A value can start inside another one, so the bytes under a mask are still checked for the next match.
		if m.covered > 0 {
			m.covered--
		} else {
			masked = append(masked, data[at])
		}
		at++
	}
	return masked, len(data)
}

func (m *maskingWriter) Write(data []byte) (int, error) {
	m.pending = append(m.pending, data...)
	masked, consumed := m.scan(m.pending, false)
	m.pending = append([]byte(nil), m.pending[consumed:]...)
	if len(masked) == 0 {
		return len(data), nil
	}
	_, err := m.out.Write(masked)
	return len(data), err
}

func (m *maskingWriter) Flush() {
	if len(m.pending) > 0 {
		masked, _ := m.scan(m.pending, true)
		_, _ = m.out.Write(masked)
		m.pending = nil
	}
}

var errPlanTooLarge = fmt.Errorf("the plan is larger than the %d MB Infisical accepts; split the configuration across smaller projects", maxPlanBytes/(1024*1024))

// cappedBuffer refuses the write that would take it past limit and calls onExceeded to stop the command writing to it:
// a closed pipe alone does not stop a process that ignores SIGPIPE. The buffer is a named field, not embedded, so
// io.Copy cannot reach bytes.Buffer's ReadFrom and read past the limit.
type cappedBuffer struct {
	buf        bytes.Buffer
	limit      int
	onExceeded func()
	exceeded   bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.limit {
		if !b.exceeded && b.onExceeded != nil {
			b.onExceeded()
		}
		b.exceeded = true
		return 0, errPlanTooLarge
	}
	return b.buf.Write(p)
}

func (b *cappedBuffer) Bytes() []byte { return b.buf.Bytes() }

func (b *cappedBuffer) Len() int { return b.buf.Len() }
