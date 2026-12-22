package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/go-resty/resty/v2"
	"github.com/spf13/cobra"
)

const (
	testKmsKeyID     = "9b1d2c3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e"
	testKmsProjectID = "6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e"
)

func kmsConstructedErrors() []*util.CLIError {
	cause := errors.New("cause")
	return []*util.CLIError{
		errKmsProjectRequired(true),
		errKmsProjectRequired(false),
		errKmsDeleteProjectRequired(),
		errKmsEmptyProjectID(true),
		errKmsEmptyProjectID(false),
		errKmsInvalidProjectID("payments", "--project-id"),
		errKmsProjectNotFound(testKmsProjectID, cause),
		errKmsProjectTypeNotSupported("app", "secret-manager"),
		errKmsKeyNotFound("payments", testKmsProjectID, cause),
		errKmsKeyNotFound(testKmsKeyID, "", cause),
		errKmsSignatureInvalid("signature", "payments"),
		errKmsInvalidKey("Not A Key", ""),
		errKmsInvalidKey("Not A Key", "6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e"),
		errKmsProjectSlugNotFound("payments", nil),
		errKmsExportableNotSupported(api.KmsKey{ID: testKmsKeyID, Name: "payments"}),
		errKmsOutputFileAppeared("output-file", "card.enc", true),
		errKmsOutputFileAppeared("output-file", "card.enc", false),
		errKmsDataTooLarge(),
		errKmsCiphertextTooLarge(),
		errKmsSignDataTooLarge("ECDSA_SHA_256", "sign"),
		errKmsSignDataTooLarge("ECDSA_SHA_256", "verify"),
		errKmsSignDataTooLarge("RSASSA_PKCS1_V1_5_SHA_512", "sign"),
		errKmsSignDataTooLarge("ED25519", "sign"),
		errKmsSignDataTooLarge("ED25519", "verify"),
	}
}

// fakeKmsAPI answers the KMS routes for one key, named payments, in testKmsProjectID, and records
// every request with its JSON body.
type fakeKmsAPI struct {
	usage     string
	algorithm string
	invalid   bool
	// legacy answers as a server from before algorithm was added: encryptionAlgorithm only.
	legacy bool
	// keepsExportable answers as a server that stores isExportable.
	keepsExportable bool
	// unnamed answers with a key whose name is empty.
	unnamed bool
	// denyRead refuses to read a key, as for a role that can use keys but not read them.
	denyRead bool

	mu       sync.Mutex
	requests []string
	bodies   map[string]map[string]any
	queries  map[string]string
}

func (f *fakeKmsAPI) serve(t *testing.T) {
	t.Helper()
	if f.usage == "" {
		f.usage, f.algorithm = kmsUsageEncryptDecrypt, "aes-256-gcm"
	}
	f.bodies, f.queries = map[string]map[string]any{}, map[string]string{}
	key := func() map[string]any {
		k := map[string]any{"id": testKmsKeyID, "name": "payments", "keyUsage": f.usage, "algorithm": f.algorithm,
			"version": 1, "projectId": testKmsProjectID}
		if f.unnamed {
			k["name"] = ""
		}
		if f.legacy {
			delete(k, "algorithm")
			k["encryptionAlgorithm"] = f.algorithm
		}
		return k
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/api/v1/kms/keys")
		request := r.Method + " " + path
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.requests = append(f.requests, request)
		f.bodies[request] = body
		f.queries[request] = r.URL.RawQuery
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		switch request {
		case "GET /key-name/payments", "GET /" + testKmsKeyID:
			if f.denyRead {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"PermissionDenied","message":"You are not allowed to read on cmek","reqId":"req-test"}`))
				return
			}
			reply(map[string]any{"key": key()})
		case "GET ":
			reply(map[string]any{"keys": []any{key()}, "totalCount": 1})
		case "POST ":
			created := key()
			created["name"], created["keyUsage"] = body["name"], body["keyUsage"]
			if f.legacy {
				created["encryptionAlgorithm"] = body["encryptionAlgorithm"]
			} else {
				created["algorithm"] = body["algorithm"]
			}
			if f.keepsExportable {
				created["isExportable"] = true
				if value, ok := body["isExportable"]; ok {
					created["isExportable"] = value
				}
			}
			reply(map[string]any{"key": created})
		case "PATCH /" + testKmsKeyID, "DELETE /" + testKmsKeyID, "POST /" + testKmsKeyID + "/rotate":
			reply(map[string]any{"key": key()})
		case "GET /" + testKmsKeyID + "/public-key":
			reply(map[string]any{"publicKey": base64.StdEncoding.EncodeToString([]byte("spki-der"))})
		case "POST /" + testKmsKeyID + "/encrypt":
			reply(map[string]any{"ciphertext": "Y2lwaGVy"})
		case "POST /" + testKmsKeyID + "/decrypt":
			reply(map[string]any{"plaintext": base64.StdEncoding.EncodeToString([]byte("card\x00data"))})
		case "POST /" + testKmsKeyID + "/sign":
			reply(map[string]any{"signature": "c2ln", "keyId": testKmsKeyID, "signingAlgorithm": body["signingAlgorithm"]})
		case "POST /" + testKmsKeyID + "/verify":
			reply(map[string]any{"signatureValid": !f.invalid, "keyId": testKmsKeyID, "signingAlgorithm": body["signingAlgorithm"]})
		case "POST /" + testKmsKeyID + "/generate-mac":
			reply(map[string]any{"mac": "bWFj", "keyId": testKmsKeyID, "macAlgorithm": "HMAC_SHA_256"})
		case "POST /" + testKmsKeyID + "/verify-mac":
			reply(map[string]any{"macValid": !f.invalid, "keyId": testKmsKeyID, "macAlgorithm": "HMAC_SHA_256"})
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"NotFound","message":"not found","reqId":"req-test"}`))
		}
	}))
	t.Cleanup(server.Close)
	withMockInfisicalURL(t, server.URL+"/api")
}

func (f *fakeKmsAPI) sent(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.requests, func(request string) bool { return strings.HasPrefix(request, prefix) })
}

func (f *fakeKmsAPI) sentData() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.requests, func(request string) bool { return strings.HasPrefix(request, "POST /"+testKmsKeyID+"/") })
}

func runKmsKeys(t *testing.T, fake *fakeKmsAPI, setup func(), args ...string) (stderr, stdout string, exited bool) {
	t.Helper()
	fake.serve(t)
	return runUnderSecretsManagerAfter(t, func() {
		t.Setenv(kmsProjectIDEnv, "")
		if setup != nil {
			setup()
		}
	}, buildKmsKeysCmd, append([]string{"keys"}, args...)...)
}

func writeTestFile(t *testing.T, name string, contents []byte) {
	t.Helper()
	if err := os.WriteFile(name, contents, 0644); err != nil {
		t.Fatal(err)
	}
}

func TestKmsKeyNameNeedsAKmsProject(t *testing.T) {
	fake := &fakeKmsAPI{}
	stderr, _, exited := runKmsKeys(t, fake, func() { t.Setenv(util.INFISICAL_PROJECT_ID_NAME, testKmsProjectID) }, "get", "payments", "-o", "json")
	if !exited || errorCode(t, stderr) != errCodeProjectRequired || len(fake.requests) != 0 {
		t.Errorf("INFISICAL_PROJECT_ID was used: exited=%v requests=%v stderr=%s", exited, fake.requests, stderr)
	}

	fake = &fakeKmsAPI{}
	_, stdout, exited := runKmsKeys(t, fake, func() { t.Setenv(kmsProjectIDEnv, strings.ToUpper(testKmsProjectID)) }, "get", "payments", "-o", "json")
	if exited || !strings.Contains(stdout, testKmsKeyID) || fake.queries["GET /key-name/payments"] != "projectId="+testKmsProjectID {
		t.Errorf("env project: exited=%v queries=%v stdout=%s", exited, fake.queries, stdout)
	}

	fake = &fakeKmsAPI{}
	stderr, _, exited = runKmsKeys(t, fake, nil, "get", "payments", "--project-id", "payments-project", "-o", "json")
	if !exited || errorCode(t, stderr) != errCodeInvalidProjectID || len(fake.requests) != 0 {
		t.Errorf("slug as project ID: exited=%v requests=%v stderr=%s", exited, fake.requests, stderr)
	}

	fake = &fakeKmsAPI{}
	_, stdout, exited = runKmsKeys(t, fake, nil, "get", testKmsKeyID, "-o", "json")
	if exited || !strings.Contains(stdout, `"name":"payments"`) {
		t.Errorf("by ID without a project: exited=%v stdout=%s", exited, stdout)
	}
}

// A value that is neither a key name nor an ID never reaches a request URL.
func TestKmsKeyRefusesAValueThatIsNotANameOrID(t *testing.T) {
	fake := &fakeKmsAPI{}
	stderr, _, exited := runKmsKeys(t, fake, nil, "get", "st.abc/../def", "--project-id", testKmsProjectID, "-o", "json")
	if !exited || errorCode(t, stderr) != errCodeInvalidArgument || len(fake.requests) != 0 || strings.Contains(stderr, "st.abc") {
		t.Errorf("exited=%v requests=%v stderr=%s", exited, fake.requests, stderr)
	}
}

func TestKmsDeleteNeverUsesTheProjectVariable(t *testing.T) {
	fake := &fakeKmsAPI{}
	stderr, _, exited := runKmsKeys(t, fake, func() { t.Setenv(kmsProjectIDEnv, testKmsProjectID) }, "delete", "payments", "--yes", "-o", "json")
	if !exited || errorCode(t, stderr) != errCodeProjectRequired || len(fake.requests) != 0 {
		t.Errorf("exited=%v requests=%v stderr=%s", exited, fake.requests, stderr)
	}

	fake = &fakeKmsAPI{}
	stderr, _, exited = runKmsKeys(t, fake, nil, "delete", "payments", "--project-id", testKmsProjectID, "-o", "json")
	if !exited || errorCode(t, stderr) != errCodeConfirmationRequired || fake.sent("DELETE") {
		t.Errorf("without --yes: exited=%v requests=%v stderr=%s", exited, fake.requests, stderr)
	}

	fake = &fakeKmsAPI{}
	_, _, exited = runKmsKeys(t, fake, nil, "delete", "payments", "--project-id", testKmsProjectID, "--yes", "-o", "json")
	if exited || !fake.sent("DELETE /"+testKmsKeyID) {
		t.Errorf("with --yes: exited=%v requests=%v", exited, fake.requests)
	}
}

func TestKmsKeyNotFound(t *testing.T) {
	fake := &fakeKmsAPI{}
	stderr, _, exited := runKmsKeys(t, fake, nil, "rotate", "orders", "--project-id", testKmsProjectID, "-o", "json")
	if !exited || errorCode(t, stderr) != errCodeKeyNotFound || !strings.Contains(stderr, "infisical kms keys get --project-id "+testKmsProjectID) || fake.sent("POST") {
		t.Errorf("exited=%v requests=%v stderr=%s", exited, fake.requests, stderr)
	}
}

func TestKmsCreateDerivesUsageFromTheAlgorithm(t *testing.T) {
	for algorithm, want := range map[string][2]string{
		"aes-128-gcm":   {"aes-128-gcm", kmsUsageEncryptDecrypt},
		"ecc_nist_p256": {"ECC_NIST_P256", kmsUsageSignVerify},
		"ML_DSA_65":     {"ML_DSA_65", kmsUsageSignVerify},
		"HMAC_SHA_256":  {"HMAC_SHA_256", kmsUsageMac},
	} {
		fake := &fakeKmsAPI{}
		_, _, exited := runKmsKeys(t, fake, nil, "create", "orders", "--algorithm", algorithm, "--project-id", testKmsProjectID, "-o", "json")
		body := fake.bodies["POST "]
		if exited || body["algorithm"] != want[0] || body["keyUsage"] != want[1] || body["projectId"] != testKmsProjectID {
			t.Errorf("%s: exited=%v body=%v", algorithm, exited, body)
		}
	}

	fake := &fakeKmsAPI{}
	stderr, _, exited := runKmsKeys(t, fake, nil, "create", "orders", "--algorithm", "aes-512", "--project-id", testKmsProjectID, "-o", "json")
	if !exited || errorCode(t, stderr) != errCodeInvalidFlagValue || len(fake.requests) != 0 {
		t.Errorf("unknown algorithm: exited=%v stderr=%s", exited, stderr)
	}
}

func TestKmsUpdateSendsOnlyTheChangedFields(t *testing.T) {
	fake := &fakeKmsAPI{}
	_, _, exited := runKmsKeys(t, fake, nil, "update", testKmsKeyID, "--enabled=false", "-o", "json")
	body := fake.bodies["PATCH /"+testKmsKeyID]
	if exited || len(body) != 1 || body["isDisabled"] != true {
		t.Errorf("exited=%v body=%v", exited, body)
	}

	fake = &fakeKmsAPI{}
	stderr, _, exited := runKmsKeys(t, fake, nil, "update", testKmsKeyID, "-o", "json")
	if !exited || errorCode(t, stderr) != errCodeNothingToUpdate || len(fake.requests) != 0 {
		t.Errorf("no flags: exited=%v stderr=%s", exited, stderr)
	}
}

func TestKmsPublicKeyFileIsPEM(t *testing.T) {
	fake := &fakeKmsAPI{usage: kmsUsageSignVerify, algorithm: "ECC_NIST_P256"}
	_, _, exited := runKmsKeys(t, fake, nil, "get", testKmsKeyID, "--output-public-key-file", "signing.pub.pem", "-o", "json")
	contents, err := os.ReadFile("signing.pub.pem")
	if exited || err != nil || string(contents) != "-----BEGIN PUBLIC KEY-----\nc3BraS1kZXI=\n-----END PUBLIC KEY-----\n" {
		t.Errorf("exited=%v err=%v contents=%q", exited, err, contents)
	}

	fake = &fakeKmsAPI{}
	stderr, _, exited := runKmsKeys(t, fake, nil, "get", testKmsKeyID, "--output-public-key-file", "key.pem", "-o", "json")
	if !exited || errorCode(t, stderr) != errCodeInvalidFlagValue || fake.sent("GET /"+testKmsKeyID+"/public-key") {
		t.Errorf("encrypt-decrypt key: exited=%v requests=%v stderr=%s", exited, fake.requests, stderr)
	}
}

func TestKmsEncryptAndDecryptRoundTheData(t *testing.T) {
	fake := &fakeKmsAPI{}
	_, stdout, exited := runKmsKeys(t, fake, func() { writeTestFile(t, "card.json", []byte("card\x00data")) }, "encrypt", testKmsKeyID, "--file", "card.json")
	body := fake.bodies["POST /"+testKmsKeyID+"/encrypt"]
	if exited || stdout != "Y2lwaGVy\n" || body["plaintext"] != base64.StdEncoding.EncodeToString([]byte("card\x00data")) {
		t.Errorf("encrypt: exited=%v stdout=%q body=%v", exited, stdout, body)
	}

	fake = &fakeKmsAPI{}
	_, _, exited = runKmsKeys(t, fake, func() { writeTestFile(t, "card.enc", []byte("  Y2lwaGVy\n")) }, "decrypt", testKmsKeyID, "--file", "card.enc", "--output-file", "out/card.json")
	contents, err := os.ReadFile("out/card.json")
	info, statErr := os.Stat("out/card.json")
	body = fake.bodies["POST /"+testKmsKeyID+"/decrypt"]
	if exited || err != nil || string(contents) != "card\x00data" || body["ciphertext"] != "Y2lwaGVy" {
		t.Errorf("decrypt: exited=%v err=%v contents=%q body=%v", exited, err, contents, body)
	}
	if statErr != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		t.Errorf("decrypt file mode: %v %v", info, statErr)
	}
}

func TestKmsOutputFileNeedsForce(t *testing.T) {
	setup := func() {
		writeTestFile(t, "card.json", []byte("data"))
		writeTestFile(t, "card.enc", []byte("old"))
	}
	fake := &fakeKmsAPI{}
	stderr, _, exited := runKmsKeys(t, fake, setup, "encrypt", testKmsKeyID, "--file", "card.json", "--output-file", "card.enc")
	if !exited || !strings.Contains(stderr, "pass --force") || len(fake.requests) != 0 {
		t.Errorf("exists: exited=%v requests=%v stderr=%s", exited, fake.requests, stderr)
	}

	fake = &fakeKmsAPI{}
	_, _, exited = runKmsKeys(t, fake, setup, "encrypt", testKmsKeyID, "--file", "card.json", "--output-file", "card.enc", "--force")
	contents, _ := os.ReadFile("card.enc")
	info, err := os.Stat("card.enc")
	if exited || string(contents) != "Y2lwaGVy\n" || err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		t.Errorf("--force: exited=%v contents=%q info=%v", exited, contents, info)
	}
}

func TestKmsDataChecksHappenBeforeAnythingIsSent(t *testing.T) {
	big := bytes.Repeat([]byte("a"), kmsMaxPayloadBytes+1)
	for _, tc := range []struct {
		name  string
		usage string
		args  []string
		want  string
	}{
		{"encrypt over 1 MB", kmsUsageEncryptDecrypt, []string{"encrypt", testKmsKeyID, "--file", "big"}, "over 1 MB"},
		{"sign over 1 MB", kmsUsageSignVerify, []string{"sign", testKmsKeyID, "--signing-algorithm", "ECDSA_SHA_256", "--file", "big"}, "--digest"},
		{"Ed25519 over 1 MB", kmsUsageSignVerify, []string{"sign", testKmsKeyID, "--signing-algorithm", "ED25519", "--file", "big"}, "ED25519 can't work on a hash"},
		{"decrypt over 2 MB", kmsUsageEncryptDecrypt, []string{"decrypt", testKmsKeyID, "--file", "huge"}, "over 2 MB"},
		{"broken link with --force", kmsUsageEncryptDecrypt, []string{"encrypt", testKmsKeyID, "--file", "small", "--output-file", "dangling", "--force"}, "--output-file"},
		{"directory with --force", kmsUsageEncryptDecrypt, []string{"encrypt", testKmsKeyID, "--file", "small", "--output-file", "outdir", "--force"}, "is a directory"},
		{"output path ending in a separator", kmsUsageEncryptDecrypt, []string{"encrypt", testKmsKeyID, "--file", "small", "--output-file", "out/new/"}, "ends in a path separator"},
		{"output under a link to a missing directory", kmsUsageEncryptDecrypt, []string{"encrypt", testKmsKeyID, "--file", "small", "--output-file", "dangling/card.enc"}, "can't be written"},
		{"a directory as --file", kmsUsageEncryptDecrypt, []string{"encrypt", testKmsKeyID, "--file", "outdir"}, "can't be read"},
		{"key ID with an empty --project-id", kmsUsageEncryptDecrypt, []string{"encrypt", testKmsKeyID, "--project-id", " ", "--file", "small"}, "so the key is checked against that project"},
		{"bad key before a missing --file", kmsUsageEncryptDecrypt, []string{"encrypt", "Not A Key", "--file", "missing"}, "isn't a key ID or a key name"},
		{"digest with Ed25519", kmsUsageSignVerify, []string{"sign", testKmsKeyID, "--signing-algorithm", "ED25519", "--digest", "--file", "small"}, "--digest"},
		{"digest with PSS", kmsUsageSignVerify, []string{"verify", testKmsKeyID, "--signing-algorithm", "RSASSA_PSS_SHA_256", "--digest", "--signature", "c2ln", "--file", "small"}, "--digest"},
		{"no data on a terminal", kmsUsageEncryptDecrypt, []string{"encrypt", testKmsKeyID}, "--file"},
		{"wrong key usage", kmsUsageSignVerify, []string{"encrypt", "payments", "--project-id", testKmsProjectID, "--file", "small"}, "is for sign-verify, so it can't encrypt"},
	} {
		fake := &fakeKmsAPI{usage: tc.usage}
		var linkErr error
		stderr, _, exited := runKmsKeys(t, fake, func() {
			writeTestFile(t, "big", big)
			writeTestFile(t, "small", []byte("data"))
			_ = os.Mkdir("outdir", 0755)
			writeTestFile(t, "huge", bytes.Repeat([]byte("a"), kmsMaxCiphertextBytes+1))
			linkErr = os.Symlink("missing-target", "dangling")
			if tc.name == "no data on a terminal" {
				fakeTerminal(t, true, "", errors.New("must not prompt"))
			}
		}, kmsJSONArgs(tc.args)...)
		if linkErr != nil && (tc.name == "broken link with --force" || tc.name == "output under a link to a missing directory") {
			continue
		}
		local := tc.name != "wrong key usage"
		if !exited || !strings.Contains(stderr, tc.want) || fake.sentData() || local && len(fake.requests) != 0 {
			t.Errorf("%s: exited=%v requests=%v stderr=%s", tc.name, exited, fake.requests, stderr)
		}
	}
}

func TestKmsSignSendsTheDigestFlag(t *testing.T) {
	digest := bytes.Repeat([]byte{1}, 32)
	fake := &fakeKmsAPI{usage: kmsUsageSignVerify, algorithm: "ECC_NIST_P256"}
	_, stdout, exited := runKmsKeys(t, fake, func() { writeTestFile(t, "hash", digest) }, "sign", testKmsKeyID, "--signing-algorithm", "ecdsa_sha_256", "--digest", "--file", "hash")
	body := fake.bodies["POST /"+testKmsKeyID+"/sign"]
	if exited || stdout != "c2ln\n" || body["isDigest"] != true || body["signingAlgorithm"] != "ECDSA_SHA_256" || body["data"] != base64.StdEncoding.EncodeToString(digest) {
		t.Errorf("exited=%v stdout=%q body=%v", exited, stdout, body)
	}
}

// A mismatch prints the result for a script and still exits 1 with signature_invalid.
func TestKmsVerifyMismatchExitsWithSignatureInvalid(t *testing.T) {
	for _, tc := range []struct {
		usage, field, sent string
		args               []string
	}{
		{kmsUsageSignVerify, `"signatureValid":false`, "signature", []string{"verify", testKmsKeyID, "--signing-algorithm", "ECDSA_SHA_256", "--signature", "c2ln", "--file", "data"}},
		{kmsUsageMac, `"macValid":false`, "mac", []string{"verify-mac", testKmsKeyID, "--mac", "bWFj", "--file", "data"}},
	} {
		fake := &fakeKmsAPI{usage: tc.usage, invalid: true}
		stderr, stdout, exited := runKmsKeys(t, fake, func() { writeTestFile(t, "data", []byte("data")) }, append(tc.args, "-o", "json")...)
		if !exited || errorCode(t, stderr) != errCodeSignatureInvalid || !strings.Contains(stdout, tc.field) {
			t.Errorf("%s: exited=%v stdout=%s stderr=%s", tc.args[0], exited, stdout, stderr)
		}

		fake = &fakeKmsAPI{usage: tc.usage}
		_, stdout, exited = runKmsKeys(t, fake, func() { writeTestFile(t, "data", []byte("data")) }, tc.args...)
		body := fake.bodies["POST /"+testKmsKeyID+"/"+tc.args[0]]
		if exited || !strings.Contains(stdout, "is valid") || body["data"] != base64.StdEncoding.EncodeToString([]byte("data")) || body[tc.sent] != tc.args[slices.Index(tc.args, "--"+tc.sent)+1] {
			t.Errorf("%s valid: exited=%v stdout=%s body=%v", tc.args[0], exited, stdout, body)
		}
	}
}

func TestKmsGenerateMac(t *testing.T) {
	fake := &fakeKmsAPI{usage: kmsUsageMac, algorithm: "HMAC_SHA_256"}
	_, stdout, exited := runKmsKeys(t, fake, func() { writeTestFile(t, "data", []byte("order=42")) }, "generate-mac", testKmsKeyID, "--file", "data")
	if exited || stdout != "bWFj\n" || fake.bodies["POST /"+testKmsKeyID+"/generate-mac"]["data"] != base64.StdEncoding.EncodeToString([]byte("order=42")) {
		t.Errorf("exited=%v stdout=%q", exited, stdout)
	}
}

func TestKmsProjectsGetRefusesAnotherProductsProject(t *testing.T) {
	(&fakeProjectsAPI{}).serve(t)
	stderr, _, exited := runUnderSecretsManager(t, buildKmsProjectsCmd, "projects", "get", testProjectID, "-o", "json")
	if !exited || errorCode(t, stderr) != errCodeProjectTypeNotSupported || !strings.Contains(stderr, "infisical kms projects get") {
		t.Errorf("exited=%v stderr=%s", exited, stderr)
	}
}

func TestKmsProjectsGetAndCreate(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		request string
	}{
		{[]string{"get"}, "GET /v1/projects?type=kms"},
		{[]string{"get", "payments-api"}, "GET /v1/projects/slug/payments-api"},
		{[]string{"get", testProjectID}, "GET /v1/projects/" + testProjectID},
		{[]string{"create", "payments"}, "POST /v1/projects"},
	} {
		fake := &fakeProjectsAPI{projectType: kmsProjectType}
		fake.serve(t)
		_, stdout, exited := runUnderSecretsManager(t, buildKmsProjectsCmd, append(append([]string{"projects"}, tc.args...), "-o", "json")...)
		if exited || !strings.Contains(stdout, testProjectID) || len(fake.requests) != 1 || fake.requests[0] != tc.request {
			t.Errorf("%v: exited=%v requests=%v stdout=%s", tc.args, exited, fake.requests, stdout)
		}
		if tc.args[0] == "create" {
			var created map[string]any
			if len(fake.posts) != 1 || json.Unmarshal([]byte(fake.posts[0]), &created) != nil || created["projectName"] != "payments" || created["type"] != "kms" {
				t.Errorf("create body: %v", fake.posts)
			}
		}
	}
}

// A slug goes into the request URL, and a connection error repeats the URL, so a pasted token never
// gets that far.
func TestKmsProjectsGetRefusesAnArgumentThatIsNotASlug(t *testing.T) {
	fake := &fakeProjectsAPI{projectType: kmsProjectType}
	fake.serve(t)
	token := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl"
	stderr, _, exited := runUnderSecretsManager(t, buildKmsProjectsCmd, "projects", "get", token, "-o", "json")
	if !exited || errorCode(t, stderr) != errCodeProjectNotFound || strings.Contains(stderr, token) || len(fake.requests) != 0 {
		t.Errorf("exited=%v requests=%v stderr=%s", exited, fake.requests, stderr)
	}
}

// The visible kms kmip and the hidden top-level kmip that installed systemd units run take the same
// flags, and only the visible one shows in help.
func TestKmipIsUnderKmsAndKeepsItsOldPath(t *testing.T) {
	visible, _, err := RootCmd.Find([]string{"kms", "kmip", "start"})
	if err != nil {
		t.Fatal(err)
	}
	legacy, _, err := RootCmd.Find([]string{"kmip", "start"})
	if err != nil {
		t.Fatal(err)
	}
	if visible == legacy || !legacy.Parent().Hidden || visible.Parent().Hidden {
		t.Fatalf("visible=%s legacy=%s", visible.CommandPath(), legacy.CommandPath())
	}
	if !maps.Equal(flagSurface(visible), flagSurface(legacy)) {
		t.Errorf("flags differ: %v vs %v", flagSurface(visible), flagSurface(legacy))
	}
	if !strings.Contains(visible.Example, "infisical kms kmip start") || !strings.Contains(legacy.Example, "infisical kmip start") {
		t.Errorf("examples: %q / %q", visible.Example, legacy.Example)
	}
}

// The Cryptographic Operator role can use a key but not read it, so an operation on a key ID goes
// straight to the operation.
func TestKmsOperationsByIDSkipTheKeyLookup(t *testing.T) {
	fake := &fakeKmsAPI{}
	_, _, exited := runKmsKeys(t, fake, func() { writeTestFile(t, "data", []byte("data")) }, "encrypt", testKmsKeyID, "--file", "data")
	if exited || fake.sent("GET") || !fake.sent("POST /"+testKmsKeyID+"/encrypt") {
		t.Errorf("exited=%v requests=%v", exited, fake.requests)
	}
}

func TestKmsSignVerifyDigestRequest(t *testing.T) {
	fake := &fakeKmsAPI{usage: kmsUsageSignVerify}
	_, _, exited := runKmsKeys(t, fake, func() { writeTestFile(t, "hash", bytes.Repeat([]byte{2}, 32)) },
		"verify", testKmsKeyID, "--signing-algorithm", "RSASSA_PKCS1_V1_5_SHA_256", "--digest", "--signature", "c2ln", "--file", "hash")
	body := fake.bodies["POST /"+testKmsKeyID+"/verify"]
	if exited || body["isDigest"] != true || body["signingAlgorithm"] != "RSASSA_PKCS1_V1_5_SHA_256" || body["signature"] != "c2ln" {
		t.Errorf("exited=%v body=%v", exited, body)
	}
}

func TestKmsMissingRouteIsNotAMissingKey(t *testing.T) {
	routeMissing := &api.APIError{StatusCode: http.StatusNotFound, Name: "Not Found", ErrorMessage: "Route POST:/api/v1/kms/keys/x/rotate not found"}
	if err := classifyKmsKeyError(routeMissing, testKmsKeyID, ""); err != error(routeMissing) {
		t.Errorf("route missing became %v", err)
	}
	keyMissing := &api.APIError{StatusCode: http.StatusNotFound, Name: "NotFound", ErrorMessage: "Key not found"}
	var cliErr *util.CLIError
	if err := classifyKmsKeyError(keyMissing, testKmsKeyID, ""); !errors.As(err, &cliErr) || cliErr.Code != errCodeKeyNotFound {
		t.Errorf("missing key became %v", err)
	}
}

// A server from before algorithm was added reads encryptionAlgorithm, and sends only that back.
func TestKmsCreateWorksWithAServerThatKnowsOnlyEncryptionAlgorithm(t *testing.T) {
	fake := &fakeKmsAPI{legacy: true, algorithm: "aes-256-gcm", usage: kmsUsageEncryptDecrypt}
	_, stdout, exited := runKmsKeys(t, fake, nil, "create", "signing", "--algorithm", "RSA_2048", "--project-id", testKmsProjectID, "-o", "json")
	if exited || fake.bodies["POST "]["encryptionAlgorithm"] != "RSA_2048" || !strings.Contains(stdout, `"algorithm":"RSA_2048"`) {
		t.Errorf("exited=%v body=%v stdout=%s", exited, fake.bodies["POST "], stdout)
	}
}

func TestKmsProjectErrorsGiveAdviceThatWorks(t *testing.T) {
	fake := &fakeKmsAPI{}
	stderr, _, _ := runKmsKeys(t, fake, nil, "create", "orders", "--algorithm", "aes-256-gcm", "-o", "json")
	if errorCode(t, stderr) != errCodeProjectRequired || strings.Contains(stderr, "key's ID") {
		t.Errorf("create: %s", stderr)
	}
	stderr, _, _ = runKmsKeys(t, fake, nil, "delete", "payments", "--project-id", "", "--yes", "-o", "json")
	if errorCode(t, stderr) != errCodeInvalidFlagValue || strings.Contains(stderr, kmsProjectIDEnv) {
		t.Errorf("delete: %s", stderr)
	}
}

// The path is used as typed: a name that starts with a space is another file.
func TestKmsPublicKeyPathIsNotTrimmed(t *testing.T) {
	fake := &fakeKmsAPI{usage: kmsUsageSignVerify, algorithm: "ECC_NIST_P256"}
	_, _, exited := runKmsKeys(t, fake, func() { writeTestFile(t, "a.pem", []byte("keep")) },
		"get", testKmsKeyID, "--output-public-key-file", " a.pem", "--force", "-o", "json")
	kept, _ := os.ReadFile("a.pem")
	if _, err := os.Stat(" a.pem"); exited || err != nil || string(kept) != "keep" {
		t.Errorf("exited=%v err=%v kept=%q", exited, err, kept)
	}
}

// kmsJSONArgs adds -o json, which --output-file refuses.
func kmsJSONArgs(args []string) []string {
	if slices.Contains(args, "--output-file") {
		return args
	}
	return append(args, "-o", "json")
}

func TestKmsSignDataTooLargeNamesTheAlgorithmsHash(t *testing.T) {
	for algorithm, hash := range map[string]string{"ECDSA_SHA_256": "-sha256", "ECDSA_SHA_384": "-sha384", "RSASSA_PKCS1_V1_5_SHA_512": "-sha512"} {
		if message := errKmsSignDataTooLarge(algorithm, "sign").Message; !strings.Contains(message, "openssl dgst "+hash+" -binary") {
			t.Errorf("%s: %s", algorithm, message)
		}
	}
}

// The automatic login prints to stdout, so with stdout saved to a file it would end up in front of
// the data: a missing login is an error instead, even at a terminal.
func TestKmsDoesNotLogInWhenStdoutIsSaved(t *testing.T) {
	oldStdout, oldExit := stdoutIsTerminal, exitProcess
	stdoutIsTerminal = func() bool { return false }
	exitProcess = func(int) { panic(exitCalled{}) }
	t.Cleanup(func() { stdoutIsTerminal, exitProcess = oldStdout, oldExit })
	for _, name := range []string{util.INFISICAL_TOKEN_NAME, util.INFISICAL_UNIVERSAL_AUTH_ACCESS_TOKEN_NAME, util.INFISICAL_GATEWAY_TOKEN_NAME_LEGACY} {
		t.Setenv(name, "")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	fakeTerminal(t, true, "", errors.New("must not prompt"))

	decrypt, _, err := RootCmd.Find([]string{"kms", "keys", "decrypt"})
	if err != nil {
		t.Fatal(err)
	}
	stderr := captureStderr(t)
	exited := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				if _, ok := r.(exitCalled); !ok {
					panic(r)
				}
				exited = true
			}
		}()
		secretsManagerHTTPClient(decrypt, "use KMS keys")
	}()
	if !exited || !strings.Contains(stderr.String(), "You're not logged in") {
		t.Errorf("exited=%v stderr=%s", exited, stderr.String())
	}

	for _, path := range [][]string{{"kms", "kmip", "start"}, {"secrets-manager", "projects", "get"}} {
		cmd, _, err := RootCmd.Find(path)
		if err != nil || kmsStdoutIsSaved(cmd) {
			t.Errorf("%v: err=%v, a login there doesn't write into KMS output", path, err)
		}
	}
}

const testOtherKmsProjectID = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"

// A stale key ID with --project-id must not reach a key in another project, such as a production
// key deleted by a staging cleanup.
func TestKmsKeyIDInAnotherProjectIsRefused(t *testing.T) {
	for _, args := range [][]string{
		{"delete", testKmsKeyID, "--project-id", testOtherKmsProjectID, "--yes"},
		{"rotate", testKmsKeyID, "--project-id", testOtherKmsProjectID},
		{"update", testKmsKeyID, "--enabled=false", "--project-id", testOtherKmsProjectID},
		{"get", testKmsKeyID, "--project-id", testOtherKmsProjectID},
	} {
		fake := &fakeKmsAPI{}
		stderr, _, exited := runKmsKeys(t, fake, nil, kmsJSONArgs(args)...)
		if !exited || errorCode(t, stderr) != errCodeKeyNotFound || len(fake.requests) != 1 || fake.requests[0] != "GET /"+testKmsKeyID {
			t.Errorf("%v: exited=%v requests=%v stderr=%s", args, exited, fake.requests, stderr)
		}
	}
	fake := &fakeKmsAPI{}
	_, _, exited := runKmsKeys(t, fake, nil, kmsJSONArgs([]string{"rotate", testKmsKeyID, "--project-id", testKmsProjectID})...)
	if exited || !fake.sent("POST /"+testKmsKeyID+"/rotate") {
		t.Errorf("same project: exited=%v requests=%v", exited, fake.requests)
	}
}

// A role that may change a key but not read it can still change it by ID.
func TestKmsChangesByIDSkipTheKeyRead(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		request string
	}{
		{[]string{"rotate", testKmsKeyID}, "POST /" + testKmsKeyID + "/rotate"},
		{[]string{"update", testKmsKeyID, "--enabled=false"}, "PATCH /" + testKmsKeyID},
		{[]string{"delete", testKmsKeyID, "--yes"}, "DELETE /" + testKmsKeyID},
	} {
		fake := &fakeKmsAPI{}
		_, _, exited := runKmsKeys(t, fake, nil, kmsJSONArgs(tc.args)...)
		if exited || len(fake.requests) != 1 || fake.requests[0] != tc.request {
			t.Errorf("%v: exited=%v requests=%v", tc.args, exited, fake.requests)
		}
	}
}

// The Cryptographic Operator role may fetch a public key without reading the key.
func TestKmsPublicKeyExportByIDSkipsTheKeyRead(t *testing.T) {
	fake := &fakeKmsAPI{usage: kmsUsageSignVerify}
	path := t.TempDir() + "/signing.pub.pem"
	_, _, exited := runKmsKeys(t, fake, nil, "get", testKmsKeyID, "--output-public-key-file", path)
	if exited || len(fake.requests) != 1 || fake.requests[0] != "GET /"+testKmsKeyID+"/public-key" {
		t.Errorf("exited=%v requests=%v", exited, fake.requests)
	}
	if contents, err := os.ReadFile(path); err != nil || !strings.HasPrefix(string(contents), "-----BEGIN PUBLIC KEY-----") {
		t.Errorf("file: %q, %v", contents, err)
	}
}

func TestKmsCreateSendsExportableOnlyWhenPassed(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want any
	}{
		{nil, nil},
		{[]string{"--exportable=false"}, false},
	} {
		fake := &fakeKmsAPI{keepsExportable: true}
		args := append([]string{"create", "payments", "--algorithm", "aes-256-gcm", "--project-id", testKmsProjectID}, tc.args...)
		_, _, exited := runKmsKeys(t, fake, nil, kmsJSONArgs(args)...)
		value, sent := fake.bodies["POST "]["isExportable"]
		if exited || sent != (tc.want != nil) || value != tc.want {
			t.Errorf("%v: exited=%v body=%v", tc.args, exited, fake.bodies["POST "])
		}
	}
}

// A server that ignores isExportable creates an exportable key, which must not read as a success.
func TestKmsCreateRefusesAServerThatIgnoresExportable(t *testing.T) {
	fake := &fakeKmsAPI{}
	stderr, _, exited := runKmsKeys(t, fake, nil, kmsJSONArgs([]string{"create", "payments", "--algorithm", "aes-256-gcm", "--project-id", testKmsProjectID, "--exportable=false"})...)
	if !exited || errorCode(t, stderr) != errCodeExportableNotSupported || !strings.Contains(stderr, "keys delete "+testKmsKeyID) {
		t.Errorf("exited=%v stderr=%s", exited, stderr)
	}
}

func TestKmsProjectCreatePermissionNamesAnOrganizationAdmin(t *testing.T) {
	(&fakeProjectsAPI{projectType: kmsProjectType, denyCreate: true}).serve(t)
	stderr, _, exited := runUnderSecretsManager(t, buildKmsProjectsCmd, "projects", "create", "payments", "-o", "json")
	if !exited || errorCode(t, stderr) != errCodePermissionDenied || !strings.Contains(stderr, "organization") {
		t.Errorf("exited=%v stderr=%s", exited, stderr)
	}
}

// A project's keys come in pages of kmsListPageSize, and the list asks for each page until it has
// totalCount keys; an empty project lists nothing without failing.
func TestKmsKeysGetListsEveryPage(t *testing.T) {
	for _, total := range []int{0, kmsListPageSize + 1} {
		var offsets []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
			offsets = append(offsets, r.URL.Query().Get("projectId")+"@"+r.URL.Query().Get("offset"))
			keys := []any{}
			for i := offset; i < total && i < offset+kmsListPageSize; i++ {
				keys = append(keys, map[string]any{"id": fmt.Sprintf("key-%d", i), "name": fmt.Sprintf("k%d", i), "projectId": testKmsProjectID})
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys, "totalCount": total})
		}))
		t.Cleanup(server.Close)
		withMockInfisicalURL(t, server.URL+"/api")
		_, stdout, exited := runUnderSecretsManagerAfter(t, func() { t.Setenv(kmsProjectIDEnv, "") }, buildKmsKeysCmd, "keys", "get", "--project-id", testKmsProjectID, "-o", "json")
		var listed []map[string]any
		wantOffsets := []string{testKmsProjectID + "@0"}
		if total > kmsListPageSize {
			wantOffsets = append(wantOffsets, testKmsProjectID+"@"+strconv.Itoa(kmsListPageSize))
		}
		if exited || json.Unmarshal([]byte(stdout), &listed) != nil || len(listed) != total || !slices.Equal(offsets, wantOffsets) {
			t.Errorf("total %d: exited=%v listed=%d offsets=%v stdout=%.200s", total, exited, len(listed), offsets, stdout)
		}
	}
}

// The API sends an encapsulate-decapsulate key's public key as it does a sign-verify key's.
func TestKmsPublicKeyFileWorksForAnEncapsulationKey(t *testing.T) {
	fake := &fakeKmsAPI{usage: kmsUsageEncapsulate, algorithm: "ML_KEM_768"}
	_, _, exited := runKmsKeys(t, fake, func() { t.Setenv(kmsProjectIDEnv, testKmsProjectID) }, "get", "payments", "--output-public-key-file", "kem.pub.pem", "-o", "json")
	if _, err := os.Stat("kem.pub.pem"); exited || err != nil {
		t.Errorf("exited=%v err=%v requests=%v", exited, err, fake.requests)
	}
}

// A proxy that answers 200 without a project ID must not read as a created project. That failure is
// a plain error, which exits the process, so it runs in a child test process: before the check, the
// command exited 0.
func TestKmsProjectsCreateRefusesAnAnswerWithoutAProjectID(t *testing.T) {
	if os.Getenv("KMS_PROJECT_WITHOUT_ID") != "" {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"project":{}}`)
		}))
		t.Cleanup(server.Close)
		withMockInfisicalURL(t, server.URL+"/api")
		runUnderSecretsManager(t, buildKmsProjectsCmd, "projects", "create", "payments")
		return
	}
	child := exec.Command(os.Args[0], "-test.run=^TestKmsProjectsCreateRefusesAnAnswerWithoutAProjectID$")
	child.Env = append(os.Environ(), "KMS_PROJECT_WITHOUT_ID=1")
	err := child.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Errorf("exit = %v, want exit status 1", err)
	}
}

func TestKmsSignDataTooLargeKeepsAPSSKey(t *testing.T) {
	message := errKmsSignDataTooLarge("RSASSA_PSS_SHA_384", "sign").Message
	if !strings.Contains(message, "RSASSA_PKCS1_V1_5_SHA_384") || strings.Contains(message, "ECDSA") {
		t.Errorf("PSS: %s", message)
	}
	if message := errKmsSignDataTooLarge("ED25519", "sign").Message; !strings.Contains(message, "RSA or ECC key") {
		t.Errorf("Ed25519: %s", message)
	}
}

// --force only matters for a file that exists: a new file under a missing directory is created.
func TestKmsForceWritesANewFileUnderAMissingDirectory(t *testing.T) {
	fake := &fakeKmsAPI{}
	path := t.TempDir() + "/new/card.enc"
	stderr, _, exited := runKmsKeys(t, fake, func() { writeTestFile(t, "data", []byte("data")) }, "encrypt", testKmsKeyID, "--file", "data", "--output-file", path, "--force")
	if contents, err := os.ReadFile(path); exited || err != nil || string(contents) != "Y2lwaGVy\n" {
		t.Errorf("exited=%v stderr=%s file=%q %v", exited, stderr, contents, err)
	}
}

// Enter on its own must never confirm the delete of a key whose name is empty.
func TestKmsDeleteOfAnUnnamedKeyAsksForItsID(t *testing.T) {
	fake := &fakeKmsAPI{unnamed: true}
	_, _, exited := runKmsKeys(t, fake, func() { fakeTerminal(t, true, "", nil) }, "delete", testKmsKeyID)
	if !exited || fake.sent("DELETE ") {
		t.Errorf("exited=%v requests=%v", exited, fake.requests)
	}
	fake = &fakeKmsAPI{unnamed: true}
	_, _, exited = runKmsKeys(t, fake, func() { fakeTerminal(t, true, testKmsKeyID, nil) }, "delete", testKmsKeyID)
	if exited || !fake.sent("DELETE /"+testKmsKeyID) {
		t.Errorf("typed the ID: exited=%v requests=%v", exited, fake.requests)
	}
}

// Building the client can already ask Infisical about the organization, so a key or project that
// can't be used is refused before it.
func TestKmsKeyChecksHappenBeforeTheClientIsBuilt(t *testing.T) {
	built := 0
	oldClient := kmsHTTPClient
	kmsHTTPClient = func(cmd *cobra.Command) *resty.Client { built++; return oldClient(cmd) }
	t.Cleanup(func() { kmsHTTPClient = oldClient })
	for _, args := range [][]string{
		{"get", "Not A Key"},
		{"get", "payments"},
		{"update", "payments", "--description", "x"},
		{"rotate", "payments"},
		{"delete", "payments", "--yes"},
		{"encrypt", "payments", "--file", "card.txt"},
		{"rotate", testKmsKeyID, "--project-id", "not-a-project"},
	} {
		built = 0
		fake := &fakeKmsAPI{}
		stderr, _, exited := runKmsKeys(t, fake, func() { writeTestFile(t, "card.txt", []byte("card")) }, kmsJSONArgs(args)...)
		if !exited || built != 0 || len(fake.requests) != 0 {
			t.Errorf("%v: exited=%v built=%d requests=%v stderr=%s", args, exited, built, fake.requests, stderr)
		}
	}
}

// A key ID with its project works on data as it does for get: the key is read and checked against the
// project, and a key in another project is refused before the data is sent.
func TestKmsDataWithAKeyIDAndItsProject(t *testing.T) {
	fake := &fakeKmsAPI{}
	_, _, exited := runKmsKeys(t, fake, func() { writeTestFile(t, "card.txt", []byte("card")) }, kmsJSONArgs([]string{"encrypt", testKmsKeyID, "--project-id", testKmsProjectID, "--file", "card.txt"})...)
	if exited || !fake.sent("GET /"+testKmsKeyID) || !fake.sent("POST /"+testKmsKeyID+"/encrypt") {
		t.Errorf("same project: exited=%v requests=%v", exited, fake.requests)
	}
	fake = &fakeKmsAPI{}
	stderr, _, exited := runKmsKeys(t, fake, func() { writeTestFile(t, "card.txt", []byte("card")) }, kmsJSONArgs([]string{"encrypt", testKmsKeyID, "--project-id", testOtherKmsProjectID, "--file", "card.txt"})...)
	if !exited || errorCode(t, stderr) != errCodeKeyNotFound || fake.sentData() {
		t.Errorf("other project: exited=%v requests=%v stderr=%s", exited, fake.requests, stderr)
	}
}

// A key ID never reads INFISICAL_KMS_PROJECT_ID, so the empty --project-id error must not suggest it:
// the retry would act on the key without the project check.
func TestKmsEmptyProjectIDWithAKeyIDKeepsTheCheck(t *testing.T) {
	fake := &fakeKmsAPI{}
	stderr, _, exited := runKmsKeys(t, fake, nil, kmsJSONArgs([]string{"rotate", testKmsKeyID, "--project-id", ""})...)
	if !exited || errorCode(t, stderr) != errCodeInvalidFlagValue || strings.Contains(stderr, kmsProjectIDEnv) || len(fake.requests) != 0 {
		t.Errorf("exited=%v requests=%v stderr=%s", exited, fake.requests, stderr)
	}
}

// A key found by name in another project than the one asked for is never used.
func TestKmsKeyByNameFromAnotherProjectIsRefused(t *testing.T) {
	fake := &fakeKmsAPI{}
	stderr, _, exited := runKmsKeys(t, fake, func() { writeTestFile(t, "card.txt", []byte("card")) }, kmsJSONArgs([]string{"encrypt", "payments", "--project-id", testOtherKmsProjectID, "--file", "card.txt"})...)
	if !exited || errorCode(t, stderr) != errCodeKeyNotFound || fake.sentData() {
		t.Errorf("exited=%v requests=%v stderr=%s", exited, fake.requests, stderr)
	}
}

// A change that times out may have been made, so the error names the command that checks the key, with
// the instance flags of the command that timed out.
func TestKmsChangeThatTimesOutSuggestsTheFullCheck(t *testing.T) {
	t.Setenv(util.INFISICAL_PROFILE_ENV_NAME, "")
	t.Setenv(util.INFISICAL_ORG_ENV_NAME, "")
	timedOut := &api.KmsTimeoutError{GenericRequestError: api.NewGenericRequestError("CallRotateKmsKey", errors.New("deadline")), Timeout: 2 * time.Minute}
	cmd := &cobra.Command{Use: "rotate"}
	cmd.Flags().String("domain", "", "")
	if err := cmd.Flags().Set("domain", "https://eu.infisical.com"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, key, projectID, want string
	}{
		{"by ID", testKmsKeyID, "", "Run infisical kms keys get " + testKmsKeyID + " -o json --domain https://eu.infisical.com to check"},
		{"created by name", "payments", testKmsProjectID, "Run infisical kms keys get payments --project-id " + testKmsProjectID + " -o json --domain https://eu.infisical.com to check"},
	} {
		if err := kmsChangeTimedOut(cmd, timedOut, tc.key, tc.projectID); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v", tc.name, err)
		}
	}
	if err := kmsChangeTimedOut(cmd, errors.New("refused"), testKmsKeyID, ""); err != nil {
		t.Errorf("another error: %v", err)
	}
}

// A role that can't read keys can't have a key ID checked against --project-id, so the advice keeps
// the check instead of telling it to drop the flag; a name still gets the advice to pass the ID.
func TestKmsPermissionAdviceKeepsTheProjectCheck(t *testing.T) {
	for _, tc := range []struct {
		key, want, notWant string
	}{
		{testKmsKeyID, "Checking the key against --project-id needs permission to read the key", "without --project-id"},
		{"payments", "without --project-id", "Checking the key against"},
	} {
		fake := &fakeKmsAPI{denyRead: true}
		stderr, _, exited := runKmsKeys(t, fake, func() { writeTestFile(t, "card.txt", []byte("card")) }, kmsJSONArgs([]string{"encrypt", tc.key, "--project-id", testKmsProjectID, "--file", "card.txt"})...)
		if !exited || errorCode(t, stderr) != errCodePermissionDenied || !strings.Contains(stderr, tc.want) || strings.Contains(stderr, tc.notWant) || strings.Count(stderr, kmsPermissionAdminTarget) > 1 || fake.sentData() {
			t.Errorf("%s: exited=%v stderr=%s", tc.key, exited, stderr)
		}
	}
}
