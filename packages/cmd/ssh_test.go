package cmd

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	infisicalSdkUtil "github.com/infisical/go-sdk/packages/util"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestSSHKeyAlgorithmsAreAllValidWithTheirOwnFile(t *testing.T) {
	files := map[string]bool{}
	for _, algo := range sshKeyAlgorithms {
		if !isValidKeyAlgorithm(algo) {
			t.Errorf("%s is listed but not accepted", algo)
		}
		if files[algoToFileName[algo]] {
			t.Errorf("%s shares the file %s", algo, algoToFileName[algo])
		}
		files[algoToFileName[algo]] = true
	}
	if len(sshKeyAlgorithms) != len(algoToFileName) {
		t.Errorf("listed %d algorithms, accept %d", len(sshKeyAlgorithms), len(algoToFileName))
	}
	if algoToFileName["ED25519"] != "id_ed25519" {
		t.Errorf("ED25519 writes %q", algoToFileName["ED25519"])
	}
	if want := "RSA_2048, RSA_4096, EC_prime256v1, EC_secp384r1, ED25519"; sshKeyAlgorithmList() != want {
		t.Errorf("valid values: %q", sshKeyAlgorithmList())
	}
	for _, invalid := range []string{"", "ed25519", "DSA", "EC_secp521r1"} {
		if isValidKeyAlgorithm(infisicalSdkUtil.CertKeyAlgorithm(invalid)) {
			t.Errorf("%q is accepted", invalid)
		}
	}
}

// sshCredentials makes what Infisical returns for an algorithm: an OpenSSH private key (Infisical
// generates it with ssh-keygen), its public key and a user certificate for it.
func sshCredentials(t *testing.T, key crypto.Signer) (privateKey, publicKey, signedKey string) {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(key, "Infisical")
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: public, CertType: ssh.UserCert, KeyId: "test", ValidPrincipals: []string{"ec2-user"},
		ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(time.Now().Add(time.Hour).Unix())}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), string(ssh.MarshalAuthorizedKey(public)), string(ssh.MarshalAuthorizedKey(cert))
}

// serveSSHAgent starts an in-memory ssh-agent on SSH_AUTH_SOCK.
func serveSSHAgent(t *testing.T) agent.Agent {
	t.Helper()
	dir, err := os.MkdirTemp("", "agent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "agent.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Skipf("no unix sockets here: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	keyring := agent.NewKeyring()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = agent.ServeAgent(keyring, conn)
			}()
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", socket)
	return keyring
}

// --addToAgent parses the private key and the certificate itself, so it has to handle an ED25519 key
// the way it handles the others.
func TestAddCredentialsToAgentAcceptsED25519(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]crypto.Signer{ssh.CertAlgoED25519v01: edKey, ssh.CertAlgoECDSA256v01: ecKey} {
		keyring := serveSSHAgent(t)
		privateKey, _, signedKey := sshCredentials(t, key)
		if err := addCredentialsToAgent(privateKey, signedKey); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		keys, err := keyring.List()
		if err != nil || len(keys) != 1 || keys[0].Type() != name {
			t.Errorf("%s: the agent holds %v (%v)", name, keys, err)
		}
	}
}

// issue-credentials asks Infisical for ED25519 and writes the result as id_ed25519, as ssh-keygen
// names that key.
func TestIssueCredentialsWritesED25519Files(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, publicKey, signedKey := sshCredentials(t, key)

	var requested map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/v1/ssh/certificates/issue") {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &requested)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"serialNumber": "1", "signedKey": signedKey, "privateKey": privateKey,
			"publicKey": publicKey, "keyAlgorithm": "ED25519"})
	}))
	t.Cleanup(server.Close)
	withMockInfisicalURL(t, server.URL+"/api")

	dir := t.TempDir()
	cmd := sshIssueCredentialsCmd
	for flag, value := range map[string]string{"token": "identity-access-token", "certificateTemplateId": "template",
		"principals": "ec2-user", "keyAlgorithm": "ED25519", "outFilePath": dir} {
		previous := cmd.Flags().Lookup(flag).Value.String()
		if err := cmd.Flags().Set(flag, value); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Flags().Set(flag, previous) })
	}
	captureStderr(t)
	issueCredentials(cmd, nil)

	if requested["keyAlgorithm"] != "ED25519" {
		t.Errorf("requested %v", requested)
	}
	for file, want := range map[string]string{"id_ed25519": privateKey, "id_ed25519.pub": publicKey, "id_ed25519-cert.pub": signedKey} {
		got, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil || string(got) != want {
			t.Errorf("%s: %v", file, err)
		}
	}
	if info, err := os.Stat(filepath.Join(dir, "id_ed25519")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the private key must be 0600: %v %v", info, err)
	}
}
