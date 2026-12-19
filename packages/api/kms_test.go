package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Infisical/infisical-merge/packages/config"
	"github.com/go-resty/resty/v2"
)

// A proxy's 200 page is not a result: decrypt must fail instead of returning an empty plaintext
// that the command would write over the output file.
func TestKmsRequestRefusesASuccessThatIsNotJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>Sign in</html>"))
	}))
	t.Cleanup(srv.Close)
	orig := config.INFISICAL_URL
	config.INFISICAL_URL = srv.URL + "/api"
	t.Cleanup(func() { config.INFISICAL_URL = orig })

	if plaintext, err := CallKmsDecrypt(resty.New(), "9b1d2c3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e", "Y2lwaGVy"); err == nil {
		t.Fatalf("plaintext=%q, want an error", plaintext)
	}
}

func TestKmsRequestRefusesJSONWithoutTheResult(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":"ok"}`))
	}))
	t.Cleanup(srv.Close)
	orig := config.INFISICAL_URL
	config.INFISICAL_URL = srv.URL + "/api"
	t.Cleanup(func() { config.INFISICAL_URL = orig })

	if _, err := CallKmsDecrypt(resty.New(), "9b1d2c3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e", "Y2lwaGVy"); err == nil {
		t.Fatal("want an error for an answer without plaintext")
	}
}

func TestKmsKeyReadsTheLegacyAlgorithmField(t *testing.T) {
	var key KmsKey
	if err := key.UnmarshalJSON([]byte(`{"id":"k","encryptionAlgorithm":"aes-256-gcm"}`)); err != nil || key.Algorithm != "aes-256-gcm" {
		t.Fatalf("key=%+v err=%v", key, err)
	}
}
