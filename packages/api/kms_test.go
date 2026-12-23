package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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

	if plaintext, err := CallKmsDecrypt(resty.New(), "9b1d2c3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e", "Y2lwaGVy"); err == nil || !strings.Contains(err.Error(), "didn't answer with JSON") {
		t.Fatalf("plaintext=%q err=%v, want the not-JSON error", plaintext, err)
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

// Each check must hold on its own: a valid result under another content type, a key without an ID,
// and a key list without its count are all refused.
func TestKmsRequestRefusesEachIncompleteAnswer(t *testing.T) {
	for _, tc := range []struct {
		name, contentType, body, want string
		call                          func(*resty.Client) error
	}{
		{"result as text/plain", "text/plain", `{"plaintext":"ZGF0YQ=="}`, "didn't answer with JSON", func(c *resty.Client) error {
			_, err := CallKmsDecrypt(c, "9b1d2c3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e", "Y2lwaGVy")
			return err
		}},
		{"key without an ID", "application/json", `{"key":{}}`, "no key", func(c *resty.Client) error {
			_, err := CallRotateKmsKey(c, "9b1d2c3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e")
			return err
		}},
		{"empty ciphertext", "application/json", `{"ciphertext":""}`, "no ciphertext", func(c *resty.Client) error {
			_, err := CallKmsEncrypt(c, "9b1d2c3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e", "ZGF0YQ==")
			return err
		}},
		{"list with a key without an ID", "application/json", `{"keys":[{}],"totalCount":1}`, "without an ID", func(c *resty.Client) error {
			_, _, err := CallListKmsKeys(c, "6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e", 0, 100)
			return err
		}},
		{"list without totalCount", "application/json", `{"keys":[{"id":"k"}]}`, "no totalCount", func(c *resty.Client) error {
			_, _, err := CallListKmsKeys(c, "6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e", 0, 100)
			return err
		}},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", tc.contentType)
			_, _ = w.Write([]byte(tc.body))
		}))
		orig := config.INFISICAL_URL
		config.INFISICAL_URL = srv.URL + "/api"
		err := tc.call(resty.New())
		config.INFISICAL_URL = orig
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestKmsKeyReadsTheLegacyAlgorithmField(t *testing.T) {
	var key KmsKey
	if err := key.UnmarshalJSON([]byte(`{"id":"k","encryptionAlgorithm":"aes-256-gcm"}`)); err != nil || key.Algorithm != "aes-256-gcm" {
		t.Fatalf("key=%+v err=%v", key, err)
	}
}

// A server or proxy that accepts the connection and never answers must not hang a deploy step.
func TestKmsRequestGivesUpAfterTheTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	orig, origTimeout := config.INFISICAL_URL, kmsRequestTimeout
	config.INFISICAL_URL, kmsRequestTimeout = srv.URL+"/api", 100*time.Millisecond
	t.Cleanup(func() { config.INFISICAL_URL, kmsRequestTimeout = orig, origTimeout })

	_, err := CallKmsEncrypt(resty.New().SetRetryCount(3), "9b1d2c3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e", "ZGF0YQ==")
	if err == nil || !strings.Contains(err.Error(), "didn't answer within") {
		t.Fatalf("err = %v", err)
	}
}

// Data that was empty decrypts to an empty plaintext, which is a result; a missing plaintext isn't.
func TestKmsDecryptAcceptsAnEmptyPlaintext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"plaintext":""}`))
	}))
	t.Cleanup(srv.Close)
	orig := config.INFISICAL_URL
	config.INFISICAL_URL = srv.URL + "/api"
	t.Cleanup(func() { config.INFISICAL_URL = orig })
	if plaintext, err := CallKmsDecrypt(resty.New(), "9b1d2c3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e", "Y2lwaGVy"); err != nil || plaintext != "" {
		t.Fatalf("plaintext=%q err=%v", plaintext, err)
	}
}

// A request that times out is a KmsTimeoutError, so the command can say how to check the key.
func TestKmsRequestThatTimesOutIsATimeoutError(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	orig, origTimeout := config.INFISICAL_URL, kmsRequestTimeout
	config.INFISICAL_URL, kmsRequestTimeout = srv.URL+"/api", 100*time.Millisecond
	t.Cleanup(func() { config.INFISICAL_URL, kmsRequestTimeout = orig, origTimeout })
	_, err := CallRotateKmsKey(resty.New(), "9b1d2c3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e")
	var timeout *KmsTimeoutError
	if !errors.As(err, &timeout) || timeout.Timeout != kmsRequestTimeout {
		t.Fatalf("err = %v", err)
	}
}

// An answer for another key is refused, so a command never acts on a key the user didn't name.
func TestKmsGetKeyRefusesAnAnswerForAnotherKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"key":{"id":"0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d","projectId":"p","name":"other"}}`))
	}))
	t.Cleanup(srv.Close)
	orig := config.INFISICAL_URL
	config.INFISICAL_URL = srv.URL + "/api"
	t.Cleanup(func() { config.INFISICAL_URL = orig })
	if _, err := CallGetKmsKey(resty.New(), "9b1d2c3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e"); err == nil || !strings.Contains(err.Error(), "another key") {
		t.Fatalf("err = %v", err)
	}
}
