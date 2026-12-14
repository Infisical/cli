package gatewayv2

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseKeyRef(t *testing.T) {
	key, err := parseKeyRef("release-key", "0a1B")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if key.Label != "release-key" || !bytes.Equal(key.ID, []byte{0x0a, 0x1b}) {
		t.Fatalf("unexpected key ref: %+v", key)
	}

	key, err = parseKeyRef("release-key", "")
	if err != nil || len(key.ID) != 0 {
		t.Fatalf("an empty key ID must match by label only, got %+v, %v", key, err)
	}

	for _, tc := range []struct{ label, id string }{
		{"release-key", "zz"},
		{"release-key", "abc"},
		{"release-key", strings.Repeat("ab", maxKeyIDBytes+1)},
		{strings.Repeat("a", maxKeyLabelLen+1), ""},
	} {
		_, err := parseKeyRef(tc.label, tc.id)
		var p11Err *Pkcs11Error
		if !errors.As(err, &p11Err) || p11Err.Code != Pkcs11ErrBadRequest {
			t.Fatalf("expected bad_request for label len %d id %q, got %v", len(tc.label), tc.id, err)
		}
	}
}

type noopPkcs11Module struct {
	signCalled  *bool
	signContext *[]byte
	signErr     error
}

func (noopPkcs11Module) Test(string, []byte) (SlotInfo, error) { return SlotInfo{}, nil }
func (noopPkcs11Module) GenerateKeyPair(string, []byte, string, string) (GeneratedKey, error) {
	return GeneratedKey{}, nil
}
func (noopPkcs11Module) GetPublicKey(string, []byte, KeyRef) ([]byte, error) { return nil, nil }
func (m noopPkcs11Module) Sign(_ string, _ []byte, _ KeyRef, _ string, _ []byte, context []byte, _ bool, _ crypto.PublicKey) (SignResult, error) {
	if m.signCalled != nil {
		*m.signCalled = true
	}
	if m.signContext != nil {
		*m.signContext = context
	}
	return SignResult{}, m.signErr
}
func (noopPkcs11Module) FindPrivateKeys(string, []byte, string) ([]KeyInfo, error) { return nil, nil }
func (noopPkcs11Module) SupportsMlDsa() bool                                       { return false }
func (noopPkcs11Module) Finalize() error                                           { return nil }

func TestBadRequestKeepsItsMessage(t *testing.T) {
	body := strings.NewReader(`{"slotLabel":"slot","pin":"1234","params":{"keyLabel":"release-key","mechanism":"CKM_SHA256_RSA_PKCS","data":""}}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/sign", body)
	rec := httptest.NewRecorder()
	servePkcs11Mux(noopPkcs11Module{}, newPkcs11BodyBudget()).ServeHTTP(rec, req)

	var resp pkcs11ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rec.Code != http.StatusBadRequest || resp.Error.Code != Pkcs11ErrBadRequest || resp.Error.Message != "data is empty" {
		t.Fatalf("unexpected response %d %+v", rec.Code, resp.Error)
	}
}

func TestSignRejectsMalformedPublicKeyBeforeSigning(t *testing.T) {
	body := strings.NewReader(`{"slotLabel":"slot","pin":"1234","params":{"keyLabel":"release-key","mechanism":"CKM_SHA256_RSA_PKCS","data":"ZGF0YQ==","publicKey":"bm90IGEga2V5"}}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/sign", body)
	rec := httptest.NewRecorder()
	signCalled := false
	servePkcs11Mux(noopPkcs11Module{signCalled: &signCalled}, newPkcs11BodyBudget()).ServeHTTP(rec, req)

	var resp pkcs11ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if signCalled {
		t.Fatal("the HSM was asked to sign despite a malformed publicKey")
	}
	if rec.Code != http.StatusBadRequest || resp.Error.Code != Pkcs11ErrBadRequest {
		t.Fatalf("unexpected response %d %+v", rec.Code, resp.Error)
	}
}

func serveSign(t *testing.T, module Pkcs11Module, params string) (int, pkcs11ErrorResponse) {
	t.Helper()
	body := strings.NewReader(`{"slotLabel":"slot","pin":"1234","params":` + params + `}`)
	rec := httptest.NewRecorder()
	servePkcs11Mux(module, newPkcs11BodyBudget()).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sign", body))
	var resp pkcs11ErrorResponse
	if rec.Code != http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
	}
	return rec.Code, resp
}

func TestSignPassesTheContextToTheModule(t *testing.T) {
	var context []byte
	code, _ := serveSign(t, noopPkcs11Module{signContext: &context}, `{"keyLabel":"ca-key","mechanism":"CKM_ML_DSA","data":"ZGF0YQ==","context":"Q09NUFNJRw=="}`)
	if code != http.StatusOK || string(context) != "COMPSIG" {
		t.Fatalf("expected the decoded context to reach the module, got %d %q", code, context)
	}
}

func TestSignWithoutContextPassesNone(t *testing.T) {
	context := []byte("unset")
	code, _ := serveSign(t, noopPkcs11Module{signContext: &context}, `{"keyLabel":"ca-key","mechanism":"CKM_ML_DSA","data":"ZGF0YQ=="}`)
	if code != http.StatusOK || len(context) != 0 {
		t.Fatalf("an absent context must reach the module empty, got %d %q", code, context)
	}
}

func TestSignRejectsInvalidContext(t *testing.T) {
	for _, tc := range []struct{ name, params, message string }{
		{"bad base64", `{"keyLabel":"ca-key","mechanism":"CKM_ML_DSA","data":"ZGF0YQ==","context":"not base64!"}`, "context is not valid base64"},
		{"too long", `{"keyLabel":"ca-key","mechanism":"CKM_ML_DSA","data":"ZGF0YQ==","context":"` + base64.StdEncoding.EncodeToString(make([]byte, maxContextBytes+1)) + `"}`, "context is longer than 255 bytes"},
	} {
		signCalled := false
		code, resp := serveSign(t, noopPkcs11Module{signCalled: &signCalled}, tc.params)
		if signCalled || code != http.StatusBadRequest || resp.Error.Message != tc.message {
			t.Fatalf("%s: unexpected response %d %+v (signed: %v)", tc.name, code, resp.Error, signCalled)
		}
	}
}

func TestSignKeepsTheMechanismInvalidMessage(t *testing.T) {
	message := "The HSM does not support the requested signing parameters, such as an ML-DSA signing context"
	module := noopPkcs11Module{signErr: &Pkcs11Error{Code: Pkcs11ErrMechanismInvalid, Message: message}}
	code, resp := serveSign(t, module, `{"keyLabel":"ca-key","mechanism":"CKM_ML_DSA","data":"ZGF0YQ==","context":"Q09NUFNJRw=="}`)
	if code != http.StatusBadRequest || resp.Error.Message != message {
		t.Fatalf("expected the mechanism_invalid message to reach the caller, got %d %+v", code, resp.Error)
	}
}

func TestRequestsWaitForTheBodyBudget(t *testing.T) {
	budget := newPkcs11BodyBudget()
	if !budget.TryAcquire(maxPkcs11InFlightBodyBytes) {
		t.Fatal("the budget must start empty")
	}
	body := `{"slotLabel":"slot","pin":"1234","params":{"keyLabel":"release-key","mechanism":"CKM_SHA256_RSA_PKCS","data":"ZGF0YQ=="}}`
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest(http.MethodPost, "/v1/sign", strings.NewReader(body)).WithContext(ctx)
	rec := httptest.NewRecorder()
	signCalled := false
	servePkcs11Mux(noopPkcs11Module{signCalled: &signCalled}, budget).ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable || signCalled {
		t.Fatalf("a request over the in-flight budget must be refused before signing, got %d (signed=%v)", rec.Code, signCalled)
	}

	budget.Release(maxPkcs11InFlightBodyBytes)
	rec = httptest.NewRecorder()
	servePkcs11Mux(noopPkcs11Module{signCalled: &signCalled}, budget).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sign", strings.NewReader(body)))
	if rec.Code != http.StatusOK || !signCalled {
		t.Fatalf("a request within the budget must be served, got %d", rec.Code)
	}
}
