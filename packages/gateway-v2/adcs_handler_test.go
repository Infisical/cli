package gatewayv2

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Infisical/infisical-merge/packages/gateway-v2/adcs"
)

func serveAdcsTestRequest(t *testing.T, path, body string) (*httptest.ResponseRecorder, adcsErrorResponse) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), adcsCAHostContextKey{}, "ca01.corp.example.com"))
	rec := httptest.NewRecorder()
	serveAdcsMux().ServeHTTP(rec, req)
	var parsed adcsErrorResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &parsed)
	return rec, parsed
}

func TestAdcsRejectsCredentialsItCannotHonour(t *testing.T) {
	cases := []struct {
		name, body, message string
	}{
		{"unknown method", `{"username":"svc-pki","password":"pw","authMethod":"negotiate"}`, "Unsupported authentication method"},
		{"kerberos without realm", `{"username":"svc-pki","password":"pw","authMethod":"kerberos"}`, "Realm is required for Kerberos"},
	}
	for _, tc := range cases {
		for _, path := range []string{"/v1/test", "/v1/discover-ca", "/v1/revoke"} {
			t.Run(tc.name+" "+path, func(t *testing.T) {
				rec, parsed := serveAdcsTestRequest(t, path, tc.body)
				if rec.Code != http.StatusBadRequest || parsed.Error.Message != tc.message {
					t.Fatalf("got %d %q, want 400 %q", rec.Code, parsed.Error.Message, tc.message)
				}
			})
		}
	}
}

func TestWriteKerberosError(t *testing.T) {
	rec := httptest.NewRecorder()
	krbErr := &adcs.KerberosError{Code: adcs.KerberosCodeSPNUnknown, Details: map[string]any{"spn": "host/10.0.4.20"}}
	if !writeKerberosError(rec, fmt.Errorf("%w: %w", adcs.ErrConnect, krbErr)) {
		t.Fatal("wrapped KerberosError not recognised")
	}
	var parsed adcsErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusBadGateway || parsed.Error.Code != adcs.KerberosCodeSPNUnknown || parsed.Error.Details["spn"] != "host/10.0.4.20" {
		t.Fatalf("got %d %+v", rec.Code, parsed.Error)
	}
	if writeKerberosError(httptest.NewRecorder(), adcs.ErrConnect) {
		t.Fatal("non-Kerberos error must fall through to the generic message")
	}
}

func TestWriteNTLMRefusedError(t *testing.T) {
	rec := httptest.NewRecorder()
	if !writeNTLMRefusedError(rec, fmt.Errorf("%w: %w", adcs.ErrConnect, fmt.Errorf("%w: bind: invalid checksum", adcs.ErrNTLMRefused))) {
		t.Fatal("wrapped ErrNTLMRefused not recognised")
	}
	var parsed adcsErrorResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &parsed)
	if parsed.Error.Code != "ntlm_refused" || parsed.Error.Message != "Failed to connect to the ADCS host" {
		t.Fatalf("got %+v", parsed.Error)
	}
	if writeNTLMRefusedError(httptest.NewRecorder(), adcs.ErrConnect) {
		t.Fatal("other connection errors keep the generic message")
	}
}

// Revoke wraps a failed dial in ErrConnect, so the NTLM refusal has to be picked out first or the handler loses its code.
func TestRevokeErrorKeepsNTLMRefused(t *testing.T) {
	refused := fmt.Errorf("%w: %w", adcs.ErrConnect, fmt.Errorf("%w: bind: invalid checksum", adcs.ErrNTLMRefused))
	if got := revokeError(refused); got != adcs.ErrNTLMRefused {
		t.Fatalf("revokeError(NTLM refused) = %v, want %v", got, adcs.ErrNTLMRefused)
	}
	unreachable := fmt.Errorf("%w: dial tcp 10.0.4.20:135: connect: connection refused", adcs.ErrConnect)
	if got := revokeError(unreachable); got != adcs.ErrConnect {
		t.Fatalf("revokeError(unreachable) = %v, want %v", got, adcs.ErrConnect)
	}
}
