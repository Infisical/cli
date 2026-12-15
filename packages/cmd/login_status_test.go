package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/config"
	"github.com/Infisical/infisical-merge/packages/models"
	"github.com/Infisical/infisical-merge/packages/util"
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/spf13/cobra"
)

func TestFormatExpiry(t *testing.T) {
	now := time.Now()

	cases := []struct {
		name       string
		expiresAt  time.Time
		wantPrefix string
		wantExact  string
	}{
		{
			name:      "already expired",
			expiresAt: now.Add(-1 * time.Minute),
			wantExact: "expired",
		},
		{
			name:      "exactly at now is expired",
			expiresAt: now,
			wantExact: "expired",
		},
		{
			name:       "minutes only",
			expiresAt:  now.Add(15*time.Minute + 30*time.Second),
			wantPrefix: "15m",
		},
		{
			name:       "hours and minutes",
			expiresAt:  now.Add(5*time.Hour + 30*time.Minute),
			wantPrefix: "5h ",
		},
		{
			name:       "days and hours",
			expiresAt:  now.Add(50*time.Hour + 30*time.Second),
			wantPrefix: "2d ",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatExpiry(tc.expiresAt)
			if tc.wantExact != "" {
				if got != tc.wantExact {
					t.Errorf("formatExpiry(%v) = %q, want %q", tc.expiresAt, got, tc.wantExact)
				}
				return
			}
			if !strings.HasPrefix(got, tc.wantPrefix) {
				t.Errorf("formatExpiry(%v) = %q, want prefix %q", tc.expiresAt, got, tc.wantPrefix)
			}
		})
	}
}

func TestParseLoginJWTClaims(t *testing.T) {
	t.Run("happy path with org and sub-org", func(t *testing.T) {
		exp := time.Now().Add(time.Hour).Unix()
		token := makeUnsignedJWT(t, map[string]any{
			"organizationId":    "org-1",
			"subOrganizationId": "sub-1",
			"exp":               exp,
		})

		claims, err := parseLoginJWTClaims(token)
		if err != nil {
			t.Fatalf("parseLoginJWTClaims: unexpected error: %v", err)
		}
		if claims.OrganizationID != "org-1" {
			t.Errorf("OrganizationID = %q, want %q", claims.OrganizationID, "org-1")
		}
		if claims.SubOrganizationID != "sub-1" {
			t.Errorf("SubOrganizationID = %q, want %q", claims.SubOrganizationID, "sub-1")
		}
		if claims.ExpiresAt == nil || claims.ExpiresAt.Unix() != exp {
			t.Errorf("ExpiresAt = %v, want unix %d", claims.ExpiresAt, exp)
		}
	})

	t.Run("machine identity claims parse", func(t *testing.T) {
		exp := time.Now().Add(time.Hour).Unix()
		token := makeUnsignedJWT(t, map[string]any{
			"identityId":   "id-123",
			"identityName": "my-ci-bot",
			"authMethod":   "universal-auth",
			"orgId":        "org-1",
			"exp":          exp,
		})

		claims, err := parseLoginJWTClaims(token)
		if err != nil {
			t.Fatalf("parseLoginJWTClaims: unexpected error: %v", err)
		}
		if claims.IdentityID != "id-123" {
			t.Errorf("IdentityID = %q, want %q", claims.IdentityID, "id-123")
		}
		if claims.IdentityName != "my-ci-bot" {
			t.Errorf("IdentityName = %q, want %q", claims.IdentityName, "my-ci-bot")
		}
		if claims.AuthMethod != "universal-auth" {
			t.Errorf("AuthMethod = %q, want %q", claims.AuthMethod, "universal-auth")
		}
		if claims.OrgID != "org-1" {
			t.Errorf("OrgID = %q, want %q", claims.OrgID, "org-1")
		}
	})

	t.Run("token without organization claims still parses", func(t *testing.T) {
		token := makeUnsignedJWT(t, map[string]any{
			"exp": time.Now().Add(time.Hour).Unix(),
		})
		claims, err := parseLoginJWTClaims(token)
		if err != nil {
			t.Fatalf("parseLoginJWTClaims: unexpected error: %v", err)
		}
		if claims.OrganizationID != "" {
			t.Errorf("OrganizationID = %q, want empty", claims.OrganizationID)
		}
		if claims.SubOrganizationID != "" {
			t.Errorf("SubOrganizationID = %q, want empty", claims.SubOrganizationID)
		}
	})

	t.Run("malformed token returns error", func(t *testing.T) {
		if _, err := parseLoginJWTClaims("not-a-jwt"); err == nil {
			t.Errorf("parseLoginJWTClaims(%q) = nil error, want error", "not-a-jwt")
		}
	})

	t.Run("non-base64 payload returns error", func(t *testing.T) {
		if _, err := parseLoginJWTClaims("aaa.!!!.ccc"); err == nil {
			t.Errorf("parseLoginJWTClaims with bad payload = nil error, want error")
		}
	})
}

func TestDetectMachineIdentityEnvToken(t *testing.T) {
	t.Run("no env var set", func(t *testing.T) {
		t.Setenv(util.INFISICAL_TOKEN_NAME, "")

		if _, _, ok := detectMachineIdentityEnvToken(); ok {
			t.Errorf("detectMachineIdentityEnvToken() = ok, want !ok when no env var set")
		}
	})

	t.Run("returns INFISICAL_TOKEN when set", func(t *testing.T) {
		t.Setenv(util.INFISICAL_TOKEN_NAME, "st.abc.def")

		token, source, ok := detectMachineIdentityEnvToken()
		if !ok {
			t.Fatalf("detectMachineIdentityEnvToken() = !ok, want ok")
		}
		if token != "st.abc.def" {
			t.Errorf("token = %q, want %q", token, "st.abc.def")
		}
		if !strings.Contains(source, util.INFISICAL_TOKEN_NAME) {
			t.Errorf("source = %q, want it to contain %q", source, util.INFISICAL_TOKEN_NAME)
		}
	})

	t.Run("whitespace-only env value is ignored", func(t *testing.T) {
		t.Setenv(util.INFISICAL_TOKEN_NAME, "   ")

		if _, _, ok := detectMachineIdentityEnvToken(); ok {
			t.Errorf("detectMachineIdentityEnvToken() = ok for whitespace-only value, want !ok")
		}
	})
}

func TestContextStatus(t *testing.T) {
	cases := []struct {
		name string
		ctx  loginStatusContext
		want string
	}{
		{
			name: "user not expired, no verification",
			ctx:  loginStatusContext{kind: principalKindUser},
			want: statusAuthenticated,
		},
		{
			name: "locally expired user trumps backend",
			ctx: loginStatusContext{
				kind:         principalKindUser,
				loggedInUser: util.LoggedInUserDetails{LoginExpired: true},
				verification: verificationResult{state: verifyStateVerified},
			},
			want: statusExpired,
		},
		{
			name: "machine identity locally expired",
			ctx: loginStatusContext{
				kind: principalKindMachineIdentity,
				claims: loginTokenClaims{
					RegisteredClaims: jwt.RegisteredClaims{
						ExpiresAt: jwt.NewNumericDate(time.Now().Add(-1 * time.Minute)),
					},
				},
			},
			want: statusExpired,
		},
		{
			name: "backend rejected downgrades to rejected",
			ctx: loginStatusContext{
				kind:         principalKindUser,
				verification: verificationResult{state: verifyStateRejected},
			},
			want: statusRejected,
		},
		{
			name: "unknown verification stays authenticated",
			ctx: loginStatusContext{
				kind:         principalKindUser,
				verification: verificationResult{state: verifyStateUnknown},
			},
			want: statusAuthenticated,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := contextStatus(tc.ctx); got != tc.want {
				t.Errorf("contextStatus = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestVerifySession_NoToken(t *testing.T) {
	got := verifySession(loginStatusContext{kind: principalKindUser})
	if got.state != verifyStateSkipped {
		t.Errorf("verifySession no-token = %q, want %q", got.state, verifyStateSkipped)
	}
}

func TestVerifySession_LocallyExpiredSkipsCall(t *testing.T) {
	var hit int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hit, 1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	ctx := loginStatusContext{
		kind:         principalKindUser,
		rawToken:     "tok",
		domain:       server.URL,
		loggedInUser: util.LoggedInUserDetails{LoginExpired: true},
	}
	got := verifySession(ctx)
	if got.state != verifyStateSkipped {
		t.Errorf("verifySession locally-expired = %q, want %q", got.state, verifyStateSkipped)
	}
	if atomic.LoadInt32(&hit) != 0 {
		t.Errorf("verifySession hit server %d times for locally-expired ctx, want 0", hit)
	}
}

func TestPerformVerification(t *testing.T) {
	cases := []struct {
		name       string
		statusCode int
		path       string
		method     string
		want       string
	}{
		{name: "user 200 verified", statusCode: http.StatusOK, path: "/api/v1/auth/checkAuth", method: http.MethodPost, want: verifyStateVerified},
		{name: "user 401 rejected", statusCode: http.StatusUnauthorized, path: "/api/v1/auth/checkAuth", method: http.MethodPost, want: verifyStateRejected},
		{name: "user 403 rejected", statusCode: http.StatusForbidden, path: "/api/v1/auth/checkAuth", method: http.MethodPost, want: verifyStateRejected},
		{name: "user 500 unknown", statusCode: http.StatusInternalServerError, path: "/api/v1/auth/checkAuth", method: http.MethodPost, want: verifyStateUnknown},
		{name: "machine identity 200 verified", statusCode: http.StatusOK, path: "/api/v1/identities/details", method: http.MethodGet, want: verifyStateVerified},
		{name: "machine identity 401 rejected", statusCode: http.StatusUnauthorized, path: "/api/v1/identities/details", method: http.MethodGet, want: verifyStateRejected},
		{name: "machine identity 403 rejected", statusCode: http.StatusForbidden, path: "/api/v1/identities/details", method: http.MethodGet, want: verifyStateRejected},
		{name: "service token 200 verified", statusCode: http.StatusOK, path: "/api/v2/service-token", method: http.MethodGet, want: verifyStateVerified},
		{name: "service token 401 rejected", statusCode: http.StatusUnauthorized, path: "/api/v2/service-token", method: http.MethodGet, want: verifyStateRejected},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotPath, gotMethod, gotAuth string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath = r.URL.Path
				gotMethod = r.Method
				gotAuth = r.Header.Get("Authorization")
				w.WriteHeader(tc.statusCode)
			}))
			t.Cleanup(server.Close)

			got := performVerification("tok-abc", server.URL, tc.path, tc.method)
			if got.state != tc.want {
				t.Errorf("performVerification state = %q, want %q (detail=%q)", got.state, tc.want, got.reason)
			}
			if gotPath != tc.path {
				t.Errorf("server saw path %q, want %q", gotPath, tc.path)
			}
			if gotMethod != tc.method {
				t.Errorf("server saw method %q, want %q", gotMethod, tc.method)
			}
			if gotAuth != "Bearer tok-abc" {
				t.Errorf("server saw Authorization %q, want %q", gotAuth, "Bearer tok-abc")
			}
		})
	}
}

func TestPerformVerification_NetworkError(t *testing.T) {
	// Close the server immediately so dialing fails.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	server.Close()

	got := performVerification("tok", server.URL, "/api/v1/auth/checkAuth", http.MethodPost)
	if got.state != verifyStateUnknown {
		t.Errorf("performVerification network-error state = %q, want %q", got.state, verifyStateUnknown)
	}
}

func TestClassifyToken(t *testing.T) {
	exp := time.Now().Add(time.Hour).Unix()

	t.Run("service token prefix", func(t *testing.T) {
		kind, _, err := classifyToken("st.abc.def")
		if err != nil {
			t.Fatalf("classifyToken: unexpected error: %v", err)
		}
		if kind != principalKindServiceToken {
			t.Errorf("kind = %q, want %q", kind, principalKindServiceToken)
		}
	})

	t.Run("identity access token routes to machine identity", func(t *testing.T) {
		token := makeUnsignedJWT(t, map[string]any{
			"authTokenType": authTokenTypeIdentityAccess,
			"identityId":    "id-1",
			"exp":           exp,
		})
		kind, claims, err := classifyToken(token)
		if err != nil {
			t.Fatalf("classifyToken: unexpected error: %v", err)
		}
		if kind != principalKindMachineIdentity {
			t.Errorf("kind = %q, want %q", kind, principalKindMachineIdentity)
		}
		if claims.IdentityID != "id-1" {
			t.Errorf("claims.IdentityID = %q, want %q", claims.IdentityID, "id-1")
		}
	})

	t.Run("user access token routes to user even without keyring", func(t *testing.T) {
		token := makeUnsignedJWT(t, map[string]any{
			"authTokenType":  authTokenTypeAccess,
			"userId":         "u-1",
			"organizationId": "org-1",
			"exp":            exp,
		})
		kind, claims, err := classifyToken(token)
		if err != nil {
			t.Fatalf("classifyToken: unexpected error: %v", err)
		}
		if kind != principalKindUser {
			t.Errorf("kind = %q, want %q (user JWT misclassified)", kind, principalKindUser)
		}
		if claims.OrganizationID != "org-1" {
			t.Errorf("claims.OrganizationID = %q, want %q", claims.OrganizationID, "org-1")
		}
	})

	t.Run("unsupported authTokenType returns error", func(t *testing.T) {
		token := makeUnsignedJWT(t, map[string]any{
			"authTokenType": "refreshToken",
			"userId":        "u-1",
			"exp":           exp,
		})
		_, _, err := classifyToken(token)
		if err == nil {
			t.Fatalf("classifyToken: expected error for refresh token, got nil")
		}
	})

	t.Run("legacy JWT with identityId falls back to machine identity", func(t *testing.T) {
		token := makeUnsignedJWT(t, map[string]any{
			"identityId": "id-1",
			"exp":        exp,
		})
		kind, _, err := classifyToken(token)
		if err != nil {
			t.Fatalf("classifyToken: unexpected error: %v", err)
		}
		if kind != principalKindMachineIdentity {
			t.Errorf("kind = %q, want %q", kind, principalKindMachineIdentity)
		}
	})

	t.Run("legacy JWT with userId falls back to user", func(t *testing.T) {
		token := makeUnsignedJWT(t, map[string]any{
			"userId": "u-1",
			"exp":    exp,
		})
		kind, _, err := classifyToken(token)
		if err != nil {
			t.Fatalf("classifyToken: unexpected error: %v", err)
		}
		if kind != principalKindUser {
			t.Errorf("kind = %q, want %q", kind, principalKindUser)
		}
	})

	t.Run("malformed JWT returns parse error", func(t *testing.T) {
		_, _, err := classifyToken("not-a-jwt")
		if err == nil {
			t.Fatalf("classifyToken: expected parse error, got nil")
		}
	})
}

func TestBuildContextFromToken(t *testing.T) {
	t.Run("user JWT via --token verifies against auth/checkAuth", func(t *testing.T) {
		token := makeUnsignedJWT(t, map[string]any{
			"authTokenType": authTokenTypeAccess,
			"userId":        "u-1",
			"exp":           time.Now().Add(time.Hour).Unix(),
		})
		ctx, err := buildContextFromToken(token, "--token flag", "https://example.test")
		if err != nil {
			t.Fatalf("buildContextFromToken: unexpected error: %v", err)
		}
		if ctx.kind != principalKindUser {
			t.Fatalf("ctx.kind = %q, want %q", ctx.kind, principalKindUser)
		}
		if ctx.tokenSource != "--token flag" {
			t.Errorf("ctx.tokenSource = %q, want %q", ctx.tokenSource, "--token flag")
		}
		if ctx.loggedInUser.IsUserLoggedIn {
			t.Errorf("ctx.loggedInUser.IsUserLoggedIn = true, want false (no keyring session)")
		}
	})

	t.Run("unsupported token type surfaces error", func(t *testing.T) {
		token := makeUnsignedJWT(t, map[string]any{
			"authTokenType": "mfaToken",
			"exp":           time.Now().Add(time.Hour).Unix(),
		})
		if _, err := buildContextFromToken(token, "--token flag", "https://example.test"); err == nil {
			t.Errorf("buildContextFromToken: expected error for mfaToken, got nil")
		}
	})
}

func makeUnsignedJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	headerJSON, _ := json.Marshal(map[string]string{"alg": "none", "typ": "JWT"})
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(headerJSON) + "." + enc.EncodeToString(payloadJSON) + "."
}

func TestBuildSessionJSON_UserIncludesProfile(t *testing.T) {
	ctx := loginStatusContext{
		kind: principalKindUser,
		loggedInUser: util.LoggedInUserDetails{
			ProfileName:      "globex",
			ProfileSource:    util.ProfileSourceFlag,
			OrganizationName: "Globex",
		},
	}

	session := buildSessionJSON(ctx)
	if session.Profile != "globex" || session.ProfileSource != util.ProfileSourceFlag {
		t.Fatalf("profile fields missing from JSON: %+v", session)
	}
	if session.OrganizationName != "Globex" {
		t.Fatalf("organization name missing from JSON: %+v", session)
	}

	machine := buildSessionJSON(loginStatusContext{kind: principalKindMachineIdentity})
	if machine.Profile != "" || machine.ProfileSource != "" {
		t.Fatalf("machine identity sessions have no profile: %+v", machine)
	}
}

func TestProfileLine(t *testing.T) {
	withSource := profileLine(util.LoggedInUserDetails{ProfileName: "globex", ProfileSource: util.ProfileSourceEnv})
	if withSource != "globex (via INFISICAL_PROFILE environment variable)" {
		t.Fatalf("unexpected profile line %q", withSource)
	}
	if got := profileLine(util.LoggedInUserDetails{ProfileName: "globex"}); got != "globex" {
		t.Fatalf("expected the bare name without a source, got %q", got)
	}
}

func TestUserOrgNames(t *testing.T) {
	root := loginStatusContext{
		kind:         principalKindUser,
		loggedInUser: util.LoggedInUserDetails{OrganizationName: "Acme"},
		claims:       loginTokenClaims{OrganizationID: "root-1"},
	}
	if rootName, subName := userOrgNames(root); rootName != "Acme" || subName != "" {
		t.Fatalf("root session: got %q, %q", rootName, subName)
	}

	sub := loginStatusContext{
		kind:         principalKindUser,
		loggedInUser: util.LoggedInUserDetails{OrganizationName: "Acme / Research"},
		claims:       loginTokenClaims{OrganizationID: "root-1", SubOrganizationID: "sub-1"},
	}
	if rootName, subName := userOrgNames(sub); rootName != "Acme" || subName != "Research" {
		t.Fatalf("sub-organization session: got %q, %q", rootName, subName)
	}
	if got := organizationLineFor(sub); got != "Acme (root-1)" {
		t.Fatalf("organization line = %q", got)
	}
	if got := subOrganizationLineFor(sub); got != "Research (sub-1)" {
		t.Fatalf("sub-organization line = %q", got)
	}

	// A sub-organization session whose recorded name is not split cannot be
	// attributed to either id, so only the ids are shown.
	unsplit := sub
	unsplit.loggedInUser.OrganizationName = "Research"
	if got := organizationLineFor(unsplit); got != "root-1" {
		t.Fatalf("organization line without a split name = %q", got)
	}
}

func captureLoginStatusOutput(t *testing.T) (*bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	oldStdout, oldStderr := util.GetStdoutWriter, util.GetStderrWriter
	util.GetStdoutWriter = func() io.Writer { return &stdout }
	util.GetStderrWriter = func() io.Writer { return &stderr }
	t.Cleanup(func() { util.GetStdoutWriter, util.GetStderrWriter = oldStdout, oldStderr })
	return &stdout, &stderr
}

func testKeyringError() error {
	return fmt.Errorf("%w: failed to fetch credentials from keyring because [err=exit status 36]", util.ErrKeyringUnavailable)
}

func testMachineIdentityToken(t *testing.T) string {
	t.Helper()
	return makeUnsignedJWT(t, map[string]any{
		"authTokenType": authTokenTypeIdentityAccess,
		"identityId":    "identity-1",
		"identityName":  "ci-bot",
		"exp":           time.Now().Add(time.Hour).Unix(),
	})
}

func testLoggedInUser(t *testing.T) util.LoggedInUserDetails {
	t.Helper()
	return util.LoggedInUserDetails{
		IsUserLoggedIn: true,
		ProfileName:    "default",
		UserCredentials: models.UserCredentials{
			Email: "admin@example.test",
			JTWToken: makeUnsignedJWT(t, map[string]any{
				"authTokenType": authTokenTypeAccess,
				"userId":        "user-1",
				"exp":           time.Now().Add(time.Hour).Unix(),
			}),
		},
	}
}

func machineIdentityContext(t *testing.T) loginStatusContext {
	t.Helper()
	ctx, err := buildContextFromToken(testMachineIdentityToken(t), "INFISICAL_TOKEN environment variable", "https://example.test")
	if err != nil {
		t.Fatalf("buildContextFromToken: unexpected error: %v", err)
	}
	return ctx
}

func TestAppendUserSession(t *testing.T) {
	t.Run("keyring failure is a warning when another session exists", func(t *testing.T) {
		keyringErr := testKeyringError()
		sessions, warnings, err := appendUserSession([]loginStatusContext{machineIdentityContext(t)}, util.LoggedInUserDetails{}, keyringErr, "https://example.test")
		if err != nil {
			t.Fatalf("appendUserSession: unexpected error: %v", err)
		}
		if len(sessions) != 1 || sessions[0].kind != principalKindMachineIdentity {
			t.Fatalf("sessions = %+v, want only the machine identity session", sessions)
		}
		if len(warnings) != 1 || !strings.Contains(warnings[0], keyringErr.Error()) {
			t.Errorf("warnings = %q, want one containing %q", warnings, keyringErr.Error())
		}
	})

	t.Run("keyring failure stays fatal without another session", func(t *testing.T) {
		keyringErr := testKeyringError()
		sessions, warnings, err := appendUserSession(nil, util.LoggedInUserDetails{}, keyringErr, "https://example.test")
		if !errors.Is(err, util.ErrKeyringUnavailable) {
			t.Fatalf("appendUserSession error = %v, want %v", err, util.ErrKeyringUnavailable)
		}
		if len(sessions) != 0 || len(warnings) != 0 {
			t.Errorf("sessions = %+v, warnings = %q, want neither", sessions, warnings)
		}
	})

	for _, sentinel := range []error{util.ErrProfileNotFound, util.ErrProfileDomainMismatch, util.ErrOrgSelection} {
		t.Run(fmt.Sprintf("%v stays fatal with another session", sentinel), func(t *testing.T) {
			readErr := fmt.Errorf("%w: details", sentinel)
			_, warnings, err := appendUserSession([]loginStatusContext{machineIdentityContext(t)}, util.LoggedInUserDetails{}, readErr, "https://example.test")
			if !errors.Is(err, sentinel) {
				t.Fatalf("appendUserSession error = %v, want %v", err, sentinel)
			}
			if len(warnings) != 0 {
				t.Errorf("warnings = %q, want none", warnings)
			}
		})
	}

	t.Run("not logged in is not an error", func(t *testing.T) {
		sessions, warnings, err := appendUserSession(nil, util.LoggedInUserDetails{}, util.ErrUserNotLoggedIn, "https://example.test")
		if err != nil {
			t.Fatalf("appendUserSession: unexpected error: %v", err)
		}
		if len(sessions) != 0 || len(warnings) != 0 {
			t.Errorf("sessions = %+v, warnings = %q, want neither", sessions, warnings)
		}
	})

	t.Run("keeps both the environment token and the user session", func(t *testing.T) {
		sessions, warnings, err := appendUserSession([]loginStatusContext{machineIdentityContext(t)}, testLoggedInUser(t), nil, "https://example.test")
		if err != nil {
			t.Fatalf("appendUserSession: unexpected error: %v", err)
		}
		if len(sessions) != 2 || sessions[0].kind != principalKindMachineIdentity || sessions[1].kind != principalKindUser {
			t.Fatalf("sessions = %+v, want the machine identity then the user session", sessions)
		}
		if len(warnings) != 0 {
			t.Errorf("warnings = %q, want none", warnings)
		}
	})
}

// runLoginStatusForTest runs `login status` against a local server that
// accepts every token, with the saved user session replaced by loadDetails.
func runLoginStatusForTest(t *testing.T, jsonOutput bool, envToken string, loadDetails func(bool) (util.LoggedInUserDetails, error)) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	oldURL, oldLoad := config.INFISICAL_URL, loadLoggedInUserDetails
	config.INFISICAL_URL = server.URL + "/api"
	loadLoggedInUserDetails = loadDetails
	t.Cleanup(func() { config.INFISICAL_URL, loadLoggedInUserDetails = oldURL, oldLoad })
	t.Setenv(util.INFISICAL_TOKEN_NAME, envToken)

	cmd := &cobra.Command{}
	cmd.Flags().Bool("json", jsonOutput, "")
	cmd.Flags().String("token", "", "")
	runLoginStatus(cmd, nil)
}

func TestRunLoginStatus(t *testing.T) {
	keyringFailure := func(bool) (util.LoggedInUserDetails, error) {
		return util.LoggedInUserDetails{}, testKeyringError()
	}

	t.Run("keyring failure still reports the environment token", func(t *testing.T) {
		stdout, stderr := captureLoginStatusOutput(t)
		runLoginStatusForTest(t, false, testMachineIdentityToken(t), keyringFailure)

		if !strings.Contains(stdout.String(), "Authenticated as") || !strings.Contains(stdout.String(), "ci-bot") {
			t.Errorf("stdout = %q, want the machine identity status", stdout.String())
		}
		if !strings.Contains(stderr.String(), "exit status 36") {
			t.Errorf("stderr = %q, want the keyring warning", stderr.String())
		}
		if strings.Contains(stdout.String(), "exit status 36") {
			t.Errorf("stdout = %q, want the warning kept off stdout", stdout.String())
		}
	})

	t.Run("keyring failure is in the JSON output", func(t *testing.T) {
		stdout, _ := captureLoginStatusOutput(t)
		runLoginStatusForTest(t, true, testMachineIdentityToken(t), keyringFailure)

		var out loginStatusJSONOutput
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatalf("stdout is not JSON: %v\n%s", err, stdout.String())
		}
		if len(out.Sessions) != 1 || out.Sessions[0].PrincipalType != principalKindMachineIdentity {
			t.Errorf("sessions = %+v, want only the machine identity session", out.Sessions)
		}
		if len(out.Warnings) != 1 || !strings.Contains(out.Warnings[0], "exit status 36") {
			t.Errorf("warnings = %q, want the keyring warning", out.Warnings)
		}
	})

	t.Run("reports the environment token and the user session", func(t *testing.T) {
		stdout, stderr := captureLoginStatusOutput(t)
		runLoginStatusForTest(t, true, testMachineIdentityToken(t), func(bool) (util.LoggedInUserDetails, error) {
			return testLoggedInUser(t), nil
		})

		var out loginStatusJSONOutput
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatalf("stdout is not JSON: %v\n%s", err, stdout.String())
		}
		if len(out.Sessions) != 2 {
			t.Fatalf("sessions = %+v, want two", out.Sessions)
		}
		for _, s := range out.Sessions {
			if s.Status != statusAuthenticated {
				t.Errorf("session %s status = %q, want %q", s.PrincipalType, s.Status, statusAuthenticated)
			}
		}
		if out.Sessions[0].PrincipalType != principalKindMachineIdentity || out.Sessions[1].PrincipalType != principalKindUser {
			t.Errorf("sessions = %+v, want the machine identity then the user session", out.Sessions)
		}
		if len(out.Warnings) != 0 || stderr.Len() != 0 {
			t.Errorf("warnings = %q, stderr = %q, want neither", out.Warnings, stderr.String())
		}
	})
}

// TestRunLoginStatusFatal runs the failing cases in a child process, because
// runLoginStatus exits the process on them.
func TestRunLoginStatusFatal(t *testing.T) {
	cases := map[string]struct {
		envToken bool
		readErr  error
	}{
		"keyring failure without another session": {readErr: testKeyringError()},
		"missing profile with an environment token": {
			envToken: true,
			readErr:  fmt.Errorf("%w: profile 'prodd' (selected via --profile flag) does not exist", util.ErrProfileNotFound),
		},
	}

	if name := os.Getenv("LOGIN_STATUS_FATAL_CASE"); name != "" {
		tc := cases[name]
		token := ""
		if tc.envToken {
			token = testMachineIdentityToken(t)
		}
		runLoginStatusForTest(t, false, token, func(bool) (util.LoggedInUserDetails, error) {
			return util.LoggedInUserDetails{}, tc.readErr
		})
		return
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			child := exec.Command(os.Args[0], "-test.run=^TestRunLoginStatusFatal$")
			child.Env = append(os.Environ(), "LOGIN_STATUS_FATAL_CASE="+name)
			var stdout, stderr bytes.Buffer
			child.Stdout, child.Stderr = &stdout, &stderr
			err := child.Run()

			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("exit = %v, want exit status 1\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.readErr.Error()) {
				t.Errorf("stderr = %q, want the error %q", stderr.String(), tc.readErr.Error())
			}
			if strings.Contains(stdout.String(), "Authenticated as") {
				t.Errorf("stdout = %q, want no session reported", stdout.String())
			}
		})
	}
}
