package pam

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
)

func certValidFor(t *testing.T, notBefore, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: notBefore, NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func ptr[T any](v T) *T { return &v }

func TestGrantedDuration(t *testing.T) {
	issued := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	skewed := func(d time.Duration) string {
		return certValidFor(t, issued.Add(-sessionCertClockSkew), issued.Add(d+sessionCertClockSkew))
	}
	unskewed := func(d time.Duration) string { return certValidFor(t, issued, issued.Add(d)) }

	cases := []struct {
		name      string
		response  api.PAMAccessResponse
		requested time.Duration
		clientNow time.Time
		want      time.Duration
	}{
		{"capped by the server", api.PAMAccessResponse{GatewayClientCertificate: skewed(time.Hour)}, 12 * time.Hour, issued, time.Hour},
		{"granted in full", api.PAMAccessResponse{GatewayClientCertificate: skewed(12 * time.Hour)}, 12 * time.Hour, issued, 12 * time.Hour},
		{"capped by under a minute", api.PAMAccessResponse{GatewayClientCertificate: skewed(time.Minute)}, 90 * time.Second, issued, time.Minute},
		{"client clock 3m fast", api.PAMAccessResponse{GatewayClientCertificate: skewed(time.Hour)}, time.Hour, issued.Add(3 * time.Minute), time.Hour},
		{"client clock 10m slow", api.PAMAccessResponse{GatewayClientCertificate: skewed(time.Hour)}, 12 * time.Hour, issued.Add(-10 * time.Minute), time.Hour},
		{"client clock 2m slow, server time known", api.PAMAccessResponse{GatewayClientCertificate: skewed(time.Hour), ServerTime: issued}, 12 * time.Hour, issued.Add(-2 * time.Minute), time.Hour},
		{"server before skewed certificates, server time known", api.PAMAccessResponse{GatewayClientCertificate: unskewed(time.Hour), ServerTime: issued}, 12 * time.Hour, issued.Add(-2 * time.Minute), time.Hour},
		{"server before skewed certificates, full grant", api.PAMAccessResponse{GatewayClientCertificate: unskewed(time.Hour)}, time.Hour, issued.Add(2 * time.Second), time.Hour},
		{"server before skewed certificates, capped", api.PAMAccessResponse{GatewayClientCertificate: unskewed(time.Hour)}, 12 * time.Hour, issued.Add(2 * time.Second), time.Hour},
		{"relay certificate only", api.PAMAccessResponse{RelayClientCertificate: skewed(30 * time.Minute)}, 2 * time.Hour, issued, 30 * time.Minute},
		{"gateway certificate wins over relay", api.PAMAccessResponse{GatewayClientCertificate: skewed(10 * time.Minute), RelayClientCertificate: skewed(30 * time.Minute)}, 2 * time.Hour, issued, 10 * time.Minute},
		{"no certificate", api.PAMAccessResponse{}, 12 * time.Hour, issued, 12 * time.Hour},
		{"server says the granted duration", api.PAMAccessResponse{GatewayClientCertificate: skewed(time.Hour), SessionDurationMs: ptr(int64(90_000))}, 12 * time.Hour, issued.Add(-2 * time.Minute), 90 * time.Second},
		{"server grants the full duration", api.PAMAccessResponse{SessionDurationMs: ptr(int64(time.Hour / time.Millisecond))}, time.Hour, issued, time.Hour},
		{"unreadable certificate", api.PAMAccessResponse{GatewayClientCertificate: "not a cert"}, 12 * time.Hour, issued, 12 * time.Hour},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := GrantedDuration(&tc.response, tc.requested, tc.clientNow); got != tc.want {
				t.Fatalf("GrantedDuration() = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestGatewayEndedSession(t *testing.T) {
	expiry := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		hangup int64
		want   bool
	}{
		{"no hangup", 0, false},
		{"hangup just before the grant ends", expiry.Add(-time.Second).UnixNano(), true},
		{"hangup after the grant ends", expiry.Add(time.Second).UnixNano(), true},
		{"hangup well before the grant ends", expiry.Add(-time.Minute).UnixNano(), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := gatewayEndedSession(tc.hangup, expiry); got != tc.want {
				t.Fatalf("gatewayEndedSession() = %v, want %v", got, tc.want)
			}
		})
	}
}
