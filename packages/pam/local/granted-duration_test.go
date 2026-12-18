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

func certExpiringAt(t *testing.T, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: notAfter.Add(-24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestGrantedDuration(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC).Truncate(time.Second)
	certFor := func(d time.Duration) string { return certExpiringAt(t, now.Add(d+sessionCertClockSkew)) }

	cases := []struct {
		name      string
		response  api.PAMAccessResponse
		requested string
		want      string
	}{
		{"capped by the server", api.PAMAccessResponse{GatewayClientCertificate: certFor(time.Hour)}, "12h", "1h0m0s"},
		{"granted in full", api.PAMAccessResponse{GatewayClientCertificate: certFor(12 * time.Hour)}, "12h", "12h"},
		{"capped by under a minute", api.PAMAccessResponse{GatewayClientCertificate: certFor(time.Minute)}, "90s", "1m0s"},
		{"issued a few seconds ago", api.PAMAccessResponse{GatewayClientCertificate: certFor(time.Hour - 5*time.Second)}, "1h", "1h"},
		{"relay certificate only", api.PAMAccessResponse{RelayClientCertificate: certFor(30 * time.Minute)}, "2h", "30m0s"},
		{"no certificate", api.PAMAccessResponse{}, "12h", "12h"},
		{"unreadable certificate", api.PAMAccessResponse{GatewayClientCertificate: "not a cert"}, "12h", "12h"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := grantedDuration(&tc.response, tc.requested, now); got != tc.want {
				t.Fatalf("grantedDuration() = %q, want %q", got, tc.want)
			}
		})
	}
}
