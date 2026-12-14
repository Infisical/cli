package diagnostics

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"strings"
	"syscall"

	"github.com/Infisical/infisical-merge/packages/api"
	"golang.org/x/crypto/ssh"
)

type FailureKind string

const (
	FailureKindDNS              FailureKind = "dns"
	FailureKindTCPRefused       FailureKind = "tcp_refused"
	FailureKindTCPTimeout       FailureKind = "tcp_timeout"
	FailureKindTLSUntrusted     FailureKind = "tls_untrusted"
	FailureKindCertExpired      FailureKind = "cert_expired"
	FailureKindProxy            FailureKind = "proxy"
	FailureKindSSHAuth          FailureKind = "ssh_auth"
	FailureKindClockSkew        FailureKind = "clock_skew"
	FailureKindConnectionClosed FailureKind = "connection_closed"
	FailureKindHTTPStatus       FailureKind = "http_status"
	FailureKindUnknown          FailureKind = "unknown"
)

func Classify(err error) FailureKind {
	if err == nil {
		return ""
	}

	var invalidCert x509.CertificateInvalidError
	if errors.As(err, &invalidCert) && invalidCert.Reason == x509.Expired {
		return FailureKindCertExpired
	}

	// net/http prefixes every failure to reach a proxy with "proxyconnect".
	if strings.Contains(err.Error(), "proxyconnect") {
		return FailureKindProxy
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return FailureKindTCPTimeout
		}
		return FailureKindDNS
	}

	var unknownAuthority x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	var verifyErr *tls.CertificateVerificationError
	if errors.As(err, &unknownAuthority) || errors.As(err, &hostnameErr) || errors.As(err, &verifyErr) || errors.As(err, &invalidCert) {
		return FailureKindTLSUntrusted
	}

	if errors.Is(err, syscall.ECONNREFUSED) {
		return FailureKindTCPRefused
	}

	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return FailureKindTCPTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return FailureKindTCPTimeout
	}

	var sshAuthErr *ssh.ServerAuthError
	if errors.As(err, &sshAuthErr) {
		return FailureKindSSHAuth
	}

	var apiErr *api.APIError
	if errors.As(err, &apiErr) {
		return FailureKindHTTPStatus
	}

	message := err.Error()
	switch {
	case strings.Contains(message, "unable to authenticate"), strings.Contains(message, "host key"):
		return FailureKindSSHAuth
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, net.ErrClosed), strings.Contains(message, "EOF"), strings.Contains(message, "closed the connection"):
		return FailureKindConnectionClosed
	}

	return FailureKindUnknown
}
