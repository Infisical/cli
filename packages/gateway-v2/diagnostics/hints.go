package diagnostics

type hop string

const (
	hopDNS                hop = "dns"
	hopTCP                hop = "tcp"
	hopTLS                hop = "tls"
	hopSSH                hop = "ssh"
	hopAPI                hop = "api"
	hopGatewayToInfisical hop = "gateway_to_infisical"
	hopGatewayToRelay     hop = "gateway_to_relay"
)

var hints = map[FailureKind]string{
	FailureKindDNS:              "The name does not resolve from this host. Check the DNS servers this host uses, and the spelling of the domain.",
	FailureKindTCPRefused:       "The host answered but nothing accepts connections on that port. Check the address and port, and that the service is running.",
	FailureKindTCPTimeout:       "Nothing answered in time. A firewall or security group is probably dropping outbound traffic to this port.",
	FailureKindTLSUntrusted:     "The certificate presented is not trusted. A TLS-inspecting proxy is the usual cause: allowlist the host in the proxy, or add its CA to this host's trust store.",
	FailureKindCertExpired:      "A certificate has expired. Check this host's clock, then restart the gateway so it fetches new certificates.",
	FailureKindProxy:            "The HTTP proxy could not be reached or refused the request. Check HTTPS_PROXY and NO_PROXY.",
	FailureKindSSHAuth:          "The relay refused the gateway's credentials. Restart the gateway so it fetches new relay credentials, and check this host's clock.",
	FailureKindClockSkew:        "Certificates are time-bound, so a wrong clock breaks authentication. Enable NTP on this host.",
	FailureKindConnectionClosed: "The connection was closed by the other side or by something in between. A proxy or firewall that closes long-lived connections is a common cause.",
	FailureKindHTTPStatus:       "Something answered with an HTTP error. Check that the domain points at your Infisical instance.",
}

func hintFor(kind FailureKind, h hop) string {
	switch {
	case (h == hopTLS || h == hopAPI) && kind == FailureKindCertExpired:
		return "Infisical's certificate has expired, or this host's clock is wrong. Check this host's clock first."
	case h == hopGatewayToRelay && kind == FailureKindTCPTimeout:
		return "The gateway cannot reach the relay. Allow outbound TCP from this host to the relay's SSH port (2222 by default)."
	case h == hopGatewayToRelay && kind == FailureKindTCPRefused:
		return "The relay host is up but not accepting connections on its SSH port. Check that the relay is running."
	}
	return hints[kind]
}
