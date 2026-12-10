package certscan

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
)

var pemMarker = []byte("-----BEGIN ")

const (
	asn1SequenceTag    = 0x30
	asn1LongFormLength = 0x80
)

func Parse(data []byte, password *string) ParseResult {
	switch {
	case bytes.HasPrefix(data, jksMagic):
		return parseJKS(data, FormatJKS)
	case bytes.HasPrefix(data, jceksMagic):
		return parseJKS(data, FormatJCEKS)
	case bytes.Contains(data, pemMarker):
		return parsePEM(data)
	default:
		return parseDER(data, password)
	}
}

// trustedCertificateDER returns the certificate that starts a TRUSTED CERTIFICATE block, without the trust settings
// OpenSSL appends to it.
func trustedCertificateDER(block []byte) ([]byte, error) {
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(block, &raw); err != nil {
		return nil, err
	}
	return raw.FullBytes, nil
}

type pemCertificates struct {
	certs               []*x509.Certificate
	sawCertificateBlock bool
	onlyPKCS7           bool
	// The first certificate block was over the parse limits or could not be parsed, so certs[0], if any, came later.
	firstUnread bool
}

// readCertificateBlock returns the certificate in a certificate block, or nil when it is over budget's limits or does
// not parse.
func readCertificateBlock(block *pem.Block, budget *certificateParseBudget) *x509.Certificate {
	der := block.Bytes
	if block.Type == "TRUSTED CERTIFICATE" {
		var err error
		if der, err = trustedCertificateDER(block.Bytes); err != nil {
			return nil
		}
	}
	if !budget.admit(der) {
		return nil
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	budget.spend(cert)
	return cert
}

// readPKCS7 is off for Kubernetes secrets: their certificate fields hold PEM certificates, and a crafted PKCS7 block
// costs parsing time that no response budget counts. A nil budget parses every certificate block.
func readPEMCertificates(data []byte, readPKCS7 bool, budget *certificateParseBudget) pemCertificates {
	read := pemCertificates{onlyPKCS7: true}
	rest := data
	for {
		var block *pem.Block
		if budget != nil {
			block, rest = budget.nextPEMBlock(rest)
		} else {
			block, rest = pem.Decode(rest)
		}
		if block == nil {
			return read
		}
		switch block.Type {
		case "CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE":
			first := !read.sawCertificateBlock
			read.sawCertificateBlock = true
			read.onlyPKCS7 = false
			if cert := readCertificateBlock(block, budget); cert != nil {
				read.certs = append(read.certs, cert)
			} else if first {
				read.firstUnread = true
			}
		case "PKCS7":
			if !readPKCS7 {
				continue
			}
			read.sawCertificateBlock = true
			if p7, err := parsePKCS7(block.Bytes); err == nil {
				read.certs = append(read.certs, p7.Certificates...)
			}
		}
	}
}

func parsePEM(data []byte) ParseResult {
	result := ParseResult{Format: FormatPEM}
	read := readPEMCertificates(data, true, nil)

	if len(read.certs) == 0 {
		if read.sawCertificateBlock {
			result.Status = StatusParseError
			result.Err = "certificate blocks could not be parsed"
			return result
		}
		result.Status = StatusNoCertificates
		return result
	}
	if read.onlyPKCS7 {
		result.Format = FormatPKCS7
	}
	result.Status = StatusOK
	result.Chains = buildChains(read.certs)
	return result
}

func parseDER(data []byte, password *string) ParseResult {
	if cert, err := x509.ParseCertificate(data); err == nil {
		return ParseResult{Format: FormatDER, Status: StatusOK, Chains: buildChains([]*x509.Certificate{cert})}
	}
	if p7, err := parsePKCS7(data); err == nil && len(p7.Certificates) > 0 {
		return ParseResult{Format: FormatPKCS7, Status: StatusOK, Chains: buildChains(p7.Certificates)}
	}
	if len(data) < 2 || data[0] != asn1SequenceTag || data[1]&asn1LongFormLength == 0 {
		return ParseResult{Status: StatusNoCertificates}
	}
	return parsePKCS12(data, password)
}
