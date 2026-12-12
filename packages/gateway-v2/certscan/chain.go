package certscan

import (
	"bytes"
	"crypto/x509"
)

const maxChainLength = 10

func isCACert(c *x509.Certificate) bool {
	if c.BasicConstraintsValid && !c.IsCA {
		return false
	}
	if len(c.DNSNames) > 0 || len(c.IPAddresses) > 0 {
		return false
	}
	if c.BasicConstraintsValid {
		return true
	}
	return isSelfIssued(c) && c.KeyUsage&x509.KeyUsageCertSign != 0
}

func isSelfIssued(c *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, c.RawSubject)
}

func dedupeCertificates(certs []*x509.Certificate) []*x509.Certificate {
	seen := make(map[string]bool, len(certs))
	out := make([]*x509.Certificate, 0, len(certs))
	for _, c := range certs {
		key := string(c.Raw)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, c)
	}
	return out
}

// With a checker, a candidate must also have signed cert, so a certificate that only copies an issuer's name and key
// ID is never taken for it; a nil checker matches on names and key IDs alone.
func findIssuer(cert *x509.Certificate, pool []*x509.Certificate, visited map[int]bool, checker *signatureChecker) int {
	match := -1
	for i, candidate := range pool {
		if visited[i] || candidate == cert || !bytes.Equal(candidate.RawSubject, cert.RawIssuer) {
			continue
		}
		keyIDsMatch := len(cert.AuthorityKeyId) > 0 && len(candidate.SubjectKeyId) > 0
		if keyIDsMatch && !bytes.Equal(cert.AuthorityKeyId, candidate.SubjectKeyId) {
			continue
		}
		if checker != nil {
			if ok, _ := checker.signedBy(cert, candidate); !ok {
				continue
			}
		}
		if keyIDsMatch {
			return i
		}
		if match == -1 {
			match = i
		}
	}
	return match
}

// walkIssuers returns the pool indexes of the chain that starts at start, each followed by its issuer, and marks every
// one of them in used.
func walkIssuers(start int, pool []*x509.Certificate, used map[int]bool, checker *signatureChecker) []int {
	chain := []int{start}
	used[start] = true
	visited := map[int]bool{start: true}
	current := pool[start]
	for !endsChain(current, checker) && len(chain) < maxChainLength {
		next := findIssuer(current, pool, visited, checker)
		if next == -1 {
			break
		}
		visited[next] = true
		used[next] = true
		chain = append(chain, next)
		current = pool[next]
	}
	return chain
}

// With a checker, only a verified self-signature ends a chain, as in a certificate store, because a self-issued
// certificate can be signed by a previous CA key during a rollover. Without one, a self-issued certificate ends it.
func endsChain(c *x509.Certificate, checker *signatureChecker) bool {
	if checker == nil {
		return isSelfIssued(c)
	}
	return checker.isSelfSigned(c)
}

func buildChains(certs []*x509.Certificate) []Chain {
	pool := dedupeCertificates(certs)
	used := make(map[int]bool, len(pool))
	var chains []Chain

	for i, cert := range pool {
		if isCACert(cert) {
			continue
		}
		chain := Chain{Kind: ChainKindLeaf}
		for _, idx := range walkIssuers(i, pool, used, nil) {
			chain.Certificates = append(chain.Certificates, pool[idx].Raw)
		}
		chains = append(chains, chain)
	}

	for i, cert := range pool {
		if used[i] {
			continue
		}
		chains = append(chains, Chain{Kind: ChainKindCA, Certificates: [][]byte{cert.Raw}})
	}
	return chains
}

func chainFromOrdered(certs []*x509.Certificate) []Chain {
	certs = dedupeCertificates(certs)
	if len(certs) == 0 {
		return nil
	}
	chain := Chain{Kind: ChainKindLeaf}
	for _, c := range certs {
		chain.Certificates = append(chain.Certificates, c.Raw)
	}
	return []Chain{chain}
}
