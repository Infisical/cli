package certscan

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"slices"
)

const (
	// The pool budget counts a certificate once however many secrets hold it, so the chains that point into
	// the pool need a bound of their own or they could outgrow any response limit.
	maxKubernetesChainBytes      = 2 * 1024 * 1024
	kubernetesChainOverheadBytes = 32
	kubernetesChainIndexBytes    = 8
	// The platform refuses a response with more chains than this for one secret, which would cost the whole scan.
	maxKubernetesChainsPerSecret = 10
)

type KubernetesScopeStatus string

const (
	// The only status that says every secret in the scope was listed.
	KubernetesScopeOK        KubernetesScopeStatus = "ok"
	KubernetesScopePartial   KubernetesScopeStatus = "partial"
	KubernetesScopeForbidden KubernetesScopeStatus = "forbidden"
	KubernetesScopeFailed    KubernetesScopeStatus = "failed"
	KubernetesScopeSkipped   KubernetesScopeStatus = "skipped"
)

type KubernetesCluster struct {
	ID string `json:"id"`
}

type KubernetesSecretResult struct {
	Namespace string       `json:"namespace"`
	Name      string       `json:"name"`
	Status    FileStatus   `json:"status"`
	Chains    []StoreChain `json:"chains"`
}

// Namespace is empty for the scope that lists every namespace.
type KubernetesScope struct {
	Namespace string                `json:"namespace"`
	Status    KubernetesScopeStatus `json:"status"`
}

type KubernetesScanResponse struct {
	Cluster         KubernetesCluster        `json:"cluster"`
	Pool            [][]byte                 `json:"pool"`
	Secrets         []KubernetesSecretResult `json:"secrets"`
	Scopes          []KubernetesScope        `json:"scopes"`
	TruncatedReason TruncatedReason          `json:"truncatedReason,omitempty"`
}

type KubernetesResultBuilder struct {
	pool        storeResultBuilder
	secrets     []KubernetesSecretResult
	chainBytes  int
	chainBudget int
}

func NewKubernetesResultBuilder(poolBudget int) *KubernetesResultBuilder {
	return newKubernetesResultBuilder(poolBudget, maxKubernetesChainBytes)
}

func newKubernetesResultBuilder(poolBudget, chainBudget int) *KubernetesResultBuilder {
	return &KubernetesResultBuilder{
		pool:        storeResultBuilder{pool: [][]byte{}, indexOf: map[string]int{}, budget: poolBudget},
		secrets:     []KubernetesSecretResult{},
		chainBudget: chainBudget,
	}
}

// AddSecret takes tls.crt and ca.crt as the API returns them, base64 encoded. It reports false and records
// nothing when the secret does not fit the response budget.
func (b *KubernetesResultBuilder) AddSecret(namespace, name, tlsCrt, caCrt string) bool {
	status, chains := kubernetesSecretChains(tlsCrt, caCrt)

	chainBytes := 0
	var certs []*x509.Certificate
	for _, chain := range chains {
		chainBytes += kubernetesChainOverheadBytes + kubernetesChainIndexBytes*len(chain.certs)
		certs = append(certs, chain.certs...)
	}
	if b.chainBytes+chainBytes > b.chainBudget {
		return false
	}
	if _, ok := b.pool.add(dedupeCertificates(certs)); !ok {
		return false
	}
	b.chainBytes += chainBytes

	result := KubernetesSecretResult{Namespace: namespace, Name: name, Status: status, Chains: make([]StoreChain, 0, len(chains))}
	for _, chain := range chains {
		indexes := make([]int, 0, len(chain.certs))
		for _, c := range chain.certs {
			indexes = append(indexes, b.pool.indexOf[string(c.Raw)])
		}
		result.Chains = append(result.Chains, StoreChain{Kind: chain.kind, Indexes: indexes})
	}
	b.secrets = append(b.secrets, result)
	return true
}

func (b *KubernetesResultBuilder) Pool() [][]byte {
	return b.pool.pool
}

func (b *KubernetesResultBuilder) Secrets() []KubernetesSecretResult {
	return b.secrets
}

type kubernetesChain struct {
	kind  ChainKind
	certs []*x509.Certificate
}

func kubernetesSecretChains(tlsCrt, caCrt string) (FileStatus, []kubernetesChain) {
	if tlsCrt == "" {
		return StatusNoCertificates, nil
	}
	bundle, err := base64.StdEncoding.DecodeString(tlsCrt)
	if err != nil {
		return StatusParseError, nil
	}
	// An empty tls.crt is a secret waiting for its certificate; anything else that holds none is unreadable.
	if len(bytes.TrimSpace(bundle)) == 0 {
		return StatusNoCertificates, nil
	}
	certs := parseCertificateBlocks(bundle)
	if len(certs) == 0 {
		return StatusParseError, nil
	}

	var issuers []*x509.Certificate
	if caBundle, err := base64.StdEncoding.DecodeString(caCrt); err == nil {
		issuers = parseCertificateBlocks(caBundle)
	}
	return StatusOK, buildKubernetesChains(certs, issuers)
}

func parseCertificateBlocks(data []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return certs
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			certs = append(certs, cert)
		}
	}
}

// buildKubernetesChains starts one chain at every bottom certificate: one in tls.crt that no other certificate in
// tls.crt names as its issuer. A tls.crt certificate that no chain passes through, such as a second copy of an
// intermediate cross-signed by another root, then starts a chain of its own, so every certificate in tls.crt is
// returned, as buildChains does for files. The ca.crt certificates only complete chains and never start one.
func buildKubernetesChains(bundle, issuers []*x509.Certificate) []kubernetesChain {
	bundle = dedupeCertificates(bundle)
	// The bundle comes first, so it keeps its indexes and wins over a ca.crt copy of the same certificate.
	pool := dedupeCertificates(slices.Concat(bundle, issuers))

	bySubject := make(map[string][]int, len(bundle))
	for i, c := range bundle {
		bySubject[string(c.RawSubject)] = append(bySubject[string(c.RawSubject)], i)
	}
	isIssuer := make([]bool, len(bundle))
	for _, c := range bundle {
		// A chain ends at a self-issued certificate, so one never has an issuer among the others.
		if isSelfIssued(c) {
			continue
		}
		for _, i := range bySubject[string(c.RawIssuer)] {
			if keyIDsAllowIssuer(c, bundle[i]) {
				isIssuer[i] = true
			}
		}
	}

	used := make(map[int]bool, len(pool))
	var chains []kubernetesChain
	for i := range bundle {
		if !isIssuer[i] && len(chains) < maxKubernetesChainsPerSecret {
			chains = append(chains, kubernetesChainFrom(i, pool, used))
		}
	}
	// Also covers certificates that only issue one another, which leave no bottom.
	for i := range bundle {
		if !used[i] && len(chains) < maxKubernetesChainsPerSecret {
			chains = append(chains, kubernetesChainFrom(i, pool, used))
		}
	}
	return chains
}

// Mirrors the key identifier rule in findIssuer, so a bottom is exactly a certificate no chain can pass through.
func keyIDsAllowIssuer(cert, issuer *x509.Certificate) bool {
	return len(cert.AuthorityKeyId) == 0 || len(issuer.SubjectKeyId) == 0 || bytes.Equal(cert.AuthorityKeyId, issuer.SubjectKeyId)
}

// Marks every certificate the chain includes in used.
func kubernetesChainFrom(start int, pool []*x509.Certificate, used map[int]bool) kubernetesChain {
	current := pool[start]
	chain := kubernetesChain{kind: ChainKindLeaf, certs: []*x509.Certificate{current}}
	if isCACert(current) {
		chain.kind = ChainKindCA
	}
	used[start] = true
	visited := map[int]bool{start: true}
	for !isSelfIssued(current) && len(chain.certs) < maxChainLength {
		next := findIssuer(current, pool, visited)
		if next == -1 {
			break
		}
		visited[next] = true
		used[next] = true
		current = pool[next]
		chain.certs = append(chain.certs, current)
	}
	return chain
}
