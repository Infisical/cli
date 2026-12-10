package certscan

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"slices"

	"github.com/rs/zerolog/log"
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
	// One signature budget for the whole scan, as for certificate stores; past it, issuers match by name and key ID.
	signaturesLeft int
}

func NewKubernetesResultBuilder(poolBudget int) *KubernetesResultBuilder {
	return newKubernetesResultBuilder(poolBudget, maxKubernetesChainBytes)
}

func newKubernetesResultBuilder(poolBudget, chainBudget int) *KubernetesResultBuilder {
	return &KubernetesResultBuilder{
		pool:           storeResultBuilder{pool: [][]byte{}, indexOf: map[string]int{}, budget: poolBudget},
		secrets:        []KubernetesSecretResult{},
		chainBudget:    chainBudget,
		signaturesLeft: maxSignatureChecks,
	}
}

// AddSecret takes tls.crt and ca.crt as the API returns them, base64 encoded. It reports false and records
// nothing when the secret does not fit the response budget. Once ctx is done, issuers match by name and key ID.
func (b *KubernetesResultBuilder) AddSecret(ctx context.Context, namespace, name, tlsCrt, caCrt string) bool {
	// A checker per secret, so its cache lets go of the secret's certificates once the secret is recorded.
	checker := newSignatureChecker(b.signaturesLeft)
	checker.ctx = ctx
	budget := newCertificateParseBudget()
	status, chains := kubernetesSecretChains(tlsCrt, caCrt, checker, budget)
	b.signaturesLeft = checker.remaining
	// The secret's name and namespace come from the API server's response, which can put anything in them, the scan's
	// token included, so the warning leaves them out.
	if budget.skipped > 0 {
		log.Warn().Int("skipped", budget.skipped).
			Msg("certscan: skipped certificates in a Kubernetes TLS secret that are over the parsing limits")
	}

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

const (
	// Far above any real certificate, including post-quantum ones, while bounding what one parse can allocate.
	maxKubernetesCertificateBytes = 128 * 1024
	maxKubernetesParsedEntries    = 10000
	// Certificate bytes one secret may hand to the parser, whether or not it parses them: several times a full public
	// CA bundle.
	maxKubernetesParsedBytes = 512 * 1024
)

// certificateParseBudget bounds the memory parsing one secret can take. Go's parser keeps every name, constraint
// and extension a certificate lists, and some (URI names) cost many times their size in the secret. tls.crt is read
// first, so its certificates are parsed before ca.crt spends the budget.
type certificateParseBudget struct {
	bytesLeft   int
	entriesLeft int
	skipped     int
}

func newCertificateParseBudget() *certificateParseBudget {
	return &certificateParseBudget{bytesLeft: maxKubernetesParsedBytes, entriesLeft: maxKubernetesParsedEntries}
}

// admit reports whether a certificate may be parsed, and counts the ones it refuses. It charges the bytes before
// parsing, because Go reads a certificate's extensions before it rejects one, so a refused parse costs as much.
func (b *certificateParseBudget) admit(der []byte) bool {
	if b == nil {
		return true
	}
	if len(der) > maxKubernetesCertificateBytes || len(der) > b.bytesLeft || b.entriesLeft <= 0 {
		b.skipped++
		return false
	}
	b.bytesLeft -= len(der)
	return true
}

func (b *certificateParseBudget) spend(cert *x509.Certificate) {
	if b == nil {
		return
	}
	b.entriesLeft -= len(cert.DNSNames) + len(cert.EmailAddresses) + len(cert.IPAddresses) + len(cert.URIs) +
		len(cert.PermittedDNSDomains) + len(cert.ExcludedDNSDomains) + len(cert.PermittedIPRanges) +
		len(cert.ExcludedIPRanges) + len(cert.PermittedEmailAddresses) + len(cert.ExcludedEmailAddresses) +
		len(cert.PermittedURIDomains) + len(cert.ExcludedURIDomains) + len(cert.CRLDistributionPoints) +
		len(cert.OCSPServer) + len(cert.IssuingCertificateURL) + len(cert.Policies) + len(cert.Extensions)
}

var (
	pemBeginMarker   = []byte("-----BEGIN ")
	pemLineEndMarker = []byte("\n-----END ")
)

// nextPEMBlock decodes the next PEM block. It finds blocks the way pem.Decode does, in one forward pass: the first END
// line, then the last BEGIN before it, which must start the input or a line. So the work stays linear however many
// unmatched BEGIN lines a secret holds, and a BEGIN marker inside a line can't add a certificate the cluster never
// serves. A block with "Key: value" header lines is decoded from a copy without them, because pem.Decode builds a map
// entry for every one, while the cluster's TLS loader still serves the certificate such a block holds.
func (b *certificateParseBudget) nextPEMBlock(data []byte) (*pem.Block, []byte) {
	for {
		end := bytes.Index(data, pemLineEndMarker)
		if end < 0 {
			return nil, nil
		}
		stop := len(data)
		if newline := bytes.IndexByte(data[end+1:], '\n'); newline >= 0 {
			stop = end + 1 + newline + 1
		}
		segment, rest := data[:stop], data[stop:]
		// Like pem.Decode, a search that can't use this END marker resumes just after it, not after its line.
		data = data[end+len(pemLineEndMarker):]

		begin := bytes.LastIndex(segment[:end], pemBeginMarker)
		if begin < 0 || (begin > 0 && segment[begin-1] != '\n') {
			continue
		}
		block := segment[begin:]
		// pem.Decode checks the type line before any header, and skips a block whose type line doesn't end in "-----".
		typeLine, _, _ := bytes.Cut(block[len(pemBeginMarker):], []byte{'\n'})
		if !bytes.HasSuffix(bytes.TrimRight(bytes.TrimSuffix(typeLine, []byte{'\r'}), " \t"), []byte("-----")) {
			continue
		}
		if body := pemHeadersEnd(block); body > 0 {
			switch {
			// pem.Decode gives up on the rest of the input when the header lines run past this END marker, as they do
			// when the END line itself reads as a header.
			case begin+body > end+len(pemLineEndMarker):
				return nil, nil
			// It skips a block whose header lines run into its END line, and reads the next one.
			case begin+body > end:
				continue
			}
			block = slices.Concat(block[:bytes.IndexByte(block, '\n')+1], block[body:])
		}
		if decoded, _ := pem.Decode(block); decoded != nil {
			return decoded, rest
		}
	}
}

// pemHeadersEnd returns where the header lines after a block's BEGIN line end, as pem.Decode reads them: at the first
// line without a colon. It returns 0 for a block without any.
func pemHeadersEnd(block []byte) int {
	lineEnd := bytes.IndexByte(block, '\n')
	if lineEnd < 0 {
		return 0
	}
	offset := lineEnd + 1
	for offset < len(block) {
		line := block[offset:]
		if newline := bytes.IndexByte(line, '\n'); newline >= 0 {
			line = line[:newline+1]
		}
		if bytes.IndexByte(line, ':') < 0 {
			break
		}
		offset += len(line)
	}
	if offset == lineEnd+1 {
		return 0
	}
	return offset
}

type kubernetesChain struct {
	kind  ChainKind
	certs []*x509.Certificate
}

func kubernetesSecretChains(tlsCrt, caCrt string, checker *signatureChecker, budget *certificateParseBudget) (FileStatus, []kubernetesChain) {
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
	read := readPEMCertificates(bundle, false, budget)
	// The first certificate is the one the secret's key belongs to, so a later one must not stand in for it.
	if len(read.certs) == 0 || read.firstUnread {
		return StatusParseError, nil
	}
	certs := read.certs

	var issuers []*x509.Certificate
	if caBundle, err := base64.StdEncoding.DecodeString(caCrt); err == nil {
		issuers = readPEMCertificates(caBundle, false, budget).certs
	}
	return StatusOK, buildKubernetesChains(certs, issuers, checker)
}

// buildKubernetesChains starts one chain at every bottom certificate: one in tls.crt that no other certificate in
// tls.crt or ca.crt names as its issuer. Looking in ca.crt too keeps a root in tls.crt, whose intermediate is only
// in ca.crt, inside the leaf's chain instead of starting a second one. A tls.crt certificate that no chain passes
// through, such as a second copy of an intermediate cross-signed by another root, then starts a chain of its own,
// so every certificate in tls.crt is returned, as buildChains does for files. The ca.crt certificates only
// complete chains and never start one.
func buildKubernetesChains(bundle, issuers []*x509.Certificate, checker *signatureChecker) []kubernetesChain {
	bundle = dedupeCertificates(bundle)
	// The bundle comes first, so it keeps its indexes and wins over a ca.crt copy of the same certificate.
	pool := dedupeCertificates(slices.Concat(bundle, issuers))
	isIssuer := markKubernetesIssuers(bundle, pool)

	used := make(map[int]bool, len(pool))
	var chains []kubernetesChain
	for i := range bundle {
		if !isIssuer[i] && len(chains) < maxKubernetesChainsPerSecret {
			chains = append(chains, kubernetesChainFrom(i, pool, used, checker))
		}
	}
	// Also covers certificates that only issue one another, which leave no bottom.
	for i := range bundle {
		if !used[i] && len(chains) < maxKubernetesChainsPerSecret {
			chains = append(chains, kubernetesChainFrom(i, pool, used, checker))
		}
	}
	// The first certificate in tls.crt is the one the secret's key belongs to, so the chain limit never leaves it out:
	// when no chain reached it, its own chain takes the place of the last one.
	if len(bundle) > 0 && !used[0] {
		if len(chains) == maxKubernetesChainsPerSecret {
			chains = chains[:len(chains)-1]
		}
		chains = append(chains, kubernetesChainFrom(0, pool, used, checker))
	}
	return chains
}

type subjectKeyID struct{ subject, keyID string }

// markKubernetesIssuers reports which tls.crt certificates a certificate in the pool names as its issuer, by the key
// identifier rule in findIssuer: a missing key identifier on either side matches on the name alone. Each group of
// certificates is marked once, so the work stays linear however many certificates name the same issuer.
func markKubernetesIssuers(bundle, pool []*x509.Certificate) []bool {
	bySubject := map[string][]int{}
	bySubjectKeyID := map[subjectKeyID][]int{}
	withoutKeyID := map[string][]int{}
	for i, c := range bundle {
		subject := string(c.RawSubject)
		bySubject[subject] = append(bySubject[subject], i)
		if len(c.SubjectKeyId) == 0 {
			withoutKeyID[subject] = append(withoutKeyID[subject], i)
		} else {
			key := subjectKeyID{subject, string(c.SubjectKeyId)}
			bySubjectKeyID[key] = append(bySubjectKeyID[key], i)
		}
	}

	isIssuer := make([]bool, len(bundle))
	mark := func(indexes []int) {
		for _, i := range indexes {
			isIssuer[i] = true
		}
	}
	markedSubjects := map[string]bool{}
	markedWithoutKeyID := map[string]bool{}
	markedKeyIDs := map[subjectKeyID]bool{}
	for _, c := range pool {
		// A chain ends at a self-issued certificate, so one never has an issuer among the others.
		if isSelfIssued(c) {
			continue
		}
		subject := string(c.RawIssuer)
		if len(c.AuthorityKeyId) == 0 {
			if !markedSubjects[subject] {
				markedSubjects[subject] = true
				mark(bySubject[subject])
			}
			continue
		}
		if key := (subjectKeyID{subject, string(c.AuthorityKeyId)}); !markedKeyIDs[key] {
			markedKeyIDs[key] = true
			mark(bySubjectKeyID[key])
		}
		if !markedWithoutKeyID[subject] {
			markedWithoutKeyID[subject] = true
			mark(withoutKeyID[subject])
		}
	}
	return isIssuer
}

func kubernetesChainFrom(start int, pool []*x509.Certificate, used map[int]bool, checker *signatureChecker) kubernetesChain {
	chain := kubernetesChain{kind: ChainKindLeaf}
	if isCACert(pool[start]) {
		chain.kind = ChainKindCA
	}
	for _, idx := range walkIssuers(start, pool, used, checker) {
		chain.certs = append(chain.certs, pool[idx])
	}
	return chain
}
