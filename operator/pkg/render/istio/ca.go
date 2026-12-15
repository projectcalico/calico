// Copyright (c) 2026 Tigera, Inc. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package istio

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"sort"
	"time"

	corev1 "k8s.io/api/core/v1"

	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
)

const (
	// CACertsSecretName is the Secret istiod reads its signing CA and trust roots from.
	CACertsSecretName = "cacerts"
	// OperatorCASecretName is the Secret in the operator namespace that persists the
	// operator-managed CA across reconciles and Istio CR lifetimes.
	OperatorCASecretName = "tigera-istio-ca"
	// IstioSelfSignedCASecretName is where istiod persists the CA it generates itself.
	IstioSelfSignedCASecretName = "istio-ca-secret"
	// SelfSignedCARetiredAnnotation marks istio-ca-secret once the mesh no
	// longer trusts its root, with the fingerprints of that root, so a Secret
	// istiod writes again with a new root does not read as retired.
	SelfSignedCARetiredAnnotation = "operator.tigera.io/istio-ca-retired"
	// TrustExportConfigMapName publishes this cluster's own roots and trust domain
	// for its peers to read. It is not what this cluster trusts.
	TrustExportConfigMapName = "istio-trust-export"

	// Keys of Istio's plug-in CA layout, used by cacerts and by the operator CA Secret.
	// TrustAnchorMaxBytes bounds one trust anchor's PEM, from the CR or a Secret,
	// so that a few anchors cannot fill istiod's bundle.
	TrustAnchorMaxBytes = 16384

	CACertKey    = "ca-cert.pem"
	CAKeyKey     = "ca-key.pem"
	CertChainKey = "cert-chain.pem"
	RootCertKey  = "root-cert.pem"
	// TrustDomainKey holds the trust domain in the published ConfigMap.
	TrustDomainKey = "trust-domain"

	// CACertsLabel marks a cacerts Secret the operator rendered, so it can be told
	// from one a user made. Its value is the CASource the bundle was built from.
	CACertsLabel = "operator.tigera.io/istio-cacerts"
	// CASecretLabel, set to "true", lets the Istio CR name a Secret as its CA.
	// The operator copies that CA's private key into the Istio namespace, so a
	// Secret holding some other CA's key must not become usable by name alone.
	CASecretLabel = "operator.tigera.io/istio-ca"
	// CACertsHashAnnotation on the istiod pod template rolls istiod when cacerts changes.
	CACertsHashAnnotation = "hash.operator.tigera.io/cacerts"
	// ZTunnelTrustHashAnnotation on the ztunnel pod template rolls ztunnel when
	// the roots it trusts beyond the signers' own change, once istiod serves them.
	ZTunnelTrustHashAnnotation = "hash.operator.tigera.io/istio-trust-anchors"
	// ZTunnelTrustRollPendingAnnotation on cacerts marks a change to those roots
	// that waits for istiod, and ZTunnelTrustRollCountAnnotation counts the
	// ones that settled, so the record survives an operator restart. The ztunnel
	// DaemonSet carries the count its hash stands for, which shows a cacerts
	// that is behind it.
	ZTunnelTrustRollPendingAnnotation = "operator.tigera.io/istio-ztunnel-trust-roll-pending"
	ZTunnelTrustRollCountAnnotation   = "operator.tigera.io/istio-ztunnel-trust-roll-count"

	DefaultTrustDomain = "cluster.local"

	// Nothing renews the operator-managed CA, so it lives as long as the
	// operator's cluster CA.
	operatorCAValidity   = 100 * 365 * 24 * time.Hour
	operatorCANamePrefix = "tigera-operator-istio-ca"

	// tlsRootCertKey holds the roots in the kubernetes.io/tls layout.
	tlsRootCertKey = "ca.crt"

	pemTypeCertificate = "CERTIFICATE"
)

// CASource names where the local CA came from, mirroring the members of
// Istio.spec.certificateAuthority.
type CASource string

const (
	CASourceOperatorManaged CASource = "operatorManaged"
	CASourceSecret          CASource = "secret"
	// CASourceSelfSigned is the CA istiod generated for itself, read from
	// istio-ca-secret; it signs only until a transition away from it switches.
	CASourceSelfSigned CASource = "selfSigned"
	// CASourceUnmanaged is a cacerts Secret the operator did not create.
	CASourceUnmanaged CASource = "unmanaged"
)

// CA is a validated signing CA together with the roots it is trusted through.
type CA struct {
	// CertPEM is the signing certificate and KeyPEM its private key.
	CertPEM []byte
	KeyPEM  []byte
	// Chain is the signing certificate followed by its issuers, ending with a root.
	Chain []*x509.Certificate
	// Roots are the roots the signing certificate chains to. They are what this
	// cluster publishes for its peers.
	Roots []*x509.Certificate
	// ExtraRoots were supplied beside the CA without being on its chain. They stay
	// trusted locally and are never published.
	ExtraRoots []*x509.Certificate
}

// TrustDomain returns the trust domain the Istio CR resolves to.
func TrustDomain(i *operatorv1.Istio) string {
	if i != nil && i.Spec.TrustDomain != nil && *i.Spec.TrustDomain != "" {
		return *i.Spec.TrustDomain
	}
	return DefaultTrustDomain
}

// GenerateCA makes a self-signed root CA for the trust domain.
func GenerateCA(trustDomain string) (*CA, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("generating the CA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generating the CA serial number: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{trustDomain},
			CommonName:   fmt.Sprintf("%s@%d", operatorCANamePrefix, now.Unix()),
		},
		NotBefore:             now,
		NotAfter:              now.Add(operatorCAValidity),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("creating the CA certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encoding the CA key: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parsing the CA certificate: %w", err)
	}
	return &CA{
		CertPEM: EncodeCertificates(cert),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		Chain:   []*x509.Certificate{cert},
		Roots:   []*x509.Certificate{cert},
	}, nil
}

// NotAfter is when the chain stops verifying. An issuer can expire before the
// signing certificate, so it is the earliest expiry along the chain.
func (c *CA) NotAfter() time.Time {
	var notAfter time.Time
	for _, cert := range c.Chain {
		if notAfter.IsZero() || cert.NotAfter.Before(notAfter) {
			notAfter = cert.NotAfter
		}
	}
	return notAfter
}

// SecretData returns the CA in the kubernetes.io/tls layout, trusting only its
// own roots. tls.crt holds the whole chain, signing certificate first.
func (c *CA) SecretData() map[string][]byte {
	return map[string][]byte{
		corev1.TLSCertKey:       EncodeCertificates(c.Chain...),
		corev1.TLSPrivateKeyKey: c.KeyPEM,
		tlsRootCertKey:          ComposeRootBundle(c.Roots),
	}
}

// LoadCA reads a CA from Secret data in Istio's plug-in layout (ca-cert.pem,
// ca-key.pem, cert-chain.pem, root-cert.pem) or the kubernetes.io/tls layout
// (tls.crt, tls.key, ca.crt). It is accepted only when the private key matches
// the certificate, the certificate is a CA and it chains to a root in the
// supplied roots.
func LoadCA(data map[string][]byte) (*CA, error) {
	certKey, keyKey, rootKey := caKeys(data)
	certPEM, keyPEM, rootPEM := data[certKey], data[keyKey], data[rootKey]
	var chainPEM []byte
	if certKey == CACertKey {
		chainPEM = data[CertChainKey]
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 || len(rootPEM) == 0 {
		return nil, fmt.Errorf("expected keys %s, %s and %s (with %s), or %s, %s and %s",
			CACertKey, CAKeyKey, RootCertKey, CertChainKey, corev1.TLSCertKey, corev1.TLSPrivateKeyKey, tlsRootCertKey)
	}

	certs, err := ParseCertificates(certPEM)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", certKey, err)
	}
	cert := certs[0]
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return nil, fmt.Errorf("%s: the certificate is not a CA", certKey)
	}
	// Go's chain verification ignores key usage, but ztunnel does not accept a
	// certificate from a CA that may not sign certificates.
	if cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, fmt.Errorf("%s: the key usage does not allow certificate signing", certKey)
	}
	key, err := parsePrivateKey(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", keyKey, err)
	}
	if !publicKeysEqual(cert.PublicKey, key.Public()) {
		return nil, fmt.Errorf("%s does not match the certificate in %s", keyKey, certKey)
	}
	roots, err := ParseCACertificates(rootPEM)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rootKey, err)
	}

	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	if len(chainPEM) > 0 {
		chain, err := ParseCertificates(chainPEM)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", CertChainKey, err)
		}
		for _, c := range chain {
			intermediates.AddCert(c)
		}
	}
	rootPool := x509.NewCertPool()
	for _, r := range roots {
		rootPool.AddCert(r)
	}
	chains, err := cert.Verify(x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("%s does not chain to a root in %s: %w", certKey, rootKey, err)
	}
	chains = mutualTLSChains(chains)
	if len(chains) == 0 {
		return nil, fmt.Errorf("%s: the extended key usage of the chain does not allow TLS client and server authentication", certKey)
	}
	chains = pathLenAllowsWorkloads(chains)
	if len(chains) == 0 {
		return nil, fmt.Errorf("%s: a path length constraint on an issuer leaves no room for the workload certificates it signs", certKey)
	}

	ca := &CA{CertPEM: EncodeCertificates(cert), KeyPEM: keyPEM, Chain: chains[0]}
	own := map[string]bool{}
	for _, chain := range chains {
		root := chain[len(chain)-1]
		if !own[string(root.Raw)] {
			own[string(root.Raw)] = true
			ca.Roots = append(ca.Roots, root)
		}
	}
	for _, r := range roots {
		if !own[string(r.Raw)] {
			ca.ExtraRoots = append(ca.ExtraRoots, r)
		}
	}
	return ca, nil
}

// CheckTrustDomain issues a throwaway workload certificate for trustDomain and
// verifies it, because a name constraint anywhere on the chain can rule out
// the SPIFFE identities of every workload in the mesh.
func (ca *CA) CheckTrustDomain(trustDomain string) error {
	signer, err := parsePrivateKey(ca.KeyPEM)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	identity := &url.URL{Scheme: "spiffe", Host: trustDomain, Path: "/ns/" + IstioNamespace + "/sa/default"}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{identity},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Chain[0], &key.PublicKey, signer)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	intermediates, roots := x509.NewCertPool(), x509.NewCertPool()
	for _, c := range ca.Chain[:len(ca.Chain)-1] {
		intermediates.AddCert(c)
	}
	for _, r := range ca.Roots {
		roots.AddCert(r)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return fmt.Errorf("a workload certificate for %s does not verify: %w", identity, err)
	}
	return nil
}

// mutualTLSChains keeps the chains on which a workload certificate, a TLS
// client and a TLS server at once, verifies. An extended key usage on the CA or
// an issuer limits what it may sign, and each chain is checked whole because
// one path may allow only server and another only client authentication.
func mutualTLSChains(chains [][]*x509.Certificate) [][]*x509.Certificate {
	var out [][]*x509.Certificate
	for _, chain := range chains {
		ok := true
		for _, c := range chain {
			ok = ok && allowsMutualTLS(c)
		}
		if ok {
			out = append(out, chain)
		}
	}
	return out
}

// pathLenAllowsWorkloads keeps the chains on which a workload certificate
// signed by the CA would verify. Verifying the CA as a leaf counts one CA
// fewer against each issuer's path length constraint.
func pathLenAllowsWorkloads(chains [][]*x509.Certificate) [][]*x509.Certificate {
	var out [][]*x509.Certificate
	for _, chain := range chains {
		ok := true
		for below, c := range chain {
			constrained := c.BasicConstraintsValid && (c.MaxPathLen > 0 || c.MaxPathLenZero)
			ok = ok && (!constrained || c.MaxPathLen >= below)
		}
		if ok {
			out = append(out, chain)
		}
	}
	return out
}

func allowsMutualTLS(c *x509.Certificate) bool {
	if len(c.ExtKeyUsage) == 0 && len(c.UnknownExtKeyUsage) == 0 {
		return true
	}
	server, client := false, false
	for _, u := range c.ExtKeyUsage {
		switch u {
		case x509.ExtKeyUsageAny:
			return true
		case x509.ExtKeyUsageServerAuth:
			server = true
		case x509.ExtKeyUsageClientAuth:
			client = true
		}
	}
	return server && client
}

// ParseCertificates decodes every PEM block, each of which must be a CERTIFICATE.
// Anything but whitespace around the blocks is an error, and each block is
// decoded on its own, since pem.Decode skips both junk and a malformed block
// to return the next good one, and a damaged bundle would pass.
func ParseCertificates(pemData []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for rest := bytes.TrimSpace(pemData); len(rest) > 0; rest = bytes.TrimSpace(rest) {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, errors.New("data outside a PEM block")
		}
		end := len(rest)
		i := bytes.Index(rest, []byte("\n-----END "))
		if i >= 0 {
			if j := bytes.IndexByte(rest[i+1:], '\n'); j >= 0 {
				end = i + 1 + j
			}
		}
		block, tail := pem.Decode(rest[:end])
		if i < 0 || bytes.Contains(rest[1:i], []byte("-----BEGIN ")) || block == nil || len(bytes.TrimSpace(tail)) > 0 {
			return nil, fmt.Errorf("PEM block %d does not decode", len(certs)+1)
		}
		rest = rest[end:]
		if block.Type != pemTypeCertificate {
			return nil, fmt.Errorf("PEM block %d is a %s, not a CERTIFICATE", len(certs)+1, block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", len(certs)+1, err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("no PEM certificate found")
	}
	return certs, nil
}

// ParseCACertificates is ParseCertificates requiring every certificate to be a CA.
func ParseCACertificates(pemData []byte) ([]*x509.Certificate, error) {
	certs, err := ParseCertificates(pemData)
	if err != nil {
		return nil, err
	}
	for i, c := range certs {
		if !c.BasicConstraintsValid || !c.IsCA {
			return nil, fmt.Errorf("certificate %d is not a CA", i+1)
		}
	}
	return certs, nil
}

// ComposeRootBundle PEM-encodes the union of the given roots, deduplicated by DER
// bytes and sorted by them, so the same set always gives the same bytes.
func ComposeRootBundle(roots ...[]*x509.Certificate) []byte {
	seen := map[string]bool{}
	var unique []*x509.Certificate
	for _, set := range roots {
		for _, r := range set {
			if !seen[string(r.Raw)] {
				seen[string(r.Raw)] = true
				unique = append(unique, r)
			}
		}
	}
	sort.Slice(unique, func(i, j int) bool { return bytes.Compare(unique[i].Raw, unique[j].Raw) < 0 })
	return EncodeCertificates(unique...)
}

// EncodeCertificates PEM-encodes the certificates in the order given.
func EncodeCertificates(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: pemTypeCertificate, Bytes: c.Raw})...)
	}
	return out
}

func parsePrivateKey(pemData []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, errors.New("no PEM private key found")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, errors.New("the private key type cannot sign")
		}
		return signer, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, errors.New("the private key is not PKCS#1, PKCS#8 or SEC 1 encoded")
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

// caKeys are the keys of the layout a CA Secret uses. istiod reads the
// kubernetes.io/tls layout whenever tls.crt is present, and the operator must
// read the same certificate istiod signs with.
func caKeys(data map[string][]byte) (cert, key, root string) {
	if _, ok := data[corev1.TLSCertKey]; ok {
		return corev1.TLSCertKey, corev1.TLSPrivateKeyKey, tlsRootCertKey
	}
	return CACertKey, CAKeyKey, RootCertKey
}

// RootBundle is the root bundle of CA Secret data in either layout.
func RootBundle(data map[string][]byte) []byte {
	_, _, root := caKeys(data)
	return data[root]
}
