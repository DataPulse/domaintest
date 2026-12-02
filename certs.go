package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
)

// CertFacts is what the report keeps once per certificate, keyed by
// fingerprint: every certificate a server sent (leaf and intermediates),
// every certificate on a verified path up to the trust anchor, and the
// MTA-STS policy host's. Key and Signature are the two algorithms a
// certificate depends on: its own public key, and the signature its issuer
// made over it.
type CertFacts struct {
	CN         string   `json:"cn,omitempty"`
	Key        string   `json:"key,omitempty"`
	Signature  string   `json:"signature,omitempty"`
	CA         bool     `json:"ca,omitempty"`
	SelfSigned bool     `json:"self_signed,omitempty"`
	SANs       []string `json:"sans"`
}

// ChainFacts is one distinct chain, as fingerprints into Certificates.
// Served is what the server sent, in order. Verified is the path the
// verifier built from the leaf to a trust anchor, and is null when no path
// verified. The anchor depends on the trust store of the probing host.
type ChainFacts struct {
	Served   []string `json:"served"`
	Verified []string `json:"verified"`
}

// chainID identifies a served chain: the first 16 hex digits of the
// SHA-256 over the certificates' DER in the order sent.
func chainID(certs []*x509.Certificate) string {
	if len(certs) == 0 {
		return ""
	}
	h := sha256.New()
	for _, c := range certs {
		h.Write(c.Raw)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func certFacts(c *x509.Certificate) CertFacts {
	return CertFacts{
		CN:         certName(c),
		Key:        keyDescription(c),
		Signature:  c.SignatureAlgorithm.String(),
		CA:         c.IsCA,
		SelfSigned: isSelfSigned(c),
		SANs:       nonNil(c.DNSNames),
	}
}

// certName is the subject's common name, or its organisation when it has
// none (some roots), or the whole subject.
func certName(c *x509.Certificate) string {
	switch {
	case c.Subject.CommonName != "":
		return c.Subject.CommonName
	case len(c.Subject.Organization) > 0:
		return c.Subject.Organization[0]
	}
	return c.Subject.String()
}

// registerCertificates fills rep.Certificates and rep.Chains from the
// certificates the probes hold: each web address's served chain and
// verified path, the chain the other-key handshake was served, and the
// MTA-STS policy host's.
func registerCertificates(rep *Report) {
	for _, h := range []*HostWeb{rep.Web.Apex, rep.Web.WWW} {
		for _, a := range h.addrs() {
			if a.TLS == nil {
				continue
			}
			rep.addChain(a.TLS.chain, a.TLS.verified)
			rep.addChain(a.TLS.otherChain, a.TLS.otherVerified)
		}
	}
	if rep.Mail != nil && rep.Mail.MTASTS != nil {
		rep.addChain(rep.Mail.MTASTS.served, rep.Mail.MTASTS.verified)
	}
}

// addChain records one chain and its certificates. A chain seen again
// keeps its verified path once any sighting of it verified.
func (rep *Report) addChain(served, verified []*x509.Certificate) {
	id := chainID(served)
	if id == "" {
		return
	}
	if rep.Chains == nil {
		rep.Chains = map[string]ChainFacts{}
	}
	if rep.Certificates == nil {
		rep.Certificates = map[string]CertFacts{}
	}
	entry, seen := rep.Chains[id]
	if !seen {
		entry.Served = rep.addCerts(served)
	}
	if entry.Verified == nil && len(verified) > 0 {
		entry.Verified = rep.addCerts(verified)
	}
	rep.Chains[id] = entry
}

func (rep *Report) addCerts(certs []*x509.Certificate) []string {
	fps := make([]string, 0, len(certs))
	for _, c := range certs {
		fp := fingerprint(c)
		if _, seen := rep.Certificates[fp]; !seen {
			rep.Certificates[fp] = certFacts(c)
		}
		fps = append(fps, fp)
	}
	return fps
}
