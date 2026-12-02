package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// The real chain of incomplete-chain.badssl.com (captured 2026-10-06): the
// server sends the leaf alone, and the path is completed through AIA up to
// ISRG Root X1. The report keeps the leaf as served and the whole path as
// verified, each certificate once with its key and signature.
func TestRegisterCertificates_RealRepairedChain(t *testing.T) {
	leaf := loadChain(t, "incomplete-chain_badssl_com-leaf")[0]
	yr1 := loadChain(t, "lencr_yr1")[0]
	rootYR := loadChain(t, "lencr_root_yr_cross_x1")[0]
	x1 := loadChain(t, "isrg_root_x1")[0]
	roots := x509.NewCertPool()
	roots.AddCert(x1)
	withRoots(t, roots)
	oldTime := verifyTime
	verifyTime = time.Date(2026, 10, 6, 3, 52, 46, 0, time.UTC)
	t.Cleanup(func() { verifyTime = oldTime })
	issuers := map[string]*x509.Certificate{"http://yr1.i.lencr.org/": yr1, "http://yr.i.lencr.org/": rootYR}
	old := aiaFetch
	aiaFetch = func(_ context.Context, url string) (*x509.Certificate, error) {
		if c, ok := issuers[url]; ok {
			return c, nil
		}
		return nil, errors.New("no such issuer")
	}
	t.Cleanup(func() { aiaFetch = old })

	served := []*x509.Certificate{leaf}
	v := judgeChain(context.Background(), served, "incomplete-chain.badssl.com")
	check(t, "class", v.class, ChainIncomplete)
	check(t, "verified path length", len(v.verified), 4)

	info := certInfo(leaf, "badssl.com", "www.badssl.com")
	tlsRes := &TLSResult{Chain: v.class, Version: "TLS 1.2", Cert: &info, ChainID: chainID(served), chain: served, verified: v.verified}
	rep := &Report{Web: WebSection{Apex: &HostWeb{IPv4: []AddrWeb{{IP: "192.0.2.1", TLS: tlsRes}, {IP: "192.0.2.2", TLS: tlsRes}}}}}
	registerCertificates(rep)

	check(t, "one chain for two addresses", len(rep.Chains), 1)
	ch := rep.Chains[tlsRes.ChainID]
	check(t, "served", ch.Served, []string{fingerprint(leaf)})
	check(t, "verified", ch.Verified, []string{fingerprint(leaf), fingerprint(yr1), fingerprint(rootYR), fingerprint(x1)})
	check(t, "four certificates", len(rep.Certificates), 4)
	check(t, "leaf", rep.Certificates[fingerprint(leaf)], CertFacts{CN: "*.badssl.com", Key: "RSA 2048", Signature: "SHA256-RSA", SANs: []string{"*.badssl.com", "badssl.com"}})
	check(t, "intermediate", rep.Certificates[fingerprint(yr1)], CertFacts{CN: "YR1", Key: "RSA 2048", Signature: "SHA256-RSA", CA: true, SANs: []string{}})
	check(t, "cross-signed root is not self-signed", rep.Certificates[fingerprint(rootYR)], CertFacts{CN: "Root YR", Key: "RSA 4096", Signature: "SHA256-RSA", CA: true, SANs: []string{}})
	check(t, "anchor", rep.Certificates[fingerprint(x1)], CertFacts{CN: "ISRG Root X1", Key: "RSA 4096", Signature: "SHA256-RSA", CA: true, SelfSigned: true, SANs: []string{}})

	// The leaf's name list moves out of the address entries without
	// disturbing the facts already registered.
	hoistCertNames(rep)
	check(t, "hoist keeps the registered facts", rep.Certificates[fingerprint(leaf)].Signature, "SHA256-RSA")
	check(t, "per-address list gone", rep.Web.Apex.IPv4[0].TLS.Cert.SANs == nil, true)

	web := cryptoWeb(rep)
	check(t, "leaf keys", web.LeafKeys, []string{"RSA 2048"})
	check(t, "chain keys include the anchor", web.ChainKeys, []string{"RSA 2048", "RSA 4096"})
	check(t, "the anchor's key on its own", web.AnchorKeys, []string{"RSA 4096"})
	check(t, "signatures", web.Signatures, []string{"SHA256-RSA"})
}

// fedoraproject.org's real certificate: an RSA key certified by an ECDSA
// authority. The key and the signature over it are separate dependencies.
func TestCertFacts_KeyAndSignatureDiffer(t *testing.T) {
	chain := loadChain(t, "fedoraproject_org")
	f := certFacts(chain[0])
	check(t, "cn", f.CN, "*.fedoraproject.org")
	check(t, "key", strings.HasPrefix(f.Key, "RSA "), true)
	check(t, "signature", f.Signature, "ECDSA-SHA384")
	check(t, "leaf is no CA", f.CA || f.SelfSigned, false)
	inter := certFacts(chain[1])
	check(t, "intermediate", []any{inter.CN, inter.Key, inter.CA}, []any{"DigiCert Global G3 TLS ECC SHA384 2020 CA1", "ECDSA P-384", true})
}

// sha1-intermediate.badssl.com's real chain (captured 2026-12-02): the
// leaf is signed with SHA-256, the intermediate it was sent with is signed
// with SHA-1. The intermediate is the finding; a self-signed SHA-1 root
// sent along would not be, since no client relies on a root's signature.
func TestWeakCertFindings_RealSHA1Intermediate(t *testing.T) {
	chain := loadChain(t, "sha1-intermediate_badssl_com")
	check(t, "intermediate signature", chain[1].SignatureAlgorithm.String(), "SHA1-RSA")
	rep := &Report{}
	rep.addChain(chain, nil)
	id := chainID(chain)
	check(t, "not verified", rep.Chains[id].Verified == nil, true)

	var f findings
	f.weakCertFindings(rep, "apex", "apex", []string{id, id})
	check(t, "one finding, once", findingCodes(&f), []string{"warn:cert_weak_signature"})
	check(t, "names the certificate", f.warnings, []string{`apex: certificate "COMODO SSL CA" is signed with SHA1-RSA`})

	// Marked self-signed, the same certificate is not reported.
	fp := fingerprint(chain[1])
	root := rep.Certificates[fp]
	root.SelfSigned = true
	rep.Certificates[fp] = root
	f = findings{}
	f.weakCertFindings(rep, "apex", "apex", []string{id})
	check(t, "self-signed is left out", len(f.list), 0)
}

// DSA is weak with any hash. No public server sends a DSA-signed
// certificate to capture, so the entry carries the name the X.509 library
// gives the algorithm when it parses one.
func TestWeakCertFindings_DSAWithAnyHash(t *testing.T) {
	for _, alg := range []x509.SignatureAlgorithm{x509.DSAWithSHA1, x509.DSAWithSHA256} {
		rep := &Report{
			Certificates: map[string]CertFacts{"aa": {CN: "old.example", Key: "DSA", Signature: alg.String(), SANs: []string{}}},
			Chains:       map[string]ChainFacts{"c1": {Served: []string{"aa"}}},
		}
		var f findings
		f.weakCertFindings(rep, "apex", "apex", []string{"c1"})
		check(t, alg.String(), findingCodes(&f), []string{"warn:cert_weak_signature"})
	}
	// The signatures the web runs on are not weak.
	for _, alg := range []x509.SignatureAlgorithm{x509.SHA256WithRSA, x509.SHA384WithRSA, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.PureEd25519, x509.SHA256WithRSAPSS} {
		check(t, alg.String()+" is not weak", weakSignatures[alg.String()], false)
	}
}

// A certificate with an RSA key under 2048 bits, served by a local server.
func TestWeakCertFindings_ShortRSAKey(t *testing.T) {
	ca := newTestCA(t, "root")
	short := rsaLeaf(t, ca, 1024, "example.test")
	rep := &Report{}
	served := []*x509.Certificate{short.Leaf, ca.cert}
	rep.addChain(served, nil)
	var f findings
	f.weakCertFindings(rep, "www", "www", []string{chainID(served)})
	check(t, "short key warns", findingCodes(&f), []string{"warn:cert_rsa_key_short"})
	check(t, "message", f.warnings, []string{`www: certificate "example.test" has an RSA key of 1024 bits, under 2048`})

	ok := rsaLeaf(t, ca, 2048, "example.test")
	rep = &Report{}
	served = []*x509.Certificate{ok.Leaf, ca.cert}
	rep.addChain(served, nil)
	f = findings{}
	f.weakCertFindings(rep, "www", "www", []string{chainID(served)})
	check(t, "2048 is not short", len(f.list), 0)

	for key, want := range map[string]int{"RSA 1024": 1024, "RSA 2048": 2048, "ECDSA P-256": 0, "Ed25519": 0, "RSA x": 0, "": 0} {
		check(t, "rsaBits "+key, rsaBits(key), want)
	}
}

func TestChainID(t *testing.T) {
	a, b := loadChain(t, "lencr_yr1")[0], loadChain(t, "isrg_root_x1")[0]
	check(t, "empty", chainID(nil), "")
	check(t, "length", len(chainID([]*x509.Certificate{a})), 16)
	check(t, "order matters", chainID([]*x509.Certificate{a, b}) == chainID([]*x509.Certificate{b, a}), false)
	check(t, "stable", chainID([]*x509.Certificate{a, b}), chainID([]*x509.Certificate{a, b}))
}

// A chain seen on one address unverified and on another verified keeps
// the verified path; an empty chain registers nothing.
func TestAddChain_KeepsVerifiedPath(t *testing.T) {
	leaf, x1 := loadChain(t, "lencr_yr1")[0], loadChain(t, "isrg_root_x1")[0]
	rep := &Report{}
	rep.addChain(nil, nil)
	check(t, "nothing registered", rep.Chains == nil && rep.Certificates == nil, true)
	rep.addChain([]*x509.Certificate{leaf}, nil)
	rep.addChain([]*x509.Certificate{leaf}, []*x509.Certificate{leaf, x1})
	rep.addChain([]*x509.Certificate{leaf}, nil)
	check(t, "verified kept", rep.Chains[chainID([]*x509.Certificate{leaf})].Verified, []string{fingerprint(leaf), fingerprint(x1)})
	b, _ := json.Marshal(ChainFacts{Served: []string{"aa"}})
	check(t, "unverified is null", string(b), `{"served":["aa"],"verified":null}`)
}
