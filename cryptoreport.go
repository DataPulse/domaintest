package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// CryptoReport is the inventory of public-key cryptography the domain
// depends on, by where it is used: which algorithms establish keys, which
// keys certificates hold, which algorithms sign them, and which sign the
// DNSSEC chain. It restates facts found elsewhere in the report and judges
// none of them. A section is absent when nothing of its kind was examined;
// within a section every list holds the distinct values seen, sorted.
type CryptoReport struct {
	Web    *CryptoTLS    `json:"web,omitempty"`     // the main handshakes on port 443
	QUIC   *CryptoQUIC   `json:"quic,omitempty"`    // completed QUIC handshakes
	MTASTS *CryptoTLS    `json:"mta_sts,omitempty"` // the MTA-STS policy fetch
	DNSSEC *CryptoDNSSEC `json:"dnssec,omitempty"`  // the chain of trust of a signed name
	DKIM   *CryptoDKIM   `json:"dkim,omitempty"`    // the selectors found, when mail was assessed
}

// CryptoTLS is the cryptography of TLS sessions with one service.
type CryptoTLS struct {
	TLSVersions []string `json:"tls_versions"`
	// Ciphers are the cipher suites the handshakes agreed on, by IANA name:
	// the symmetric cipher, its key size and the handshake hash.
	Ciphers []string `json:"ciphers"`
	// KeyExchange lists the groups the handshakes agreed on, by IANA name.
	KeyExchange []string `json:"key_exchange"`
	// PQKeyExchange is true when every handshake agreed on a post-quantum
	// or hybrid group, false when any did not, null when no handshake's
	// group is known.
	PQKeyExchange *bool `json:"pq_key_exchange"`
	// MLKEM1024 is true when every address completed a handshake offering
	// only ML-KEM-1024 groups, false when any refused it, null when any
	// address was not asked and none refused.
	MLKEM1024 *bool `json:"mlkem1024,omitempty"`
	// StaticRSAKex is true when any address completed a handshake offering
	// only RSA key exchange, false when every address refused it, null
	// otherwise. It is asked of an address whose main handshake failed
	// too, so it can be the only thing known about a host.
	StaticRSAKex *bool `json:"static_rsa_kex,omitempty"`
	// LeafKeys are the public keys of the server certificates ("RSA 2048",
	// "ECDSA P-256"); ChainKeys those of every other certificate of the
	// chains, sent or on the verified path, the trust anchor included.
	LeafKeys  []string `json:"leaf_keys"`
	ChainKeys []string `json:"chain_keys"`
	// AnchorKeys are the keys of the trust anchors the verified paths end
	// at: the roots of trust, which are also listed in ChainKeys. Empty
	// when no chain verified.
	AnchorKeys []string `json:"anchor_keys"`
	// Signatures are the algorithms that signed the chains' certificates
	// ("SHA256-RSA", "ECDSA-SHA384"). A self-signed certificate's own
	// signature is left out: nothing relies on it.
	Signatures []string `json:"signatures"`
}

// CryptoQUIC is the cryptography of the QUIC handshakes.
type CryptoQUIC struct {
	KeyExchange   []string `json:"key_exchange"`
	PQKeyExchange *bool    `json:"pq_key_exchange"`
	LeafKeys      []string `json:"leaf_keys"`
}

// CryptoDNSSEC lists the signing algorithms of the chain of trust: Zone
// for the zone the name is in, Ancestors for the zones above it up to the
// root. An RSA algorithm carries its key size ("RSASHA256 2048"). Complete
// is false when the keys or DS set of any zone on the way to the root
// could not be read, so the lists may be short of what the chain uses.
type CryptoDNSSEC struct {
	Zone      []string `json:"zone"`
	Ancestors []string `json:"ancestors"`
	DSDigests []string `json:"ds_digests"`
	Complete  bool     `json:"complete"`
}

// CryptoDKIM lists the keys of the selectors found ("rsa 2048", "ed25519").
type CryptoDKIM struct {
	Keys []string `json:"keys"`
}

// distinct collects the values of one list of the inventory.
type distinct map[string]bool

func (d *distinct) add(v string) {
	if v == "" {
		return
	}
	if *d == nil {
		*d = distinct{}
	}
	(*d)[v] = true
}

// list is the values sorted; empty, never nil.
func (d distinct) list() []string {
	out := make([]string, 0, len(d))
	for v := range d {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// webAddrs is every probed address of both names.
func webAddrs(rep *Report) []AddrWeb {
	return append(rep.Web.Apex.addrs(), rep.Web.WWW.addrs()...)
}

// handshook reports a main handshake that completed.
func handshook(t *TLSResult) bool {
	return t != nil && t.Version != "" && t.Chain != ChainHandshakeFailed
}

// kexExamined reports whether the handshake's key exchange is known: its
// group was recorded, or it ran below TLS 1.3, where no post-quantum group
// exists.
func kexExamined(t *TLSResult) bool {
	return handshook(t) && (t.KeyExchange != "" || t.Version != "TLS 1.3")
}

// allPQ is the pq_key_exchange verdict: examined handshakes, of which
// classical used no post-quantum group.
func allPQ(examined, classical int) *bool {
	if examined == 0 {
		return nil
	}
	return boolPtr(classical == 0)
}

// buildCrypto assembles the inventory from the finished report sections.
func buildCrypto(rep *Report) *CryptoReport {
	return &CryptoReport{
		Web:    cryptoWeb(rep),
		QUIC:   cryptoQUIC(rep),
		MTASTS: cryptoMTASTS(rep),
		DNSSEC: cryptoDNSSEC(rep.DNSSEC.Zones),
		DKIM:   cryptoDKIM(rep.Mail),
	}
}

func cryptoWeb(rep *Report) *CryptoTLS {
	var groups, versions, ciphers distinct
	var keys chainKeys
	handshakes, examined, classical := 0, 0, 0
	var mlkem, static tally3
	for _, a := range webAddrs(rep) {
		if a.TLS == nil {
			continue
		}
		// Asked of every address that accepted a connection: a server that
		// speaks only RSA key exchange fails the main handshake.
		static.add(a.TLS.StaticRSAKex)
		if !handshook(a.TLS) {
			continue
		}
		handshakes++
		versions.add(a.TLS.Version)
		ciphers.add(a.TLS.Cipher)
		mlkem.add(a.TLS.MLKEM1024)
		if a.TLS.Cert != nil {
			keys.leaf.add(a.TLS.Cert.Key)
		}
		if !kexExamined(a.TLS) {
			continue
		}
		examined++
		groups.add(a.TLS.KeyExchange)
		if !isPQGroup(a.TLS.KeyExchange) {
			classical++
		}
	}
	if handshakes == 0 && static.yes == 0 {
		return nil
	}
	for _, id := range rep.chainIDs(webAddrs(rep)) {
		rep.chainCrypto(id, &keys)
	}
	return &CryptoTLS{
		TLSVersions: versions.list(), Ciphers: ciphers.list(), KeyExchange: groups.list(),
		PQKeyExchange: allPQ(examined, classical), MLKEM1024: mlkem.all(), StaticRSAKex: static.any(),
		LeafKeys: keys.leaf.list(), ChainKeys: keys.chain.list(), AnchorKeys: keys.anchor.list(), Signatures: keys.sigs.list(),
	}
}

// tally3 counts the answers to one yes/no question across addresses.
type tally3 struct{ yes, no, unknown int }

func (t *tally3) add(b *bool) {
	switch {
	case b == nil:
		t.unknown++
	case *b:
		t.yes++
	default:
		t.no++
	}
}

// all is true when every address said yes, false when any said no, and
// null when the rest is not known.
func (t tally3) all() *bool {
	switch {
	case t.no > 0:
		return boolPtr(false)
	case t.yes > 0 && t.unknown == 0:
		return boolPtr(true)
	}
	return nil
}

// any is true when any address said yes, false when every address said
// no, and null when the rest is not known.
func (t tally3) any() *bool {
	switch {
	case t.yes > 0:
		return boolPtr(true)
	case t.no > 0 && t.unknown == 0:
		return boolPtr(false)
	}
	return nil
}

func cryptoQUIC(rep *Report) *CryptoQUIC {
	var groups, keys distinct
	examined, classical := 0, 0
	for _, a := range webAddrs(rep) {
		if a.QUIC == nil || !a.QUIC.Supported || a.QUIC.KeyExchange == "" {
			continue
		}
		examined++
		groups.add(a.QUIC.KeyExchange)
		keys.add(a.QUIC.CertKey)
		if !isPQGroup(a.QUIC.KeyExchange) {
			classical++
		}
	}
	if examined == 0 {
		return nil
	}
	return &CryptoQUIC{KeyExchange: groups.list(), PQKeyExchange: allPQ(examined, classical), LeafKeys: keys.list()}
}

// policyTLS is the MTA-STS policy fetch's session, nil when there was none.
func policyTLS(rep *Report) *PolicyTLS {
	if rep.Mail == nil || rep.Mail.MTASTS == nil {
		return nil
	}
	return rep.Mail.MTASTS.PolicyTLS
}

func cryptoMTASTS(rep *Report) *CryptoTLS {
	p := policyTLS(rep)
	if p == nil {
		return nil
	}
	var groups, versions, ciphers distinct
	var keys chainKeys
	groups.add(p.KeyExchange)
	versions.add(p.Version)
	ciphers.add(p.Cipher)
	rep.chainCrypto(p.ChainID, &keys)
	return &CryptoTLS{
		TLSVersions: versions.list(), Ciphers: ciphers.list(), KeyExchange: groups.list(),
		PQKeyExchange: boolPtr(isPQGroup(p.KeyExchange)),
		LeafKeys:      keys.leaf.list(), ChainKeys: keys.chain.list(), AnchorKeys: keys.anchor.list(), Signatures: keys.sigs.list(),
	}
}

// otherChainID finds the chain the other-key handshake was served: the
// one whose leaf is that certificate.
func (rep *Report) otherChainID(fp string) string {
	if fp == "" {
		return ""
	}
	ids := make([]string, 0, len(rep.Chains))
	for id := range rep.Chains {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if s := rep.Chains[id].Served; len(s) > 0 && s[0] == fp {
			return id
		}
	}
	return ""
}

// chainIDs lists the distinct chains the addresses were served: the main
// handshake's and the other-key handshake's.
func (rep *Report) chainIDs(addrs []AddrWeb) []string {
	var d distinct
	for _, a := range addrs {
		if a.TLS == nil {
			continue
		}
		d.add(a.TLS.ChainID)
		d.add(rep.otherChainID(a.TLS.OtherKeyCertFingerprint))
	}
	return d.list()
}

// chainCrypto adds one chain's leaf key, the keys of its other
// certificates (sent or on the verified path) and its signatures.
func (rep *Report) chainCrypto(id string, k *chainKeys) {
	ch, ok := rep.Chains[id]
	if !ok {
		return
	}
	k.addPath(rep, ch.Served)
	k.addPath(rep, ch.Verified)
	if n := len(ch.Verified); n > 1 {
		if anchor, ok := rep.Certificates[ch.Verified[n-1]]; ok {
			k.anchor.add(anchor.Key)
		}
	}
}

// chainKeys collects what the certificates of a set of chains hold.
type chainKeys struct{ leaf, chain, anchor, sigs distinct }

// addPath takes in one list of certificates, which starts at the leaf.
func (k *chainKeys) addPath(rep *Report, fps []string) {
	for i, fp := range fps {
		cert, ok := rep.Certificates[fp]
		if !ok {
			continue
		}
		if i == 0 {
			k.leaf.add(cert.Key)
		} else {
			k.chain.add(cert.Key)
		}
		if !cert.SelfSigned {
			k.sigs.add(cert.Signature)
		}
	}
}

// describeDNSKEY names a key's algorithm, with the size of an RSA key.
func describeDNSKEY(k DNSKeys) string {
	name := dnssecAlgorithmName(k.Algorithm)
	if k.Bits > 0 {
		name += " " + strconv.Itoa(k.Bits)
	}
	return name
}

func cryptoDNSSEC(zones []ZoneKeys) *CryptoDNSSEC {
	if len(zones) == 0 {
		return nil
	}
	var own, above, digests distinct
	complete := zones[len(zones)-1].Zone == "."
	for i, z := range zones {
		if z.DNSKEY == nil || z.DS == nil {
			complete = false
		}
		dst := &above
		if i == 0 {
			dst = &own
		}
		for _, k := range z.DNSKEY {
			dst.add(describeDNSKEY(k))
		}
		for _, ds := range z.DS {
			digests.add(dsDigestName(ds.DigestType))
		}
	}
	return &CryptoDNSSEC{Zone: own.list(), Ancestors: above.list(), DSDigests: digests.list(), Complete: complete}
}

func cryptoDKIM(m *MailReport) *CryptoDKIM {
	if m == nil {
		return nil
	}
	var d distinct
	for _, k := range m.DKIM.Keys {
		if k.Error != "" {
			continue
		}
		v := k.Type
		if k.Bits > 0 {
			v += " " + strconv.Itoa(k.Bits)
		}
		d.add(v)
	}
	return &CryptoDKIM{Keys: d.list()}
}

// ---------------------------------------------------------------- findings

// minRSABits is the RSA modulus size below which a key is reported as
// weak: NIST SP 800-131A disallows shorter keys, and the CA/Browser Forum
// baseline requirements forbid them in certificates.
const minRSABits = 2048

// weakSignatures are certificate signature algorithms built on a hash with
// known collisions, and DSA with any hash: FIPS 186-5 withdrew it for
// signing and no current client verifies it.
var weakSignatures = map[string]bool{
	"MD2-RSA": true, "MD5-RSA": true, "SHA1-RSA": true, "ECDSA-SHA1": true,
	"DSA-SHA1": true, "DSA-SHA256": true,
}

// rsaBits reads the size from a key description such as "RSA 2048"; 0 for
// any other key.
func rsaBits(key string) int {
	rest, ok := strings.CutPrefix(key, "RSA ")
	if !ok {
		return 0
	}
	n, err := strconv.Atoi(rest)
	if err != nil {
		return 0
	}
	return n
}

// cryptoFindings reports key exchange without a post-quantum part or
// without forward secrecy as a fact (about half of the calibration set
// still accepts RSA key exchange for legacy clients), and cryptography
// that is deprecated outright as a defect.
func (f *findings) cryptoFindings(rep *Report) {
	f.webCryptoFindings(rep, "apex", rep.Web.Apex)
	f.webCryptoFindings(rep, "www", rep.Web.WWW)
	if p := policyTLS(rep); p != nil {
		host := "mta-sts." + rep.Domain
		if !isPQGroup(p.KeyExchange) {
			f.info("mta_sts_kex_not_pq", host, "MTA-STS policy host: key exchange is not post-quantum (%s)", kexLabel(p.KeyExchange, p.Version))
		}
		f.weakCertFindings(rep, host, "MTA-STS policy host", []string{p.ChainID})
	}
	f.dnssecCryptoFindings(rep.DNSSEC.Zones)
}

// kexLabel names a classical key exchange for a message; a handshake with
// no group recorded is named by its protocol version.
func kexLabel(group, version string) string {
	if group != "" {
		return group
	}
	return version + " without a named group"
}

func (f *findings) webCryptoFindings(rep *Report, label string, h *HostWeb) {
	addrs := h.addrs()
	f.kexFindings(label, addrs)
	f.quicKexFindings(label, addrs)
	static, total := 0, 0
	for _, a := range addrs {
		if a.TLS == nil {
			continue
		}
		total++
		if isTrue(a.TLS.StaticRSAKex) {
			static++
		}
	}
	if static > 0 {
		f.info("tls_static_rsa_kex", label, "%s: RSA key exchange without forward secrecy is accepted on %d of %d addresses", label, static, total)
	}
	f.weakCertFindings(rep, label, label, rep.chainIDs(addrs))
}

func (f *findings) kexFindings(label string, addrs []AddrWeb) {
	var groups distinct
	examined, classical := 0, 0
	for _, a := range addrs {
		if !kexExamined(a.TLS) {
			continue
		}
		examined++
		if !isPQGroup(a.TLS.KeyExchange) {
			classical++
			groups.add(kexLabel(a.TLS.KeyExchange, a.TLS.Version))
		}
	}
	if classical > 0 {
		f.info("tls_kex_not_pq", label, "%s: key exchange is not post-quantum on %d of %d addresses (%s)", label, classical, examined, strings.Join(groups.list(), ", "))
	}
}

func (f *findings) quicKexFindings(label string, addrs []AddrWeb) {
	var groups distinct
	examined, classical := 0, 0
	for _, a := range addrs {
		if a.QUIC == nil || !a.QUIC.Supported || a.QUIC.KeyExchange == "" {
			continue
		}
		examined++
		if !isPQGroup(a.QUIC.KeyExchange) {
			classical++
			groups.add(a.QUIC.KeyExchange)
		}
	}
	if classical > 0 {
		f.info("quic_kex_not_pq", label, "%s: QUIC key exchange is not post-quantum on %d of %d addresses (%s)", label, classical, examined, strings.Join(groups.list(), ", "))
	}
}

// weakCertFindings warns about certificates a server sent that are signed
// with a broken hash or hold a short RSA key. A self-signed certificate is
// left out: a root sent along with the chain is trusted from the client's
// store, not for its signature, and a self-signed leaf is already an error.
func (f *findings) weakCertFindings(rep *Report, host, label string, chainIDs []string) {
	done := map[string]bool{}
	for _, id := range chainIDs {
		for _, fp := range rep.Chains[id].Served {
			cert, ok := rep.Certificates[fp]
			if !ok || done[fp] || cert.SelfSigned {
				continue
			}
			done[fp] = true
			if weakSignatures[cert.Signature] {
				f.warn("cert_weak_signature", host, "%s: certificate %q is signed with %s", label, cert.CN, cert.Signature)
			}
			if bits := rsaBits(cert.Key); bits > 0 && bits < minRSABits {
				f.warn("cert_rsa_key_short", host, "%s: certificate %q has an RSA key of %d bits, under %d", label, cert.CN, bits, minRSABits)
			}
		}
	}
}

// dnssecCryptoFindings judges the zone the name is in, the first of the
// chain. The zones above it are in the report, but their keys are not the
// operator's to change.
func (f *findings) dnssecCryptoFindings(zones []ZoneKeys) {
	if len(zones) == 0 {
		return
	}
	z := zones[0]
	deprecated, short := weakZoneKeys(z.DNSKEY)
	sha1 := false
	for _, ds := range z.DS {
		if deprecatedDNSSEC[ds.Algorithm] {
			deprecated.add(dnssecAlgorithmName(ds.Algorithm))
		}
		sha1 = sha1 || ds.DigestType == 1
	}
	if len(deprecated) > 0 {
		f.warn("dnssec_deprecated_algorithm", "", "DNSSEC: zone %s is signed with a deprecated algorithm (%s)", z.Zone, strings.Join(deprecated.list(), ", "))
	}
	if len(short) > 0 {
		f.warn("dnssec_rsa_key_short", "", "DNSSEC: zone %s has RSA keys under %d bits: %s", z.Zone, minRSABits, strings.Join(short.list(), ", "))
	}
	if sha1 {
		f.info("dnssec_ds_sha1", "", "DNSSEC: the parent publishes a DS for %s with a SHA-1 digest", z.Zone)
	}
}

// weakZoneKeys names the deprecated algorithms among a zone's keys and
// describes its RSA keys under minRSABits. A revoked key signs nothing but
// its own revocation and is not counted as short.
func weakZoneKeys(keys []DNSKeys) (deprecated, short distinct) {
	for _, k := range keys {
		if deprecatedDNSSEC[k.Algorithm] {
			deprecated.add(dnssecAlgorithmName(k.Algorithm))
		}
		if rsaDNSSEC[k.Algorithm] && !k.Revoked && k.Bits > 0 && k.Bits < minRSABits {
			short.add(fmt.Sprintf("%s key %d of %d bits", k.Role, k.KeyTag, k.Bits))
		}
	}
	return deprecated, short
}
