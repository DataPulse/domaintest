package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// tlsAddr is one probed address with a completed handshake.
func tlsAddr(ip, version, group string, mutate func(*TLSResult)) AddrWeb {
	t := &TLSResult{Chain: ChainValid, Version: version, KeyExchange: group, Cert: &CertInfo{Key: "ECDSA P-256", Fingerprint: "leaf"}}
	if mutate != nil {
		mutate(t)
	}
	return AddrWeb{IP: ip, HTTPS: PortOpen, TLS: t}
}

func webOf(addrs ...AddrWeb) *Report {
	return &Report{Domain: "example.test", Web: WebSection{Apex: &HostWeb{IPv4: addrs}}}
}

// Every aggregate of the inventory reports unknown as null and nothing as
// an absent section: a list or a verdict over no evidence must not read
// as an all-clear.
func TestBuildCrypto_NothingExaminedIsAbsent(t *testing.T) {
	c := buildCrypto(&Report{})
	b, _ := json.Marshal(c)
	check(t, "empty inventory", string(b), "{}")

	// Addresses that never completed a handshake are not a web section.
	failed := webOf(AddrWeb{IP: "192.0.2.1", HTTPS: PortOpen, TLS: &TLSResult{Chain: ChainHandshakeFailed}}, AddrWeb{IP: "192.0.2.2", HTTPS: PortRefused})
	check(t, "no handshake, no section", buildCrypto(failed).Web == nil, true)

	// A host that speaks only RSA key exchange fails the main handshake;
	// that it accepts RSA key exchange is then all that is known, and is
	// reported.
	failed.Web.Apex.IPv4[0].TLS.StaticRSAKex = boolPtr(true)
	only := buildCrypto(failed).Web
	check(t, "static RSA alone makes a section", []any{only.StaticRSAKex, only.PQKeyExchange, only.KeyExchange, only.LeafKeys, only.Ciphers, only.AnchorKeys}, []any{boolPtr(true), (*bool)(nil), []string{}, []string{}, []string{}, []string{}})
	var f findings
	f.cryptoFindings(failed)
	check(t, "and a finding", findingCodes(&f), []string{"info:tls_static_rsa_kex"})

	// Mail assessed with no selector found: the section is there and empty.
	c = buildCrypto(&Report{Mail: &MailReport{}})
	b, _ = json.Marshal(c)
	check(t, "dkim examined, none found", string(b), `{"dkim":{"keys":[]}}`)
}

func TestCryptoWeb_Verdicts(t *testing.T) {
	yes, no := boolPtr(true), boolPtr(false)
	set := func(static, mlkem *bool) func(*TLSResult) {
		return func(t *TLSResult) { t.StaticRSAKex, t.MLKEM1024 = static, mlkem }
	}
	cases := []struct {
		name                 string
		addrs                []AddrWeb
		groups               []string
		pq, mlkem, staticRSA *bool
	}{
		{"all hybrid", []AddrWeb{tlsAddr("192.0.2.1", "TLS 1.3", "X25519MLKEM768", set(no, yes)), tlsAddr("192.0.2.2", "TLS 1.3", "X25519MLKEM768", set(no, yes))},
			[]string{"X25519MLKEM768"}, yes, yes, no},
		{"one classical address", []AddrWeb{tlsAddr("192.0.2.1", "TLS 1.3", "X25519MLKEM768", set(no, yes)), tlsAddr("192.0.2.2", "TLS 1.3", "x25519", set(yes, no))},
			[]string{"X25519MLKEM768", "x25519"}, no, no, yes},
		{"one address not asked", []AddrWeb{tlsAddr("192.0.2.1", "TLS 1.3", "X25519MLKEM768", set(no, yes)), tlsAddr("192.0.2.2", "TLS 1.3", "X25519MLKEM768", nil)},
			[]string{"X25519MLKEM768"}, yes, nil, nil},
		{"a refusal outweighs an unknown", []AddrWeb{tlsAddr("192.0.2.1", "TLS 1.3", "x25519", set(nil, no)), tlsAddr("192.0.2.2", "TLS 1.3", "x25519", set(yes, nil))},
			[]string{"x25519"}, no, no, yes},
		// TLS 1.2 has no post-quantum group, so a handshake there is
		// classical even when it used no group at all (static RSA).
		{"TLS 1.2 without a group", []AddrWeb{tlsAddr("192.0.2.1", "TLS 1.2", "", set(yes, no))}, []string{}, no, no, yes},
		// A TLS 1.3 session always has a group; one that is not recorded
		// was not examined.
		{"TLS 1.3 group not recorded", []AddrWeb{tlsAddr("192.0.2.1", "TLS 1.3", "", nil)}, []string{}, nil, nil, nil},
	}
	for _, c := range cases {
		got := cryptoWeb(webOf(c.addrs...))
		check(t, c.name+": groups", got.KeyExchange, c.groups)
		check(t, c.name+": pq", got.PQKeyExchange, c.pq)
		check(t, c.name+": mlkem1024", got.MLKEM1024, c.mlkem)
		check(t, c.name+": static rsa", got.StaticRSAKex, c.staticRSA)
	}
}

func TestKexFindings(t *testing.T) {
	static := func(t *TLSResult) { t.StaticRSAKex = boolPtr(true) }
	rep := webOf(
		tlsAddr("192.0.2.1", "TLS 1.3", "X25519MLKEM768", nil),
		tlsAddr("192.0.2.2", "TLS 1.3", "x25519", static),
		tlsAddr("192.0.2.3", "TLS 1.2", "", static),
		tlsAddr("192.0.2.4", "TLS 1.3", "", nil), // not examined
		AddrWeb{IP: "192.0.2.5", TLS: &TLSResult{Chain: ChainHandshakeFailed}},
	)
	rep.Web.Apex.IPv4[0].QUIC = &QUICResult{Supported: true, KeyExchange: "X25519MLKEM768"}
	rep.Web.Apex.IPv4[1].QUIC = &QUICResult{Supported: true, KeyExchange: "x25519"}
	rep.Web.Apex.IPv4[2].QUIC = &QUICResult{Supported: true}                 // a quicprobe build without the field
	rep.Web.Apex.IPv4[3].QUIC = &QUICResult{Reason: "timeout", Error: "..."} // no handshake
	var f findings
	f.cryptoFindings(rep)
	check(t, "codes", findingCodes(&f), []string{"info:tls_kex_not_pq", "info:quic_kex_not_pq", "info:tls_static_rsa_kex"})
	check(t, "tls message", f.list[0].Message, "apex: key exchange is not post-quantum on 2 of 3 addresses (TLS 1.2 without a named group, x25519)")
	check(t, "quic message", f.list[1].Message, "apex: QUIC key exchange is not post-quantum on 1 of 2 addresses (x25519)")
	check(t, "static message", f.list[2].Message, "apex: RSA key exchange without forward secrecy is accepted on 2 of 5 addresses")
	check(t, "host", f.list[0].Host, "apex")

	q := cryptoQUIC(rep)
	check(t, "quic inventory", []any{q.KeyExchange, q.PQKeyExchange}, []any{[]string{"X25519MLKEM768", "x25519"}, boolPtr(false)})

	// All post-quantum: nothing to say.
	f = findings{}
	f.cryptoFindings(webOf(tlsAddr("192.0.2.1", "TLS 1.3", "X25519MLKEM768", nil), tlsAddr("192.0.2.2", "TLS 1.3", "SecP384r1MLKEM1024", nil)))
	check(t, "hybrid everywhere", len(f.list), 0)
	// Nothing examined: nothing to say either.
	f = findings{}
	f.cryptoFindings(&Report{})
	check(t, "empty report", len(f.list), 0)
}

// The policy fetch's own TLS session is described, and its chain kept,
// whenever the session was verified: also when the fetch then failed.
func TestCheckMTASTS_PolicyTLS(t *testing.T) {
	ca := newTestCA(t, "Policy Test CA")
	withRoots(t, ca.pool)
	leaf, key := ca.issue(t, certSpec{sans: []string{"mta-sts.example.com"}, issuer: ca})
	status := http.StatusOK
	srv := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "version: STSv1\nmode: enforce\nmx: mx.example.com\nmax_age: 86400\n")
	}), []*x509.Certificate{leaf, ca.cert}, key, tls.VersionTLS12, tls.VersionTLS13)
	d := newMappedDialer()
	d.mapTarget("1.1.1.1", 443, srv)
	old := mtaSTSDialer
	mtaSTSDialer = d
	t.Cleanup(func() { mtaSTSDialer = old })
	lookup := func(name, qtype string) Lookup {
		if qtype == "A" {
			return Lookup{Name: name, Type: qtype, Status: StatusOK, Records: []string{"1.1.1.1"}}
		}
		return Lookup{Name: name, Type: qtype, Status: StatusNXRRSet}
	}
	rec := Lookup{Status: StatusOK, Records: []string{"v=STSv1; id=1"}}

	m := checkMTASTS(context.Background(), "example.com", rec, []string{"mx.example.com."}, 2*time.Second, lookup)
	check(t, "policy ok", m.PolicyOK, true)
	if m.PolicyTLS == nil {
		t.Fatal("no policy_tls for a verified fetch")
	}
	served := []*x509.Certificate{leaf, ca.cert}
	check(t, "policy tls", *m.PolicyTLS, PolicyTLS{Version: "TLS 1.3", Cipher: "TLS_AES_128_GCM_SHA256", KeyExchange: "X25519MLKEM768", Fingerprint: fingerprint(leaf), ChainID: chainID(served)})

	rep := &Report{Domain: "example.com", Mail: &MailReport{MTASTS: m}}
	registerCertificates(rep)
	check(t, "chain registered", rep.Chains[m.PolicyTLS.ChainID], ChainFacts{Served: []string{fingerprint(leaf), fingerprint(ca.cert)}, Verified: []string{fingerprint(leaf), fingerprint(ca.cert)}})
	got := cryptoMTASTS(rep)
	check(t, "inventory", *got, CryptoTLS{TLSVersions: []string{"TLS 1.3"}, Ciphers: []string{"TLS_AES_128_GCM_SHA256"},
		KeyExchange: []string{"X25519MLKEM768"}, PQKeyExchange: boolPtr(true),
		LeafKeys: []string{"ECDSA P-256"}, ChainKeys: []string{"ECDSA P-256"}, AnchorKeys: []string{"ECDSA P-256"}, Signatures: []string{"ECDSA-SHA256"}})
	var f findings
	f.cryptoFindings(rep)
	check(t, "hybrid fetch raises nothing", len(f.list), 0)

	// A classical session is a fact about the policy host.
	m.PolicyTLS.KeyExchange = "x25519"
	f.cryptoFindings(rep)
	check(t, "classical fetch", findingCodes(&f), []string{"info:mta_sts_kex_not_pq"})
	check(t, "finding host", f.list[0].Host, "mta-sts.example.com")

	// HTTP 404 over a verified session: the fetch failed, the session did not.
	status = http.StatusNotFound
	m = checkMTASTS(context.Background(), "example.com", rec, nil, 2*time.Second, lookup)
	check(t, "fetch failed", m.Error, "policy fetch failed: HTTP 404")
	check(t, "session still described", m.PolicyTLS != nil && m.PolicyTLS.Fingerprint == fingerprint(leaf), true)

	// A certificate that does not verify: no session, nothing described.
	withRoots(t, newTestCA(t, "another root").pool)
	m = checkMTASTS(context.Background(), "example.com", rec, nil, 2*time.Second, lookup)
	check(t, "verification failure reported", strings.Contains(m.Error, "policy fetch failed"), true)
	check(t, "no policy_tls", m.PolicyTLS == nil, true)
	check(t, "no certificates kept", m.served == nil && m.verified == nil, true)
	check(t, "no inventory section", cryptoMTASTS(&Report{Mail: &MailReport{MTASTS: m}}) == nil, true)

	// No record, no fetch.
	m = checkMTASTS(context.Background(), "example.com", Lookup{}, nil, time.Second, lookup)
	check(t, "no record", m.PolicyTLS == nil, true)
}

// quicprobe's real output with and without the handshake's crypto fields
// (google.com, captured 2026-10 and 2026-12-02).
func TestParseQUIC_CryptoFields(t *testing.T) {
	q := parseQUIC([]byte(fixture(t, "quicprobe/google_supported_crypto.json")))
	check(t, "supported", q.Supported, true)
	check(t, "group", q.KeyExchange, "X25519MLKEM768")
	check(t, "leaf key", q.CertKey, "ECDSA P-256")
	check(t, "fingerprint", len(q.CertFingerprint), 64)
	b, _ := json.Marshal(q)
	check(t, "written to the report", strings.Contains(string(b), `"key_exchange":"X25519MLKEM768"`) && strings.Contains(string(b), `"cert_key":"ECDSA P-256"`), true)

	old := parseQUIC([]byte(fixture(t, "quicprobe/google_supported.json")))
	check(t, "older build: fields empty", old.KeyExchange+old.CertKey+old.CertFingerprint, "")
	b, _ = json.Marshal(old)
	check(t, "older build: keys absent", strings.Contains(string(b), "key_exchange") || strings.Contains(string(b), "cert_"), false)
	rep := webOf(AddrWeb{IP: "192.0.2.1", QUIC: &old})
	check(t, "older build: not examined", cryptoQUIC(rep) == nil, true)
	var f findings
	f.cryptoFindings(rep)
	check(t, "older build: no finding", len(f.list), 0)
}

// Left to the system resolver, dog applies the search list to a name
// without an inner dot, so those go to the resolv.conf nameserver by
// address. Every other query is unchanged.
func TestLookupCache_DotlessNamesBypassTheSearchList(t *testing.T) {
	withResolvConf(t, "search example.net\nnameserver 192.0.2.53\nnameserver 2001:db8::53\n")
	c := newLookupCache(context.Background(), baseConfig("example.org", ""), newFakeRunner())
	check(t, "root", c.server("."), "192.0.2.53")
	check(t, "tld", c.server("org"), "192.0.2.53")
	check(t, "tld, absolute", c.server("org."), "192.0.2.53")
	check(t, "name with a dot", c.server("example.org"), "")
	v6 := baseConfig("example.org", "")
	v6.Families = []string{familyIPv6}
	check(t, "first server of a wanted family", newLookupCache(context.Background(), v6, newFakeRunner()).server("org"), "2001:db8::53")
	explicit := newLookupCache(context.Background(), baseConfig("example.org", "127.0.0.1:8053"), newFakeRunner())
	check(t, "explicit resolver is used as given", []string{explicit.server("."), explicit.server("example.org")}, []string{"127.0.0.1:8053", "127.0.0.1:8053"})
	withResolvConf(t, "search example.net\n")
	check(t, "no nameserver listed", c.server("org"), "")

	// The query that reaches dog names the server and the root.
	withResolvConf(t, "search example.net\nnameserver 192.0.2.53\n")
	r := newFakeRunner()
	r.on("dog", dogArgs("192.0.2.53", 5, ".", "DNSKEY"), dogCall(t, "dog/chain/root_dnskey.json"))
	l := newLookupCache(context.Background(), baseConfig("example.org", ""), r).get(".", "DNSKEY")
	check(t, "root keys read", len(l.Records), 3)

	name, err := queryName(".")
	check(t, "root query name", []any{name, err}, []any{".", nil})
	name, _ = queryName("WWW.Example.ORG.")
	check(t, "normalised", name, "www.example.org")
	_, err = queryName("not a name")
	check(t, "invalid name refused", err != nil, true)
}

// Every finding code of the crypto checks keeps one severity, and each
// is spelled where the scan in TestFindings_OneSeverityPerCode finds it.
func TestCryptoFindingCodes(t *testing.T) {
	src, err := os.ReadFile("cryptoreport.go")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, m := range regexp.MustCompile(`f\.(fail|warn|info)\("([a-z0-9_]+)"`).FindAllStringSubmatch(string(src), -1) {
		got[m[2]] = m[1]
	}
	check(t, "codes", got, map[string]string{
		"tls_kex_not_pq": "info", "quic_kex_not_pq": "info", "mta_sts_kex_not_pq": "info", "dnssec_ds_sha1": "info",
		"tls_static_rsa_kex": "info", "cert_weak_signature": "warn", "cert_rsa_key_short": "warn",
		"dnssec_rsa_key_short": "warn", "dnssec_deprecated_algorithm": "warn",
	})
}

// Reports captured live on 2026-12-02 with the crypto sections in them.
// The findings and the inventory are rebuilt from the decoded JSON alone
// and must come out as captured: nothing in them may depend on state the
// report does not carry, or a consumer replaying a stored report would
// see something else.
func TestCrypto_RebuiltFromCapturedReports(t *testing.T) {
	for _, name := range []string{"cloudflare.com", "gmail.com", "nominet.co.uk"} {
		b, err := os.ReadFile("testdata/reports/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var captured, rep Report
		if err := json.Unmarshal(b, &captured); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &rep); err != nil {
			t.Fatal(err)
		}
		buildFindings(&rep)
		check(t, name+": findings", replayable(rep.Findings), replayable(captured.Findings))
		check(t, name+": inventory", buildCrypto(&rep), captured.Crypto)
		check(t, name+": every chain's certificates are listed", missingCerts(&rep), []string(nil))
	}
}

// replayable drops the absence facts, which a run derives from whether
// its lookups were answered and a stored report does not carry.
func replayable(list []Finding) []Finding {
	var out []Finding
	for _, f := range list {
		if !absenceFacts[f.Code] {
			out = append(out, f)
		}
	}
	return out
}

// missingCerts lists fingerprints a chain or an address names that the
// certificates map does not hold.
func missingCerts(rep *Report) []string {
	var missing []string
	need := func(fp string) {
		if _, ok := rep.Certificates[fp]; fp != "" && !ok {
			missing = append(missing, fp)
		}
	}
	for _, ch := range rep.Chains {
		for _, fp := range append(append([]string{}, ch.Served...), ch.Verified...) {
			need(fp)
		}
	}
	for _, a := range webAddrs(rep) {
		if a.TLS == nil {
			continue
		}
		need(a.TLS.OtherKeyCertFingerprint)
		if a.TLS.Cert != nil {
			need(a.TLS.Cert.Fingerprint)
		}
		if _, ok := rep.Chains[a.TLS.ChainID]; a.TLS.ChainID != "" && !ok {
			missing = append(missing, "chain "+a.TLS.ChainID)
		}
	}
	return missing
}

// What the captures show, read the way a consumer would.
func TestCrypto_CapturedFacts(t *testing.T) {
	load := func(name string) *Report {
		rep, _, _ := replayFixture(t, "testdata/reports/"+name+".json")
		return rep
	}
	cf := load("cloudflare.com")
	a := cf.Web.Apex.IPv4[0].TLS
	check(t, "cloudflare: hybrid key exchange", a.KeyExchange, "X25519MLKEM768")
	check(t, "cloudflare: static RSA accepted", a.StaticRSAKex, boolPtr(true))
	check(t, "cloudflare: a second, RSA certificate", cf.Certificates[a.OtherKeyCertFingerprint].Key, "RSA 2048")
	check(t, "cloudflare: main leaf", a.Cert.Key, "ECDSA P-256")
	check(t, "cloudflare: no ML-KEM-1024", a.MLKEM1024, boolPtr(false))
	anchor := cf.Chains[a.ChainID].Verified
	check(t, "cloudflare: verified path ends at a self-signed anchor", cf.Certificates[anchor[len(anchor)-1]].SelfSigned, true)
	check(t, "cloudflare: static RSA is info", contains(reportCodes(cf), "info:tls_static_rsa_kex"), true)
	check(t, "cloudflare: no post-quantum finding", contains(reportCodes(cf), "tls_kex_not_pq"), false)
	check(t, "cloudflare: both chains' anchors", cf.Crypto.Web.AnchorKeys, []string{"ECDSA P-384", "RSA 4096"})
	check(t, "cloudflare: the main chain's anchor is among them", contains(cf.Crypto.Web.AnchorKeys, cf.Certificates[anchor[len(anchor)-1]].Key), true)
	otherPath := cf.Chains[cf.otherChainID(a.OtherKeyCertFingerprint)].Verified
	check(t, "cloudflare: the RSA chain verified to its own anchor", cf.Certificates[otherPath[len(otherPath)-1]].Key, "RSA 4096")
	check(t, "cloudflare: cipher suites listed", cf.Crypto.Web.Ciphers, []string{a.Cipher})
	check(t, "cloudflare: chain to the root", cf.DNSSEC.Zones[len(cf.DNSSEC.Zones)-1].Zone, ".")

	gm := load("gmail.com")
	check(t, "gmail: policy fetch described", gm.Mail.MTASTS.PolicyTLS.KeyExchange, "X25519MLKEM768")
	_, ok := gm.Chains[gm.Mail.MTASTS.PolicyTLS.ChainID]
	check(t, "gmail: policy chain listed", ok, true)
	check(t, "gmail: ML-KEM-1024 accepted", gm.Crypto.Web.MLKEM1024, boolPtr(true))
	check(t, "gmail: unsigned, no zones", len(gm.DNSSEC.Zones) == 0 && gm.Crypto.DNSSEC == nil, true)

	nm := load("nominet.co.uk")
	var zones []string
	for _, z := range nm.DNSSEC.Zones {
		zones = append(zones, z.Zone)
	}
	check(t, "nominet: co.uk is a zone of its own", zones, []string{"nominet.co.uk", "co.uk", "uk", "."})
}
