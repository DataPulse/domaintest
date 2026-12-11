package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestGroupName(t *testing.T) {
	cases := map[tls.CurveID]string{
		0: "", tls.X25519: "x25519", tls.CurveP256: "secp256r1", tls.CurveP384: "secp384r1", tls.CurveP521: "secp521r1",
		tls.X25519MLKEM768: "X25519MLKEM768", tls.SecP256r1MLKEM768: "SecP256r1MLKEM768",
		tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024", tls.MLKEM1024: "MLKEM1024", 0x6399: "0x6399",
	}
	for id, want := range cases {
		check(t, "group "+want, groupName(id), want)
	}
	for name, want := range map[string]bool{
		"X25519MLKEM768": true, "SecP256r1MLKEM768": true, "SecP384r1MLKEM1024": true, "MLKEM1024": true,
		"x25519": false, "secp256r1": false, "secp384r1": false, "": false, "0x6399": false,
	} {
		check(t, "post-quantum "+name, isPQGroup(name), want)
	}
}

// The suite lists are what make each question specific: a list that came
// back empty would offer the library's defaults and answer something else.
func TestSuiteLists(t *testing.T) {
	check(t, "static RSA suites", len(rsaKexSuites) >= 4, true)
	check(t, "ECDHE-ECDSA suites", len(ecdheECDSASuites) >= 3, true)
	check(t, "ECDHE-RSA suites", len(ecdheRSASuites) >= 3, true)
	for _, id := range rsaKexSuites {
		check(t, "static RSA suite "+tls.CipherSuiteName(id), tls.CipherSuiteName(id)[:13], "TLS_RSA_WITH_")
	}
}

// rsaLeaf mints an RSA leaf under ca.
func rsaLeaf(t *testing.T, ca *testCA, bits int, sans ...string) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: sans[0]},
		DNSNames:     sans,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key, Leaf: leaf}
}

// ecdsaLeaf mints an ECDSA P-256 leaf under ca.
func ecdsaLeaf(t *testing.T, ca *testCA, sans ...string) tls.Certificate {
	t.Helper()
	leaf, key := ca.issue(t, certSpec{sans: sans, issuer: ca})
	return tls.Certificate{Certificate: [][]byte{leaf.Raw, ca.cert.Raw}, PrivateKey: key, Leaf: leaf}
}

// variantServer starts a TLS server from a full configuration and maps it
// at a test address.
func variantServer(t *testing.T, d *mappedDialer, ip string, cfg *tls.Config) netip.Addr {
	t.Helper()
	srv := httptest.NewUnstartedServer(okHandler(nil))
	cfg.NextProtos = []string{"h2", "http/1.1"}
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	d.mapTarget(ip, 443, srv)
	return netip.MustParseAddr(ip)
}

// probeMain runs the main handshake and then the variants, as
// probeHTTPSPort does.
func probeMain(t *testing.T, d *mappedDialer, ip netip.Addr, host string) TLSResult {
	t.Helper()
	conn, err := d.DialContext(context.Background(), "tcp4", netip.AddrPortFrom(ip, 443).String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tc, res := probeTLS(context.Background(), conn, host, host, "www."+host, time.Now().Add(2*time.Second))
	if tc == nil {
		t.Fatalf("main handshake failed: %+v", res)
	}
	probeVariants(context.Background(), d, ip, host, &res, 2*time.Second)
	return res
}

func TestProbeVariants(t *testing.T) {
	ca := newTestCA(t, "root")
	withRoots(t, ca.pool)
	host := "example.test"
	ec, rsaCert := ecdsaLeaf(t, ca, host), rsaLeaf(t, ca, 2048, host)
	d := newMappedDialer()

	// Both key types, static RSA suites enabled, the library's default
	// groups. The ECDSA certificate is listed first, so the main handshake
	// is served it and the other-key handshake the RSA one.
	both := variantServer(t, d, "192.0.2.20", &tls.Config{
		Certificates: []tls.Certificate{ec, rsaCert},
		MinVersion:   tls.VersionTLS12,
		CipherSuites: append(append([]uint16{}, rsaKexSuites...), append(ecdheECDSASuites, ecdheRSASuites...)...),
	})
	res := probeMain(t, d, both, host)
	check(t, "both: main leaf", res.Cert.Key, "ECDSA P-256")
	check(t, "both: default group is the hybrid", res.KeyExchange, "X25519MLKEM768")
	check(t, "both: static RSA accepted", res.StaticRSAKex, boolPtr(true))
	check(t, "both: other key served", res.OtherKeyCert, boolPtr(true))
	check(t, "both: other key is the RSA leaf", res.OtherKeyCertFingerprint, fingerprint(rsaCert.Leaf))
	check(t, "both: other chain kept", len(res.otherChain), 2)
	check(t, "both: other chain verified to the anchor", res.otherVerified, []*x509.Certificate{rsaCert.Leaf, ca.cert})

	// A second chain that does not verify (its CA is not trusted) is
	// still reported, with no path and no finding of its own.
	rogue := newTestCA(t, "rogue")
	mixed := variantServer(t, d, "192.0.2.25", &tls.Config{
		Certificates: []tls.Certificate{ec, rsaLeaf(t, rogue, 2048, host)},
		MinVersion:   tls.VersionTLS12,
		CipherSuites: append(append([]uint16{}, ecdheECDSASuites...), ecdheRSASuites...),
	})
	untrusted := probeMain(t, d, mixed, host)
	check(t, "untrusted other chain: served", untrusted.OtherKeyCert, boolPtr(true))
	check(t, "untrusted other chain: no path", untrusted.otherVerified == nil, true)
	check(t, "untrusted other chain: main verdict untouched", untrusted.Chain, ChainValid)
	check(t, "both: ML-KEM-1024 accepted", res.MLKEM1024, boolPtr(true))
	check(t, "both: ML-KEM-1024 group", res.MLKEM1024Group, "SecP384r1MLKEM1024")
	check(t, "both: chain id", len(res.ChainID), 16)
	check(t, "both: verified path ends at the anchor", fingerprint(res.verified[len(res.verified)-1]), fingerprint(ca.cert))

	// RSA first: the other key is then the ECDSA one.
	rsaFirst := variantServer(t, d, "192.0.2.21", &tls.Config{Certificates: []tls.Certificate{rsaCert, ec}, MinVersion: tls.VersionTLS12})
	res = probeMain(t, d, rsaFirst, host)
	check(t, "rsa first: main leaf", res.Cert.Key, "RSA 2048")
	check(t, "rsa first: other key is the ECDSA leaf", res.OtherKeyCertFingerprint, fingerprint(ec.Leaf))
	check(t, "rsa first: default suites refuse static RSA", res.StaticRSAKex, boolPtr(false))

	// One ECDSA certificate, classical groups only.
	classical := variantServer(t, d, "192.0.2.22", &tls.Config{
		Certificates: []tls.Certificate{ec}, MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	})
	res = probeMain(t, d, classical, host)
	check(t, "classical: group", res.KeyExchange, "x25519")
	check(t, "classical: no other key", res.OtherKeyCert, boolPtr(false))
	check(t, "classical: no fingerprint", res.OtherKeyCertFingerprint, "")
	check(t, "classical: static RSA impossible with an ECDSA key", res.StaticRSAKex, boolPtr(false))
	check(t, "classical: ML-KEM-1024 refused", res.MLKEM1024, boolPtr(false))
	check(t, "classical: no group named", res.MLKEM1024Group, "")

	// TLS 1.3 only: the other-key question needs TLS 1.2 and was never
	// put, which is not a refusal. Static RSA cannot exist there.
	only13 := variantServer(t, d, "192.0.2.23", &tls.Config{Certificates: []tls.Certificate{ec}, MinVersion: tls.VersionTLS13})
	res = probeMain(t, d, only13, host)
	check(t, "1.3 only: other key unknown", res.OtherKeyCert == nil, true)
	check(t, "1.3 only: static RSA refused", res.StaticRSAKex, boolPtr(false))
	check(t, "1.3 only: ML-KEM-1024 accepted", res.MLKEM1024, boolPtr(true))

	// TLS 1.2 at most: no ML-KEM group exists below TLS 1.3. The server
	// names its one group: which of several a Go TLS 1.2 server picks
	// depends on the Go release (X25519 to 1.27.4, P-384 from 1.27.5).
	only12 := variantServer(t, d, "192.0.2.24", &tls.Config{
		Certificates: []tls.Certificate{ec}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	res = probeMain(t, d, only12, host)
	check(t, "1.2 only: version", res.Version, "TLS 1.2")
	check(t, "1.2 only: classical group", res.KeyExchange, "x25519")
	check(t, "1.2 only: ML-KEM-1024 refused", res.MLKEM1024, boolPtr(false))
	check(t, "1.2 only: no other key", res.OtherKeyCert, boolPtr(false))
}

// A question that was never put is null, never a refusal.
func TestProbeVariants_UnaskedIsNull(t *testing.T) {
	ca := newTestCA(t, "root")
	leaf, _ := ca.issue(t, certSpec{sans: []string{"example.test"}, issuer: ca})
	main := []*x509.Certificate{leaf}
	ctx := context.Background()

	unmapped := netip.MustParseAddr("192.0.2.30")
	res := TLSResult{Version: "TLS 1.3", chain: main}
	probeVariants(ctx, newMappedDialer(), unmapped, "example.test", &res, time.Second)
	check(t, "refused connection: all null", []any{res.TLS10, res.TLS11, res.StaticRSAKex, res.OtherKeyCert, res.MLKEM1024},
		[]any{(*bool)(nil), (*bool)(nil), (*bool)(nil), (*bool)(nil), (*bool)(nil)})

	silent := &silentDialer{t: t}
	ip := netip.MustParseAddr("192.0.2.31")
	check(t, "unanswered static RSA", acceptsStaticRSA(ctx, silent, ip, "example.test", 200*time.Millisecond) == nil, true)
	got, group := acceptsMLKEM1024(ctx, silent, ip, "example.test", 200*time.Millisecond)
	check(t, "unanswered ML-KEM-1024", got == nil && group == "", true)
	check(t, "unanswered other key", otherKeyCert(ctx, silent, ip, "example.test", main, 200*time.Millisecond).verdict(true) == nil, true)
	check(t, "no main leaf, no question", otherKeyCert(ctx, silent, ip, "example.test", nil, time.Second).verdict(true) == nil, true)
}

func TestOtherKeyAnswer_Verdict(t *testing.T) {
	chain := []*x509.Certificate{{}}
	cases := []struct {
		name  string
		ans   otherKeyAnswer
		tls12 bool
		want  *bool
	}{
		{"never asked", otherKeyAnswer{}, true, nil},
		{"served", otherKeyAnswer{asked: true, chain: chain}, false, boolPtr(true)},
		{"no TLS 1.2", otherKeyAnswer{asked: true, noTLS12: true}, false, nil},
		{"no TLS 1.2 outranks other evidence", otherKeyAnswer{asked: true, noTLS12: true}, true, nil},
		{"handshake failure", otherKeyAnswer{asked: true, refused: true}, false, boolPtr(false)},
		{"unexplained failure, TLS 1.2 seen", otherKeyAnswer{asked: true}, true, boolPtr(false)},
		{"unexplained failure, TLS 1.2 not seen", otherKeyAnswer{asked: true}, false, nil},
	}
	for _, c := range cases {
		check(t, c.name, c.ans.verdict(c.tls12), c.want)
	}
}

// A server that speaks only RSA key exchange refuses the main handshake,
// which does not offer it. The static RSA question is still put, and is
// the one fact the address yields; the other variants are not asked.
func TestProbeHTTPSPort_StaticRSAOnlyServer(t *testing.T) {
	ca := newTestCA(t, "root")
	withRoots(t, ca.pool)
	host := "example.test"
	d := newMappedDialer()
	ip := variantServer(t, d, "192.0.2.40", &tls.Config{
		Certificates: []tls.Certificate{rsaLeaf(t, ca, 2048, host)},
		MinVersion:   tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites: rsaKexSuites,
	})
	p := addrProbe{IP: ip}
	probeHTTPSPort(context.Background(), d, &p, host, host, "www."+host, 2*time.Second)
	check(t, "main handshake refused", p.TLS.Chain, ChainHandshakeFailed)
	check(t, "static RSA accepted", p.TLS.StaticRSAKex, boolPtr(true))
	check(t, "nothing else asked", []any{p.TLS.TLS10, p.TLS.OtherKeyCert, p.TLS.MLKEM1024}, []any{(*bool)(nil), (*bool)(nil), (*bool)(nil)})
}
