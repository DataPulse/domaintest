package main

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// groupNames are the IANA "TLS Supported Groups" names of the key exchange
// groups the probe can negotiate.
var groupNames = map[tls.CurveID]string{
	tls.CurveP256:          "secp256r1",
	tls.CurveP384:          "secp384r1",
	tls.CurveP521:          "secp521r1",
	tls.X25519:             "x25519",
	tls.X25519MLKEM768:     "X25519MLKEM768",
	tls.SecP256r1MLKEM768:  "SecP256r1MLKEM768",
	tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
	tls.MLKEM1024:          "MLKEM1024",
}

// groupName names a key exchange group. Zero, which a handshake without a
// group reports (static RSA key exchange), is the empty string.
func groupName(id tls.CurveID) string {
	if id == 0 {
		return ""
	}
	if n, ok := groupNames[id]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", uint16(id))
}

// isPQGroup reports whether a named group includes a post-quantum key
// encapsulation: every such group registered for TLS carries ML-KEM in its
// name, alone or as a hybrid with a classical curve.
func isPQGroup(name string) bool {
	return strings.Contains(name, "MLKEM")
}

// suitesNamed returns every cipher suite the TLS library implements whose
// name starts with prefix, including the ones it no longer offers by
// default. Naming a suite explicitly is what makes the client offer it.
func suitesNamed(prefix string) []uint16 {
	var ids []uint16
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if strings.HasPrefix(s.Name, prefix) {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

var (
	// rsaKexSuites exchange the key by encrypting it to the certificate's
	// RSA key: no forward secrecy, so the key decrypts recorded sessions.
	rsaKexSuites = suitesNamed("TLS_RSA_WITH_")
	// The ECDHE suites of TLS 1.2 name the certificate key type the server
	// must sign with, which is what lets a handshake ask for one type.
	ecdheECDSASuites = suitesNamed("TLS_ECDHE_ECDSA_WITH_")
	ecdheRSASuites   = suitesNamed("TLS_ECDHE_RSA_WITH_")
	// mlkem1024Groups are the groups built on ML-KEM-1024.
	mlkem1024Groups = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024}
)

// handshakeAnswer is the outcome of one question put as a handshake.
// accepted is true when it completed, false when the server turned it
// down, and nil when the question was never put: a connection that could
// not be made, or a handshake still unanswered at the deadline.
type handshakeAnswer struct {
	accepted *bool
	state    tls.ConnectionState
	err      error
}

func tryHandshake(ctx context.Context, d dialer, ip netip.Addr, cfg *tls.Config, timeout time.Duration) handshakeAnswer {
	state, err, dialed := handshakeOnce(ctx, d, ip, cfg, timeout)
	switch {
	case !dialed:
		return handshakeAnswer{err: err}
	case err == nil:
		return handshakeAnswer{accepted: boolPtr(true), state: state}
	case ctx.Err() != nil, isTimeoutErr(err):
		return handshakeAnswer{err: err}
	}
	return handshakeAnswer{accepted: boolPtr(false), err: err}
}

// Go keeps the alert type unexported, so an alert is known by its fixed
// text, as for noALPNAlert.
func protocolVersionAlert(err error) bool {
	return err != nil && strings.Contains(err.Error(), "protocol version not supported")
}

func handshakeFailureAlert(err error) bool {
	return err != nil && strings.Contains(err.Error(), "remote error: tls: handshake failure")
}

// probeVariants puts the questions the main handshake cannot answer, each
// on a connection of its own and all at once: TLS 1.0 and 1.1, static RSA
// key exchange, a certificate of the other key type, and ML-KEM-1024.
func probeVariants(ctx context.Context, d dialer, ip netip.Addr, host string, res *TLSResult, timeout time.Duration) {
	var other otherKeyAnswer
	parallel(
		func() { res.TLS10 = acceptsVersion(ctx, d, ip, host, tls.VersionTLS10, timeout) },
		func() { res.TLS11 = acceptsVersion(ctx, d, ip, host, tls.VersionTLS11, timeout) },
		func() { res.StaticRSAKex = acceptsStaticRSA(ctx, d, ip, host, timeout) },
		func() { other = otherKeyCert(ctx, d, ip, host, res.chain, timeout) },
		func() { res.MLKEM1024, res.MLKEM1024Group = acceptsMLKEM1024(ctx, d, ip, host, timeout) },
	)
	tls12 := res.Version == "TLS 1.2" || isTrue(res.StaticRSAKex)
	res.OtherKeyCert = other.verdict(tls12)
	if isTrue(res.OtherKeyCert) {
		res.otherChain = other.chain
		res.OtherKeyCertFingerprint = fingerprint(other.chain[0])
		// The second chain is verified as served: no intermediate is
		// fetched for it, and a failure leaves its path null rather than
		// raising a finding about a certificate most clients never see.
		if path, err := verifyChain(other.chain[0], other.chain[1:], host); err == nil {
			res.otherVerified = path
		}
	}
}

// acceptsStaticRSA asks whether a handshake offering only RSA key exchange
// completes. Those suites end at TLS 1.2, so that is the highest version
// offered.
func acceptsStaticRSA(ctx context.Context, d dialer, ip netip.Addr, host string, timeout time.Duration) *bool {
	cfg := tlsConfig(host, tls.VersionTLS10, tls.VersionTLS12)
	cfg.CipherSuites = rsaKexSuites
	return tryHandshake(ctx, d, ip, cfg, timeout).accepted
}

// acceptsMLKEM1024 asks whether a TLS 1.3 handshake offering only the
// ML-KEM-1024 groups completes, and names the group chosen. A server
// without TLS 1.3 has no ML-KEM group at all, so its refusal is a no.
func acceptsMLKEM1024(ctx context.Context, d dialer, ip netip.Addr, host string, timeout time.Duration) (*bool, string) {
	cfg := tlsConfig(host, tls.VersionTLS13, tls.VersionTLS13)
	cfg.CurvePreferences = mlkem1024Groups
	ans := tryHandshake(ctx, d, ip, cfg, timeout)
	if !isTrue(ans.accepted) {
		return ans.accepted, ""
	}
	return ans.accepted, groupName(ans.state.CurveID)
}

// otherKeyAnswer is what the other-key handshake showed, before it is
// known whether the server speaks TLS 1.2 at all.
type otherKeyAnswer struct {
	asked   bool                // the handshake got an answer
	chain   []*x509.Certificate // a certificate of the other key type was served
	noTLS12 bool                // refused with protocol_version: the question did not reach the certificate choice
	refused bool                // refused with handshake_failure: no suite in common
}

// verdict is true when the other certificate was served; false when the
// server speaks TLS 1.2 and would not complete with the other key type;
// nil otherwise. tls12 says another handshake showed TLS 1.2 working: only
// then does an unexplained failure count as a refusal.
func (o otherKeyAnswer) verdict(tls12 bool) *bool {
	switch {
	case !o.asked || o.noTLS12:
		return nil
	case o.chain != nil:
		return boolPtr(true)
	case o.refused || tls12:
		return boolPtr(false)
	}
	return nil
}

// otherKeyCert asks for a certificate of the key type the main handshake
// did not show: ECDSA or Ed25519 when the main leaf is RSA, RSA otherwise.
// The signature algorithms a client accepts cannot be narrowed through the
// TLS library, so the question is put in TLS 1.2, where the cipher suite
// names the certificate key type.
func otherKeyCert(ctx context.Context, d dialer, ip netip.Addr, host string, main []*x509.Certificate, timeout time.Duration) otherKeyAnswer {
	if len(main) == 0 {
		return otherKeyAnswer{}
	}
	mainRSA := isRSAKey(main[0])
	cfg := tlsConfig(host, tls.VersionTLS12, tls.VersionTLS12)
	cfg.CipherSuites = ecdheRSASuites
	if mainRSA {
		cfg.CipherSuites = ecdheECDSASuites
	}
	ans := tryHandshake(ctx, d, ip, cfg, timeout)
	switch {
	case ans.accepted == nil:
		return otherKeyAnswer{}
	case !*ans.accepted:
		return otherKeyAnswer{asked: true, noTLS12: protocolVersionAlert(ans.err), refused: handshakeFailureAlert(ans.err)}
	}
	served := ans.state.PeerCertificates
	if len(served) == 0 || isRSAKey(served[0]) == mainRSA {
		return otherKeyAnswer{asked: true, refused: true}
	}
	return otherKeyAnswer{asked: true, chain: served}
}

func isRSAKey(c *x509.Certificate) bool {
	_, ok := c.PublicKey.(*rsa.PublicKey)
	return ok
}
