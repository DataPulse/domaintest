package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Integration tests hit the real dog, dig, quicprobe and the network.
// They are skipped under -short.

func integrationConfig(t *testing.T, args ...string) config {
	t.Helper()
	if testing.Short() {
		t.Skip("network test skipped in -short mode")
	}
	cfg, err := parseArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := resolveTools(&cfg); err != nil {
		t.Skipf("tools not available: %v", err)
	}
	return cfg
}

func TestIntegration_SignedDomainWithoutWeb(t *testing.T) {
	cfg := integrationConfig(t, "jschmidt.org")
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	if !rep.OK {
		t.Errorf("errors %v", rep.Errors)
	}
	if rep.DNSSEC.State != DNSSECSecure || rep.Delegation.Status != DelegationMatch {
		t.Errorf("dnssec %+v delegation %+v", rep.DNSSEC, rep.Delegation)
	}
	if !rep.DNS.Apex["MX"].HasRecords() || !hasSPF(rep.DNS.Apex["TXT"].Records) {
		t.Errorf("apex records %+v", rep.DNS.Apex)
	}
	if rep.DNS.ResolverReachable[familyIPv4] != ReachYes {
		t.Errorf("reachability %v", rep.DNS.ResolverReachable)
	}
}

func TestIntegration_WebDomain(t *testing.T) {
	cfg := integrationConfig(t, "google.com")
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	check(t, "errors", rep.Errors, []string{})
	check(t, "dnssec (google.com is unsigned)", rep.DNSSEC.State, DNSSECInsecure)
	if rep.Web.Apex == nil || len(rep.Web.Apex.IPv4) == 0 {
		t.Fatalf("expected apex web results, got %+v", rep.Web)
	}
	assertLiveWeb(t, "ipv4", rep.Web.Apex.IPv4[0])
	if len(rep.Web.Apex.IPv6) > 0 {
		assertLiveWeb(t, "ipv6", rep.Web.Apex.IPv6[0])
	}
}

// assertLiveWeb checks that a real web address answers on both ports and
// negotiated h3 over QUIC.
func assertLiveWeb(t *testing.T, label string, a AddrWeb) {
	t.Helper()
	check(t, label+" 80", a.HTTP, PortOpen)
	check(t, label+" 443", a.HTTPS, PortOpen)
	if a.QUIC == nil {
		t.Fatalf("%s: QUIC result missing", label)
	}
	check(t, label+" quic supported", a.QUIC.Supported, true)
	check(t, label+" alpn", a.QUIC.ALPN, "h3")
}

func TestIntegration_BogusZone(t *testing.T) {
	cfg := integrationConfig(t, "dnssec-failed.org", "@8.8.8.8")
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	if rep.OK || rep.DNSSEC.State != DNSSECBogus || !strings.Contains(rep.DNSSEC.EDE, "DNSKEY") {
		t.Errorf("expected bogus with EDE, got ok=%v dnssec %+v errors %v", rep.OK, rep.DNSSEC, rep.Errors)
	}
	if rep.DNS.ResolverReachable[familyIPv4] != ReachYes {
		t.Errorf("resolver should still be reachable: %v", rep.DNS.ResolverReachable)
	}
}

func TestIntegration_ParentServesChild(t *testing.T) {
	// The .cz servers also host nic.cz and answer authoritatively.
	cfg := integrationConfig(t, "nic.cz")
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	check(t, "delegation", rep.Delegation.Status, DelegationSameServers)
	check(t, "errors", rep.Errors, []string{})
}

func TestIntegration_IDNBothForms(t *testing.T) {
	// münchen.de is a live IDN; both spellings must produce the same report.
	ucfg := integrationConfig(t, "münchen.de")
	acfg := integrationConfig(t, "xn--mnchen-3ya.de")
	check(t, "same A-label", ucfg.Domain, acfg.Domain)
	rep := run(context.Background(), ucfg, execRunner{}, &netDialer{})
	check(t, "domain", rep.Domain, "xn--mnchen-3ya.de")
	check(t, "unicode", rep.UnicodeDomain, "münchen.de")
	check(t, "errors", rep.Errors, []string{})
	check(t, "delegation", rep.Delegation.Status, DelegationMatch)
	check(t, "has addresses", rep.DNS.Apex["A"].HasRecords(), true)
	if rep.Web.Apex == nil || len(rep.Web.Apex.IPv4) == 0 {
		t.Fatalf("expected web results, got %+v", rep.Web)
	}
	check(t, "http reachable", rep.Web.Apex.IPv4[0].HTTP, PortOpen)
}

func TestIntegration_TXTOnlyNameIsHealthy(t *testing.T) {
	cfg := integrationConfig(t, "_dmarc.jschmidt.org")
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	check(t, "ok", rep.OK, true)
	check(t, "errors", rep.Errors, []string{})
	check(t, "not a zone", rep.NotAZone, true)
	check(t, "enclosing zone", rep.EnclosingZone, "jschmidt.org")
	check(t, "dnssec", rep.DNSSEC.State, DNSSECSecure)
}

func TestIntegration_HostInsideZone(t *testing.T) {
	// Microsoft's own inbound mail host: a customer's host under this zone
	// exists only while that customer's tenant does.
	cfg := integrationConfig(t, "microsoft-com.mail.protection.outlook.com")
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	check(t, "not a zone", rep.NotAZone, true)
	check(t, "enclosing zone", rep.EnclosingZone, "mail.protection.outlook.com")
	check(t, "delegation", rep.Delegation.Status, DelegationNotAZone)
	check(t, "warned", contains(notes(rep), "not a zone apex"), true)
}

func TestIntegration_ResolverWithPort(t *testing.T) {
	// Google Public DNS answers on 53 only, so a wrong port must fail fast
	// and a right one must work, proving the port reaches dog.
	cfg := integrationConfig(t, "jschmidt.org", "@8.8.8.8:53", "-t", "2")
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	check(t, "resolver", rep.Resolver, "8.8.8.8:53")
	check(t, "MX answered via explicit port", rep.DNS.Apex["MX"].HasRecords(), true)
}

func TestIntegration_RealMainHealthy(t *testing.T) {
	if testing.Short() {
		t.Skip("network test skipped in -short mode")
	}
	var out, errBuf bytes.Buffer
	rc := realMain([]string{"-pretty", "jschmidt.org"}, &out, &errBuf)
	check(t, "exit code", rc, 0)
	check(t, "stderr empty", errBuf.String(), "")
	var rep Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, out.String())
	}
	check(t, "ok", rep.OK, true)
	check(t, "pretty output indented", strings.Contains(out.String(), "\n  \"domain\""), true)
}

func TestIntegration_NXDomain(t *testing.T) {
	cfg := integrationConfig(t, "nosuch-domaintest-zzz-qq.org")
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	if rep.OK || !contains(rep.Errors, "NXDOMAIN") {
		t.Errorf("errors %v", rep.Errors)
	}
}

func TestIntegration_DeadResolverHonoursTimeout(t *testing.T) {
	cfg := integrationConfig(t, "jschmidt.org", "@192.0.2.1", "-t", "2")
	start := time.Now()
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	elapsed := time.Since(start)
	if elapsed > 8*time.Second {
		t.Errorf("run took %v with -t 2", elapsed)
	}
	if rep.OK || !contains(rep.Errors, "timed out") {
		t.Errorf("errors %v", rep.Errors)
	}
}

func buildDomaintest(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("binary test skipped in -short mode")
	}
	bin := filepath.Join(t.TempDir(), "domaintest_test_bin")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build failed: %v\n%s", err, out)
	}
	return bin
}

// runBinary executes the built domaintest and returns its exit code and
// stdout.
func runBinary(t *testing.T, bin string, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err != nil && cmd.ProcessState == nil {
		t.Fatalf("could not run binary: %v", err)
	}
	t.Logf("%v: exit %d stderr %q", args, cmd.ProcessState.ExitCode(), stderr.String())
	return cmd.ProcessState.ExitCode(), stdout.String()
}

func TestIntegration_Binary(t *testing.T) {
	bin := buildDomaintest(t)
	if _, err := os.Stat(filepath.Join("..", "quicprobe", "quicprobe")); err != nil {
		t.Skipf("sibling quicprobe binary missing: %v", err)
	}

	rc, out := runBinary(t, bin, "-t", "3", "jschmidt.org")
	check(t, "healthy exit", rc, 0)
	var rep Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, out)
	}
	check(t, "ok", rep.OK, true)
	check(t, "domain", rep.Domain, "jschmidt.org")
	check(t, "single line", strings.Count(out, "\n"), 1)

	rc, _ = runBinary(t, bin, "dnssec-failed.org", "@8.8.8.8")
	check(t, "bogus zone exit", rc, 1)

	rc, out = runBinary(t, bin)
	check(t, "usage exit", rc, 2)
	check(t, "no stdout on usage error", out, "")
}

// ---- deep checks (network) ---------------------------------------------

func TestIntegration_BadSSL(t *testing.T) {
	cases := []struct {
		host  string
		chain []string // acceptable classifications
	}{
		{"expired.badssl.com", []string{ChainExpired}},
		{"wrong.host.badssl.com", []string{ChainHostnameMismatch}},
		{"self-signed.badssl.com", []string{ChainSelfSigned}},
		{"untrusted-root.badssl.com", []string{ChainUntrustedRoot}},
		// incomplete-chain.badssl.com currently chains to "ISRG Root YR", a
		// root that older trust stores (Debian 12 here) do not carry, in
		// which case fetching the intermediate cannot rescue it and
		// untrusted_root is the honest verdict from this vantage point.
		{"incomplete-chain.badssl.com", []string{ChainIncomplete, ChainUntrustedRoot}},
		{"badssl.com", []string{ChainValid}},
	}
	for _, c := range cases {
		t.Run(c.host, func(t *testing.T) {
			cfg := integrationConfig(t, c.host)
			rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
			if rep.Web.Apex == nil || len(rep.Web.Apex.IPv4) == 0 || rep.Web.Apex.IPv4[0].TLS == nil {
				// Every badssl host shares one address, and this suite opens
				// several connections to each; the site throttles bursts.
				t.Skipf("badssl.com did not answer on 443: %+v", rep.Web)
			}
			tlsRes := rep.Web.Apex.IPv4[0].TLS
			if tlsRes.Chain == ChainHandshakeFailed && !contains(c.chain, ChainHandshakeFailed) {
				t.Skipf("badssl.com refused the handshake (throttling): %s", tlsRes.Error)
			}
			check(t, "chain "+tlsRes.Chain, contains(c.chain, tlsRes.Chain), true)
			check(t, "certificate parsed", tlsRes.Cert != nil, true)
			check(t, "ok only for the valid one", rep.OK, tlsRes.Chain == ChainValid)
			if tlsRes.Chain != ChainValid {
				check(t, "chain error surfaces", contains(rep.Errors, "certificate "+strings.ReplaceAll(tlsRes.Chain, "_", " ")), true)
			}
		})
	}
}

func TestIntegration_MailPosture(t *testing.T) {
	cfg := integrationConfig(t, "jschmidt.org")
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	m := rep.Mail
	if m == nil {
		t.Fatal("mail section missing")
	}
	check(t, "dmarc", m.DMARC.Policy, "quarantine")
	check(t, "spf softfail", m.SPF.All, "~all")
	check(t, "spf within limit", m.SPF.Lookups <= spfLookupLimit, true)
	// amazonses.com's TXT answer is over 512 octets, which every domain
	// including it inherits as a warning; nothing else may be flagged.
	check(t, "spf problems", len(m.SPF.Problems) <= 1, true)
	for _, p := range m.SPF.Problems {
		check(t, "only the amazonses size warning", strings.HasPrefix(p, "include:amazonses.com TXT answer is"), true)
	}
	check(t, "mx resolves", m.MX[0].Addresses > 0, true)
	check(t, "dkim selectors", m.DKIM.SelectorsFound, []string{"selector1", "selector2"})
	check(t, "errors", rep.Errors, []string{})
	n := rep.Nameservers
	if n == nil {
		t.Fatal("nameservers missing")
	}
	check(t, "four NS", n.Count, 4)
	for _, s := range n.Servers {
		check(t, "authoritative "+s.IP, s.AA, true)
		check(t, "edns "+s.IP, s.EDNS, true)
		check(t, "tcp "+s.IP, s.TCP, true)
	}
	check(t, "serials consistent", *n.SerialsConsistent, true)
}

func TestIntegration_GoogleTLSAndCAA(t *testing.T) {
	cfg := integrationConfig(t, "-redirectlog", "google.com")
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	a := rep.Web.Apex.IPv4[0]
	check(t, "chain", a.TLS.Chain, ChainValid)
	check(t, "tls 1.3", a.TLS.Version, "TLS 1.3")
	// Google still accepts TLS 1.0 and 1.1 on the apex; the tool reports it.
	check(t, "old versions still accepted (warned)", isTrue(a.TLS.TLS10) && contains(notes(rep), "TLS 1.0/1.1 still accepted"), true)
	check(t, "https status is a redirect to www", a.HTTPSRes.Status, 301)
	check(t, "http answers with a redirect", isRedirect(a.HTTPRes.Status), true)
	check(t, "redirect chain ends at www", strings.Contains(rep.Web.Apex.Redirects[familyIPv4].FinalURL+rep.Web.Apex.Redirects[familyIPv4].External, "www.google.com"), true)
	apexCAA := rep.CAA.Hosts["apex"]
	check(t, "caa permitted", apexCAA.Permitted != nil && *apexCAA.Permitted, true)
	check(t, "issuer mapped", strings.HasPrefix(apexCAA.Issuer, "Google Trust Services"), true)
	check(t, "glue present", len(rep.Nameservers.Glue.Missing), 0)
	check(t, "dmarc reject", rep.Mail.DMARC.Policy, "reject")
	check(t, "preload answered", rep.HSTSPreload != "" && !strings.HasPrefix(rep.HSTSPreload, "error"), true)
}

func TestIntegration_ReservedAddress(t *testing.T) {
	cfg := integrationConfig(t, "localtest.me")
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	check(t, "reserved", contains(rep.ReservedAddresses, "127.0.0.1 (loopback address)"), true)
	check(t, "error", contains(rep.Errors, "reserved address published in DNS"), true)
	check(t, "skipped", rep.Web.Apex.IPv4[0].HTTP, PortSkipped)
}

func TestIntegration_DANE(t *testing.T) {
	cfg := integrationConfig(t, "www.huque.com")
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	check(t, "tlsa records", len(rep.TLSA.Apex) > 0, true)
	check(t, "signed", rep.TLSA.Signed, true)
	check(t, "match", rep.TLSA.Result, TLSAMatch)
	check(t, "per address", rep.Web.Apex.IPv4[0].TLSA, TLSAMatch)
}

func TestIntegration_Wildcard(t *testing.T) {
	cfg := integrationConfig(t, "github.io")
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	check(t, "wildcard", rep.Wildcard.Status, WildcardPresent)
	check(t, "addresses", len(rep.Wildcard.Addresses) > 0, true)
	check(t, "three probes", len(rep.Wildcard.Probes), 3)
	check(t, "verdict qualified", rep.Wildcard.Consistent != nil, true)
}

// A signed zone behind synthesised NSEC answers NODATA rather than NXDOMAIN
// for a name that does not exist. That is still a definite denial, and the
// check must not spend all three probes discovering it.
func TestIntegration_WildcardAbsent(t *testing.T) {
	cfg := integrationConfig(t, "cloudflare.com")
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	check(t, "absent", rep.Wildcard.Status, WildcardAbsent)
	check(t, "one probe was enough", len(rep.Wildcard.Probes), 1)
	check(t, "denied", rep.Wildcard.Probes[0].Status, probeDenied)
	check(t, "no verdict to qualify", rep.Wildcard.Consistent == nil, true)
}

func TestIntegration_PreloadOptOut(t *testing.T) {
	cfg := integrationConfig(t, "jschmidt.org", "-no-hsts-preload")
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	check(t, "not consulted", rep.HSTSPreload, "")
}

// ---- HSTS preload list and its cache (network) -------------------------

func TestIntegration_PreloadListRealFetch(t *testing.T) {
	if testing.Short() {
		t.Skip("network test skipped in -short mode")
	}
	path := filepath.Join(t.TempDir(), "hsts-preload.tsv")
	start := time.Now()
	l, err := loadPreloadList(context.Background(), path, 30*time.Second)
	if err != nil {
		t.Fatalf("fetching the preload list: %v", err)
	}
	t.Logf("fetched %d entries in %v", len(l.entries), time.Since(start))
	check(t, "a real list has many entries", len(l.entries) > 50000, true)
	check(t, "github.com listed", l.entries["github.com"].includeSubdomains, true)
	check(t, "app is a listed TLD", l.entries["app"], preloadRecord{includeSubdomains: true, policy: "public-suffix"})
	check(t, "gmail.com is a hand-kept Google entry", l.entries["gmail.com"].policy, "google")

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	check(t, "cache is about the expected size", info.Size() > 1<<20 && info.Size() < 8<<20, true)

	// The cache now answers without any network: a fetcher that fails the
	// test proves it is never called.
	old := preloadListFetcher
	preloadListFetcher = func(context.Context, time.Duration) (*preloadList, error) {
		t.Error("the cached list should not be refetched")
		return nil, errors.New("must not fetch")
	}
	t.Cleanup(func() { preloadListFetcher = old })
	cached, err := loadPreloadList(context.Background(), path, time.Second)
	check(t, "second load", err, nil)
	check(t, "same size", len(cached.entries), len(l.entries))

	status, coveredBy, policy := cached.status("github.com")
	check(t, "github.com", []string{status, coveredBy}, []string{PreloadPreloaded, ""})
	check(t, "github.com came through hstspreload.org", headerRequired(policy), true)
	status, coveredBy, policy = cached.status("nothing-here.example.app")
	check(t, "covered by the app TLD", []string{status, coveredBy, policy}, []string{PreloadPreloaded, "app", "public-suffix"})
	status, _, _ = cached.status("jschmidt.org")
	check(t, "jschmidt.org absent", status, PreloadAbsent)
}

func TestIntegration_PreloadCacheEndToEnd(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hsts-preload.tsv")
	cfg := integrationConfig(t, "github.com", "-hsts-cache", path)
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	check(t, "preloaded", rep.HSTSPreload, PreloadPreloaded)
	check(t, "no error", rep.HSTSPreloadError, "")
	check(t, "cache populated", fileExists(path), true)

	// A second domain on the same host reuses the cache: no fetch.
	old := preloadListFetcher
	preloadListFetcher = func(context.Context, time.Duration) (*preloadList, error) {
		t.Error("the second run should read the cache, not fetch")
		return nil, errors.New("must not fetch")
	}
	t.Cleanup(func() { preloadListFetcher = old })
	cfg = integrationConfig(t, "jschmidt.org", "-hsts-cache", path)
	rep = run(context.Background(), cfg, execRunner{}, &netDialer{})
	check(t, "absent", rep.HSTSPreload, PreloadAbsent)
	check(t, "no error", rep.HSTSPreloadError, "")
}

// Two processes of the built binary racing on one empty cache directory must
// produce one cache file and two real answers, which is the worker's cold
// start with DOMAINHEALTH_CONCURRENCY > 1.
func TestIntegration_WarmModeAndProcessRace(t *testing.T) {
	bin := buildDomaintest(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "hsts-preload.tsv")

	rc, out := runBinary(t, bin, "-warm-hsts-cache", "-hsts-cache", path)
	check(t, "warm exits 0", rc, 0)
	check(t, "warm writes nothing to stdout", out, "")
	check(t, "cache written", fileExists(path), true)

	// Racing runs against a fresh directory.
	race := filepath.Join(t.TempDir(), "hsts-preload.tsv")
	type result struct {
		rc  int
		out string
	}
	results := make([]result, 2)
	var wg sync.WaitGroup
	for i, domain := range []string{"github.com", "jschmidt.org"} {
		wg.Add(1)
		go func(i int, domain string) {
			defer wg.Done()
			rc, out := runBinary(t, bin, "-t", "5", "-hsts-cache", race, domain)
			results[i] = result{rc, out}
		}(i, domain)
	}
	wg.Wait()
	check(t, "one cache file", fileExists(race), true)
	for i, want := range []string{PreloadPreloaded, PreloadAbsent} {
		var rep Report
		if err := json.Unmarshal([]byte(results[i].out), &rep); err != nil {
			t.Fatalf("run %d: %v\n%s", i, err, results[i].out)
		}
		check(t, "preload status", rep.HSTSPreload, want)
		check(t, "no preload error", rep.HSTSPreloadError, "")
	}
}

// xn--bad.com is punycode for two control characters. dpdomain refuses a
// control character in every mode, so it is a usage error before any
// lookup, rather than a name dog would refuse to send.
func TestIntegration_ControlCharacterNameRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("network test skipped in -short mode")
	}
	var out, errBuf bytes.Buffer
	rc := realMain([]string{"xn--bad.com"}, &out, &errBuf)
	check(t, "usage error", rc, 2)
	check(t, "says why", strings.Contains(errBuf.String(), "control character U+0083"), true)
	check(t, "no report", out.Len(), 0)
}

// osu.edu, the domain of the 2026-10-07 review: the TXT answer the reviewer
// measured at 2813 octets, an RSA-1024 DKIM selector and a dangling one, a
// temporary HTTP upgrade on the apex, two nameserver operators, and HTTP
// versions per address (www is on a CDN that serves h3; the apex is not).
// Live data drifts, so only what the review established is asserted.
func TestIntegration_OSUReview(t *testing.T) {
	cfg := integrationConfig(t, "osu.edu")
	rep := run(context.Background(), cfg, execRunner{}, &netDialer{})
	m := rep.Mail
	if m == nil {
		t.Fatal("mail section missing")
	}
	check(t, "TXT octets", m.SPF.AnswerOctets >= 2813, true)
	check(t, "selector1 is RSA-1024", contains(notes(rep), "DKIM selector selector1: RSA key of 1024 bits"), true)
	check(t, "selector2 dangles", m.DKIM.Dangling, []string{"selector2"})
	check(t, "ns_domains", rep.Nameservers.NSDomains, []string{"oar.net", "ohio-state.edu"})
	codes := map[string]bool{}
	for _, f := range rep.Findings {
		codes[f.Code] = true
	}
	check(t, "302 upgrade on the apex", codes["http_redirect_temporary"], true)
	check(t, "redundant SPF entries", codes["spf_redundant_ip"], true)
	if rep.Web.WWW == nil || len(rep.Web.WWW.addrs()) == 0 {
		t.Fatal("www not probed")
	}
	for _, a := range rep.Web.WWW.addrs() {
		v := a.HTTPVersions
		check(t, "www "+a.IP+" http1_1", isTrue(v.HTTP1_1), true)
		check(t, "www "+a.IP+" http2", isTrue(v.HTTP2), true)
		check(t, "www "+a.IP+" h3 advertised", isTrue(v.H3Advertised), true)
	}
}

// The crypto probes against hosts that are what they say: badssl's
// static-RSA and ECDSA-only hosts, and a CDN that serves both key types,
// a hybrid key exchange and a signed zone.
func TestIntegration_Crypto(t *testing.T) {
	firstTLS := func(t *testing.T, host string) (*Report, *TLSResult) {
		t.Helper()
		rep := run(context.Background(), integrationConfig(t, host), execRunner{}, &netDialer{})
		for _, a := range rep.Web.Apex.addrs() {
			if a.TLS != nil && a.TLS.Chain != ChainHandshakeFailed {
				return rep, a.TLS
			}
		}
		t.Skipf("%s did not complete a handshake on 443 (throttling): %+v", host, rep.Web)
		return nil, nil
	}
	// static-rsa.badssl.com speaks only RSA key exchange, so the main
	// handshake, which does not offer it, is refused: the address reads
	// as a failed handshake that accepts static RSA.
	t.Run("static-rsa.badssl.com", func(t *testing.T) {
		rep := run(context.Background(), integrationConfig(t, "static-rsa.badssl.com"), execRunner{}, &netDialer{})
		addrs := withTLS(rep.Web.Apex.addrs())
		if len(addrs) == 0 || addrs[0].TLS.StaticRSAKex == nil {
			t.Skipf("badssl.com did not answer the static RSA handshake (throttling): %+v", rep.Web)
		}
		res := addrs[0].TLS
		check(t, "static RSA accepted", res.StaticRSAKex, boolPtr(true))
		check(t, "reported as info", contains(reportCodes(rep), "info:tls_static_rsa_kex"), true)
		check(t, "in the inventory", rep.Crypto.Web.StaticRSAKex, boolPtr(true))
		if res.Chain == ChainHandshakeFailed {
			check(t, "the failed main handshake is still an error", contains(reportCodes(rep), "fail:cert_handshake_failed"), true)
		}
	})
	t.Run("ecc256.badssl.com", func(t *testing.T) {
		rep, res := firstTLS(t, "ecc256.badssl.com")
		check(t, "leaf", res.Cert.Key, "ECDSA P-256")
		check(t, "leaf key in the inventory", contains(rep.Crypto.Web.LeafKeys, "ECDSA P-256"), true)
		check(t, "signature recorded", rep.Certificates[res.Cert.Fingerprint].Signature, "ECDSA-SHA384")
		if res.StaticRSAKex != nil {
			check(t, "an ECDSA key cannot do RSA key exchange", res.StaticRSAKex, boolPtr(false))
		}
	})
	t.Run("cloudflare.com", func(t *testing.T) {
		rep, res := firstTLS(t, "cloudflare.com")
		check(t, "hybrid key exchange", isPQGroup(res.KeyExchange), true)
		check(t, "inventory agrees", rep.Crypto.Web.PQKeyExchange, boolPtr(true))
		if res.OtherKeyCert != nil {
			check(t, "second certificate", res.OtherKeyCert, boolPtr(true))
			other := rep.Certificates[res.OtherKeyCertFingerprint]
			check(t, "of the other key type", strings.HasPrefix(other.Key, "RSA ") != strings.HasPrefix(res.Cert.Key, "RSA "), true)
		}
		path := rep.Chains[res.ChainID].Verified
		check(t, "verified path ends at an anchor", len(path) >= 2 && rep.Certificates[path[len(path)-1]].SelfSigned, true)
		zones := rep.DNSSEC.Zones
		check(t, "chain of trust to the root", len(zones) >= 3 && zones[0].Zone == "cloudflare.com" && zones[len(zones)-1].Zone == ".", true)
		check(t, "chain complete", rep.Crypto.DNSSEC.Complete, true)
		for _, a := range rep.Web.Apex.addrs() {
			if a.QUIC != nil && a.QUIC.Supported {
				check(t, "quic group reported", a.QUIC.KeyExchange != "", true)
				check(t, "quic leaf reported", a.QUIC.CertKey != "" && len(a.QUIC.CertFingerprint) == 64, true)
			}
		}
	})
}
