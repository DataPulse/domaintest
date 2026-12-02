package main

import (
	"encoding/base64"
	"strings"
	"sync"
	"testing"
)

// Real DNSKEY and DS sets, captured with dog on 2026-12-02 (testdata/dog/
// README.md). The key tags are the ones dig prints for the same keys, and
// each zone's DS names the tag computed for its KSK.
func TestParseDNSKEY_RealKeys(t *testing.T) {
	type key struct {
		tag  int
		role string
		alg  int
		bits int
	}
	cases := map[string][]key{
		"dog/chain/root_dnskey.json":          {{8763, "zsk", 8, 2048}, {20326, "ksk", 8, 2048}, {38696, "ksk", 8, 2048}},
		"dog/chain/org_dnskey.json":           {{725, "ksk", 8, 2048}, {11859, "zsk", 8, 1024}, {25488, "zsk", 8, 1024}, {26974, "ksk", 8, 2048}},
		"dog/chain/co_uk_dnskey.json":         {{11810, "ksk", 8, 2048}, {44346, "zsk", 8, 2048}},
		"dog/chain/jschmidt_org_dnskey.json":  {{37967, "ksk", 13, 0}, {40748, "zsk", 13, 0}, {45806, "zsk", 13, 0}},
		"dog/chain/nominet_co_uk_dnskey.json": nil,
	}
	for path, want := range cases {
		got := dnskeyList(dogFixture(t, path, "DNSKEY").Records)
		if want == nil {
			check(t, path+": keys read", len(got) >= 2, true)
			continue
		}
		var have []key
		for _, k := range got {
			check(t, path+": no error", k.Error, "")
			check(t, path+": not revoked", k.Revoked, false)
			have = append(have, key{k.KeyTag, k.Role, k.Algorithm, k.Bits})
		}
		check(t, path, have, want)
	}
	for zone, kskTag := range map[string]int{"org": 725, "co_uk": 11810, "jschmidt_org": 37967} {
		ds, ok := parseDS(dogFixture(t, "dog/chain/"+zone+"_ds.json", "DS").Records[0])
		check(t, zone+": DS parsed", ok, true)
		check(t, zone+": DS names the KSK", ds.KeyTag, kskTag)
		check(t, zone+": digest", ds.DigestType, 2)
	}
}

// realRSAKey is org's 2048-bit KSK (tag 725) as captured, split into its
// record fields.
func realRSAKey(t *testing.T) (flags, b64 string) {
	t.Helper()
	for _, rec := range dogFixture(t, "dog/chain/org_dnskey.json", "DNSKEY").Records {
		if k := parseDNSKEY(rec); k.KeyTag == 725 {
			f := strings.Fields(rec)
			return f[0], f[3]
		}
	}
	t.Fatal("org KSK 725 not in fixture")
	return "", ""
}

// The deprecated RSA algorithms share RSASHA256's key layout, and no zone
// to capture still signs with them, so org's real key is re-labelled: only
// the algorithm number differs from the captured record.
func TestParseDNSKEY_AlgorithmVariants(t *testing.T) {
	flags, b64 := realRSAKey(t)
	for _, alg := range []string{"5", "7", "10"} {
		k := parseDNSKEY(flags + " 3 " + alg + " " + b64)
		check(t, "alg "+alg+" bits", k.Bits, 2048)
		check(t, "alg "+alg+" error", k.Error, "")
		check(t, "alg "+alg+" tag differs from alg 8", k.KeyTag != 725, true)
	}
	// Algorithm 1 takes its tag from the modulus (RFC 4034 App. B.1).
	raw, _ := base64.StdEncoding.DecodeString(b64)
	k := parseDNSKEY(flags + " 3 1 " + b64)
	check(t, "alg 1 tag", k.KeyTag, int(raw[len(raw)-3])<<8|int(raw[len(raw)-2]))
	// A key split across fields, as zone files print it.
	k = parseDNSKEY(flags + " 3 8 " + b64[:40] + " " + b64[40:])
	check(t, "split key", []any{k.KeyTag, k.Bits}, []any{725, 2048})
	// Revoked (RFC 5011) and non-zone keys.
	check(t, "revoked", parseDNSKEY("385 3 8 "+b64).Revoked, true)
	check(t, "revoked role", parseDNSKEY("385 3 8 "+b64).Role, "ksk")
	check(t, "not a zone key", parseDNSKEY("0 3 8 "+b64).Role, "other")
}

func TestParseDNSKEY_Malformed(t *testing.T) {
	_, b64 := realRSAKey(t)
	raw, _ := base64.StdEncoding.DecodeString(b64)
	enc := base64.StdEncoding.EncodeToString
	cases := map[string]string{
		"":                                     "record has 0 fields",
		"257 3":                                "record has 2 fields",
		"x 3 8 " + b64:                         "is not a number in range",
		"-1 3 8 " + b64:                        "is not a number in range",
		"70000 3 8 " + b64:                     "is not a number in range",
		"257 300 8 " + b64:                     "not one octet",
		"257 3 999 " + b64:                     "not one octet",
		"257 3 8":                              "not base64",
		"257 3 8 !!!!":                         "not base64",
		"257 3 8 " + enc(raw[:2]):              "RSA public key is malformed",
		"257 3 8 " + enc([]byte{3, 1, 0, 1}):   "RSA public key is malformed", // exponent, no modulus
		"257 3 8 " + enc([]byte{0, 0, 0, 1}):   "RSA public key is malformed", // long form, zero length
		"257 3 8 " + enc([]byte{0, 9, 9, 1}):   "RSA public key is malformed", // long form past the end
		"257 3 8 " + enc([]byte{1, 3, 0, 0}):   "RSA public key is malformed", // zero modulus
		"257 3 8 " + strings.Repeat("A", 8000): "longer than any key in use",
	}
	for rec, want := range cases {
		k := parseDNSKEY(rec)
		if !strings.Contains(k.Error, want) {
			t.Errorf("parseDNSKEY(%.30q) error = %q, want it to contain %q", rec, k.Error, want)
		}
		check(t, "no size from a bad key", k.Bits, 0)
	}
	// An ECDSA key is never read as RSA, whatever its bytes.
	check(t, "ECDSA has no bits", parseDNSKEY("257 3 13 "+enc([]byte{3, 1, 0, 1, 9})), DNSKeys{KeyTag: keyTag(257, 3, 13, []byte{3, 1, 0, 1, 9}), Flags: 257, Role: "ksk", Algorithm: 13})

	for _, rec := range []string{"", "1 2", "a 8 2 AB", "1 300 2 AB", "1 8 300 AB", "-1 8 2 AB"} {
		_, ok := parseDS(rec)
		check(t, "parseDS refuses "+rec, ok, false)
	}
}

func FuzzParseDNSKEY(f *testing.F) {
	f.Add("257 3 8 AwEAAa==")
	f.Add("256 3 13 OMttefyuhE/+5+DneKBtaIOYA0cSKDh2YPpyBLLGaeifLDowGvehHblk/Ucay5l5LiblTTm2Hf+2HLaJ7Ux/gw==")
	f.Add("0 0 1 AA==")
	f.Fuzz(func(t *testing.T, rec string) {
		k := parseDNSKEY(rec)
		if k.Bits < 0 || k.Bits > maxDNSKEYBytes*8 || k.KeyTag < 0 || k.KeyTag > 0xffff {
			t.Fatalf("out of range: %+v", k)
		}
		parseDS(rec)
	})
}

func TestAncestorNames(t *testing.T) {
	check(t, "three labels", ancestorNames("www.isc.org"), []string{"www.isc.org", "isc.org", "org", "."})
	check(t, "tld", ancestorNames("org"), []string{"org", "."})
	check(t, "empty", ancestorNames(""), []string{"."})
}

// chainLookup answers from the captured chain fixtures and counts queries.
type chainLookup struct {
	t       *testing.T
	mu      sync.Mutex
	asked   []string
	answers map[string]Lookup
}

func newChainLookup(t *testing.T, files map[string]string) *chainLookup {
	c := &chainLookup{t: t, answers: map[string]Lookup{}}
	for q, file := range files {
		_, qtype, _ := strings.Cut(q, "/")
		c.answers[q] = dogFixture(t, "dog/chain/"+file, qtype)
	}
	return c
}

func (c *chainLookup) get(name, qtype string) Lookup {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.asked = append(c.asked, name+"/"+qtype)
	if l, ok := c.answers[name+"/"+qtype]; ok {
		return l
	}
	return Lookup{Name: name, Type: qtype, Status: StatusTimeout, Error: "dns lookup timed out"}
}

var signed = DNSSECReport{State: DNSSECSecure, DS: true, DNSKEY: true}

// nominet.co.uk as captured: four zones, because co.uk is a zone of its
// own under uk. The cuts come from the answers, not from the suffix list.
func TestDNSSECZones_RealChain(t *testing.T) {
	c := newChainLookup(t, map[string]string{
		"nominet.co.uk/DNSKEY": "nominet_co_uk_dnskey.json", "nominet.co.uk/DS": "nominet_co_uk_ds.json",
		"co.uk/DNSKEY": "co_uk_dnskey.json", "co.uk/DS": "co_uk_ds.json",
		"uk/DNSKEY": "uk_dnskey.json", "uk/DS": "uk_ds.json",
		"./DNSKEY": "root_dnskey.json",
	})
	zones := dnssecZones(signed, "nominet.co.uk", c.get)
	var names []string
	for _, z := range zones {
		names = append(names, z.Zone)
		check(t, z.Zone+": no error", z.Error, "")
		check(t, z.Zone+": keys", len(z.DNSKEY) >= 2, true)
	}
	check(t, "zones, own first", names, []string{"nominet.co.uk", "co.uk", "uk", "."})
	check(t, "own DS", zones[0].DS, []DSFacts{{KeyTag: 2371, Algorithm: 13, DigestType: 2}})
	check(t, "co.uk DS", zones[1].DS, []DSFacts{{KeyTag: 11810, Algorithm: 8, DigestType: 2}})
	check(t, "root has no DS and is not asked for one", zones[3].DS, []DSFacts{})
	check(t, "queries: four DNSKEY, three DS", len(c.asked), 7)

	got := cryptoDNSSEC(zones)
	check(t, "inventory", *got, CryptoDNSSEC{Zone: []string{"ECDSAP256SHA256"}, Ancestors: []string{"RSASHA256 2048"}, DSDigests: []string{"SHA-256"}, Complete: true})
}

// A host inside a zone: www.jschmidt.org has no DNSKEY (a real NODATA
// answer), so the chain starts at the zone it lives in. org's 1024-bit
// ZSKs are in the inventory and raise nothing: they are not this zone's.
func TestDNSSECZones_HostInsideZone(t *testing.T) {
	c := newChainLookup(t, map[string]string{
		"www.jschmidt.org/DNSKEY": "www_jschmidt_org_dnskey.json",
		"jschmidt.org/DNSKEY":     "jschmidt_org_dnskey.json", "jschmidt.org/DS": "jschmidt_org_ds.json",
		"org/DNSKEY": "org_dnskey.json", "org/DS": "org_ds.json",
		"./DNSKEY": "root_dnskey.json",
	})
	zones := dnssecZones(DNSSECReport{State: DNSSECSecure}, "www.jschmidt.org", c.get)
	check(t, "three zones", []string{zones[0].Zone, zones[1].Zone, zones[2].Zone}, []string{"jschmidt.org", "org", "."})
	got := cryptoDNSSEC(zones)
	check(t, "ancestors", got.Ancestors, []string{"RSASHA256 1024", "RSASHA256 2048"})
	var f findings
	f.dnssecCryptoFindings(zones)
	check(t, "ancestor keys are not findings", len(f.list), 0)

	// The same keys as the name's own zone are.
	f = findings{}
	f.dnssecCryptoFindings(zones[1:])
	check(t, "own short keys warn", findingCodes(&f), []string{"warn:dnssec_rsa_key_short"})
	check(t, "message", f.warnings, []string{"DNSSEC: zone org has RSA keys under 2048 bits: zsk key 11859 of 1024 bits, zsk key 25488 of 1024 bits"})
}

// An ancestor whose lookup did not complete is reported as such, and the
// inventory says it is incomplete rather than passing for a full chain.
func TestDNSSECZones_UnansweredAncestor(t *testing.T) {
	c := newChainLookup(t, map[string]string{
		"jschmidt.org/DNSKEY": "jschmidt_org_dnskey.json", "jschmidt.org/DS": "jschmidt_org_ds.json",
		"./DNSKEY": "root_dnskey.json",
	})
	zones := dnssecZones(signed, "jschmidt.org", c.get)
	check(t, "three elements", len(zones), 3)
	check(t, "org keys unknown", zones[1].DNSKEY == nil && zones[1].DS == nil, true)
	check(t, "org error", zones[1].Error, "dns lookup timed out")
	check(t, "incomplete", cryptoDNSSEC(zones).Complete, false)

	// The keys answered but the DS did not.
	c = newChainLookup(t, map[string]string{"jschmidt.org/DNSKEY": "jschmidt_org_dnskey.json", "org/DNSKEY": "org_dnskey.json", "org/DS": "org_ds.json", "./DNSKEY": "root_dnskey.json"})
	zones = dnssecZones(signed, "jschmidt.org", c.get)
	check(t, "keys kept", len(zones[0].DNSKEY), 3)
	check(t, "DS unknown", zones[0].DS == nil, true)
	check(t, "DS error", zones[0].Error, "dns lookup timed out")
	check(t, "incomplete without a DS", cryptoDNSSEC(zones).Complete, false)

	// The root itself unanswered.
	c = newChainLookup(t, map[string]string{"jschmidt.org/DNSKEY": "jschmidt_org_dnskey.json", "jschmidt.org/DS": "jschmidt_org_ds.json", "org/DNSKEY": "org_dnskey.json", "org/DS": "org_ds.json"})
	check(t, "incomplete without the root", cryptoDNSSEC(dnssecZones(signed, "jschmidt.org", c.get)).Complete, false)
}

// A name nothing signs is not walked: no query is sent.
func TestDNSSECZones_UnsignedNotWalked(t *testing.T) {
	c := newChainLookup(t, nil)
	check(t, "insecure", dnssecZones(DNSSECReport{State: DNSSECInsecure}, "google.com", c.get) == nil, true)
	check(t, "unknown", dnssecZones(DNSSECReport{State: DNSSECUnknown}, "google.com", c.get) == nil, true)
	check(t, "no queries", len(c.asked), 0)
	check(t, "no inventory section", cryptoDNSSEC(nil) == nil, true)
	// A DS at the parent is reason enough, whatever the state: a bogus
	// zone's keys are what an operator needs to see.
	c = newChainLookup(t, map[string]string{"jschmidt.org/DNSKEY": "jschmidt_org_dnskey.json"})
	check(t, "bogus with DS is walked", len(dnssecZones(DNSSECReport{State: DNSSECBogus, DS: true}, "jschmidt.org", c.get)) > 0, true)
}

func TestDNSSECCryptoFindings(t *testing.T) {
	flags, b64 := realRSAKey(t)
	zone := func(keys []string, ds ...DSFacts) []ZoneKeys {
		return []ZoneKeys{{Zone: "example.org", DNSKEY: dnskeyList(keys), DS: ds}}
	}
	cases := []struct {
		name  string
		zones []ZoneKeys
		want  []string
	}{
		{"modern RSA", zone([]string{flags + " 3 8 " + b64}, DSFacts{725, 8, 2}), nil},
		{"RSASHA1 key", zone([]string{flags + " 3 5 " + b64}, DSFacts{1, 5, 2}), []string{"warn:dnssec_deprecated_algorithm"}},
		{"NSEC3RSASHA1 key", zone([]string{flags + " 3 7 " + b64}), []string{"warn:dnssec_deprecated_algorithm"}},
		{"deprecated DS only", zone([]string{flags + " 3 8 " + b64}, DSFacts{725, 5, 2}), []string{"warn:dnssec_deprecated_algorithm"}},
		{"SHA-1 DS", zone([]string{flags + " 3 8 " + b64}, DSFacts{725, 8, 1}, DSFacts{725, 8, 2}), []string{"info:dnssec_ds_sha1"}},
		{"no zones", nil, nil},
		{"keys unknown", []ZoneKeys{{Zone: "example.org", Error: "dns lookup timed out"}}, nil},
	}
	for _, c := range cases {
		var f findings
		f.dnssecCryptoFindings(c.zones)
		check(t, c.name, append([]string(nil), findingCodes(&f)...), c.want)
	}
	// A revoked short key signs nothing but its own revocation.
	short := dogFixture(t, "dog/chain/org_dnskey.json", "DNSKEY").Records
	var zsk string
	for _, rec := range short {
		if parseDNSKEY(rec).Bits == 1024 {
			zsk = strings.Join(strings.Fields(rec)[3:], "")
		}
	}
	var f findings
	f.dnssecCryptoFindings(zone([]string{"384 3 8 " + zsk}))
	check(t, "revoked short key is not reported", len(f.list), 0)
	f.dnssecCryptoFindings(zone([]string{"256 3 8 " + zsk}))
	check(t, "live short key is", findingCodes(&f), []string{"warn:dnssec_rsa_key_short"})

	check(t, "unknown algorithm name", dnssecAlgorithmName(250), "algorithm 250")
	check(t, "unknown digest name", dsDigestName(9), "digest type 9")
}
