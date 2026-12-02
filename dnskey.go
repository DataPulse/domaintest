package main

import (
	"encoding/base64"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

// ZoneKeys is the DNSSEC key material of one zone on the chain from the
// name under test to the root: its DNSKEY set, and the DS set its parent
// publishes for it. Either list is null when its lookup did not complete
// (Error says why); the root has no parent, so its DS list is empty.
type ZoneKeys struct {
	Zone   string    `json:"zone"`
	DNSKEY []DNSKeys `json:"dnskey"`
	DS     []DSFacts `json:"ds"`
	Error  string    `json:"error,omitempty"`
}

// DNSKeys is one DNSKEY record. Role is ksk for a zone key with the SEP
// flag, zsk for a zone key without it, other for a key that is not a zone
// key. Bits is the modulus size of an RSA key.
type DNSKeys struct {
	KeyTag    int    `json:"key_tag"`
	Flags     int    `json:"flags"`
	Role      string `json:"role"`
	Algorithm int    `json:"algorithm"`
	Bits      int    `json:"bits,omitempty"`
	Revoked   bool   `json:"revoked,omitempty"`
	Error     string `json:"error,omitempty"`
}

// DSFacts is one DS record without its digest.
type DSFacts struct {
	KeyTag     int `json:"key_tag"`
	Algorithm  int `json:"algorithm"`
	DigestType int `json:"digest_type"`
}

// DNSKEY flag bits (RFC 4034 §2.1.1, RFC 5011 §7).
const (
	dnskeyZone   = 0x0100
	dnskeyRevoke = 0x0080
	dnskeySEP    = 0x0001
)

// maxDNSKEYBytes bounds a public key accepted for parsing. The largest
// keys in use are 4096-bit RSA, 516 octets.
const maxDNSKEYBytes = 4096

// dnssecAlgorithms names the DNSSEC algorithm numbers (IANA "DNS Security
// Algorithm Numbers").
var dnssecAlgorithms = map[int]string{
	1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1",
	8: "RSASHA256", 10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256",
	14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448",
}

// dsDigests names the DS digest types (IANA "DS RR Type Digest Algorithms").
var dsDigests = map[int]string{1: "SHA-1", 2: "SHA-256", 3: "GOST R 34.11-94", 4: "SHA-384"}

// rsaDNSSEC are the algorithm numbers whose key is an RSA key (RFC 3110).
var rsaDNSSEC = map[int]bool{1: true, 5: true, 7: true, 8: true, 10: true}

// deprecatedDNSSEC are the algorithms RFC 8624 §3.1 says must not be used
// to sign: RSAMD5, DSA, RSASHA1, both NSEC3 variants of those, and GOST.
var deprecatedDNSSEC = map[int]bool{1: true, 3: true, 5: true, 6: true, 7: true, 12: true}

func dnssecAlgorithmName(n int) string {
	if s, ok := dnssecAlgorithms[n]; ok {
		return s
	}
	return "algorithm " + strconv.Itoa(n)
}

func dsDigestName(n int) string {
	if s, ok := dsDigests[n]; ok {
		return s
	}
	return "digest type " + strconv.Itoa(n)
}

// smallInts parses the first n whitespace-separated fields of a record as
// integers within [0, max] and returns the rest of the fields.
func smallInts(record string, n, max int) ([]int, []string, error) {
	f := strings.Fields(record)
	if len(f) < n {
		return nil, nil, fmt.Errorf("record has %d fields, need at least %d", len(f), n)
	}
	out := make([]int, n)
	for i := 0; i < n; i++ {
		v, err := strconv.Atoi(f[i])
		if err != nil || v < 0 || v > max {
			return nil, nil, fmt.Errorf("field %d (%q) is not a number in range", i+1, f[i])
		}
		out[i] = v
	}
	return out, f[n:], nil
}

// parseDNSKEY reads a DNSKEY record in presentation format: flags,
// protocol, algorithm, and the public key in base64, which may be split
// across fields. A record that cannot be read keeps what was read with
// Error set.
func parseDNSKEY(record string) DNSKeys {
	nums, rest, err := smallInts(record, 3, 0xffff)
	if err != nil {
		return DNSKeys{Role: "other", Error: err.Error()}
	}
	k := DNSKeys{Flags: nums[0], Algorithm: nums[2], Role: dnskeyRole(nums[0]), Revoked: nums[0]&dnskeyRevoke != 0}
	if nums[1] > 0xff || nums[2] > 0xff {
		k.Error = "protocol or algorithm is not one octet"
		return k
	}
	b64 := strings.Join(rest, "")
	if base64.StdEncoding.DecodedLen(len(b64)) > maxDNSKEYBytes {
		k.Error = "public key is longer than any key in use"
		return k
	}
	key, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(key) == 0 {
		k.Error = "public key is not base64"
		return k
	}
	k.KeyTag = keyTag(nums[0], nums[1], nums[2], key)
	if rsaDNSSEC[k.Algorithm] {
		k.Bits, k.Error = rsaDNSKEYBits(key)
	}
	return k
}

func dnskeyRole(flags int) string {
	switch {
	case flags&dnskeyZone == 0:
		return "other"
	case flags&dnskeySEP != 0:
		return "ksk"
	}
	return "zsk"
}

// rsaDNSKEYBits returns the modulus size of an RSA public key in the RFC
// 3110 §2 layout: the exponent length in one octet, or in two after a zero
// octet, then the exponent, then the modulus.
func rsaDNSKEYBits(key []byte) (int, string) {
	const malformed = "RSA public key is malformed"
	if len(key) < 3 {
		return 0, malformed
	}
	expLen, off := int(key[0]), 1
	if expLen == 0 {
		expLen, off = int(key[1])<<8|int(key[2]), 3
	}
	if expLen == 0 || off+expLen >= len(key) {
		return 0, malformed
	}
	bits := new(big.Int).SetBytes(key[off+expLen:]).BitLen()
	if bits == 0 {
		return 0, malformed
	}
	return bits, ""
}

// keyTag computes a DNSKEY's key tag (RFC 4034 Appendix B) over its rdata:
// the ones-complement-style sum of its 16-bit words, except for algorithm
// 1, whose tag is taken from the modulus (Appendix B.1).
func keyTag(flags, protocol, algorithm int, key []byte) int {
	if algorithm == 1 {
		if len(key) < 3 {
			return 0
		}
		return int(key[len(key)-3])<<8 | int(key[len(key)-2])
	}
	rdata := append([]byte{byte(flags >> 8), byte(flags), byte(protocol), byte(algorithm)}, key...)
	var ac uint32
	for i, b := range rdata {
		if i&1 == 0 {
			ac += uint32(b) << 8
		} else {
			ac += uint32(b)
		}
	}
	ac += ac >> 16 & 0xffff
	return int(ac & 0xffff)
}

// parseDS reads the key tag, algorithm and digest type of a DS record.
func parseDS(record string) (DSFacts, bool) {
	nums, _, err := smallInts(record, 3, 0xffff)
	if err != nil || nums[1] > 0xff || nums[2] > 0xff {
		return DSFacts{}, false
	}
	return DSFacts{KeyTag: nums[0], Algorithm: nums[1], DigestType: nums[2]}, true
}

// ancestorNames lists a name and every name above it, ending at the root.
func ancestorNames(name string) []string {
	var out []string
	for name != "" {
		out = append(out, name)
		_, rest, found := strings.Cut(name, ".")
		if !found {
			break
		}
		name = rest
	}
	return append(out, ".")
}

// dnssecZones walks the chain of trust for a signed name: every zone from
// the name's own up to the root, with its keys and its DS set. Zones are
// found by asking each ancestor name for DNSKEY, since only a zone apex
// has one: neither the public suffix list nor the delegation trace says
// where the zone cuts are. It returns nil for a name nothing signs.
//
// The name's own DNSKEY and DS are already in the lookup cache, so a
// second-level name under a signed TLD costs three more queries.
func dnssecZones(d DNSSECReport, domain string, get lookupFn) []ZoneKeys {
	if !d.DS && d.State != DNSSECSecure {
		return nil
	}
	names := ancestorNames(domain)
	keys := make([]Lookup, len(names))
	tasks := make([]func(), len(names))
	for i, name := range names {
		tasks[i] = func() { keys[i] = get(name, "DNSKEY") }
	}
	parallel(tasks...)
	var zones []ZoneKeys
	for i, name := range names {
		switch l := keys[i]; {
		case l.HasRecords():
			zones = append(zones, ZoneKeys{Zone: name, DNSKEY: dnskeyList(l.Records)})
		case !l.Answered():
			zones = append(zones, ZoneKeys{Zone: name, Error: firstNonEmpty(l.Error, "DNSKEY lookup did not complete")})
		}
	}
	tasks = tasks[:0]
	for i := range zones {
		tasks = append(tasks, func() { fillDS(&zones[i], get) })
	}
	parallel(tasks...)
	return zones
}

// fillDS adds the parent's DS set to a zone whose keys were read.
func fillDS(z *ZoneKeys, get lookupFn) {
	switch {
	case z.DNSKEY == nil:
		return
	case z.Zone == ".":
		z.DS = []DSFacts{}
		return
	}
	l := get(z.Zone, "DS")
	if !l.Answered() {
		z.Error = firstNonEmpty(l.Error, "DS lookup did not complete")
		return
	}
	z.DS = []DSFacts{}
	for _, rec := range l.Records {
		if ds, ok := parseDS(rec); ok {
			z.DS = append(z.DS, ds)
		}
	}
	sort.SliceStable(z.DS, func(i, j int) bool { return z.DS[i].KeyTag < z.DS[j].KeyTag })
}

func dnskeyList(records []string) []DNSKeys {
	out := make([]DNSKeys, 0, len(records))
	for _, rec := range records {
		out = append(out, parseDNSKEY(rec))
	}
	// A resolver rotates the records of a set between answers; the report
	// lists them by key tag.
	sort.SliceStable(out, func(i, j int) bool { return out[i].KeyTag < out[j].KeyTag })
	return out
}
