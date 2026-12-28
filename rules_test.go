package caddyblocker

import (
	"net/http"
	"net/netip"
	"testing"

	"go4.org/netipx"
)

func mustIPSet(t *testing.T, entries ...string) netipx.IPSet {
	t.Helper()

	set, err := compileIPSet(entries)
	if err != nil {
		t.Fatalf("compileIPSet(%v): %v", entries, err)
	}
	return set
}

func TestCompileIPSet_valid(t *testing.T) {
	set, err := compileIPSet([]string{"10.0.0.0/8", "2001:db8::/32", "1.2.3.4", "::1"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, ip := range []string{"10.5.5.5", "2001:db8::1", "1.2.3.4", "::1"} {
		if !set.Contains(netip.MustParseAddr(ip)) {
			t.Errorf("want set to contain %s", ip)
		}
	}
	if set.Contains(netip.MustParseAddr("11.0.0.1")) {
		t.Error("want set to not contain 11.0.0.1")
	}
}

func TestCompileIPSet_invalidCIDR(t *testing.T) {
	if _, err := compileIPSet([]string{"10.0.0.0/33"}); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
}

func TestCompileIPSet_invalidIP(t *testing.T) {
	if _, err := compileIPSet([]string{"not-an-ip"}); err == nil {
		t.Fatal("expected error for invalid IP")
	}
}

func TestCompileIPSet_nil(t *testing.T) {
	set, err := compileIPSet(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(set.Ranges()) != 0 {
		t.Errorf("want empty set for nil input, got %v", set.Ranges())
	}
}

func TestCompileIPSet_ipv6CIDR(t *testing.T) {
	set, err := compileIPSet([]string{"2001:db8::/32"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	testIP := netip.MustParseAddr("2001:db8::1")
	if !set.Contains(testIP) {
		t.Errorf("want CIDR to contain 2001:db8::1")
	}
}

func TestCompileIPSet_mergesOverlappingRules(t *testing.T) {
	set := mustIPSet(t, "10.0.0.0/8", "10.1.2.3", "10.1.0.0/16", "192.0.2.1")
	if got := len(set.Ranges()); got != 2 {
		t.Errorf("want 2 merged ranges, got %d: %v", got, set.Ranges())
	}
}

func TestExtractClientIP_directConnection(t *testing.T) {
	b := &Blocker{}
	r := &http.Request{RemoteAddr: "1.2.3.4:5678"}
	ip := b.extractClientIP(r)
	if ip != netip.MustParseAddr("1.2.3.4") {
		t.Errorf("want 1.2.3.4, got %v", ip)
	}
}

func TestExtractClientIP_trustedProxyXFF(t *testing.T) {
	b := &Blocker{}
	b.trustedSet = mustIPSet(t, "127.0.0.1")

	r := &http.Request{
		RemoteAddr: "127.0.0.1:1234",
		Header:     http.Header{"X-Forwarded-For": []string{"5.6.7.8, 127.0.0.1"}},
	}
	ip := b.extractClientIP(r)
	if ip != netip.MustParseAddr("5.6.7.8") {
		t.Errorf("want 5.6.7.8, got %v", ip)
	}
}

func TestExtractClientIP_trustedProxyXFF_rightToLeft(t *testing.T) {
	b := &Blocker{}
	b.trustedSet = mustIPSet(t, "127.0.0.1")

	// A client can spoof the left side of XFF when proxies append; we must use
	// the nearest untrusted hop from the right.
	r := &http.Request{
		RemoteAddr: "127.0.0.1:1234",
		Header:     http.Header{"X-Forwarded-For": []string{"1.2.3.4, 9.9.9.9"}},
	}
	ip := b.extractClientIP(r)
	if ip != netip.MustParseAddr("9.9.9.9") {
		t.Errorf("want 9.9.9.9 from right-to-left parse, got %v", ip)
	}
}

func TestExtractClientIP_noXFFHeader(t *testing.T) {
	// Trusted proxy but no XFF header — client IP is indeterminate, return invalid
	b := &Blocker{}
	b.trustedSet = mustIPSet(t, "127.0.0.1")

	r := &http.Request{
		RemoteAddr: "127.0.0.1:1234",
		Header:     http.Header{},
	}
	ip := b.extractClientIP(r)
	if ip.IsValid() {
		t.Errorf("want invalid address for indeterminate client IP, got %v", ip)
	}
}

func TestExtractClientIP_ipv6(t *testing.T) {
	b := &Blocker{}
	r := &http.Request{RemoteAddr: "[2001:db8::1]:5678"}
	ip := b.extractClientIP(r)
	if ip != netip.MustParseAddr("2001:db8::1") {
		t.Errorf("want 2001:db8::1, got %v", ip)
	}
}

func TestExtractClientIP_allXFFTrusted_returnsNil(t *testing.T) {
	b := &Blocker{}
	b.trustedSet = mustIPSet(t, "127.0.0.1", "10.0.0.1")

	// All XFF entries are trusted — should return an invalid address (indeterminate)
	r := &http.Request{
		RemoteAddr: "127.0.0.1:1234",
		Header:     http.Header{"X-Forwarded-For": []string{"10.0.0.1, 127.0.0.1"}},
	}
	ip := b.extractClientIP(r)
	if ip.IsValid() {
		t.Errorf("want invalid address when all XFF entries are trusted, got %v", ip)
	}
}

func TestExtractClientIP_xffWithPort(t *testing.T) {
	b := &Blocker{}
	b.trustedSet = mustIPSet(t, "127.0.0.1")

	// Some proxies include port in XFF — should still parse correctly
	r := &http.Request{
		RemoteAddr: "127.0.0.1:1234",
		Header:     http.Header{"X-Forwarded-For": []string{"5.6.7.8:9999, 127.0.0.1"}},
	}
	ip := b.extractClientIP(r)
	if ip != netip.MustParseAddr("5.6.7.8") {
		t.Errorf("want 5.6.7.8 (port stripped), got %v", ip)
	}
}

func TestMatchesRules_ipExactMatch(t *testing.T) {
	b := &Blocker{}
	b.blockSet = mustIPSet(t, "1.2.3.4")

	if !b.isBlocked(netip.MustParseAddr("1.2.3.4")) {
		t.Error("want 1.2.3.4 to be blocked")
	}
	if b.isBlocked(netip.MustParseAddr("1.2.3.5")) {
		t.Error("want 1.2.3.5 to not be blocked")
	}
}

func TestMatchesRules_cidrMatch(t *testing.T) {
	b := &Blocker{}
	b.blockSet = mustIPSet(t, "10.0.0.0/8")

	if !b.isBlocked(netip.MustParseAddr("10.5.5.5")) {
		t.Error("want 10.5.5.5 to be blocked (inside 10.0.0.0/8)")
	}
	if b.isBlocked(netip.MustParseAddr("11.0.0.1")) {
		t.Error("want 11.0.0.1 to not be blocked")
	}
}

func TestMatchesRules_asnMatch(t *testing.T) {
	b := &Blocker{}
	b.BlockASNs = []uint{12345}
	b.asnDB = &mockASNReader{asn: 12345}

	if !b.isBlocked(netip.MustParseAddr("1.2.3.4")) {
		t.Error("want IP with ASN 12345 to be blocked")
	}
}

func TestMatchesRules_asnMatch_nilDB(t *testing.T) {
	b := &Blocker{}
	b.BlockASNs = []uint{12345}
	b.asnDB = nil

	if b.isBlocked(netip.MustParseAddr("1.2.3.4")) {
		t.Error("want fail-open when asnDB is nil")
	}
}

func TestMatchesRules_countryMatch(t *testing.T) {
	b := &Blocker{}
	b.BlockCountries = []string{"CN"}
	b.geoipDB = &mockCountryReader{isoCode: "CN"}

	if !b.isBlocked(netip.MustParseAddr("1.2.3.4")) {
		t.Error("want IP from CN to be blocked")
	}
}

func TestMatchesRules_continentMatch(t *testing.T) {
	b := &Blocker{}
	b.BlockContinents = []string{"AS"}
	b.geoipDB = &mockCountryReader{continentCode: "AS"}

	if !b.isBlocked(netip.MustParseAddr("1.2.3.4")) {
		t.Error("want IP from AS continent to be blocked")
	}
}

func TestMatchesRules_allowWinsOverBlock(t *testing.T) {
	b := &Blocker{}
	b.BlockASNs = []uint{12345}
	b.asnDB = &mockASNReader{asn: 12345}
	b.allowSet = mustIPSet(t, "1.2.3.4")

	if !b.isAllowed(netip.MustParseAddr("1.2.3.4")) {
		t.Error("want 1.2.3.4 to be allowed")
	}
}

func TestMatchesRules_invalidIP(t *testing.T) {
	b := &Blocker{}
	b.blockSet = mustIPSet(t, "1.2.3.4")
	if b.isBlocked(netip.Addr{}) {
		t.Error("invalid IP should not match any rule")
	}
}

func TestMatchesRules_ipv4MappedQuery(t *testing.T) {
	b := &Blocker{}
	b.blockSet = mustIPSet(t, "1.2.3.4")
	if !b.isBlocked(netip.MustParseAddr("::ffff:1.2.3.4")) {
		t.Error("want IPv4-mapped query for 1.2.3.4 to be blocked")
	}
}

func TestCompileIPSet_normalizesHostBitsAndMappedIPv6(t *testing.T) {
	set, err := compileIPSet([]string{"10.1.2.3/8", "::ffff:1.2.3.4"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !set.Contains(netip.MustParseAddr("10.5.5.5")) {
		t.Error("want CIDR with host bits to contain 10.5.5.5")
	}
	if !set.Contains(netip.MustParseAddr("1.2.3.4")) {
		t.Error("want IPv4-mapped address to be normalized to 1.2.3.4")
	}
}

func TestCompileIPSet_rejectsIPv6Zone(t *testing.T) {
	if _, err := compileIPSet([]string{"fe80::1%eth0"}); err == nil {
		t.Fatal("expected error for scoped IPv6 address")
	}
}

func TestExtractClientIP_ipv4MappedIPv6(t *testing.T) {
	b := &Blocker{}
	r := &http.Request{RemoteAddr: "[::ffff:1.2.3.4]:5678"}
	ip := b.extractClientIP(r)
	if ip != netip.MustParseAddr("1.2.3.4") {
		t.Errorf("want 1.2.3.4, got %v", ip)
	}
}

func TestExtractClientIP_rejectsZoneInXFF(t *testing.T) {
	b := &Blocker{}
	b.trustedSet = mustIPSet(t, "127.0.0.1")
	r := &http.Request{
		RemoteAddr: "127.0.0.1:1234",
		Header:     http.Header{"X-Forwarded-For": []string{"fe80::1%eth0"}},
	}
	if ip := b.extractClientIP(r); ip.IsValid() {
		t.Errorf("want invalid address for zoned XFF entry, got %v", ip)
	}
}

func TestMatchesRules_ipv6Match(t *testing.T) {
	b := &Blocker{}
	b.blockSet = mustIPSet(t, "2001:db8::1")
	if !b.isBlocked(netip.MustParseAddr("2001:db8::1")) {
		t.Error("want IPv6 address to be blocked")
	}
}
