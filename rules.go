package caddyblocker

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"go4.org/netipx"
)

// parseIP parses s as an IP address, rejecting scoped IPv6 addresses and
// normalizing IPv4-mapped IPv6 addresses to IPv4. This preserves the matching
// semantics of net.ParseIP followed by net.IP.Equal or net.IPNet.Contains.
func parseIP(s string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

// parsePrefix parses a CIDR string and returns its canonical (masked) form.
func parsePrefix(s string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return prefix.Masked(), nil
}

// parseIPRule parses a rule entry that may be either a plain IP address
// (e.g. "127.0.0.1") or a CIDR range (e.g. "10.0.0.0/8"). Entries containing
// "/" are treated as CIDRs; all others as plain IPs. Exactly one of the
// returned prefix or address is valid.
func parseIPRule(s string) (netip.Prefix, netip.Addr, error) {
	if strings.Contains(s, "/") {
		prefix, err := parsePrefix(s)
		if err != nil {
			return netip.Prefix{}, netip.Addr{}, fmt.Errorf("invalid CIDR %q: %w", s, err)
		}
		return prefix, netip.Addr{}, nil
	}
	ip, ok := parseIP(s)
	if !ok {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("invalid IP address %q", s)
	}
	return netip.Prefix{}, ip, nil
}

// compileIPSet parses a slice of rule entries, each either an IP address or
// a CIDR range, into an immutable IPSet. Returns an error if any entry is
// invalid.
func compileIPSet(entries []string) (netipx.IPSet, error) {
	var builder netipx.IPSetBuilder

	for _, s := range entries {
		prefix, ip, err := parseIPRule(s)
		if err != nil {
			return netipx.IPSet{}, err
		}
		if prefix.IsValid() {
			builder.AddPrefix(prefix)
		} else {
			builder.Add(ip)
		}
	}

	set, err := builder.IPSet()
	if err != nil {
		return netipx.IPSet{}, err
	}
	return *set, nil
}

// extractClientIP returns the real client IP for the request.
//
// If the direct connection (RemoteAddr) is not a trusted proxy, that address
// is returned as-is.
//
// When RemoteAddr is a trusted proxy, the X-Forwarded-For header is walked
// right-to-left. The rightmost entry is the one appended by the last proxy
// (which you control), making it the hardest to spoof. The first entry from
// the right that is not in trusted_proxies is the real client. This prevents
// a client from bypassing a block by prepending a spoofed IP to XFF.
//
// Returns the zero netip.Addr when the client IP cannot be determined (e.g. the
// direct connection is a trusted proxy but XFF is absent or all its entries
// are also trusted proxies). The caller handles an invalid address according
// to fail_closed.
func (b *Blocker) extractClientIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remoteIP, ok := parseIP(host)
	if !ok {
		return netip.Addr{}
	}

	if b.isTrustedProxy(remoteIP) {
		xff := r.Header.Get("X-Forwarded-For")
		if xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				ip := parseForwardedIP(parts[i])
				if ip.IsValid() && !b.isTrustedProxy(ip) {
					return ip
				}
			}
		}
		// All XFF entries were trusted proxies or no XFF header present.
		// Return an invalid address — indeterminate client IP, caller treats
		// as no-match (fail-open).
		return netip.Addr{}
	}
	return remoteIP
}

// parseForwardedIP parses a single comma-separated field from an
// X-Forwarded-For header. It trims whitespace and strips an optional port
// suffix (some proxy implementations include port numbers, e.g. "1.2.3.4:567").
// Returns the zero netip.Addr if the field is empty or cannot be parsed as an
// IP address.
func parseForwardedIP(part string) netip.Addr {
	candidate := strings.TrimSpace(part)
	if candidate == "" {
		return netip.Addr{}
	}
	if ip, ok := parseIP(candidate); ok {
		return ip
	}
	if h, _, err := net.SplitHostPort(candidate); err == nil {
		if ip, ok := parseIP(h); ok {
			return ip
		}
	}
	return netip.Addr{}
}

// isTrustedProxy reports whether ip matches any entry in trusted_proxies.
func (b *Blocker) isTrustedProxy(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	return b.trustedSet.Contains(ip.Unmap())
}

// isAllowed reports whether ip matches any allow rule.
// An allow match causes the request to pass immediately (bypasses block rules).
// Allow rules are never modified after Provision, so no locking is needed.
func (c *BlockerCore) isAllowed(ip netip.Addr) bool {
	return c.matchesRules(ip, &c.allowSet,
		c.AllowASNs, c.AllowCountries, c.AllowContinents,
	)
}

// isBlocked reports whether ip matches any block rule.
func (c *BlockerCore) isBlocked(ip netip.Addr) bool {
	c.rulesMu.RLock()
	defer c.rulesMu.RUnlock()

	return c.matchesRules(ip, &c.blockSet,
		c.BlockASNs, c.BlockCountries, c.BlockContinents,
	)
}

// matchesRules checks ip against a compiled IP/CIDR set, ASN numbers,
// country codes, and continent codes. Returns true on the first match.
// If a required DB reader is nil, those rule types are skipped (fail-open).
func (c *BlockerCore) matchesRules(
	ip netip.Addr,
	set *netipx.IPSet,
	asns []uint,
	countries []string,
	continents []string,
) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()

	// Exact IP and CIDR match
	if set.Contains(ip) {
		return true
	}

	// ASN match (requires asnDB)
	if len(asns) > 0 && c.asnDB != nil {
		if record, err := c.asnDB.ASN(ip); err == nil {
			if slices.Contains(asns, record.AutonomousSystemNumber) {
				return true
			}
		}
	}

	// Country / continent match (requires geoipDB)
	if (len(countries) > 0 || len(continents) > 0) && c.geoipDB != nil {
		if record, err := c.geoipDB.Country(ip); err == nil {
			if slices.Contains(countries, record.Country.ISOCode) {
				return true
			}
			if slices.Contains(continents, record.Continent.Code) {
				return true
			}
		}
	}

	return false
}
