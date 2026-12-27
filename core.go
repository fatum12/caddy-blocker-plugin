package caddyblocker

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/oschwald/geoip2-golang"
	"go.uber.org/zap"
)

var countryCodeRe = regexp.MustCompile(`^[A-Z]{2}$`)

var validContinents = map[string]bool{
	"AF": true, "AN": true, "AS": true,
	"EU": true, "NA": true, "OC": true, "SA": true,
}

// BlockerCore holds the rule configuration and compiled state shared between
// the HTTP middleware handler (Blocker) and the L4 connection matcher (L4Blocker).
type BlockerCore struct {
	// GeoIPDBPath is the path to a MaxMind GeoLite2-Country, GeoLite2-City,
	// GeoIP2-Country, or GeoIP2-City .mmdb file. Required for block_countries
	// and block_continents / allow_countries and allow_continents rules.
	GeoIPDBPath string `json:"geoip_db,omitempty"`

	// ASNDBPath is the path to a MaxMind GeoLite2-ASN or GeoIP2-ASN .mmdb
	// file. Required for block_asns / allow_asns rules.
	ASNDBPath string `json:"asn_db,omitempty"`

	// BlockCountries lists ISO 3166-1 alpha-2 country codes whose traffic
	// should be blocked (e.g. ["CN", "RU", "KP"]).
	BlockCountries []string `json:"block_countries,omitempty"`

	// BlockContinents lists MaxMind continent codes whose traffic should be
	// blocked. Valid values: AF, AN, AS, EU, NA, OC, SA.
	BlockContinents []string `json:"block_continents,omitempty"`

	// BlockASNs lists Autonomous System Numbers whose traffic should be blocked.
	BlockASNs []uint `json:"block_asns,omitempty"`

	// BlockASNsFiles lists files containing Autonomous System Numbers to block.
	// Files are read during Provision and their entries are appended to
	// BlockASNs. Each file contains whitespace-separated values with '#'
	// comments running to the end of the line.
	BlockASNsFiles []string `json:"block_asns_files,omitempty"`

	// BlockCIDRs lists CIDR ranges whose traffic should be blocked
	// (e.g. ["192.0.2.0/24", "2001:db8::/32"]).
	BlockCIDRs []string `json:"block_cidrs,omitempty"`

	// BlockCIDRsFiles lists files containing CIDR ranges to block. Files are
	// read during Provision and their entries are appended to BlockCIDRs.
	BlockCIDRsFiles []string `json:"block_cidrs_files,omitempty"`

	// BlockIPs lists individual IP addresses to block.
	BlockIPs []string `json:"block_ips,omitempty"`

	// BlockIPsFiles lists files containing IP addresses to block. Files are
	// read during Provision and their entries are appended to BlockIPs.
	BlockIPsFiles []string `json:"block_ips_files,omitempty"`

	// AllowCountries, AllowContinents, AllowASNs, AllowCIDRs, AllowIPs mirror
	// their Block counterparts but grant access. Allow rules are evaluated
	// before block rules — a matching allow rule always passes the request
	// through, regardless of any block rules that would otherwise match.
	AllowCountries  []string `json:"allow_countries,omitempty"`
	AllowContinents []string `json:"allow_continents,omitempty"`
	AllowASNs       []uint   `json:"allow_asns,omitempty"`
	AllowCIDRs      []string `json:"allow_cidrs,omitempty"`
	AllowIPs        []string `json:"allow_ips,omitempty"`

	// DisableLogging suppresses the INFO log entry that is emitted whenever a
	// request is blocked. Logging is enabled by default; set this to true to
	// silence block events (e.g. to reduce noise in high-traffic environments).
	DisableLogging bool `json:"disable_logging,omitempty"`

	// --- Compiled state (set by Provision, not exported) ---
	logger     *zap.Logger
	geoipDB    countryReader
	asnDB      asnReader
	blockCIDRs []*net.IPNet
	allowCIDRs []*net.IPNet
	blockIPs   []net.IP
	allowIPs   []net.IP
}

// Provision loads block list files, opens the MaxMind databases and
// pre-compiles all CIDR and IP strings for fast per-request matching.
func (c *BlockerCore) Provision(ctx caddy.Context) error {
	c.logger = ctx.Logger()

	if err := c.loadBlockListFiles(); err != nil {
		return err
	}

	if c.GeoIPDBPath != "" {
		r, err := geoip2.Open(c.GeoIPDBPath)
		if err != nil {
			c.logger.Warn("failed to open geoip_db; country/continent rules disabled",
				zap.String("path", c.GeoIPDBPath), zap.Error(err))
		} else {
			c.geoipDB = r
		}
	}

	if c.ASNDBPath != "" {
		r, err := geoip2.Open(c.ASNDBPath)
		if err != nil {
			c.logger.Warn("failed to open asn_db; ASN rules disabled",
				zap.String("path", c.ASNDBPath), zap.Error(err))
		} else {
			c.asnDB = r
		}
	}

	var err error
	c.blockCIDRs, c.blockIPs, err = compileCIDRsAndIPs(c.BlockCIDRs, c.BlockIPs)
	if err != nil {
		return fmt.Errorf("block rules: %w", err)
	}
	c.allowCIDRs, c.allowIPs, err = compileCIDRsAndIPs(c.AllowCIDRs, c.AllowIPs)
	if err != nil {
		return fmt.Errorf("allow rules: %w", err)
	}

	return nil
}

// Validate checks rule config values for correctness.
func (c *BlockerCore) Validate() error {
	for _, cc := range append(c.BlockCountries, c.AllowCountries...) {
		if !countryCodeRe.MatchString(cc) {
			return fmt.Errorf("invalid country code %q (must be 2 uppercase letters, e.g. \"US\")", cc)
		}
	}

	for _, cc := range append(c.BlockContinents, c.AllowContinents...) {
		if !validContinents[cc] {
			return fmt.Errorf("invalid continent code %q (must be one of AF, AN, AS, EU, NA, OC, SA)", cc)
		}
	}

	for _, asn := range append(c.BlockASNs, c.AllowASNs...) {
		if asn == 0 {
			return fmt.Errorf("ASN numbers must be > 0")
		}
	}

	if _, _, err := compileCIDRsAndIPs(c.BlockCIDRs, c.BlockIPs); err != nil {
		return fmt.Errorf("block rules: %w", err)
	}
	if _, _, err := compileCIDRsAndIPs(c.AllowCIDRs, c.AllowIPs); err != nil {
		return fmt.Errorf("allow rules: %w", err)
	}

	return nil
}

// Cleanup closes the MaxMind database handles.
func (c *BlockerCore) Cleanup() error {
	if r, ok := c.geoipDB.(*geoip2.Reader); ok && r != nil {
		_ = r.Close()
	}
	if r, ok := c.asnDB.(*geoip2.Reader); ok && r != nil {
		_ = r.Close()
	}
	return nil
}

// loadBlockListFiles reads the files configured in BlockASNsFiles,
// BlockCIDRsFiles and BlockIPsFiles and appends their entries to the
// corresponding Block* lists. Inline entries come first, followed by
// file-loaded entries in file order. Duplicates are not removed.
func (c *BlockerCore) loadBlockListFiles() error {
	if len(c.BlockASNsFiles) > 0 {
		entries, err := readListFiles("block_asns_file", c.BlockASNsFiles)
		if err != nil {
			return err
		}
		for _, e := range entries {
			asn, err := parseASN(e.value)
			if err != nil {
				return fmt.Errorf("block_asns_file: %s: invalid ASN %q: %v", e.source, e.value, err)
			}
			if asn == 0 {
				return fmt.Errorf("block_asns_file: %s: invalid ASN %q: must be > 0", e.source, e.value)
			}
			c.BlockASNs = append(c.BlockASNs, asn)
		}
	}

	if len(c.BlockCIDRsFiles) > 0 {
		entries, err := readListFiles("block_cidrs_file", c.BlockCIDRsFiles)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if _, _, err := net.ParseCIDR(e.value); err != nil {
				return fmt.Errorf("block_cidrs_file: %s: invalid CIDR %q: %v", e.source, e.value, err)
			}
			c.BlockCIDRs = append(c.BlockCIDRs, e.value)
		}
	}

	if len(c.BlockIPsFiles) > 0 {
		entries, err := readListFiles("block_ips_file", c.BlockIPsFiles)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if net.ParseIP(e.value) == nil {
				return fmt.Errorf("block_ips_file: %s: invalid IP address %q", e.source, e.value)
			}
			c.BlockIPs = append(c.BlockIPs, e.value)
		}
	}

	return nil
}

// listEntry is a single value read from a block_*_file file, along with its
// origin ("<path>:<line>") for error messages.
type listEntry struct {
	value  string
	source string
}

// readListFiles reads values from the given files. Each file holds
// whitespace-separated values, one or more per line; '#' starts a comment that
// runs to the end of the line. Blank lines are ignored. Relative paths are
// resolved against the process working directory.
func readListFiles(name string, paths []string) ([]listEntry, error) {
	var entries []listEntry
	for _, path := range paths {
		body, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for i, line := range strings.Split(string(body), "\n") {
			if idx := strings.IndexByte(line, '#'); idx >= 0 {
				line = line[:idx]
			}
			source := fmt.Sprintf("%s:%d", path, i+1)
			for _, field := range strings.Fields(line) {
				entries = append(entries, listEntry{value: field, source: source})
			}
		}
	}
	return entries, nil
}

func parseASN(arg string) (uint, error) {
	asn, err := strconv.ParseUint(arg, 10, 32)
	if err != nil {
		return 0, err
	}
	return uint(asn), nil
}
