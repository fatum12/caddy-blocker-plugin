package caddyblocker

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/caddyserver/caddy/v2"
	"github.com/oschwald/geoip2-golang/v2"
	"go.uber.org/zap"
	"go4.org/netipx"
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
	// Files are read during Provision and watched for changes; their entries
	// are appended to BlockASNs. Each file contains whitespace-separated values
	// with '#' comments running to the end of the line.
	BlockASNsFiles []string `json:"block_asns_files,omitempty"`

	// BlockIPs lists IP addresses and CIDR ranges whose traffic should be
	// blocked (e.g. ["203.0.113.1", "192.0.2.0/24", "2001:db8::/32"]).
	BlockIPs []string `json:"block_ips,omitempty"`

	// BlockIPsFiles lists files containing IP addresses and CIDR ranges to
	// block. Files are read during Provision and watched for changes; their
	// entries are appended to BlockIPs. Each file contains whitespace-separated
	// values with '#' comments running to the end of the line.
	BlockIPsFiles []string `json:"block_ips_files,omitempty"`

	// AllowCountries, AllowContinents, AllowASNs and AllowIPs mirror their
	// Block counterparts but grant access. Allow rules are evaluated before
	// block rules — a matching allow rule always passes the request through,
	// regardless of any block rules that would otherwise match. AllowIPs
	// accepts both individual IP addresses and CIDR ranges.
	AllowCountries  []string `json:"allow_countries,omitempty"`
	AllowContinents []string `json:"allow_continents,omitempty"`
	AllowASNs       []uint   `json:"allow_asns,omitempty"`
	AllowIPs        []string `json:"allow_ips,omitempty"`

	// DisableLogging suppresses the INFO log entry that is emitted whenever a
	// request is blocked. Logging is enabled by default; set this to true to
	// silence block events (e.g. to reduce noise in high-traffic environments).
	DisableLogging bool `json:"disable_logging,omitempty"`

	// --- Compiled state (set by Provision, not exported) ---
	logger          *zap.Logger
	geoipDB         countryReader
	asnDB           asnReader
	blockSet        netipx.IPSet
	allowSet        netipx.IPSet
	inlineBlockASNs []uint
	inlineBlockIPs  []string
	rulesMu         sync.RWMutex
	blockWatcher    *fileWatcher
	// reloadAttempts counts reloads triggered by the file watcher. It is
	// used by tests to observe that a reload was attempted.
	reloadAttempts atomic.Int64
}

// Provision loads block list files, opens the MaxMind databases and
// pre-compiles all CIDR and IP strings for fast per-request matching.
func (c *BlockerCore) Provision(ctx caddy.Context) error {
	c.logger = ctx.Logger()
	c.inlineBlockASNs = slices.Clone(c.BlockASNs)
	c.inlineBlockIPs = slices.Clone(c.BlockIPs)

	fileASNs, fileIPs, err := c.readBlockRuleFiles()
	if err != nil {
		return err
	}
	if err = c.applyBlockRules(fileASNs, fileIPs); err != nil {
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

	c.allowSet, err = compileIPSet(c.AllowIPs)
	if err != nil {
		return fmt.Errorf("allow rules: %w", err)
	}

	if len(c.BlockASNsFiles) > 0 || len(c.BlockIPsFiles) > 0 {
		watcher, err := startBlockFileWatcher(c)
		if err != nil {
			if c.logger != nil {
				c.logger.Warn("failed to watch block list files; dynamic reload disabled", zap.Error(err))
			}
		} else {
			c.blockWatcher = watcher
		}
	}

	return nil
}

// Validate checks rule config values for correctness.
func (c *BlockerCore) Validate() error {
	c.rulesMu.RLock()
	defer c.rulesMu.RUnlock()

	for _, cc := range slices.Concat(c.BlockCountries, c.AllowCountries) {
		if !countryCodeRe.MatchString(cc) {
			return fmt.Errorf("invalid country code %q (must be 2 uppercase letters, e.g. \"US\")", cc)
		}
	}

	for _, cc := range slices.Concat(c.BlockContinents, c.AllowContinents) {
		if !validContinents[cc] {
			return fmt.Errorf("invalid continent code %q (must be one of AF, AN, AS, EU, NA, OC, SA)", cc)
		}
	}

	if slices.Contains(c.BlockASNs, 0) || slices.Contains(c.AllowASNs, 0) {
		return fmt.Errorf("ASN numbers must be > 0")
	}

	if _, err := compileIPSet(c.BlockIPs); err != nil {
		return fmt.Errorf("block rules: %w", err)
	}
	if _, err := compileIPSet(c.AllowIPs); err != nil {
		return fmt.Errorf("allow rules: %w", err)
	}

	return nil
}

// Cleanup stops watching block list files and closes the MaxMind database handles.
func (c *BlockerCore) Cleanup() error {
	if c.blockWatcher != nil {
		c.blockWatcher.stop()
	}
	if c.geoipDB != nil {
		_ = c.geoipDB.Close()
	}
	if c.asnDB != nil {
		_ = c.asnDB.Close()
	}
	return nil
}

// readBlockRuleFiles reads the files configured in BlockASNsFiles and
// BlockIPsFiles and returns their parsed values. Inline entries are not
// included; callers combine them with the base configuration. File order is
// preserved and duplicates are not removed.
func (c *BlockerCore) readBlockRuleFiles() ([]uint, []string, error) {
	var asns []uint
	var ips []string

	if len(c.BlockASNsFiles) > 0 {
		entries, err := readListFiles("block_asns_files", c.BlockASNsFiles)
		if err != nil {
			return nil, nil, err
		}
		for _, e := range entries {
			asn, err := parseASN(e.value)
			if err != nil {
				return nil, nil, fmt.Errorf("block_asns_files: %s: invalid ASN %q: %v", e.source, e.value, err)
			}
			if asn == 0 {
				return nil, nil, fmt.Errorf("block_asns_files: %s: invalid ASN %q: must be > 0", e.source, e.value)
			}
			asns = append(asns, asn)
		}
	}

	if len(c.BlockIPsFiles) > 0 {
		entries, err := readListFiles("block_ips_files", c.BlockIPsFiles)
		if err != nil {
			return nil, nil, err
		}
		for _, e := range entries {
			if _, _, err := parseIPRule(e.value); err != nil {
				return nil, nil, fmt.Errorf("block_ips_files: %s: %v", e.source, err)
			}
			ips = append(ips, e.value)
		}
	}

	return asns, ips, nil
}

// applyBlockRules rebuilds the effective block rules from the inline
// configuration plus the given file-loaded entries and swaps them in
// atomically with respect to request handling.
func (c *BlockerCore) applyBlockRules(fileASNs []uint, fileIPs []string) error {
	effectiveASNs := append(slices.Clone(c.inlineBlockASNs), fileASNs...)
	effectiveIPs := append(slices.Clone(c.inlineBlockIPs), fileIPs...)

	set, err := compileIPSet(effectiveIPs)
	if err != nil {
		return fmt.Errorf("block rules: %w", err)
	}

	c.rulesMu.Lock()
	c.BlockASNs = effectiveASNs
	c.BlockIPs = effectiveIPs
	c.blockSet = set
	c.rulesMu.Unlock()

	return nil
}

// reloadBlockRulesFromFiles reloads file-backed block rules after a watched
// file change. On error it logs a warning and keeps the previous rules.
func (c *BlockerCore) reloadBlockRulesFromFiles() {
	c.reloadAttempts.Add(1)

	fileASNs, fileIPs, err := c.readBlockRuleFiles()
	if err != nil {
		if c.logger != nil {
			c.logger.Warn("failed to reload block list files; keeping previous rules", zap.Error(err))
		}
		return
	}
	if err = c.applyBlockRules(fileASNs, fileIPs); err != nil {
		if c.logger != nil {
			c.logger.Warn("failed to reload block list files; keeping previous rules", zap.Error(err))
		}
		return
	}
	if c.logger != nil {
		c.logger.Info("reloaded block list files",
			zap.Int("asns", len(fileASNs)),
			zap.Int("ips", len(fileIPs)),
		)
	}
}

// listEntry is a single value read from a block_*_files file, along with its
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
			for field := range strings.FieldsSeq(line) {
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
