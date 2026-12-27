package caddyblocker

import (
	"strconv"

	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	httpcaddyfile.RegisterHandlerDirective("blocker", parseCaddyfile)

	// Run the blocker after request rewriting but before authentication
	// handlers, request body/response encoding and any terminal handlers
	// (respond, reverse_proxy, file_server). Users may override the order
	// with the global "order" option or a "route" block.
	httpcaddyfile.RegisterDirectiveOrder("blocker", httpcaddyfile.Before, "basic_auth")
}

// parseCaddyfile parses the blocker directive:
//
//	blocker [<matcher>] {
//		geoip_db <path>
//		asn_db <path>
//		block_countries <code>...
//		block_continents <code>...
//		block_asns <asn>...
//		block_asns_file <path>...
//		block_cidrs <cidr>...
//		block_cidrs_file <path>...
//		block_ips <ip>...
//		block_ips_file <path>...
//		allow_countries <code>...
//		allow_continents <code>...
//		allow_asns <asn>...
//		allow_cidrs <cidr>...
//		allow_ips <ip>...
//		trusted_proxies <ip|cidr>...
//		fail_closed <true|false>
//		disable_logging <true|false>
//		response_status <code>
//		response_body <text>
//		response_header <field> <value>
//		redirect_url <url>
//	}
//
// The block_*_file subdirectives store the given paths in the JSON config;
// the files are read during provisioning. Relative file paths are resolved
// against the process working directory.
func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	b := new(Blocker)
	if err := parseBlocker(h, b); err != nil {
		return nil, err
	}
	return b, nil
}

func parseBlocker(h httpcaddyfile.Helper, b *Blocker) error {
	h.Next() // consume directive name

	// The directive takes no arguments on its own line; matchers are
	// extracted by httpcaddyfile before this function is called.
	if h.NextArg() {
		return h.ArgErr()
	}

	// List-style subdirectives: every argument on the line is appended to
	// the target slice, and repeating the subdirective keeps appending.
	stringLists := map[string]*[]string{
		"block_countries":  &b.BlockCountries,
		"block_continents": &b.BlockContinents,
		"block_cidrs":      &b.BlockCIDRs,
		"block_ips":        &b.BlockIPs,
		"allow_countries":  &b.AllowCountries,
		"allow_continents": &b.AllowContinents,
		"allow_cidrs":      &b.AllowCIDRs,
		"allow_ips":        &b.AllowIPs,
		"trusted_proxies":  &b.TrustedProxies,
	}
	asnLists := map[string]*[]uint{
		"block_asns": &b.BlockASNs,
		"allow_asns": &b.AllowASNs,
	}

	// File-backed list subdirectives: every argument is a path to a file
	// whose entries are loaded during provisioning.
	fileLists := map[string]*[]string{
		"block_asns_file":  &b.BlockASNsFiles,
		"block_cidrs_file": &b.BlockCIDRsFiles,
		"block_ips_file":   &b.BlockIPsFiles,
	}

	for h.NextBlock(0) {
		name := h.Val()

		if target, ok := stringLists[name]; ok {
			args := h.RemainingArgs()
			if len(args) == 0 {
				return h.Errf("%s expects at least one argument", name)
			}
			*target = append(*target, args...)
			continue
		}

		if target, ok := asnLists[name]; ok {
			args := h.RemainingArgs()
			if len(args) == 0 {
				return h.Errf("%s expects at least one argument", name)
			}
			for _, arg := range args {
				asn, err := parseASN(arg)
				if err != nil {
					return h.Errf("%s: invalid ASN %q: %v", name, arg, err)
				}
				*target = append(*target, asn)
			}
			continue
		}

		if target, ok := fileLists[name]; ok {
			args := h.RemainingArgs()
			if len(args) == 0 {
				return h.Errf("%s expects at least one file path", name)
			}
			*target = append(*target, args...)
			continue
		}

		switch name {
		case "geoip_db":
			if !h.AllArgs(&b.GeoIPDBPath) {
				return h.Errf("%s expects exactly one argument", name)
			}
		case "asn_db":
			if !h.AllArgs(&b.ASNDBPath) {
				return h.Errf("%s expects exactly one argument", name)
			}
		case "fail_closed":
			v, err := boolArg(h, name)
			if err != nil {
				return err
			}
			b.FailClosed = v
		case "disable_logging":
			v, err := boolArg(h, name)
			if err != nil {
				return err
			}
			b.DisableLogging = v
		case "response_status":
			var arg string
			if !h.AllArgs(&arg) {
				return h.Errf("%s expects exactly one argument", name)
			}
			status, err := strconv.Atoi(arg)
			if err != nil {
				return h.Errf("%s: invalid status code %q: %v", name, arg, err)
			}
			b.ResponseStatus = status
		case "response_body":
			if !h.AllArgs(&b.ResponseBody) {
				return h.Errf("%s expects exactly one argument (quote it if it contains spaces)", name)
			}
		case "response_header":
			args := h.RemainingArgs()
			if len(args) != 2 {
				return h.Errf("%s expects exactly two arguments: <field> <value>", name)
			}
			if b.ResponseHeaders == nil {
				b.ResponseHeaders = make(map[string]string)
			}
			b.ResponseHeaders[args[0]] = args[1]
		case "redirect_url":
			if !h.AllArgs(&b.RedirectURL) {
				return h.Errf("%s expects exactly one argument", name)
			}
		default:
			return h.Errf("unrecognized blocker subdirective: %s", name)
		}
	}

	return nil
}

// boolArg parses a mandatory "true" or "false" argument.
func boolArg(h httpcaddyfile.Helper, name string) (bool, error) {
	var arg string
	if !h.AllArgs(&arg) {
		return false, h.Errf("%s expects exactly one argument: true or false", name)
	}
	switch arg {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, h.Errf("%s: expected true or false, got %q", name, arg)
	}
}
