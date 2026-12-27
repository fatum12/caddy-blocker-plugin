package caddyblocker

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig"

	// Register reverse_proxy for the directive order test, the same way a
	// real Caddy binary built with standard modules does.
	_ "github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
)

const testSite = "http://example.com"

// adapt runs the Caddyfile adapter on input and returns the resulting JSON
// document along with any error.
func adapt(t *testing.T, input string) ([]byte, error) {
	t.Helper()

	adapter := caddyconfig.GetAdapter("caddyfile")
	if adapter == nil {
		t.Fatal("caddyfile adapter is not registered")
	}

	out, _, err := adapter.Adapt([]byte(input), nil)
	return out, err
}

// adaptJSON adapts input and decodes the resulting JSON document.
func adaptJSON(t *testing.T, input string) map[string]any {
	t.Helper()

	out, err := adapt(t, input)
	if err != nil {
		t.Fatalf("adapting Caddyfile: %v", err)
	}

	var cfg map[string]any
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("decoding adapted config: %v", err)
	}
	return cfg
}

// siteRoutes returns the routes of the site block's inner subroute for a
// Caddyfile that defines a single http://example.com site.
func siteRoutes(t *testing.T, cfg map[string]any) []any {
	t.Helper()

	apps, ok := cfg["apps"].(map[string]any)
	if !ok {
		t.Fatalf("adapted config has no apps: %v", cfg)
	}
	httpApp, ok := apps["http"].(map[string]any)
	if !ok {
		t.Fatalf("adapted config has no http app: %v", apps)
	}
	servers, ok := httpApp["servers"].(map[string]any)
	if !ok {
		t.Fatalf("http app has no servers: %v", httpApp)
	}
	srv, ok := servers["srv0"].(map[string]any)
	if !ok {
		t.Fatalf("http app has no srv0 server: %v", servers)
	}
	routes, ok := srv["routes"].([]any)
	if !ok || len(routes) == 0 {
		t.Fatalf("srv0 has no routes: %v", srv)
	}
	outer, ok := routes[0].(map[string]any)
	if !ok {
		t.Fatalf("unexpected outer route: %v", routes[0])
	}
	handle, ok := outer["handle"].([]any)
	if !ok || len(handle) == 0 {
		t.Fatalf("outer route has no handlers: %v", outer)
	}
	sub, ok := handle[0].(map[string]any)
	if !ok || sub["handler"] != "subroute" {
		t.Fatalf("expected outer handler to be subroute, got: %v", handle[0])
	}
	inner, ok := sub["routes"].([]any)
	if !ok {
		t.Fatalf("subroute has no routes: %v", sub)
	}
	return inner
}

// blockerHandlers collects all blocker handlers from the given routes.
func blockerHandlers(routes []any) []map[string]any {
	var handlers []map[string]any
	for _, r := range routes {
		route, ok := r.(map[string]any)
		if !ok {
			continue
		}
		handle, ok := route["handle"].([]any)
		if !ok {
			continue
		}
		for _, h := range handle {
			m, ok := h.(map[string]any)
			if ok && m["handler"] == "blocker" {
				handlers = append(handlers, m)
			}
		}
	}
	return handlers
}

func mustDecodeJSON(t *testing.T, raw string) any {
	t.Helper()

	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatalf("decoding expected JSON: %v", err)
	}
	return v
}

func assertJSONEqual(t *testing.T, got any, wantJSON string) {
	t.Helper()

	want := mustDecodeJSON(t, wantJSON)
	if reflect.DeepEqual(got, want) {
		return
	}

	gotPretty, _ := json.MarshalIndent(got, "", "  ")
	wantPretty, _ := json.MarshalIndent(want, "", "  ")
	t.Fatalf("JSON mismatch:\ngot:\n%s\nwant:\n%s", gotPretty, wantPretty)
}

func TestParseAllSubdirectives(t *testing.T) {
	input := testSite + ` {
	blocker {
		geoip_db /usr/share/GeoIP/GeoLite2-Country.mmdb
		asn_db /usr/share/GeoIP/GeoLite2-ASN.mmdb
		block_countries CN RU KP
		block_continents AF AN
		block_asns 12345 67890
		block_cidrs 192.0.2.0/24 2001:db8::/32
		block_ips 203.0.113.1 2001:db8::1
		allow_countries US
		allow_continents EU
		allow_asns 11111
		allow_cidrs 10.0.0.0/8
		allow_ips 1.2.3.4
		trusted_proxies 127.0.0.1 10.0.0.0/8
		fail_closed true
		disable_logging true
		response_status 451
		response_body "Access denied."
		response_header Content-Type "text/html; charset=utf-8"
		response_header X-Reason blocked
		redirect_url https://example.com/not-available
	}
	respond "ok"
}`

	routes := siteRoutes(t, adaptJSON(t, input))
	handlers := blockerHandlers(routes)
	if len(handlers) != 1 {
		t.Fatalf("expected exactly 1 blocker handler, got %d", len(handlers))
	}

	assertJSONEqual(t, handlers[0], `{
		"handler": "blocker",
		"geoip_db": "/usr/share/GeoIP/GeoLite2-Country.mmdb",
		"asn_db": "/usr/share/GeoIP/GeoLite2-ASN.mmdb",
		"block_countries": ["CN", "RU", "KP"],
		"block_continents": ["AF", "AN"],
		"block_asns": [12345, 67890],
		"block_cidrs": ["192.0.2.0/24", "2001:db8::/32"],
		"block_ips": ["203.0.113.1", "2001:db8::1"],
		"allow_countries": ["US"],
		"allow_continents": ["EU"],
		"allow_asns": [11111],
		"allow_cidrs": ["10.0.0.0/8"],
		"allow_ips": ["1.2.3.4"],
		"trusted_proxies": ["127.0.0.1", "10.0.0.0/8"],
		"fail_closed": true,
		"disable_logging": true,
		"response_status": 451,
		"response_body": "Access denied.",
		"response_headers": {
			"Content-Type": "text/html; charset=utf-8",
			"X-Reason": "blocked"
		},
		"redirect_url": "https://example.com/not-available"
	}`)
}

func TestMinimalBlocker(t *testing.T) {
	input := testSite + ` {
	blocker {
		block_ips 203.0.113.1
	}
	respond "ok"
}`

	handlers := blockerHandlers(siteRoutes(t, adaptJSON(t, input)))
	if len(handlers) != 1 {
		t.Fatalf("expected exactly 1 blocker handler, got %d", len(handlers))
	}

	// Unset fields must be omitted from the JSON.
	assertJSONEqual(t, handlers[0], `{
		"handler": "blocker",
		"block_ips": ["203.0.113.1"]
	}`)
}

func TestRepeatedSubdirectivesAccumulate(t *testing.T) {
	input := testSite + ` {
	blocker {
		block_countries CN RU
		block_countries KP
		allow_asns 11111
		allow_asns 22222
		response_header X-One a
		response_header X-Two "b c"
		fail_closed false
		disable_logging false
	}
}`

	handlers := blockerHandlers(siteRoutes(t, adaptJSON(t, input)))
	if len(handlers) != 1 {
		t.Fatalf("expected exactly 1 blocker handler, got %d", len(handlers))
	}

	// false is the default for the boolean options, so their JSON fields
	// are omitted by omitempty.
	assertJSONEqual(t, handlers[0], `{
		"handler": "blocker",
		"block_countries": ["CN", "RU", "KP"],
		"allow_asns": [11111, 22222],
		"response_headers": {
			"X-One": "a",
			"X-Two": "b c"
		}
	}`)
}

// blockerHandlerFrom adapts input and returns the single blocker handler.
func blockerHandlerFrom(t *testing.T, input string) map[string]any {
	t.Helper()

	handlers := blockerHandlers(siteRoutes(t, adaptJSON(t, input)))
	if len(handlers) != 1 {
		t.Fatalf("expected exactly 1 blocker handler, got %d", len(handlers))
	}
	return handlers[0]
}

func TestBlockFileSubdirectives(t *testing.T) {
	// The paths must not be read during adaptation, so they deliberately
	// do not exist.
	dir := t.TempDir()
	asnsFile := filepath.Join(dir, "asns.txt")
	cidrsFile := filepath.Join(dir, "cidrs.txt")
	ipsFile := filepath.Join(dir, "ips.txt")

	input := fmt.Sprintf(`%s {
	blocker {
		block_asns 42
		block_asns_file %s
		block_cidrs_file %s
		block_ips 203.0.113.9
		block_ips_file %s
	}
}`, testSite, asnsFile, cidrsFile, ipsFile)

	assertJSONEqual(t, blockerHandlerFrom(t, input), fmt.Sprintf(`{
		"handler": "blocker",
		"block_asns": [42],
		"block_asns_files": [%q],
		"block_cidrs_files": [%q],
		"block_ips": ["203.0.113.9"],
		"block_ips_files": [%q]
	}`, asnsFile, cidrsFile, ipsFile))
}

func TestBlockFileMultiplePathsAndRepeat(t *testing.T) {
	input := fmt.Sprintf(`%s {
	blocker {
		block_ips_file /etc/caddy/ips1.txt /etc/caddy/ips2.txt
		block_ips_file /etc/caddy/ips3.txt
		block_asns_file /etc/caddy/asns1.txt /etc/caddy/asns2.txt
		block_cidrs_file /etc/caddy/cidrs1.txt
		block_cidrs_file /etc/caddy/cidrs2.txt
	}
}`, testSite)

	assertJSONEqual(t, blockerHandlerFrom(t, input), `{
		"handler": "blocker",
		"block_ips_files": ["/etc/caddy/ips1.txt", "/etc/caddy/ips2.txt", "/etc/caddy/ips3.txt"],
		"block_asns_files": ["/etc/caddy/asns1.txt", "/etc/caddy/asns2.txt"],
		"block_cidrs_files": ["/etc/caddy/cidrs1.txt", "/etc/caddy/cidrs2.txt"]
	}`)
}

func TestBlockerWithMatcher(t *testing.T) {
	input := testSite + ` {
	@internal remote_ip 127.0.0.1
	blocker @internal {
		block_countries CN
	}
	respond "ok"
}`

	routes := siteRoutes(t, adaptJSON(t, input))

	var blockerRoute map[string]any
	for _, r := range routes {
		route := r.(map[string]any)
		if len(blockerHandlers([]any{route})) > 0 {
			blockerRoute = route
			break
		}
	}
	if blockerRoute == nil {
		t.Fatal("no route with a blocker handler found")
	}

	assertJSONEqual(t, blockerRoute["match"], `[{"remote_ip": {"ranges": ["127.0.0.1"]}}]`)
	assertJSONEqual(t, blockerHandlers([]any{blockerRoute})[0], `{
		"handler": "blocker",
		"block_countries": ["CN"]
	}`)
}

func TestDirectiveOrder(t *testing.T) {
	input := testSite + ` {
	blocker {
		block_ips 203.0.113.1
	}
	respond "ok"
	reverse_proxy localhost:8080
}`

	routes := siteRoutes(t, adaptJSON(t, input))

	var names []string
	for _, r := range routes {
		route := r.(map[string]any)
		for _, h := range route["handle"].([]any) {
			m := h.(map[string]any)
			if name, ok := m["handler"].(string); ok {
				names = append(names, name)
			}
		}
	}

	want := []string{"blocker", "static_response", "reverse_proxy"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("unexpected handler order: got %v, want %v", names, want)
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name    string
		lines   []string
		wantErr string
	}{
		{"unknown subdirective", []string{"bogus x"}, "unrecognized blocker subdirective"},

		{"fail_closed without argument", []string{"fail_closed"}, "fail_closed"},
		{"fail_closed invalid value", []string{"fail_closed yes"}, "fail_closed"},
		{"fail_closed extra argument", []string{"fail_closed true false"}, "fail_closed"},
		{"disable_logging without argument", []string{"disable_logging"}, "disable_logging"},
		{"disable_logging invalid value", []string{"disable_logging 1"}, "disable_logging"},
		{"disable_logging extra argument", []string{"disable_logging false true"}, "disable_logging"},

		{"geoip_db without argument", []string{"geoip_db"}, "geoip_db"},
		{"geoip_db extra argument", []string{"geoip_db a b"}, "geoip_db"},
		{"asn_db without argument", []string{"asn_db"}, "asn_db"},
		{"asn_db extra argument", []string{"asn_db a b"}, "asn_db"},

		{"block_countries without argument", []string{"block_countries"}, "block_countries"},
		{"block_continents without argument", []string{"block_continents"}, "block_continents"},
		{"block_asns without argument", []string{"block_asns"}, "block_asns"},
		{"block_asns invalid number", []string{"block_asns 123 abc"}, "block_asns"},
		{"block_asns negative number", []string{"block_asns -1"}, "block_asns"},
		{"block_cidrs without argument", []string{"block_cidrs"}, "block_cidrs"},
		{"block_ips without argument", []string{"block_ips"}, "block_ips"},
		{"block_asns_file without path", []string{"block_asns_file"}, "block_asns_file"},
		{"block_cidrs_file without path", []string{"block_cidrs_file"}, "block_cidrs_file"},
		{"block_ips_file without path", []string{"block_ips_file"}, "block_ips_file"},
		{"allow_countries without argument", []string{"allow_countries"}, "allow_countries"},
		{"allow_continents without argument", []string{"allow_continents"}, "allow_continents"},
		{"allow_asns without argument", []string{"allow_asns"}, "allow_asns"},
		{"allow_asns invalid number", []string{"allow_asns 11111 x"}, "allow_asns"},
		{"allow_cidrs without argument", []string{"allow_cidrs"}, "allow_cidrs"},
		{"allow_ips without argument", []string{"allow_ips"}, "allow_ips"},
		{"trusted_proxies without argument", []string{"trusted_proxies"}, "trusted_proxies"},

		{"response_status without argument", []string{"response_status"}, "response_status"},
		{"response_status invalid number", []string{"response_status 4xx"}, "response_status"},
		{"response_status extra argument", []string{"response_status 403 404"}, "response_status"},
		{"response_body without argument", []string{"response_body"}, "response_body"},
		{"response_body extra argument", []string{"response_body a b"}, "response_body"},
		{"response_header one argument", []string{"response_header X-Test"}, "response_header"},
		{"response_header three arguments", []string{"response_header X-Test a b"}, "response_header"},
		{"redirect_url without argument", []string{"redirect_url"}, "redirect_url"},
		{"redirect_url extra argument", []string{"redirect_url a b"}, "redirect_url"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := testSite + " {\n\tblocker {\n\t\t" + strings.Join(tt.lines, "\n\t\t") + "\n\t}\n}"
			_, err := adapt(t, input)
			if err == nil {
				t.Fatalf("expected an error for %q, got none", tt.lines)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tt.wantErr)
			}
		})
	}
}

func TestBlockerRejectsInlineArguments(t *testing.T) {
	input := testSite + ` {
	blocker foo {
		block_ips 203.0.113.1
	}
}`

	_, err := adapt(t, input)
	if err == nil {
		t.Fatal("expected an error for inline arguments, got none")
	}
	if !strings.Contains(err.Error(), "wrong argument count") {
		t.Fatalf("unexpected error: %v", err)
	}
}
