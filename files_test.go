package caddyblocker

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

// writeTestFile writes content to name inside dir and returns the full path.
func writeTestFile(t *testing.T, dir, name, content string) string {
	t.Helper()

	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
	return path
}

func TestProvisionBlockFiles(t *testing.T) {
	dir := t.TempDir()
	asnsFile := writeTestFile(t, dir, "asns.txt", `# ASNs to block
12345 67890

11111 # inline comment
`)
	// CRLF line endings must be accepted as well.
	mixedFile := writeTestFile(t, dir, "rules.txt", "# IPs and CIDRs to block\r\n192.0.2.0/24\r\n2001:db8::/32 198.51.100.0/24\r\n203.0.113.1\r\n")
	ipsFile := writeTestFile(t, dir, "ips.txt", "203.0.113.2 # comment\n2001:db8::1")

	b := &Blocker{BlockerCore: BlockerCore{
		BlockASNs:      []uint{42},
		BlockASNsFiles: []string{asnsFile},
		BlockIPs:       []string{"203.0.113.9"},
		BlockIPsFiles:  []string{mixedFile, ipsFile},
	}}
	if err := b.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	defer func() { _ = b.Cleanup() }()

	if got, want := b.BlockASNs, []uint{42, 12345, 67890, 11111}; !slices.Equal(got, want) {
		t.Errorf("BlockASNs = %v, want %v", got, want)
	}
	if got, want := b.BlockIPs, []string{
		"203.0.113.9",
		"192.0.2.0/24", "2001:db8::/32", "198.51.100.0/24", "203.0.113.1",
		"203.0.113.2", "2001:db8::1",
	}; !slices.Equal(got, want) {
		t.Errorf("BlockIPs = %v, want %v", got, want)
	}

	if err := b.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	for _, ip := range []string{"198.51.100.1", "203.0.113.1", "203.0.113.2", "2001:db8::1"} {
		if !b.isBlocked(netip.MustParseAddr(ip)) {
			t.Errorf("expected file-loaded rule to block %s", ip)
		}
	}
}

func TestProvisionBlockFilesMultiplePaths(t *testing.T) {
	dir := t.TempDir()
	rules1 := writeTestFile(t, dir, "rules1.txt", "203.0.113.1\n10.0.0.0/8\n")
	rules2 := writeTestFile(t, dir, "rules2.txt", "203.0.113.2\n172.16.0.0/12\n")
	rules3 := writeTestFile(t, dir, "rules3.txt", "203.0.113.3\n")
	asns1 := writeTestFile(t, dir, "asns1.txt", "1\n")
	asns2 := writeTestFile(t, dir, "asns2.txt", "2\n")

	b := &Blocker{BlockerCore: BlockerCore{
		BlockIPsFiles:  []string{rules1, rules2, rules3},
		BlockASNsFiles: []string{asns1, asns2},
	}}
	if err := b.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	defer func() { _ = b.Cleanup() }()

	wantIPs := []string{"203.0.113.1", "10.0.0.0/8", "203.0.113.2", "172.16.0.0/12", "203.0.113.3"}
	if got := b.BlockIPs; !slices.Equal(got, wantIPs) {
		t.Errorf("BlockIPs = %v, want %v", got, wantIPs)
	}
	if got, want := b.BlockASNs, []uint{1, 2}; !slices.Equal(got, want) {
		t.Errorf("BlockASNs = %v, want %v", got, want)
	}
	if !b.isBlocked(netip.MustParseAddr("10.1.2.3")) {
		t.Error("expected 10.1.2.3 to be blocked via 10.0.0.0/8")
	}
}

func TestProvisionBlockFilesEmpty(t *testing.T) {
	dir := t.TempDir()
	empty := writeTestFile(t, dir, "empty.txt", "")

	b := &Blocker{BlockerCore: BlockerCore{BlockIPsFiles: []string{empty}}}
	if err := b.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	defer func() { _ = b.Cleanup() }()

	if len(b.BlockIPs) != 0 || len(b.blockSet.Ranges()) != 0 {
		t.Errorf("expected no IP rules from empty file, got BlockIPs=%v blockSet=%v", b.BlockIPs, b.blockSet.Ranges())
	}
}

func TestProvisionBlockFilesRelativeToWorkingDirectory(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "ips.txt", "203.0.113.7\n")
	t.Chdir(dir)

	b := &Blocker{BlockerCore: BlockerCore{BlockIPsFiles: []string{"ips.txt"}}}
	if err := b.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	defer func() { _ = b.Cleanup() }()

	if got, want := b.BlockIPs, []string{"203.0.113.7"}; !slices.Equal(got, want) {
		t.Errorf("BlockIPs = %v, want %v", got, want)
	}
	if !b.isBlocked(netip.MustParseAddr("203.0.113.7")) {
		t.Error("expected relative-path file entry to block 203.0.113.7")
	}
}

func TestProvisionBlockFilesErrors(t *testing.T) {
	dir := t.TempDir()
	badASN := writeTestFile(t, dir, "bad-asns.txt", "12345\n\nnot-an-asn\n")
	zeroASN := writeTestFile(t, dir, "zero-asn.txt", "0\n")
	badCIDR := writeTestFile(t, dir, "bad-cidr.txt", "10.0.0.0/8\n192.0.2.999/24\n")
	badIP := writeTestFile(t, dir, "bad-ips.txt", "203.0.113.1\nnot-an-ip\n")
	missing := filepath.Join(dir, "does-not-exist.txt")

	tests := []struct {
		name        string
		newBlocker  func() *Blocker
		wantSubstrs []string
	}{
		{
			name:        "missing file",
			newBlocker:  func() *Blocker { return &Blocker{BlockerCore: BlockerCore{BlockIPsFiles: []string{missing}}} },
			wantSubstrs: []string{"block_ips_files", missing},
		},
		{
			name:        "invalid ASN reports file and line",
			newBlocker:  func() *Blocker { return &Blocker{BlockerCore: BlockerCore{BlockASNsFiles: []string{badASN}}} },
			wantSubstrs: []string{"block_asns_files", badASN + ":3:", `invalid ASN "not-an-asn"`},
		},
		{
			name:        "zero ASN reports file and line",
			newBlocker:  func() *Blocker { return &Blocker{BlockerCore: BlockerCore{BlockASNsFiles: []string{zeroASN}}} },
			wantSubstrs: []string{"block_asns_files", zeroASN + ":1:", `invalid ASN "0"`},
		},
		{
			name:        "invalid CIDR reports file and line",
			newBlocker:  func() *Blocker { return &Blocker{BlockerCore: BlockerCore{BlockIPsFiles: []string{badCIDR}}} },
			wantSubstrs: []string{"block_ips_files", badCIDR + ":2:", `invalid CIDR "192.0.2.999/24"`},
		},
		{
			name:        "invalid IP reports file and line",
			newBlocker:  func() *Blocker { return &Blocker{BlockerCore: BlockerCore{BlockIPsFiles: []string{badIP}}} },
			wantSubstrs: []string{"block_ips_files", badIP + ":2:", `invalid IP address "not-an-ip"`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := tt.newBlocker()
			err := b.Provision(caddy.Context{})
			if err == nil {
				t.Fatal("expected an error, got none")
			}
			for _, sub := range tt.wantSubstrs {
				if !strings.Contains(err.Error(), sub) {
					t.Fatalf("error %q does not contain %q", err.Error(), sub)
				}
			}
		})
	}
}
