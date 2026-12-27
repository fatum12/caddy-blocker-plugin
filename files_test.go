package caddyblocker

import (
	"net"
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
	cidrsFile := writeTestFile(t, dir, "cidrs.txt", "# CIDR ranges to block\r\n192.0.2.0/24\r\n2001:db8::/32 198.51.100.0/24\r\n")
	ipsFile := writeTestFile(t, dir, "ips.txt", "203.0.113.1\n203.0.113.2 # comment\n2001:db8::1")

	b := &Blocker{BlockerCore: BlockerCore{
		BlockASNs:       []uint{42},
		BlockASNsFiles:  []string{asnsFile},
		BlockCIDRsFiles: []string{cidrsFile},
		BlockIPs:        []string{"203.0.113.9"},
		BlockIPsFiles:   []string{ipsFile},
	}}
	if err := b.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	defer func() { _ = b.Cleanup() }()

	if got, want := b.BlockASNs, []uint{42, 12345, 67890, 11111}; !slices.Equal(got, want) {
		t.Errorf("BlockASNs = %v, want %v", got, want)
	}
	if got, want := b.BlockCIDRs, []string{"192.0.2.0/24", "2001:db8::/32", "198.51.100.0/24"}; !slices.Equal(got, want) {
		t.Errorf("BlockCIDRs = %v, want %v", got, want)
	}
	if got, want := b.BlockIPs, []string{"203.0.113.9", "203.0.113.1", "203.0.113.2", "2001:db8::1"}; !slices.Equal(got, want) {
		t.Errorf("BlockIPs = %v, want %v", got, want)
	}

	if err := b.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !b.isBlocked(net.ParseIP("198.51.100.1")) {
		t.Error("expected file-loaded CIDR to block 198.51.100.1")
	}
}

func TestProvisionBlockFilesMultiplePaths(t *testing.T) {
	dir := t.TempDir()
	ips1 := writeTestFile(t, dir, "ips1.txt", "203.0.113.1\n")
	ips2 := writeTestFile(t, dir, "ips2.txt", "203.0.113.2\n")
	ips3 := writeTestFile(t, dir, "ips3.txt", "203.0.113.3\n")
	asns1 := writeTestFile(t, dir, "asns1.txt", "1\n")
	asns2 := writeTestFile(t, dir, "asns2.txt", "2\n")
	cidrs1 := writeTestFile(t, dir, "cidrs1.txt", "10.0.0.0/8\n")
	cidrs2 := writeTestFile(t, dir, "cidrs2.txt", "172.16.0.0/12\n")

	b := &Blocker{BlockerCore: BlockerCore{
		BlockIPsFiles:   []string{ips1, ips2, ips3},
		BlockASNsFiles:  []string{asns1, asns2},
		BlockCIDRsFiles: []string{cidrs1, cidrs2},
	}}
	if err := b.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	defer func() { _ = b.Cleanup() }()

	if got, want := b.BlockIPs, []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"}; !slices.Equal(got, want) {
		t.Errorf("BlockIPs = %v, want %v", got, want)
	}
	if got, want := b.BlockASNs, []uint{1, 2}; !slices.Equal(got, want) {
		t.Errorf("BlockASNs = %v, want %v", got, want)
	}
	if got, want := b.BlockCIDRs, []string{"10.0.0.0/8", "172.16.0.0/12"}; !slices.Equal(got, want) {
		t.Errorf("BlockCIDRs = %v, want %v", got, want)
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

	if len(b.BlockIPs) != 0 || len(b.blockIPs) != 0 {
		t.Errorf("expected no IP rules from empty file, got BlockIPs=%v blockIPs=%v", b.BlockIPs, b.blockIPs)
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
	if !b.isBlocked(net.ParseIP("203.0.113.7")) {
		t.Error("expected relative-path file entry to block 203.0.113.7")
	}
}

func TestProvisionBlockFilesErrors(t *testing.T) {
	dir := t.TempDir()
	badASN := writeTestFile(t, dir, "bad-asns.txt", "12345\n\nnot-an-asn\n")
	zeroASN := writeTestFile(t, dir, "zero-asn.txt", "0\n")
	badCIDR := writeTestFile(t, dir, "bad-cidrs.txt", "10.0.0.0/8\n192.0.2.999/24\n")
	badIP := writeTestFile(t, dir, "bad-ips.txt", "203.0.113.1\nnot-an-ip\n")
	missing := filepath.Join(dir, "does-not-exist.txt")

	tests := []struct {
		name        string
		core        BlockerCore
		wantSubstrs []string
	}{
		{
			name:        "missing file",
			core:        BlockerCore{BlockIPsFiles: []string{missing}},
			wantSubstrs: []string{"block_ips_file", missing},
		},
		{
			name:        "invalid ASN reports file and line",
			core:        BlockerCore{BlockASNsFiles: []string{badASN}},
			wantSubstrs: []string{"block_asns_file", badASN + ":3:", `invalid ASN "not-an-asn"`},
		},
		{
			name:        "zero ASN reports file and line",
			core:        BlockerCore{BlockASNsFiles: []string{zeroASN}},
			wantSubstrs: []string{"block_asns_file", zeroASN + ":1:", `invalid ASN "0"`},
		},
		{
			name:        "invalid CIDR reports file and line",
			core:        BlockerCore{BlockCIDRsFiles: []string{badCIDR}},
			wantSubstrs: []string{"block_cidrs_file", badCIDR + ":2:", `invalid CIDR "192.0.2.999/24"`},
		},
		{
			name:        "invalid IP reports file and line",
			core:        BlockerCore{BlockIPsFiles: []string{badIP}},
			wantSubstrs: []string{"block_ips_file", badIP + ":2:", `invalid IP address "not-an-ip"`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &Blocker{BlockerCore: tt.core}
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
