package caddyblocker

import (
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/fsnotify/fsnotify"
)

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func blockASNsSnapshot(c *BlockerCore) []uint {
	c.rulesMu.RLock()
	defer c.rulesMu.RUnlock()
	return slices.Clone(c.BlockASNs)
}

func TestIsBlockFileReloadEvent(t *testing.T) {
	for _, op := range []fsnotify.Op{fsnotify.Write, fsnotify.Create, fsnotify.Rename} {
		if !isBlockFileReloadEvent(op) {
			t.Errorf("want %v to trigger reload", op)
		}
	}
	for _, op := range []fsnotify.Op{fsnotify.Remove, fsnotify.Chmod, 0} {
		if isBlockFileReloadEvent(op) {
			t.Errorf("want %v to be ignored", op)
		}
	}
}

func TestWatchTargets(t *testing.T) {
	// Resolve the temp dir so that the comparisons below are not affected
	// by a symlinked system temp directory.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolving temp dir: %v", err)
	}
	targetDir := filepath.Join(dir, "targets")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatalf("creating target dir: %v", err)
	}

	rules := writeTestFile(t, dir, "rules.txt", "203.0.113.1\n")
	missing := filepath.Join(dir, "missing.txt")
	target := writeTestFile(t, targetDir, "target.txt", "203.0.113.2\n")
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("creating symlink: %v", err)
	}

	files, dirs, err := watchTargets([]string{rules, link, missing})
	if err != nil {
		t.Fatalf("watchTargets: %v", err)
	}

	checkSet := func(name string, got map[string]struct{}, want []string) {
		t.Helper()
		slices.Sort(want)
		if have := slices.Sorted(maps.Keys(got)); !slices.Equal(have, want) {
			t.Errorf("%s = %v, want %v", name, have, want)
		}
	}
	// The symlink is tracked by both the link and its target; a missing
	// file is tracked by its path alone.
	checkSet("files", files, []string{rules, link, target, missing})
	checkSet("dirs", dirs, []string{dir, targetDir})
}

func TestWatchBlockIPsFilesReload(t *testing.T) {
	dir := t.TempDir()
	rulesFile := writeTestFile(t, dir, "rules.txt", "203.0.113.1\n")

	b := &Blocker{BlockerCore: BlockerCore{
		BlockIPs:      []string{"198.51.100.1"},
		BlockIPsFiles: []string{rulesFile},
	}}
	if err := b.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	defer func() { _ = b.Cleanup() }()

	if !b.isBlocked(netip.MustParseAddr("203.0.113.1")) {
		t.Fatal("expected initial file rule to block 203.0.113.1")
	}
	if err := os.WriteFile(rulesFile, []byte("203.0.113.2\n10.0.0.0/8\n"), 0o600); err != nil {
		t.Fatalf("writing updated rules: %v", err)
	}

	waitForCondition(t, 5*time.Second, "updated IP rules", func() bool {
		return b.isBlocked(netip.MustParseAddr("203.0.113.2")) &&
			b.isBlocked(netip.MustParseAddr("10.1.2.3")) &&
			!b.isBlocked(netip.MustParseAddr("203.0.113.1")) &&
			b.isBlocked(netip.MustParseAddr("198.51.100.1"))
	})
}

func TestWatchBlockASNsFilesReload(t *testing.T) {
	dir := t.TempDir()
	asnsFile := writeTestFile(t, dir, "asns.txt", "12345\n")

	b := &Blocker{BlockerCore: BlockerCore{
		BlockASNs:      []uint{42},
		BlockASNsFiles: []string{asnsFile},
	}}
	if err := b.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	defer func() { _ = b.Cleanup() }()

	if got, want := blockASNsSnapshot(&b.BlockerCore), []uint{42, 12345}; !slices.Equal(got, want) {
		t.Fatalf("BlockASNs = %v, want %v", got, want)
	}
	if err := os.WriteFile(asnsFile, []byte("67890\n"), 0o600); err != nil {
		t.Fatalf("writing updated ASNs: %v", err)
	}

	waitForCondition(t, 5*time.Second, "updated ASN rules", func() bool {
		return slices.Equal(blockASNsSnapshot(&b.BlockerCore), []uint{42, 67890})
	})
}

func TestWatchBlockIPsFilesAtomicReplace(t *testing.T) {
	dir := t.TempDir()
	rulesFile := writeTestFile(t, dir, "rules.txt", "203.0.113.1\n")

	b := &Blocker{BlockerCore: BlockerCore{BlockIPsFiles: []string{rulesFile}}}
	if err := b.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	defer func() { _ = b.Cleanup() }()

	tmpFile := filepath.Join(dir, "rules.tmp")
	if err := os.WriteFile(tmpFile, []byte("203.0.113.2\n"), 0o600); err != nil {
		t.Fatalf("writing temp file: %v", err)
	}
	if err := os.Rename(tmpFile, rulesFile); err != nil {
		t.Fatalf("replacing rules file: %v", err)
	}

	waitForCondition(t, 5*time.Second, "atomically replaced IP rules", func() bool {
		return b.isBlocked(netip.MustParseAddr("203.0.113.2")) &&
			!b.isBlocked(netip.MustParseAddr("203.0.113.1"))
	})
}

func TestWatchBlockIPsFilesInvalidContentKeepsRules(t *testing.T) {
	dir := t.TempDir()
	rulesFile := writeTestFile(t, dir, "rules.txt", "203.0.113.1\n")

	b := &Blocker{BlockerCore: BlockerCore{BlockIPsFiles: []string{rulesFile}}}
	if err := b.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	defer func() { _ = b.Cleanup() }()

	if err := os.WriteFile(rulesFile, []byte("not-an-ip\n"), 0o600); err != nil {
		t.Fatalf("writing invalid rules: %v", err)
	}

	// Wait until the watcher has attempted the reload; the invalid content
	// must leave the previous rules active.
	waitForCondition(t, 5*time.Second, "reload attempt for invalid rules", func() bool {
		return b.reloadAttempts.Load() > 0
	})
	if !b.isBlocked(netip.MustParseAddr("203.0.113.1")) {
		t.Fatal("expected previous rules to remain active after invalid update")
	}

	if err := os.WriteFile(rulesFile, []byte("203.0.113.2\n"), 0o600); err != nil {
		t.Fatalf("writing valid rules: %v", err)
	}
	waitForCondition(t, 5*time.Second, "rules reload after fixing file", func() bool {
		return b.isBlocked(netip.MustParseAddr("203.0.113.2")) &&
			!b.isBlocked(netip.MustParseAddr("203.0.113.1"))
	})
}

func TestWatchCleanupStopsWatching(t *testing.T) {
	dir := t.TempDir()
	rulesFile := writeTestFile(t, dir, "rules.txt", "203.0.113.1\n")

	b := &Blocker{BlockerCore: BlockerCore{BlockIPsFiles: []string{rulesFile}}}
	if err := b.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if err := b.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if b.blockWatcher == nil {
		t.Fatal("expected the file watcher to be started")
	}
	select {
	case <-b.blockWatcher.doneCh:
	default:
		t.Fatal("expected the watcher goroutine to exit on Cleanup")
	}

	// Sanity check: with the goroutine gone, nothing can reload the rules.
	if err := os.WriteFile(rulesFile, []byte("203.0.113.2\n"), 0o600); err != nil {
		t.Fatalf("writing updated rules: %v", err)
	}
	time.Sleep(3 * blockFileReloadDebounce)
	if !b.isBlocked(netip.MustParseAddr("203.0.113.1")) || b.isBlocked(netip.MustParseAddr("203.0.113.2")) {
		t.Error("expected rules to stay unchanged after Cleanup")
	}
}

func TestWatchIgnoresUnrelatedFiles(t *testing.T) {
	dir := t.TempDir()
	rulesFile := writeTestFile(t, dir, "rules.txt", "203.0.113.1\n")

	b := &Blocker{BlockerCore: BlockerCore{BlockIPsFiles: []string{rulesFile}}}
	if err := b.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	defer func() { _ = b.Cleanup() }()

	// Leave the watcher enough time to process the event; a write to another
	// file in the same directory must not schedule a reload.
	writeTestFile(t, dir, "unrelated.txt", "203.0.113.9\n")
	time.Sleep(3 * blockFileReloadDebounce)
	if got := b.reloadAttempts.Load(); got != 0 {
		t.Fatalf("reloadAttempts = %d after writing an unrelated file, want 0", got)
	}
	if b.isBlocked(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("did not expect entries of an unrelated file to be loaded")
	}

	if err := os.WriteFile(rulesFile, []byte("203.0.113.2\n"), 0o600); err != nil {
		t.Fatalf("writing updated rules: %v", err)
	}
	waitForCondition(t, 5*time.Second, "updated IP rules", func() bool {
		return b.isBlocked(netip.MustParseAddr("203.0.113.2")) &&
			!b.isBlocked(netip.MustParseAddr("203.0.113.1"))
	})
}

func TestWatchSymlinkedFileTargetReplaced(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "targets")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatalf("creating target dir: %v", err)
	}
	target := writeTestFile(t, targetDir, "target.txt", "203.0.113.1\n")
	link := filepath.Join(dir, "rules.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("creating symlink: %v", err)
	}

	b := &Blocker{BlockerCore: BlockerCore{BlockIPsFiles: []string{link}}}
	if err := b.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	defer func() { _ = b.Cleanup() }()

	if !b.isBlocked(netip.MustParseAddr("203.0.113.1")) {
		t.Fatal("expected initial rule read through the symlink to block 203.0.113.1")
	}

	// Replace the target in its own directory; the symlink itself is untouched.
	tmpFile := writeTestFile(t, targetDir, "target.tmp", "203.0.113.2\n")
	if err := os.Rename(tmpFile, target); err != nil {
		t.Fatalf("replacing symlink target: %v", err)
	}

	waitForCondition(t, 5*time.Second, "rules after replacing the symlink target", func() bool {
		return b.isBlocked(netip.MustParseAddr("203.0.113.2")) &&
			!b.isBlocked(netip.MustParseAddr("203.0.113.1"))
	})
}
