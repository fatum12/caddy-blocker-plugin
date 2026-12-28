package caddyblocker

import (
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"go.uber.org/zap"
)

const blockFileReloadDebounce = 100 * time.Millisecond

// fileWatcher watches the directories containing block list files and triggers
// a debounced reload when one of the configured files changes.
type fileWatcher struct {
	watcher *fsnotify.Watcher
	// paths lists the absolute paths whose events trigger a reload. Whole
	// directories are watched, so events for other files in them must be
	// ignored.
	paths  map[string]struct{}
	stopCh chan struct{}
	doneCh chan struct{}
	once   sync.Once
}

func startBlockFileWatcher(c *BlockerCore) (*fileWatcher, error) {
	// Watch parent directories rather than the files themselves so atomic
	// replacements (write temp file + rename) keep working.
	files, dirs, err := watchTargets(slices.Concat(c.BlockASNsFiles, c.BlockIPsFiles))
	if err != nil {
		return nil, err
	}

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}

	for dir := range dirs {
		if err := watcher.Add(dir); err != nil {
			_ = watcher.Close()
			return nil, err
		}
	}

	fw := &fileWatcher{
		watcher: watcher,
		paths:   files,
		stopCh:  make(chan struct{}),
		doneCh:  make(chan struct{}),
	}
	go fw.run(c)
	return fw, nil
}

// watchTargets returns the absolute file paths whose events must trigger a
// reload and the directories that have to be watched to observe changes to
// them. A symlinked path is tracked both by the link and by its resolved
// target, so replacing either one is detected.
func watchTargets(paths []string) (map[string]struct{}, map[string]struct{}, error) {
	files := make(map[string]struct{})
	dirs := make(map[string]struct{})
	for _, path := range paths {
		absPath, err := filepath.Abs(path)
		if err != nil {
			return nil, nil, err
		}
		targets := []string{absPath}
		if resolved, err := filepath.EvalSymlinks(absPath); err == nil {
			targets = append(targets, resolved)
		}
		for _, target := range targets {
			files[target] = struct{}{}
			dirs[filepath.Dir(target)] = struct{}{}
		}
	}
	return files, dirs, nil
}

// watches reports whether an event for path refers to a configured block
// list file.
func (fw *fileWatcher) watches(path string) bool {
	_, ok := fw.paths[path]
	return ok
}

func (fw *fileWatcher) stop() {
	fw.once.Do(func() {
		close(fw.stopCh)
		<-fw.doneCh
		_ = fw.watcher.Close()
	})
}

func isBlockFileReloadEvent(op fsnotify.Op) bool {
	return op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) != 0
}

func (fw *fileWatcher) run(c *BlockerCore) {
	defer close(fw.doneCh)

	var timer *time.Timer
	var timerC <-chan time.Time
	scheduleReload := func() {
		if timer == nil {
			timer = time.NewTimer(blockFileReloadDebounce)
			timerC = timer.C
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(blockFileReloadDebounce)
		timerC = timer.C
	}
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	for {
		select {
		case <-fw.stopCh:
			return
		case event, ok := <-fw.watcher.Events:
			if !ok {
				return
			}
			if !isBlockFileReloadEvent(event.Op) || !fw.watches(event.Name) {
				continue
			}
			scheduleReload()
		case err, ok := <-fw.watcher.Errors:
			if !ok {
				return
			}
			if c.logger != nil {
				c.logger.Warn("block list file watcher error", zap.Error(err))
			}
		case <-timerC:
			timerC = nil
			c.reloadBlockRulesFromFiles()
		}
	}
}
