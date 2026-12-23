//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

// unixDenyWriteEntry remembers the mode a path had before its write bits were
// removed.
type unixDenyWriteEntry struct {
	path     string
	mode     os.FileMode
	restored bool
}

// unixDenyWriteGuard serializes and memoizes restore.
type unixDenyWriteGuard struct {
	mu      sync.Mutex
	entries []*unixDenyWriteEntry
}

func (g *unixDenyWriteGuard) restore() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	var errs []error
	for i := len(g.entries) - 1; i >= 0; i-- {
		entry := g.entries[i]
		if entry.restored {
			continue
		}
		if err := os.Chmod(entry.path, entry.mode); err != nil {
			errs = append(errs, fmt.Errorf("restore deny-write path %q: %w", entry.path, err))
			continue
		}
		entry.restored = true
	}
	return errors.Join(errs...)
}

// protectDenyWrite removes the write permission bits from every existing path
// in cfg.DenyWrite. The returned restore puts the original modes back; it is
// safe to call more than once.
func protectDenyWrite(cfg NativeConfig) (func() error, error) {
	if len(cfg.DenyWrite) == 0 {
		return func() error { return nil }, nil
	}
	guard := &unixDenyWriteGuard{}
	for _, raw := range cfg.DenyWrite {
		path := strings.TrimSpace(raw)
		if path == "" {
			continue
		}
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return rollbackUnixDenyWrite(guard, fmt.Errorf("protect deny-write path %q: %w", path, err))
		}
		original := info.Mode()
		if err := os.Chmod(path, original&^0222); err != nil {
			return rollbackUnixDenyWrite(guard, fmt.Errorf("protect deny-write path %q: %w", path, err))
		}
		guard.entries = append(guard.entries, &unixDenyWriteEntry{path: path, mode: original})
	}
	return guard.restore, nil
}

func rollbackUnixDenyWrite(guard *unixDenyWriteGuard, cause error) (func() error, error) {
	if err := guard.restore(); err != nil {
		cause = errors.Join(cause, fmt.Errorf("rollback deny-write protection: %w", err))
	}
	return nil, cause
}
