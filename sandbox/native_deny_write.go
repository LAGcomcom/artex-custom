//go:build linux || windows

package sandbox

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
)

// denyWriteViolation reports whether path is equal to or below one of the
// protected deny-write paths. path and the entries in deny are absolute
// paths; the comparison is case-insensitive on Windows.
func denyWriteViolation(path string, deny []string) error {
	target := filepath.Clean(path)
	for _, raw := range deny {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		base := filepath.Clean(raw)
		candidate := target
		if runtime.GOOS == "windows" {
			base = strings.ToLower(base)
			candidate = strings.ToLower(candidate)
		}
		rel, err := filepath.Rel(base, candidate)
		if err != nil {
			continue
		}
		if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
			return fmt.Errorf("write denied: %s (protected path)", path)
		}
	}
	return nil
}
