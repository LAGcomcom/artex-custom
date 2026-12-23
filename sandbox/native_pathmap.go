//go:build linux || windows

package sandbox

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

type nativePathMapping struct {
	alias string
	real  string
}

type nativePathMap []nativePathMapping

func parseNativePathMap(raw string) (nativePathMap, error) {
	if raw == "" {
		return nil, nil
	}
	var entries nativePathMap
	for _, entry := range strings.Split(raw, string(os.PathListSeparator)) {
		alias, real, ok := strings.Cut(entry, "=")
		if !ok || alias == "" || real == "" {
			return nil, fmt.Errorf("invalid ARTEX_NATIVE_PATH_MAP entry %q: expected ALIAS=REAL", entry)
		}
		entries = append(entries, nativePathMapping{alias: alias, real: real})
	}
	return entries.normalized()
}

func (m nativePathMap) normalized() (nativePathMap, error) {
	entries := slices.Clone(m)
	seen := make(map[string]bool, len(m))
	for i, entry := range entries {
		alias := entry.alias
		if !strings.HasPrefix(alias, "/") || alias == "/" || path.Clean(alias) != alias ||
			strings.Contains(alias, "..") || strings.ContainsAny(alias, "\\\x00") {
			return nil, fmt.Errorf("invalid ARTEX_NATIVE_PATH_MAP alias %q: expected a clean absolute slash path below /", alias)
		}
		if seen[alias] {
			return nil, fmt.Errorf("duplicate ARTEX_NATIVE_PATH_MAP alias %q", alias)
		}
		seen[alias] = true
		if !filepath.IsAbs(entry.real) {
			return nil, fmt.Errorf("invalid ARTEX_NATIVE_PATH_MAP target for %q: expected an absolute directory", alias)
		}
		real, err := filepath.EvalSymlinks(entry.real)
		if err != nil {
			return nil, fmt.Errorf("resolve ARTEX_NATIVE_PATH_MAP target for %q: %w", alias, err)
		}
		info, err := os.Stat(real)
		if err != nil {
			return nil, fmt.Errorf("stat ARTEX_NATIVE_PATH_MAP target for %q: %w", alias, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("invalid ARTEX_NATIVE_PATH_MAP target for %q: expected a directory", alias)
		}
		entries[i].real = real
	}
	slices.SortFunc(entries, func(a, b nativePathMapping) int {
		return len(b.alias) - len(a.alias)
	})
	return entries, nil
}

func (m nativePathMap) mapPath(value string) string {
	for _, entry := range m {
		suffix, ok := strings.CutPrefix(value, entry.alias)
		if !ok {
			continue
		}
		if suffix == "" {
			return entry.real
		}
		if !os.IsPathSeparator(suffix[0]) {
			continue
		}
		// Preserve the suffix exactly except for slash conversion on Windows.
		// A path alias is a substitution, not a filesystem access boundary.
		if os.IsPathSeparator(entry.real[len(entry.real)-1]) {
			suffix = suffix[1:]
		}
		return entry.real + filepath.FromSlash(suffix)
	}
	return value
}
