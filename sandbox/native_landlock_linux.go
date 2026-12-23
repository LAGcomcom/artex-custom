//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/landlock"
)

func nativeLandlockMode() (string, error) {
	raw, set := os.LookupEnv("ARTEX_NATIVE_LANDLOCK")
	if !set {
		return "enforce", nil
	}
	mode := strings.ToLower(strings.TrimSpace(raw))
	switch mode {
	case "off", "enforce", "required":
		return mode, nil
	default:
		return "", errors.New("invalid ARTEX_NATIVE_LANDLOCK: expected off, enforce, or required")
	}
}

func findNativeExecWrap() (string, error) {
	if path, set := os.LookupEnv("ARTEX_NATIVE_EXEC_WRAP"); set {
		if strings.TrimSpace(path) == "" {
			return "", errors.New("ARTEX_NATIVE_EXEC_WRAP must not be empty")
		}
		wrapper, err := nativeExecutableFile(path)
		if err != nil {
			return "", fmt.Errorf("ARTEX_NATIVE_EXEC_WRAP: %w", err)
		}
		return wrapper, nil
	}
	if exe, err := os.Executable(); err == nil {
		if wrapper, err := nativeExecutableFile(filepath.Join(filepath.Dir(exe), "artex-exec-wrap")); err == nil {
			return wrapper, nil
		}
	}
	path, err := exec.LookPath("artex-exec-wrap")
	if err != nil {
		return "", err
	}
	return nativeExecutableFile(path)
}

func nativeExecutableFile(name string) (string, error) {
	absolute, err := filepath.Abs(name)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return "", fmt.Errorf("%q is not an executable regular file", resolved)
	}
	if _, err := exec.LookPath(resolved); err != nil {
		return "", err
	}
	return resolved, nil
}

func nativeIsolationAvailable() bool {
	mode, err := nativeLandlockMode()
	if err != nil || mode == "off" || landlock.ABI() < 1 {
		return false
	}
	_, err = findNativeExecWrap()
	return err == nil
}

func nativeIsolationName() string {
	if nativeIsolationAvailable() {
		return "landlock"
	}
	return "process-only"
}

func configureNativeIsolation(cfg *NativeConfig) error {
	mode, err := nativeLandlockMode()
	if err != nil {
		return err
	}
	cfg.landlockMode = mode
	cfg.landlockABI = landlock.ABI()
	if mode == "off" {
		return nil
	}
	wrapper, wrapErr := findNativeExecWrap()
	cfg.execWrap = wrapper
	if !cfg.isolationAvailable() {
		if mode == "required" {
			return fmt.Errorf("native Landlock is required but unavailable (ABI %d); install artex-exec-wrap or enable Landlock on a newer kernel: %v", cfg.landlockABI, wrapErr)
		}
		return nil
	}
	if _, err := landlock.ValidateGrantPath(cfg.WorkspaceRoot); err != nil {
		return fmt.Errorf("ARTEX_NATIVE_WORKSPACE_ROOT cannot contain Landlock task grants; choose an allowed directory such as /srv/artex/tasks: %w", err)
	}
	_, err = nativeLandlockReadGrants(*cfg)
	return err
}

func (cfg NativeConfig) isolationAvailable() bool {
	return (cfg.landlockMode == "enforce" || cfg.landlockMode == "required") && cfg.landlockABI >= 1 && cfg.execWrap != ""
}

// LandlockMode reports the configured mode when available, or off after a startup fallback.
func (b *NativeBackend) LandlockMode() string {
	if b.cfg.isolationAvailable() {
		return b.cfg.landlockMode
	}
	return "off"
}

func logNativePlatform(cfg NativeConfig) {
	if cfg.isolationAvailable() {
		log.Printf("[native] isolation=landlock abi=%d mode=%s wrap=%s workspace=%s state=%s",
			cfg.landlockABI, cfg.landlockMode, cfg.execWrap, cfg.WorkspaceRoot, cfg.StateRoot)
		return
	}
	if cfg.landlockMode == "enforce" {
		log.Printf("[native] WARNING: Landlock unavailable (abi=%d wrap=%q); running with process-only isolation", cfg.landlockABI, cfg.execWrap)
	}
	log.Printf("[native] isolation=process-only abi=%d mode=off workspace=%s state=%s",
		cfg.landlockABI, cfg.WorkspaceRoot, cfg.StateRoot)
}

func nativeRunnerHome() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(home); err == nil {
		return resolved
	}
	return home
}

func nativeLandlockReadGrants(cfg NativeConfig) ([]string, error) {
	home := nativeRunnerHome()
	seen := make(map[string]bool)
	grants := make([]string, 0, len(cfg.ReadPaths)+len(cfg.PathMap))
	add := func(path string) error {
		if seen[path] {
			return nil
		}
		if err := validateNativeLandlockDir(path); err != nil {
			return err
		}
		if nativeContainsPath(path, cfg.WorkspaceRoot) ||
			nativeContainsPath(path, cfg.StateRoot) || nativeContainsPath(cfg.StateRoot, path) ||
			(home != "" && nativeContainsPath(path, home)) {
			return fmt.Errorf("Landlock read grant %q covers protected runner directories", path)
		}
		seen[path] = true
		grants = append(grants, path)
		return nil
	}
	readPaths := slices.Clone(cfg.ReadPaths)
	slices.Sort(readPaths)
	for _, path := range readPaths {
		if err := add(path); err != nil {
			return nil, fmt.Errorf("ARTEX_NATIVE_READ_PATHS: %w", err)
		}
	}
	for _, mapping := range cfg.PathMap {
		if err := add(mapping.real); err != nil {
			return nil, fmt.Errorf("ARTEX_NATIVE_PATH_MAP: %w", err)
		}
	}
	return grants, nil
}

func validateNativeLandlockDir(path string) error {
	clean, err := landlock.ValidateGrantPath(path)
	if err != nil {
		return err
	}
	if clean != path {
		return fmt.Errorf("Landlock grant %q is not canonical", path)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if resolved != path {
		return fmt.Errorf("Landlock grant %q changed since validation", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("Landlock grant %q must be a directory", path)
	}
	return nil
}

// wrapNativeArgv returns the executable path and complete argv. The lockdown
// wrapper execs the target in place, keeping the PID and native process group.
func wrapNativeArgv(cfg NativeConfig, taskDir, target string, args []string) (string, []string, error) {
	if !cfg.isolationAvailable() {
		if cfg.landlockMode == "required" {
			return "", nil, errors.New("native Landlock is required but unavailable")
		}
		return target, append([]string{target}, args...), nil
	}
	home := nativeRunnerHome()
	if !nativeContainsPath(cfg.WorkspaceRoot, taskDir) || nativeSamePath(cfg.WorkspaceRoot, taskDir) ||
		nativeContainsPath(taskDir, cfg.StateRoot) || nativeContainsPath(cfg.StateRoot, taskDir) ||
		(home != "" && nativeContainsPath(taskDir, home)) {
		return "", nil, errors.New("invalid native task Landlock grant")
	}
	if err := validateNativeLandlockDir(taskDir); err != nil {
		return "", nil, fmt.Errorf("native task Landlock grant: %w", err)
	}
	reads, err := nativeLandlockReadGrants(cfg)
	if err != nil {
		return "", nil, err
	}
	// --allow-write adds only write rights. Outside the base readable paths,
	// the task needs the corresponding read grant on its own directory.
	if !slices.Contains(reads, taskDir) && !nativeLandlockBaseReads(taskDir) {
		reads = append(reads, taskDir)
	}
	argv := []string{cfg.execWrap, "--lockdown=" + cfg.landlockMode, "--allow-write=" + taskDir}
	for _, path := range reads {
		argv = append(argv, "--allow-read="+path)
	}
	argv = append(argv, "--", target)
	return cfg.execWrap, append(argv, args...), nil
}

func nativeLandlockBaseReads(dir string) bool {
	for _, rule := range landlock.WorkerPolicy().Rules {
		if rule.Access&landlock.Read != 0 && nativeContainsPath(rule.Path, dir) {
			return true
		}
	}
	return false
}
