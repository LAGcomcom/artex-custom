//go:build linux || windows

package sandbox

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// NativeConfig configures execution on the runner host.
type NativeConfig struct {
	WorkspaceRoot   string
	StateRoot       string
	ProxyURL        string
	StrictNetwork   bool
	AllowUnisolated bool
	RunAsUID        int
	RunAsGID        int
	ACL             string
	MaxExecs        int
	MaxExecsPerTask int
	StateMaxAge     time.Duration
	PathMap         nativePathMap
	ReadPaths       []string

	JobMemoryMB      int
	JobTotalMemoryMB int
	JobProcs         int
	JobCPUSec        int
	JobProcessCPUSec int
	JobUILimits      []string
	JobCPURate       int

	// HomeMode selects how the child process resolves user-level tool config:
	// "task" (isolated per-task home), "host" (inherits the host profile) or
	// "hybrid" (per-task home plus explicit host config paths).
	HomeMode string
	// ProxyMode selects how egress proxy variables are applied: "off",
	// "external" (proxy for public destinations, direct for private ranges)
	// or "all".
	ProxyMode string
	// ToolDir is prepended to PATH so executables dropped there are usable.
	ToolDir string
	// BashPath optionally names the bash executable the native backend should
	// use. On Windows this avoids the WSL launcher at System32\bash.exe.
	BashPath string
	// DenyWrite lists absolute paths the task may read but not write.
	DenyWrite []string
	// TaskDiskLimitMB caps the task directory size; 0 disables the check.
	TaskDiskLimitMB int

	landlockMode string
	landlockABI  int
	execWrap     string

	credentialsConfigured bool // Distinguishes an explicit UID/GID of 0/0 from unset.
}

// NativeConfigFromEnv reads and validates configuration without creating directories.
func NativeConfigFromEnv() (NativeConfig, error) {
	var cfg NativeConfig
	workspace, ok := os.LookupEnv("ARTEX_NATIVE_WORKSPACE_ROOT")
	if !ok {
		workspace, ok = os.LookupEnv(EnvWorkspaceRoot)
	}
	if !ok {
		workspace = DefaultWorkspaceRoot
		if runtime.GOOS == "windows" {
			workspace = filepath.Join("data", "tasks")
		}
	}
	cfg.WorkspaceRoot = workspace
	if state, ok := os.LookupEnv("ARTEX_NATIVE_STATE_ROOT"); ok {
		if strings.TrimSpace(state) == "" {
			return cfg, errors.New("ARTEX_NATIVE_STATE_ROOT must not be empty")
		}
		cfg.StateRoot = state
	}
	cfg.ProxyURL = strings.TrimSpace(os.Getenv("ARTEX_NATIVE_PROXY_URL"))
	var err error
	if cfg.StrictNetwork, err = nativeEnvBool("ARTEX_NATIVE_STRICT_NETWORK"); err != nil {
		return cfg, err
	}
	if cfg.AllowUnisolated, err = nativeEnvBool("ARTEX_NATIVE_ALLOW_UNISOLATED"); err != nil {
		return cfg, err
	}
	uid, hasUID := os.LookupEnv("ARTEX_NATIVE_UID")
	gid, hasGID := os.LookupEnv("ARTEX_NATIVE_GID")
	if hasUID != hasGID {
		return cfg, errors.New("ARTEX_NATIVE_UID and ARTEX_NATIVE_GID must be set together")
	}
	if hasUID {
		cfg.credentialsConfigured = true
		if cfg.RunAsUID, err = nativeEnvID("ARTEX_NATIVE_UID", uid); err != nil {
			return cfg, err
		}
		if cfg.RunAsGID, err = nativeEnvID("ARTEX_NATIVE_GID", gid); err != nil {
			return cfg, err
		}
	}
	if acl, set := os.LookupEnv("ARTEX_NATIVE_ACL"); set {
		cfg.ACL = strings.ToLower(strings.TrimSpace(acl))
		if cfg.ACL == "" {
			return cfg, errors.New("invalid ARTEX_NATIVE_ACL: expected on or off")
		}
	}
	cfg.MaxExecs, cfg.MaxExecsPerTask = 64, 16
	cfg.JobMemoryMB, cfg.JobProcs = 2048, 64
	for _, limit := range cfg.nativeLimits() {
		if raw, set := os.LookupEnv(limit.name); set {
			value, err := nativeEnvID(limit.name, raw)
			if err != nil {
				return cfg, err
			}
			*limit.value = value
		}
	}
	if raw := strings.TrimSpace(os.Getenv("ARTEX_NATIVE_JOB_UI_LIMITS")); raw != "" {
		cfg.JobUILimits = strings.Split(raw, ",")
	}
	cfg.StateMaxAge = 168 * time.Hour
	if raw, set := os.LookupEnv("ARTEX_NATIVE_STATE_MAX_AGE"); set {
		cfg.StateMaxAge, err = time.ParseDuration(strings.TrimSpace(raw))
		if err != nil {
			return cfg, errors.New("invalid ARTEX_NATIVE_STATE_MAX_AGE: expected a nonnegative Go duration")
		}
	}
	if raw, set := os.LookupEnv("ARTEX_NATIVE_PATH_MAP"); set {
		if raw == "" {
			return cfg, errors.New("ARTEX_NATIVE_PATH_MAP contains an empty entry")
		}
		if cfg.PathMap, err = parseNativePathMap(raw); err != nil {
			return cfg, err
		}
	}
	if raw := os.Getenv("ARTEX_NATIVE_READ_PATHS"); raw != "" {
		cfg.ReadPaths = strings.Split(raw, string(os.PathListSeparator))
	}
	cfg.HomeMode = strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_NATIVE_HOME_MODE")))
	if cfg.HomeMode == "" {
		cfg.HomeMode = "host"
	}
	cfg.ProxyMode = strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_NATIVE_PROXY_MODE")))
	if cfg.ProxyMode == "" {
		cfg.ProxyMode = "external"
	}
	cfg.ToolDir = strings.TrimSpace(os.Getenv("ARTEX_NATIVE_TOOL_DIR"))
	if cfg.ToolDir == "" {
		cfg.ToolDir = filepath.Join("data", "tools")
	}
	cfg.BashPath = strings.TrimSpace(os.Getenv("ARTEX_NATIVE_BASH_PATH"))
	if raw := os.Getenv("ARTEX_NATIVE_DENY_WRITE"); raw != "" {
		for _, p := range strings.Split(raw, string(os.PathListSeparator)) {
			if p = strings.TrimSpace(p); p != "" {
				cfg.DenyWrite = append(cfg.DenyWrite, p)
			}
		}
	}
	cfg.TaskDiskLimitMB = 8192
	if raw, set := os.LookupEnv("ARTEX_NATIVE_TASK_DISK_LIMIT_MB"); set {
		if cfg.TaskDiskLimitMB, err = nativeEnvID("ARTEX_NATIVE_TASK_DISK_LIMIT_MB", raw); err != nil {
			return cfg, err
		}
	}
	return normalizeNativeConfig(cfg)
}

type nativeLimitConfig struct {
	name  string
	value *int
	max   uint64
}

func (cfg *NativeConfig) nativeLimits() []nativeLimitConfig {
	const maxSeconds = math.MaxInt64 / uint64(time.Second)
	return []nativeLimitConfig{
		{"ARTEX_NATIVE_MAX_EXECS", &cfg.MaxExecs, math.MaxInt},
		{"ARTEX_NATIVE_MAX_EXECS_PER_TASK", &cfg.MaxExecsPerTask, math.MaxInt},
		{"ARTEX_NATIVE_JOB_MEMORY_MB", &cfg.JobMemoryMB, uint64(^uintptr(0) >> 20)},
		{"ARTEX_NATIVE_JOB_TOTAL_MEMORY_MB", &cfg.JobTotalMemoryMB, uint64(^uintptr(0) >> 20)},
		{"ARTEX_NATIVE_JOB_PROCS", &cfg.JobProcs, math.MaxUint32},
		{"ARTEX_NATIVE_JOB_CPU_SEC", &cfg.JobCPUSec, maxSeconds},
		{"ARTEX_NATIVE_JOB_PROCESS_CPU_SEC", &cfg.JobProcessCPUSec, maxSeconds},
		{"ARTEX_NATIVE_JOB_CPU_RATE", &cfg.JobCPURate, 10000},
	}
}

func nativeEnvBool(name string) (bool, error) {
	raw, ok := os.LookupEnv(name)
	if !ok {
		return false, nil
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid %s: expected 1/true/yes/on or 0/false/no/off", name)
	}
}

func nativeEnvID(name, raw string) (int, error) {
	id, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || id < 0 {
		return 0, fmt.Errorf("invalid %s: expected a nonnegative integer", name)
	}
	return id, nil
}

func (cfg NativeConfig) credentialsSet() bool {
	return cfg.credentialsConfigured || cfg.RunAsUID != 0 || cfg.RunAsGID != 0
}

func normalizeNativeConfig(cfg NativeConfig) (NativeConfig, error) {
	var err error
	if cfg.WorkspaceRoot, err = nativeAbsoluteDir(cfg.WorkspaceRoot); err != nil {
		return cfg, fmt.Errorf("native workspace root: %w", err)
	}
	if cfg.StateRoot == "" {
		cfg.StateRoot = filepath.Join(cfg.WorkspaceRoot, ".native-state")
	}
	if cfg.StateRoot, err = nativeAbsoluteDir(cfg.StateRoot); err != nil {
		return cfg, fmt.Errorf("native state root: %w", err)
	}
	if nativeSamePath(cfg.StateRoot, cfg.WorkspaceRoot) {
		return cfg, errors.New("native workspace root and state root must be distinct")
	}
	if cfg.ProxyURL != "" {
		proxy, err := url.Parse(cfg.ProxyURL)
		if err != nil || (proxy.Scheme != "http" && proxy.Scheme != "https") || proxy.Hostname() == "" {
			return cfg, errors.New("invalid ARTEX_NATIVE_PROXY_URL: expected an HTTP or HTTPS URL with a host")
		}
	}
	if cfg.RunAsUID < 0 || cfg.RunAsGID < 0 {
		return cfg, errors.New("native UID and GID must be nonnegative")
	}
	if cfg.ACL == "" {
		cfg.ACL = "on"
	}
	if cfg.ACL != "on" && cfg.ACL != "off" {
		return cfg, errors.New("invalid ARTEX_NATIVE_ACL: expected on or off")
	}
	if cfg.HomeMode == "" {
		cfg.HomeMode = "host"
	}
	switch cfg.HomeMode {
	case "task", "host", "hybrid":
	default:
		return cfg, errors.New("invalid ARTEX_NATIVE_HOME_MODE: expected task, host or hybrid")
	}
	if cfg.ProxyMode == "" {
		cfg.ProxyMode = "external"
	}
	switch cfg.ProxyMode {
	case "off", "external", "all":
	default:
		return cfg, errors.New("invalid ARTEX_NATIVE_PROXY_MODE: expected off, external or all")
	}
	if cfg.ToolDir == "" {
		cfg.ToolDir = filepath.Join("data", "tools")
	}
	if cfg.ToolDir, err = nativeAbsoluteDir(cfg.ToolDir); err != nil {
		return cfg, fmt.Errorf("native tool dir: %w", err)
	}
	if cfg.BashPath != "" {
		abs, err := filepath.Abs(cfg.BashPath)
		if err != nil {
			return cfg, fmt.Errorf("ARTEX_NATIVE_BASH_PATH: %w", err)
		}
		info, err := os.Stat(abs)
		if err != nil {
			return cfg, fmt.Errorf("ARTEX_NATIVE_BASH_PATH: %w", err)
		}
		if info.IsDir() {
			return cfg, errors.New("ARTEX_NATIVE_BASH_PATH must name a regular file")
		}
		cfg.BashPath = abs
	}
	for i, p := range cfg.DenyWrite {
		abs, err := nativeAbsoluteDir(p)
		if err != nil {
			return cfg, fmt.Errorf("ARTEX_NATIVE_DENY_WRITE entry %d: %w", i, err)
		}
		cfg.DenyWrite[i] = abs
	}
	if cfg.TaskDiskLimitMB < 0 {
		return cfg, errors.New("invalid ARTEX_NATIVE_TASK_DISK_LIMIT_MB: expected a nonnegative integer")
	}
	for _, limit := range cfg.nativeLimits() {
		if *limit.value < 0 || uint64(*limit.value) > limit.max {
			return cfg, fmt.Errorf("invalid %s: expected an integer from 0 through %d", limit.name, limit.max)
		}
	}
	limits := make([]string, 0, len(cfg.JobUILimits))
	seen := make(map[string]bool, len(cfg.JobUILimits))
	for _, name := range cfg.JobUILimits {
		name = strings.ToLower(strings.TrimSpace(name))
		switch name {
		case "clipboard", "desktop", "globalatoms", "handles", "systemparameters", "display", "exitwindows":
		default:
			return cfg, fmt.Errorf("invalid ARTEX_NATIVE_JOB_UI_LIMITS entry %q", name)
		}
		if !seen[name] {
			limits = append(limits, name)
			seen[name] = true
		}
	}
	cfg.JobUILimits = limits
	if cfg.StateMaxAge < 0 {
		return cfg, errors.New("invalid ARTEX_NATIVE_STATE_MAX_AGE: expected a nonnegative Go duration")
	}
	if cfg.PathMap, err = cfg.PathMap.normalized(); err != nil {
		return cfg, err
	}
	readPaths := make([]string, 0, len(cfg.ReadPaths))
	for _, path := range cfg.ReadPaths {
		if !filepath.IsAbs(path) {
			return cfg, errors.New("ARTEX_NATIVE_READ_PATHS requires absolute directories")
		}
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return cfg, fmt.Errorf("resolve ARTEX_NATIVE_READ_PATHS: %w", err)
		}
		info, err := os.Stat(resolved)
		if err != nil {
			return cfg, fmt.Errorf("stat ARTEX_NATIVE_READ_PATHS: %w", err)
		}
		if !info.IsDir() {
			return cfg, errors.New("ARTEX_NATIVE_READ_PATHS requires absolute directories")
		}
		readPaths = append(readPaths, resolved)
	}
	cfg.ReadPaths = readPaths
	return cfg, nil
}

func nativeAbsoluteDir(name string) (string, error) {
	if strings.TrimSpace(name) == "" {
		return "", errors.New("directory path must not be empty")
	}
	absolute, err := filepath.Abs(name)
	if err != nil {
		return "", err
	}
	if nativeSamePath(absolute, filepath.Dir(absolute)) {
		return "", errors.New("a filesystem root cannot be used")
	}
	if resolved, err := filepath.EvalSymlinks(absolute); err == nil {
		if nativeSamePath(resolved, filepath.Dir(resolved)) {
			return "", errors.New("a filesystem root cannot be used")
		}
		info, err := os.Stat(resolved)
		if err != nil {
			return "", err
		}
		if !info.IsDir() {
			return "", errors.New("path must be a directory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return absolute, nil
}

func nativeSamePath(a, b string) bool {
	rel, err := filepath.Rel(a, b)
	return err == nil && rel == "."
}

func nativeContainsPath(root, name string) bool {
	rel, err := filepath.Rel(root, name)
	return err == nil && filepath.IsLocal(rel)
}
