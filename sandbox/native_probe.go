//go:build linux || windows

package sandbox

import (
	"context"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

const nativeProbeTTL = 2 * time.Minute

type nativeProbeCache struct {
	mu        sync.Mutex
	caps      WorkerCapabilities
	expiresAt time.Time
}

var _ CapabilityProber = (*NativeBackend)(nil)

// ProbeCapabilities reports command and path availability on the runner host.
// It performs path lookups without starting the commands it finds.
func (b *NativeBackend) ProbeCapabilities(ctx context.Context, refresh bool) (WorkerCapabilities, error) {
	if err := ctx.Err(); err != nil {
		return WorkerCapabilities{}, err
	}
	if !refresh {
		b.probe.mu.Lock()
		cached, expiresAt := b.probe.caps, b.probe.expiresAt
		b.probe.mu.Unlock()
		if time.Now().Before(expiresAt) {
			return cloneNativeCapabilities(cached), nil
		}
	}

	commands, paths := ProbeCommands(), ProbePaths()
	caps := WorkerCapabilities{
		ImageID:        "native-host",
		Commands:       make(map[string]bool, len(commands)),
		Paths:          make(map[string]bool, len(paths)),
		Details:        make(map[string]string, len(commands)),
		ProbedCommands: make(map[string]bool, len(commands)),
		ProbedPaths:    make(map[string]bool, len(paths)),
		HomeMode:       b.cfg.HomeMode,
		ProxyMode:      b.cfg.ProxyMode,
		ToolDir:        b.cfg.ToolDir,
		DiskLimitMB:    b.cfg.TaskDiskLimitMB,
		PtySupported:   nativePTYSupported(),
	}
	if info, err := os.Stat(b.cfg.ToolDir); err == nil && info.IsDir() {
		caps.ToolDirReady = true
	}
	for _, name := range commands {
		if err := ctx.Err(); err != nil {
			return WorkerCapabilities{}, err
		}
		command, err := nativeProbeLookPath(name, b.cfg)
		if err != nil {
			command = "not-found"
		}
		caps.Commands[name] = err == nil
		caps.Details["cmd:"+name] = command
		caps.ProbedCommands[name] = true
	}
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return WorkerCapabilities{}, err
		}
		real := b.cfg.PathMap.mapPath(path)
		if path == "/workspace" {
			real = b.cfg.WorkspaceRoot
		}
		_, err := os.Stat(real)
		caps.Paths[path] = err == nil
		caps.ProbedPaths[path] = true
	}
	if err := ctx.Err(); err != nil {
		return WorkerCapabilities{}, err
	}
	tools, err := probeNativeTools(ctx, b.cfg.ToolDir)
	if err != nil {
		return WorkerCapabilities{}, err
	}
	caps.Tools = tools

	b.probe.mu.Lock()
	now := time.Now()
	caps.Known = true
	caps.ProbedAt = now.UTC()
	b.probe.caps = caps
	b.probe.expiresAt = now.Add(nativeProbeTTL)
	b.probe.mu.Unlock()
	return cloneNativeCapabilities(caps), nil
}

// nativeHostToolNames is the fixed host-PATH list ProbeCapabilities reports.
var nativeHostToolNames = []string{
	"python", "pip", "git", "go", "node", "npm", "java", "ssh",
	"powershell", "curl", "tar", "certutil", "curl.exe",
}

// probeNativeTools lists executables dropped in ToolDir/bin and resolves the
// fixed host-PATH list with exec.LookPath. It never executes anything.
func probeNativeTools(ctx context.Context, toolDir string) ([]NativeToolProbe, error) {
	var tools []NativeToolProbe
	seen := map[string]bool{}
	add := func(tool NativeToolProbe) {
		key := strings.ToLower(tool.Name)
		if key != "" && !seen[key] {
			seen[key] = true
			tools = append(tools, tool)
		}
	}
	binDir := filepath.Join(toolDir, "bin")
	if entries, err := os.ReadDir(binDir); err == nil {
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			info, err := entry.Info()
			if err != nil || !nativeToolExecutable(entry.Name(), info.Mode()) {
				continue
			}
			add(NativeToolProbe{
				Name:      nativeToolName(entry.Name()),
				Path:      filepath.Join(binDir, entry.Name()),
				Source:    "tool-dir",
				Available: true,
			})
		}
	}
	for _, name := range nativeHostToolNames {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		path, err := exec.LookPath(name)
		if err != nil {
			path = ""
		}
		add(NativeToolProbe{Name: nativeToolName(name), Path: path, Source: "host-path", Available: err == nil})
	}
	return tools, nil
}

// nativeToolName reports the command name rather than the file name, so the
// capability view shows python3 and bash, not python3.exe and bash.cmd.
func nativeToolName(name string) string {
	lower := strings.ToLower(name)
	for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		if strings.HasSuffix(lower, ext) {
			return name[:len(name)-len(ext)]
		}
	}
	return name
}

// nativeToolExecutable reports whether a tool-dir file is an executable the
// native runner can launch: a Windows script/binary extension or, elsewhere, a
// regular file with an execute bit.
func nativeToolExecutable(name string, mode os.FileMode) bool {
	if !mode.IsRegular() {
		return false
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".exe", ".cmd", ".bat", ".ps1":
		return true
	}
	return runtime.GOOS != "windows" && mode.Perm()&0111 != 0
}

// nativeProbeLookPath resolves a command the same way Exec will: Windows
// inherits the runner PATH, while Linux uses the fixed task PATH.
func nativeProbeLookPath(name string, cfg NativeConfig) (string, error) {
	if runtime.GOOS == "windows" {
		// Use the same resolver as Exec: the tool dir comes before PATH, and
		// bash avoids the System32 WSL launcher. Looking PATH up first here would
		// report commands the backend cannot actually launch.
		if p, err := nativeExecutable(name, cfg); err == nil && p != name {
			if info, statErr := os.Stat(p); statErr == nil && !info.IsDir() {
				return p, nil
			}
		}
		return "", exec.ErrNotFound
	}
	return nativeExecutable(name, cfg)
}

func cloneNativeCapabilities(caps WorkerCapabilities) WorkerCapabilities {
	caps.Commands = maps.Clone(caps.Commands)
	caps.Paths = maps.Clone(caps.Paths)
	caps.Details = maps.Clone(caps.Details)
	caps.ProbedCommands = maps.Clone(caps.ProbedCommands)
	caps.ProbedPaths = maps.Clone(caps.ProbedPaths)
	caps.Tools = slices.Clone(caps.Tools)
	return caps
}
