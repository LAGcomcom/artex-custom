//go:build linux

package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/landlock"
)

func TestNativeLandlockWrapperArgs(t *testing.T) {
	if landlock.ABI() < 1 {
		t.Skip("Landlock ABI is unavailable on this host")
	}
	cfg := nativeTestConfig(t)
	cfg.AllowUnisolated = false
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(root, "artex-exec-wrap")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > wrapper-args\n" +
		"while [ \"$#\" -gt 0 ] && [ \"$1\" != -- ]; do shift; done\n" +
		"[ \"$#\" -gt 1 ] || exit 2\nshift\nexec \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	readA := filepath.Join(root, "read-a")
	readZ := filepath.Join(root, "read-z")
	mapped := filepath.Join(root, "mapped")
	for _, dir := range []string{readA, readZ, mapped} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	cfg.ReadPaths = []string{readZ, readA, readZ}
	cfg.PathMap = nativePathMap{{alias: "/scan-tools", real: mapped}, {alias: "/words", real: readA}}
	t.Setenv("ARTEX_NATIVE_EXEC_WRAP", wrapper)
	t.Setenv("ARTEX_NATIVE_LANDLOCK", "required")
	b, err := NewNativeBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if b.LandlockMode() != "required" {
		t.Fatalf("Landlock mode = %q, want required", b.LandlockMode())
	}
	const taskID = "landlock-argv"
	const command = "echo ok; exit 7"
	req := ExecRequest{Argv: []string{"sh", "-c", command}, TimeoutMS: 5000}
	res, err := b.Exec(context.Background(), taskID, req)
	if err != nil || res.Stdout != "ok\n" || res.ExitCode != 7 || res.TimedOut {
		t.Fatalf("wrapped command: %+v, %v", res, err)
	}
	taskDir := filepath.Join(b.cfg.WorkspaceRoot, taskID)
	marker := filepath.Join(taskDir, "wrapper-args")
	data, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	target, err := nativeExecutable("sh", NativeConfig{})
	if err != nil || !filepath.IsAbs(target) {
		t.Fatalf("resolve shell: %q, %v", target, err)
	}
	want := []string{"--lockdown=required", "--allow-write=" + taskDir,
		"--allow-read=" + readA, "--allow-read=" + readZ, "--allow-read=" + mapped}
	if !nativeLandlockBaseReads(taskDir) {
		want = append(want, "--allow-read="+taskDir)
	}
	want = append(want, "--", target, "-c", command)
	if got := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n"); !slices.Equal(got, want) {
		t.Fatalf("wrapper argv = %q, want %q", got, want)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}

	t.Setenv("ARTEX_NATIVE_LANDLOCK", "off")
	cfg.AllowUnisolated = true
	b, err = NewNativeBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if b.LandlockMode() != "off" {
		t.Fatalf("Landlock mode = %q, want off", b.LandlockMode())
	}
	res, err = b.Exec(context.Background(), taskID, req)
	if err != nil || res.Stdout != "ok\n" || res.ExitCode != 7 || res.TimedOut {
		t.Fatalf("unwrapped command: %+v, %v", res, err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("off mode must not invoke wrapper; marker stat: %v", err)
	}
}

func TestNativeLandlockRequiredUnavailable(t *testing.T) {
	cfg := nativeTestConfig(t)
	t.Setenv("ARTEX_NATIVE_LANDLOCK", "required")
	t.Setenv("ARTEX_NATIVE_EXEC_WRAP", filepath.Join(t.TempDir(), "missing-wrapper"))
	if _, err := NewNativeBackend(cfg); err == nil || !strings.Contains(err.Error(), "required but unavailable") {
		t.Fatalf("expected unavailable required Landlock error, got %v", err)
	}
}
