//go:build linux || windows

package sandbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	nativeTestHelperEnv = "GO_WANT_NATIVE_HELPER"
	nativeTestWait      = 10 * time.Second
	nativeTestSleep     = 30 * time.Second
)

func TestNativeHelperProcess(t *testing.T) {
	if os.Getenv(nativeTestHelperEnv) != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg != "--" || i+1 >= len(os.Args) {
			continue
		}
		args := os.Args[i+1:]
		switch args[0] {
		case "echo":
			fmt.Fprintln(os.Stdout, strings.Join(args[1:], "|"))
		case "exit":
			code, err := strconv.Atoi(args[1])
			if err != nil {
				t.Fatal(err)
			}
			os.Exit(code)
		case "cwd":
			dir, err := os.Getwd()
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintln(os.Stdout, dir)
		case "flood":
			_, _ = os.Stdout.Write(bytes.Repeat([]byte("o"), MaxOutputBytes+10))
			_, _ = os.Stderr.Write(bytes.Repeat([]byte("e"), MaxOutputBytes+10))
		case "sleep":
			time.Sleep(nativeTestSleep)
		case "env":
			for _, key := range args[1:] {
				fmt.Fprintln(os.Stdout, os.Getenv(key))
			}
		default:
			t.Fatalf("unknown helper command %q", args[0])
		}
		// Keep the test binary's PASS line out of captured stdout.
		os.Exit(0)
	}
	t.Fatal("missing helper command")
}

func resetNativeTestEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		EnvWorkspaceRoot, "ARTEX_NATIVE_WORKSPACE_ROOT", "ARTEX_NATIVE_STATE_ROOT",
		"ARTEX_NATIVE_PROXY_URL", "ARTEX_NATIVE_STRICT_NETWORK", "ARTEX_NATIVE_ALLOW_UNISOLATED",
		"ARTEX_NATIVE_UID", "ARTEX_NATIVE_GID", "ARTEX_NATIVE_ACL",
		"ARTEX_NATIVE_MAX_EXECS", "ARTEX_NATIVE_MAX_EXECS_PER_TASK", "ARTEX_NATIVE_STATE_MAX_AGE",
		"ARTEX_NATIVE_JOB_MEMORY_MB", "ARTEX_NATIVE_JOB_TOTAL_MEMORY_MB", "ARTEX_NATIVE_JOB_PROCS",
		"ARTEX_NATIVE_JOB_CPU_SEC", "ARTEX_NATIVE_JOB_PROCESS_CPU_SEC", "ARTEX_NATIVE_JOB_UI_LIMITS", "ARTEX_NATIVE_JOB_CPU_RATE",
		"ARTEX_NATIVE_PATH_MAP", "ARTEX_NATIVE_READ_PATHS",
		"ARTEX_NATIVE_HOME_MODE", "ARTEX_NATIVE_PROXY_MODE", "ARTEX_NATIVE_TOOL_DIR",
		"ARTEX_NATIVE_DENY_WRITE", "ARTEX_NATIVE_TASK_DISK_LIMIT_MB", "ARTEX_NATIVE_NO_PROXY",
		"ARTEX_NATIVE_EXEC_OUTPUT_FILE_MAX_MB", "ARTEX_NATIVE_TEMP_MODE",
	} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
}

func nativeTestConfig(t *testing.T) NativeConfig {
	t.Helper()
	if runtime.GOOS == "linux" {
		t.Setenv("ARTEX_NATIVE_LANDLOCK", "off")
	}
	cfg := NativeConfig{WorkspaceRoot: filepath.Join(t.TempDir(), "tasks"), AllowUnisolated: true}
	if os.Geteuid() == 0 {
		// Linux tests also run in root-owned build environments. The platform
		// test separately verifies that implicit root execution is rejected.
		cfg.credentialsConfigured = true
	}
	return cfg
}

func newNativeTestBackend(t *testing.T) *NativeBackend {
	t.Helper()
	b, err := NewNativeBackend(nativeTestConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func nativeTestRequest(t *testing.T, args ...string) ExecRequest {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return ExecRequest{
		Argv:      append([]string{exe, "-test.run=^TestNativeHelperProcess$", "--"}, args...),
		Env:       map[string]string{nativeTestHelperEnv: "1"},
		TimeoutMS: int(nativeTestSleep.Milliseconds()),
	}
}

func runNativeTestExec(t *testing.T, b *NativeBackend, taskID string, req ExecRequest) ExecResponse {
	t.Helper()
	res, err := b.Exec(context.Background(), taskID, req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestNativeConfigFromEnv(t *testing.T) {
	resetNativeTestEnv(t)
	cfg, err := NativeConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	workspace := DefaultWorkspaceRoot
	if runtime.GOOS == "windows" {
		workspace = filepath.Join("data", "tasks")
	}
	workspace, err = filepath.Abs(workspace)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WorkspaceRoot != workspace || cfg.StateRoot != filepath.Join(workspace, ".native-state") || cfg.StrictNetwork || cfg.AllowUnisolated {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	if cfg.ACL != "on" || cfg.MaxExecs != 64 || cfg.MaxExecsPerTask != 16 || cfg.JobMemoryMB != 2048 || cfg.JobProcs != 64 || cfg.StateMaxAge != 168*time.Hour {
		t.Fatalf("unexpected native limits: %+v", cfg)
	}
	t.Run("explicit zero", func(t *testing.T) {
		for _, key := range []string{"ARTEX_NATIVE_JOB_MEMORY_MB", "ARTEX_NATIVE_JOB_PROCS", "ARTEX_NATIVE_MAX_EXECS", "ARTEX_NATIVE_MAX_EXECS_PER_TASK", "ARTEX_NATIVE_STATE_MAX_AGE"} {
			t.Setenv(key, "0")
		}
		cfg, err := NativeConfigFromEnv()
		if err != nil || cfg.JobMemoryMB != 0 || cfg.JobProcs != 0 || cfg.MaxExecs != 0 || cfg.MaxExecsPerTask != 0 || cfg.StateMaxAge != 0 {
			t.Fatalf("disabled limits: %+v, %v", cfg, err)
		}
	})

	t.Run("override roots", func(t *testing.T) {
		root := t.TempDir()
		t.Setenv(EnvWorkspaceRoot, filepath.Join(root, "fallback"))
		cfg, err := NativeConfigFromEnv()
		if err != nil || cfg.WorkspaceRoot != filepath.Join(root, "fallback") {
			t.Fatalf("fallback workspace: %+v, %v", cfg, err)
		}
		t.Setenv("ARTEX_NATIVE_WORKSPACE_ROOT", filepath.Join(root, "native"))
		t.Setenv("ARTEX_NATIVE_STATE_ROOT", filepath.Join(root, "state"))
		t.Setenv("ARTEX_NATIVE_PROXY_URL", "https://proxy.invalid:3128")
		t.Setenv("ARTEX_NATIVE_STRICT_NETWORK", "on")
		t.Setenv("ARTEX_NATIVE_ALLOW_UNISOLATED", "yes")
		cfg, err = NativeConfigFromEnv()
		if err != nil || cfg.WorkspaceRoot != filepath.Join(root, "native") || cfg.StateRoot != filepath.Join(root, "state") || cfg.ProxyURL != "https://proxy.invalid:3128" || !cfg.StrictNetwork || !cfg.AllowUnisolated {
			t.Fatalf("overridden config: %+v, %v", cfg, err)
		}
	})

	for _, tc := range []struct{ key, value string }{
		{"ARTEX_NATIVE_STRICT_NETWORK", "maybe"},
		{"ARTEX_NATIVE_STRICT_NETWORK", ""},
		{"ARTEX_NATIVE_ALLOW_UNISOLATED", "2"},
		{"ARTEX_NATIVE_PROXY_URL", "file:///tmp/proxy"},
		{"ARTEX_NATIVE_PROXY_URL", "https:///no-host"},
		{"ARTEX_NATIVE_UID", "10001"},
		{"ARTEX_NATIVE_GID", "10001"},
		{"ARTEX_NATIVE_ACL", "inherit"},
		{"ARTEX_NATIVE_MAX_EXECS", "-1"},
		{"ARTEX_NATIVE_MAX_EXECS_PER_TASK", "abc"},
		{"ARTEX_NATIVE_STATE_MAX_AGE", "-1h"},
		{"ARTEX_NATIVE_JOB_MEMORY_MB", "-1"},
		{"ARTEX_NATIVE_JOB_TOTAL_MEMORY_MB", "-1"},
		{"ARTEX_NATIVE_JOB_PROCS", "4294967296"},
		{"ARTEX_NATIVE_JOB_CPU_SEC", "9223372037"},
		{"ARTEX_NATIVE_JOB_PROCESS_CPU_SEC", "-1"},
		{"ARTEX_NATIVE_JOB_UI_LIMITS", "clipboard,unknown"},
		{"ARTEX_NATIVE_JOB_CPU_RATE", "10001"},
	} {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			if cfg, err := NativeConfigFromEnv(); err == nil {
				t.Fatalf("unexpected success: %+v", cfg)
			}
		})
	}
}

func TestNativeHelperSleep(t *testing.T) {
	if os.Getenv(nativeTestHelperEnv) == "1" {
		time.Sleep(nativeTestSleep)
		os.Exit(0)
	}
}

func TestNativeExecLimits(t *testing.T) {
	for _, tc := range []struct {
		name            string
		global, perTask int
		blockedTask     string
	}{
		{name: "global", global: 1, blockedTask: "other-task"},
		{name: "per task", perTask: 1, blockedTask: "first-task"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := nativeTestConfig(t)
			cfg.MaxExecs, cfg.MaxExecsPerTask = tc.global, tc.perTask
			b, err := NewNativeBackend(cfg)
			if err != nil {
				t.Fatal(err)
			}
			sleep := nativeTestRequest(t, "sleep")
			sleep.Argv = []string{sleep.Argv[0], "-test.run=^TestNativeHelperSleep$"}
			first, _ := startNativeTestExec(t, b, "first-task", sleep)
			waitNativeTestProcesses(t, b, "first-task", 1)
			server, err := NewRunnerServer("test-token", "native-test", b)
			if err != nil {
				t.Fatal(err)
			}
			quick := nativeTestRequest(t, "echo", "accepted")
			data, err := json.Marshal(quick)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/v1/tasks/"+tc.blockedTask+"/exec", bytes.NewReader(data))
			request.Header.Set("Authorization", "Bearer test-token")
			recorder := httptest.NewRecorder()
			server.Handler().ServeHTTP(recorder, request)
			if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "native backend is running 1 commands (limit 1)") {
				t.Fatalf("over limit: status=%d body=%s", recorder.Code, recorder.Body)
			}
			if tc.blockedTask != "first-task" {
				for _, path := range []string{filepath.Join(b.cfg.WorkspaceRoot, tc.blockedTask), filepath.Join(b.cfg.StateRoot, tc.blockedTask+".json")} {
					if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("over-limit request created %q: %v", path, err)
					}
				}
			}
			if err := b.Kill(context.Background(), "first-task"); err != nil {
				t.Fatal(err)
			}
			if result := waitNativeTestExec(t, first); result.err != nil || result.response.ExitCode != 137 {
				t.Fatalf("first exec did not stop: %+v", result)
			}
			failed := runNativeTestExec(t, b, tc.blockedTask, ExecRequest{Argv: []string{filepath.Join(t.TempDir(), "missing")}})
			if failed.ExitCode != 127 {
				t.Fatalf("unexpected launch failure: %+v", failed)
			}
			for i := 0; i < 2; i++ {
				accepted := runNativeTestExec(t, b, tc.blockedTask, quick)
				if accepted.ExitCode != 0 || accepted.Stdout != "accepted\n" {
					t.Fatalf("slot was not reusable: %+v", accepted)
				}
			}
		})
	}
}

func TestNativeIsolationAndPing(t *testing.T) {
	cfg := nativeTestConfig(t)
	cfg.AllowUnisolated = false
	if b, err := NewNativeBackend(cfg); b != nil || err == nil || !strings.Contains(err.Error(), "ARTEX_NATIVE_ALLOW_UNISOLATED") {
		t.Fatalf("unexpected result without process-only opt-in: %v, %v", b, err)
	}
	cfg.AllowUnisolated = true
	b, err := NewNativeBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if NativeIsolationName() != "process-only" {
		t.Fatalf("unexpected isolation %q", NativeIsolationName())
	}
	removeRoots := func() {
		for _, dir := range []string{b.cfg.StateRoot, b.cfg.WorkspaceRoot} {
			if err := os.Remove(dir); err != nil {
				t.Fatal(err)
			}
		}
	}
	removeRoots()
	if err := b.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{b.cfg.WorkspaceRoot, b.cfg.StateRoot} {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			t.Fatalf("Ping did not create %q: %v, %v", dir, info, err)
		}
	}
	removeRoots()
	if err := os.WriteFile(b.cfg.WorkspaceRoot, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := b.Ping(context.Background()); err == nil {
		t.Fatal("Ping accepted a file as the workspace root")
	}
	if _, err := NewNativeBackend(cfg); err == nil {
		t.Fatal("constructor accepted a file as the workspace root")
	}
}

func TestNativeRunnerHealth(t *testing.T) {
	b := newNativeTestBackend(t)
	server, err := NewRunnerServer("test-token", "native-test", b)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	request.Header.Set("Authorization", "Bearer test-token")
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("health status %d: %s", recorder.Code, recorder.Body)
	}
	var health HealthResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if !health.OK || !health.Docker || health.Workers != 0 || health.Version != "native-test" {
		t.Fatalf("unexpected native health response: %+v", health)
	}
}

func TestNativeExecOutputAndExit(t *testing.T) {
	b := newNativeTestBackend(t)
	res := runNativeTestExec(t, b, "echo", nativeTestRequest(t, "echo", "a b", "&", "literal"))
	if res.Stdout != "a b|&|literal\n" || res.ExitCode != 0 || res.DurationMS < 0 || res.Truncated || res.TimedOut || res.ProxyHosts != nil {
		t.Fatalf("unexpected echo response: %+v", res)
	}
	for _, code := range []int{7, 124} {
		res = runNativeTestExec(t, b, "echo", nativeTestRequest(t, "exit", strconv.Itoa(code)))
		if res.ExitCode != code || res.TimedOut {
			t.Fatalf("unexpected command exit %d: %+v", code, res)
		}
	}
	res = runNativeTestExec(t, b, "echo", ExecRequest{Argv: []string{filepath.Join(t.TempDir(), "missing.exe")}})
	if res.ExitCode != 127 || res.Stderr == "" || res.TimedOut {
		t.Fatalf("unexpected missing program response: %+v", res)
	}
}

func TestNativeLinuxUsesFixedExecutablePath(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux uses a fixed PATH")
	}
	b := newNativeTestBackend(t)
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	res := runNativeTestExec(t, b, "path", ExecRequest{Argv: []string{"sh", "-c", "printf fixed"}})
	if res.ExitCode != 0 || res.Stdout != "fixed" {
		t.Fatalf("expected shell lookup in the fixed PATH: %+v", res)
	}
	unexecutable := filepath.Join(bin, "unexecutable")
	if err := os.WriteFile(unexecutable, []byte("#!/bin/sh\n"), 0600); err != nil {
		t.Fatal(err)
	}
	res = runNativeTestExec(t, b, "path", ExecRequest{Argv: []string{unexecutable}})
	if res.ExitCode != 126 || res.Stderr == "" {
		t.Fatalf("unexpected permission error response: %+v", res)
	}
}

func TestNativeExecStatePersistenceFailure(t *testing.T) {
	b := newNativeTestBackend(t)
	const taskID = "state-failure"
	statePath := b.cfg.StateRoot
	disabledStatePath := statePath + ".disabled"
	if err := os.Rename(statePath, disabledStatePath); err != nil {
		t.Fatal(err)
	}

	req := nativeTestRequest(t, "sleep")
	// Retain the process handle even if the helper has not been scheduled by
	// the time the failed state write triggers cleanup.
	start := time.Now()
	_, proc, err := b.startExec(context.Background(), taskID, ".", req, false)
	if proc == nil || proc.cmd == nil || proc.cmd.Process == nil {
		t.Fatalf("start did not reach process registration: %v", err)
	}
	t.Cleanup(func() {
		select {
		case <-proc.done:
		default:
			_ = proc.cmd.Process.Kill()
			select {
			case <-proc.done:
			case <-time.After(nativeTestWait):
				t.Error("helper did not finish during cleanup")
			}
		}
	})
	if err == nil || !strings.Contains(err.Error(), "persist native process state") {
		t.Fatalf("expected a state persistence error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed >= nativeTestWait {
		t.Fatalf("cleanup took %v, want less than %v", elapsed, nativeTestWait)
	}
	select {
	case <-proc.done:
		if proc.cmd.ProcessState == nil {
			t.Fatal("finished cleanup did not reap the started helper")
		}
	default:
		t.Fatal("start returned before reaping the helper")
	}
	checkNativeTestProcessesGone(t, []nativeTestStateProcess{{PID: proc.record.PID, Identity: proc.record.Identity}})

	if err := os.Rename(disabledStatePath, statePath); err != nil {
		t.Fatal(err)
	}
	if err := b.Kill(context.Background(), taskID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("failed start is still tracked as active: %v", err)
	}
	res := runNativeTestExec(t, b, taskID, nativeTestRequest(t, "echo", "reused"))
	if res.ExitCode != 0 || res.Stdout != "reused\n" {
		t.Fatalf("task could not be reused after restoring StateRoot: %+v", res)
	}
}

func TestNativeExecWorkdir(t *testing.T) {
	b := newNativeTestBackend(t)
	req := nativeTestRequest(t, "cwd")
	req.Workdir = "/workspace/sub/nested"
	res := runNativeTestExec(t, b, "cwd", req)
	want := filepath.Join(b.cfg.WorkspaceRoot, "cwd", "sub", "nested")
	info, err := os.Stat(want)
	if err != nil || !info.IsDir() {
		t.Fatalf("workdir %q was not created: %v", want, err)
	}
	actual, err := os.Stat(strings.TrimSuffix(res.Stdout, "\n"))
	if err != nil || !os.SameFile(actual, info) || res.ExitCode != 0 {
		t.Fatalf("unexpected workdir %q (exit %d), want %q: %v", res.Stdout, res.ExitCode, want, err)
	}

	for _, raw := range []string{"/workspace/../escape", "/workspace/sub/../escape", "/workspace/C:/escape", "/workspace/\\\\server\\share", "/workspace/nul\x00"} {
		req.Workdir = raw
		if _, err := b.Exec(context.Background(), "cwd", req); !errors.Is(err, ErrBadRequest) {
			t.Errorf("workdir %q: got %v, want ErrBadRequest", raw, err)
		}
	}

	t.Run("symlink escape", func(t *testing.T) {
		escape := t.TempDir()
		if err := os.Symlink(escape, filepath.Join(b.cfg.WorkspaceRoot, "cwd", "link")); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("directory symlink unavailable: %v", err)
			}
			t.Fatal(err)
		}
		req.Workdir = "/workspace/link/created"
		if _, err := b.Exec(context.Background(), "cwd", req); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("symlink workdir: got %v, want ErrBadRequest", err)
		}
		if _, err := os.Stat(filepath.Join(escape, "created")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a directory was created outside the workspace: %v", err)
		}
	})
}

func TestNativeExecOutputLimit(t *testing.T) {
	b := newNativeTestBackend(t)
	res := runNativeTestExec(t, b, "output", nativeTestRequest(t, "flood"))
	if len(res.Stdout) != MaxOutputBytes || len(res.Stderr) != MaxOutputBytes || !res.Truncated || res.ExitCode != 0 || res.TimedOut {
		t.Fatalf("stdout=%d stderr=%d truncated=%t exit=%d timeout=%t", len(res.Stdout), len(res.Stderr), res.Truncated, res.ExitCode, res.TimedOut)
	}
}

func TestNativeExecTimeout(t *testing.T) {
	b := newNativeTestBackend(t)
	req := nativeTestRequest(t, "sleep")
	req.TimeoutMS = 200
	res := runNativeTestExec(t, b, "timeout", req)
	if res.ExitCode != 124 || !res.TimedOut || res.DurationMS <= 0 {
		t.Fatalf("unexpected timeout response: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(b.cfg.StateRoot, "timeout.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state remains after timeout: %v", err)
	}
}

func TestNativeExecTimeoutStopsOnlyTimedOutCommand(t *testing.T) {
	b := newNativeTestBackend(t)
	const taskID = "timeout-siblings"

	sibling, _ := startNativeTestExec(t, b, taskID, nativeTestRequest(t, "sleep"))
	registered := waitNativeTestProcesses(t, b, taskID, 1)

	slow := nativeTestRequest(t, "sleep")
	slow.TimeoutMS = 300
	got := runNativeTestExec(t, b, taskID, slow)
	if got.ExitCode != 124 || !got.TimedOut {
		t.Fatalf("unexpected timeout response: %+v", got)
	}
	// A timed-out command must not take the rest of the task with it.
	remaining := waitNativeTestProcesses(t, b, taskID, 1)
	if remaining[0].PID != registered[0].PID {
		t.Fatalf("remaining process %d is not the sibling %d", remaining[0].PID, registered[0].PID)
	}
	if err := b.Kill(context.Background(), taskID); err != nil {
		t.Fatalf("kill surviving sibling: %v", err)
	}
	res := waitNativeTestExec(t, sibling)
	if res.err != nil || res.response.ExitCode != 137 || res.response.TimedOut {
		t.Fatalf("sibling did not survive the timeout: %+v", res)
	}
}

// Waiting on durable state ensures the tested process is registered before
// cancellation, killing, or the deliberate creation of its descendants.
type nativeTestStateProcess struct {
	PID      int
	Identity string
	Argv0    string
}

func waitNativeTestProcesses(t *testing.T, b *NativeBackend, taskID string, count int) []nativeTestStateProcess {
	t.Helper()
	stateFile := filepath.Join(b.cfg.StateRoot, taskID+".json")
	for deadline := time.Now().Add(nativeTestWait); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		data, err := os.ReadFile(stateFile)
		if err != nil {
			continue
		}
		var state struct {
			Processes []nativeTestStateProcess
		}
		if err := json.Unmarshal(data, &state); err == nil && len(state.Processes) == count {
			return state.Processes
		}
	}
	t.Fatalf("never observed %d registered processes for task %q", count, taskID)
	return nil
}

type nativeTestResult struct {
	response ExecResponse
	err      error
}

func startNativeTestExec(t *testing.T, b *NativeBackend, taskID string, req ExecRequest) (<-chan nativeTestResult, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan nativeTestResult, 1)
	done := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(nativeTestWait):
			t.Errorf("task %q did not finish during cleanup", taskID)
		}
	})
	go func() {
		defer close(done)
		res, err := b.Exec(ctx, taskID, req)
		result <- nativeTestResult{response: res, err: err}
	}()
	return result, cancel
}

func waitNativeTestExec(t *testing.T, results <-chan nativeTestResult) nativeTestResult {
	t.Helper()
	select {
	case result := <-results:
		return result
	case <-time.After(nativeTestWait):
		t.Fatal("Exec did not return")
		return nativeTestResult{}
	}
}

func checkNativeTestProcessesGone(t *testing.T, processes []nativeTestStateProcess) {
	t.Helper()
	for _, p := range processes {
		if p.PID <= 0 || p.Identity == "" {
			t.Fatalf("invalid process state: %+v", p)
		}
		if id, err := processIdentity(p.PID); err == nil && id == p.Identity {
			t.Errorf("process %d is still alive", p.PID)
		}
	}
}

func TestNativeKillConcurrentExecs(t *testing.T) {
	b := newNativeTestBackend(t)
	first, _ := startNativeTestExec(t, b, "kill", nativeTestRequest(t, "sleep"))
	second, _ := startNativeTestExec(t, b, "kill", nativeTestRequest(t, "sleep"))
	processes := waitNativeTestProcesses(t, b, "kill", 2)
	if err := b.Kill(context.Background(), "kill"); err != nil {
		t.Fatal(err)
	}
	for _, results := range []<-chan nativeTestResult{first, second} {
		got := waitNativeTestExec(t, results)
		if got.err != nil || got.response.ExitCode != 137 || got.response.TimedOut {
			t.Errorf("unexpected result after Kill: %+v", got)
		}
	}
	checkNativeTestProcessesGone(t, processes)
	if _, err := os.Stat(filepath.Join(b.cfg.WorkspaceRoot, "kill")); err != nil {
		t.Fatalf("Kill removed the task directory: %v", err)
	}
	if b.WorkerCount() != 1 || !reflect.DeepEqual(b.TaskIDs(), []string{"kill"}) {
		t.Fatalf("Kill failed to keep task tracking: workers=%d tasks=%v", b.WorkerCount(), b.TaskIDs())
	}
	if err := b.Kill(context.Background(), "kill"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Kill: got %v, want ErrNotFound", err)
	}
}

func TestNativeExecCancellation(t *testing.T) {
	b := newNativeTestBackend(t)
	first, cancel := startNativeTestExec(t, b, "cancel", nativeTestRequest(t, "sleep"))
	second, _ := startNativeTestExec(t, b, "cancel", nativeTestRequest(t, "sleep"))
	processes := waitNativeTestProcesses(t, b, "cancel", 2)
	cancel()
	got := waitNativeTestExec(t, first)
	if !errors.Is(got.err, context.Canceled) || got.response.TimedOut {
		t.Errorf("unexpected result after caller cancellation: %+v", got)
	}
	got = waitNativeTestExec(t, second)
	if got.err != nil || got.response.ExitCode != 137 || got.response.TimedOut {
		t.Errorf("unexpected sibling result after caller cancellation: %+v", got)
	}
	checkNativeTestProcessesGone(t, processes)
}

func TestNativeDelete(t *testing.T) {
	b := newNativeTestBackend(t)
	runNativeTestExec(t, b, "delete", nativeTestRequest(t, "echo", "done"))
	if err := b.Delete(context.Background(), "delete"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(b.cfg.WorkspaceRoot, "delete")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("task directory remains after Delete: %v", err)
	}
	if err := b.Delete(context.Background(), "delete"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete: got %v, want ErrNotFound", err)
	}
	if err := os.Mkdir(filepath.Join(b.cfg.WorkspaceRoot, "orphan"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(context.Background(), "orphan"); err != nil {
		t.Fatalf("Delete of a task left from an earlier runner: %v", err)
	}
	if _, err := os.Stat(b.cfg.StateRoot); err != nil {
		t.Fatalf("Delete removed StateRoot: %v", err)
	}
}

func TestNativeExecEnvironment(t *testing.T) {
	cfg := nativeTestConfig(t)
	cfg.ProxyURL = "http://proxy.invalid:3128"
	b, err := NewNativeBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("NATIVE_TEST_RUNNER_ONLY", "do not inherit")
	req := nativeTestRequest(t, "env", "PATH", "NATIVE_TEST_RUNNER_ONLY", "NATIVE_TEST_EXPLICIT", "HTTP_PROXY", "NO_PROXY")
	req.Env["NATIVE_TEST_EXPLICIT"] = "requested"
	res := runNativeTestExec(t, b, "env", req)
	normalized := strings.ReplaceAll(res.Stdout, "\r\n", "\n")
	lines := strings.Split(strings.TrimRight(normalized, "\n"), "\n")
	if res.ExitCode != 0 || len(lines) < 5 {
		t.Fatalf("unexpected native environment: %+v", res)
	}
	wantPrefix := b.cfg.ToolDir + string(os.PathListSeparator) + filepath.Join(b.cfg.ToolDir, "bin") + string(os.PathListSeparator)
	if !strings.HasPrefix(lines[0], wantPrefix) {
		t.Fatalf("PATH = %q, want prefix %q", lines[0], wantPrefix)
	}
	if lines[1] != "" {
		t.Fatalf("runner-only variable leaked: %q", lines[1])
	}
	if lines[2] != "requested" {
		t.Fatalf("explicit variable = %q, want requested", lines[2])
	}
	if lines[3] != cfg.ProxyURL || lines[4] != nativeExternalNoProxy {
		t.Fatalf("proxy env = %q / %q", lines[3], lines[4])
	}
	extra := nativeTestRequest(t, "env", "EXAMPLE_SETTING", "CUSTOM_FLAG")
	extra.Env["EXAMPLE_SETTING"] = "provided"
	extra.Env["CUSTOM_FLAG"] = "provided"
	res = runNativeTestExec(t, b, "env", extra)
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "provided") {
		t.Fatalf("extra env was not passed through: %+v", res)
	}
}

func TestNativeRecover(t *testing.T) {
	b := newNativeTestBackend(t)
	taskID := "stale"
	stateFile := filepath.Join(b.cfg.StateRoot, taskID+".json")
	dir := filepath.Join(b.cfg.WorkspaceRoot, taskID)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	state := map[string]any{
		"task_id":    taskID,
		"updated_at": time.Now().UTC(),
		"processes": []map[string]any{
			{"pid": 2147483647, "identity": "absent", "argv0": "test"},
			{"pid": os.Getpid(), "identity": "mismatched", "argv0": "test"},
		},
	}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stateFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.cfg.StateRoot, "broken.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if n, err := b.Recover(context.Background()); err != nil || n != 0 {
		t.Fatalf("Recover with absent and mismatched process identity: %d, %v", n, err)
	}
	if _, err := os.Stat(stateFile); err != nil {
		t.Fatalf("fresh recovered state file should remain: %v", err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("Recover removed the task directory: %v", err)
	}
}

func TestNativeRecoverStateMaxAge(t *testing.T) {
	for _, tc := range []struct {
		name   string
		maxAge time.Duration
	}{
		{name: "age enabled", maxAge: 24 * time.Hour},
		{name: "age disabled", maxAge: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := nativeTestConfig(t)
			cfg.StateMaxAge = tc.maxAge
			b, err := NewNativeBackend(cfg)
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"old", "recent", "live"} {
				state := nativeTaskState{TaskID: id, UpdatedAt: time.Now().UTC(), Processes: []nativeProcessRecord{
					{PID: 2147483647, Identity: "missing", Argv0: "finished"},
				}}
				if id != "recent" {
					state.UpdatedAt = state.UpdatedAt.Add(-48 * time.Hour)
				}
				if id == "live" {
					identity, err := processIdentity(os.Getpid())
					if err != nil {
						t.Fatal(err)
					}
					state.Processes = []nativeProcessRecord{{PID: os.Getpid(), Identity: identity, Argv0: "runner"}}
				}
				data, err := json.Marshal(state)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(b.cfg.StateRoot, id+".json"), data, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(filepath.Join(b.cfg.WorkspaceRoot, id), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if count, err := b.Recover(context.Background()); err != nil || count != 0 {
				t.Fatalf("Recover: count=%d, err=%v", count, err)
			}
			for _, id := range []string{"old", "recent", "live"} {
				_, err := os.Stat(filepath.Join(b.cfg.StateRoot, id+".json"))
				if id == "old" && tc.maxAge > 0 {
					if !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("expired state should be deleted: %v", err)
					}
				} else if err != nil {
					t.Fatalf("expected state %s to remain: %v", id, err)
				}
				if _, err := os.Stat(filepath.Join(b.cfg.WorkspaceRoot, id)); err != nil {
					t.Fatalf("task directory %s should remain: %v", id, err)
				}
			}
		})
	}
}

func TestNativeStrictNetwork(t *testing.T) {
	cfg := nativeTestConfig(t)
	cfg.StrictNetwork = true
	b, err := NewNativeBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	capture := nativeTestCapture(t)
	for _, option := range []ExecRequest{
		{ScopeDomains: []string{"example.invalid"}},
		{ScopeCIDRs: []string{"192.0.2.0/24"}},
	} {
		option.Argv = nativeTestRequest(t, "echo").Argv
		res, err := b.Exec(context.Background(), "strict", option)
		if err != nil || res.ExitCode != 0 {
			t.Errorf("policy fields are advisory in native mode: res=%+v err=%v", res, err)
		}
	}
	captureReq := nativeTestRequest(t, "echo")
	captureReq.Capture = capture
	if res, err := b.Exec(context.Background(), "strict", captureReq); err != nil || res.ExitCode != 0 {
		t.Errorf("capture is advisory in native mode: res=%+v err=%v", res, err)
	}
	res := runNativeTestExec(t, b, "strict", nativeTestRequest(t, "echo", "ok"))
	if res.ExitCode != 0 || res.ProxyHosts != nil || res.Stdout != "ok\n" {
		t.Fatalf("unexpected response without scope or capture: %+v", res)
	}

	cfg.StrictNetwork = false
	b, err = NewNativeBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req := nativeTestRequest(t, "env", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", EnvCaptureToken)
	req.Capture = capture
	res = runNativeTestExec(t, b, "advisory", req)
	if res.ExitCode != 0 || res.ProxyHosts != nil || res.Stdout != "\n\n\n" {
		t.Fatalf("unexpected native capture response or environment: %+v", res)
	}
}

func nativeTestCapture(t *testing.T) *ExecCapture {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now, NotAfter: now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return &ExecCapture{
		Token: "test", CACertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
	}
}
