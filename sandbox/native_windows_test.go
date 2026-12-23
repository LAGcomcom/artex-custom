package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	winjob "github.com/kolesnikovae/go-winjob"
	"golang.org/x/sys/windows"
)

func TestNativeExecutablePrefersToolDirBashOverWSLStub(t *testing.T) {
	toolDir := t.TempDir()
	binDir := filepath.Join(toolDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(binDir, "bash.cmd")
	if err := os.WriteFile(shim, []byte("@echo off\r\nexit /b 0\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := NativeConfig{ToolDir: toolDir}
	got, err := nativeExecutable("bash", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(filepath.Clean(got), filepath.Clean(shim)) {
		t.Fatalf("bash resolved to %q, want tool-dir shim %q", got, shim)
	}
	if probe, err := nativeProbeLookPath("bash", cfg); err != nil || !strings.EqualFold(filepath.Clean(probe), filepath.Clean(shim)) {
		t.Fatalf("probe bash = %q err=%v, want %q", probe, err, shim)
	}
}

func TestNativeExecutableResolvesPython3Alias(t *testing.T) {
	toolDir := t.TempDir()
	python := filepath.Join(toolDir, "python.exe")
	if err := os.WriteFile(python, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := NativeConfig{ToolDir: toolDir}
	got, err := nativeExecutable("python3", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(filepath.Clean(got), filepath.Clean(python)) {
		t.Fatalf("python3 resolved to %q, want alias %q", got, python)
	}
	if probe, err := nativeProbeLookPath("python3", cfg); err != nil || !strings.EqualFold(filepath.Clean(probe), filepath.Clean(python)) {
		t.Fatalf("probe python3 = %q err=%v, want %q", probe, err, python)
	}
}

func TestNativeWindowsBashPathHonorsConfiguredPath(t *testing.T) {
	bash := filepath.Join(t.TempDir(), "custom-bash.exe")
	if err := os.WriteFile(bash, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := nativeWindowsBashPath(NativeConfig{BashPath: bash}); got != bash {
		t.Fatalf("configured bash = %q, want %q", got, bash)
	}
}

func TestNativeWindowsHelperProcess(t *testing.T) {
	if os.Getenv(nativeTestHelperEnv) != "1" {
		return
	}
	switch os.Args[len(os.Args)-1] {
	case "launch":
		if err := waitNativeWindowsTestFile("release"); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/d", "/c", "launch-descendant.cmd")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
	case "record-pid":
		if err := os.WriteFile("descendant.pid", []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(nativeTestSleep)
	default:
		t.Fatal("missing Windows helper command")
	}
	os.Exit(0)
}

func TestNativeWindowsJobTree(t *testing.T) {
	b := newNativeTestBackend(t)
	const taskID = "windows-tree"
	dir := filepath.Join(b.cfg.WorkspaceRoot, taskID)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The script expands the Unicode path from its environment. It only
	// contains ASCII so it works in cmd.exe's default code page.
	const helperPath = "NATIVE_TEST_HELPER_EXE"
	script := "@echo off\r\n\"%" + helperPath + "%\" \"-test.run=^TestNativeWindowsHelperProcess$\" -- record-pid\r\n"
	if err := os.WriteFile(filepath.Join(dir, "launch-descendant.cmd"), []byte(script), 0600); err != nil {
		t.Fatal(err)
	}

	req := nativeTestRequest(t, "launch")
	req.Argv[1] = "-test.run=^TestNativeWindowsHelperProcess$"
	req.Env[helperPath] = exe
	results, _ := startNativeTestExec(t, b, taskID, req)
	leader := waitNativeTestProcesses(t, b, taskID, 1)[0]
	identity := windowsNativeTestIdentity(t, leader.PID)
	if leader.Identity != identity {
		t.Fatalf("state identity %q, want PID and creation FILETIME %q", leader.Identity, identity)
	}
	if err := os.WriteFile(filepath.Join(dir, "release"), []byte("go"), 0600); err != nil {
		t.Fatal(err)
	}

	pidPath := filepath.Join(dir, "descendant.pid")
	if err := waitNativeWindowsTestFile(pidPath); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(data))
	if err != nil || pid <= 0 || pid == leader.PID {
		t.Fatalf("invalid descendant PID %q: %v", data, err)
	}
	descendant, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Ensure the test helper gets reclaimed even if Job cleanup regresses.
		if state, err := windows.WaitForSingleObject(descendant, 0); err == nil && state == uint32(windows.WAIT_TIMEOUT) {
			_ = windows.TerminateProcess(descendant, 137)
			_, _ = windows.WaitForSingleObject(descendant, uint32(nativeTestWait.Milliseconds()))
		}
		_ = windows.CloseHandle(descendant)
	})
	if state, err := windows.WaitForSingleObject(descendant, 0); err != nil || state != uint32(windows.WAIT_TIMEOUT) {
		t.Fatalf("descendant was not running before Kill: state=%#x err=%v", state, err)
	}

	if err := b.Kill(context.Background(), taskID); err != nil {
		t.Fatal(err)
	}
	if state, err := windows.WaitForSingleObject(descendant, uint32(nativeTestWait.Milliseconds())); err != nil || state != windows.WAIT_OBJECT_0 {
		t.Fatalf("descendant survived Job termination: state=%#x err=%v", state, err)
	}
	got := waitNativeTestExec(t, results)
	if got.err != nil || got.response.ExitCode != 137 || got.response.TimedOut {
		t.Fatalf("unexpected result after Job termination: %+v", got)
	}
}

func waitNativeWindowsTestFile(name string) error {
	for deadline := time.Now().Add(nativeTestWait); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if info, err := os.Stat(name); err == nil && info.Size() > 0 {
			return nil
		}
	}
	return fmt.Errorf("never observed a nonempty test file %q", name)
}

func windowsNativeTestIdentity(t *testing.T, pid int) string {
	t.Helper()
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%d:%d", pid, uint64(creation.HighDateTime)<<32|uint64(creation.LowDateTime))
}

func TestNativeWindowsJobLimits(t *testing.T) {
	cfg := NativeConfig{
		JobMemoryMB: 192, JobTotalMemoryMB: 384, JobProcs: 5,
		JobCPUSec: 15, JobProcessCPUSec: 10, JobCPURate: 7500,
		JobUILimits: []string{"clipboard", "desktop", "globalatoms", "handles", "systemparameters", "display", "exitwindows"},
	}
	// UI restrictions can prevent admission into a nested job. Query them
	// on an empty job and exercise process assignment in a separate test.
	job, err := winjob.Create("", nativeJobLimits(cfg)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := job.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := job.QueryLimits(); err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		name  string
		limit winjob.Limit
		want  any
	}{
		{"kill on close", winjob.LimitKillOnJobClose, true},
		{"process memory", winjob.LimitProcessMemory, uintptr(cfg.JobMemoryMB) << 20},
		{"job memory", winjob.LimitJobMemory, uintptr(cfg.JobTotalMemoryMB) << 20},
		{"active processes", winjob.LimitActiveProcess, uint32(cfg.JobProcs)},
		{"job CPU time", winjob.LimitJobTime, time.Duration(cfg.JobCPUSec) * time.Second},
		{"process CPU time", winjob.LimitProcessTime, time.Duration(cfg.JobProcessCPUSec) * time.Second},
		{"CPU hard cap", winjob.LimitCPU, winjob.CPURate{HardCap: uint32(cfg.JobCPURate)}},
		{"read clipboard", winjob.LimitReadClipboard, true},
		{"write clipboard", winjob.LimitWriteClipboard, true},
		{"desktop", winjob.LimitDesktop, true},
		{"global atoms", winjob.LimitGlobalAtoms, true},
		{"handles", winjob.LimitHandles, true},
		{"system parameters", winjob.LimitSystemParameters, true},
		{"display settings", winjob.LimitDisplaySettings, true},
		{"exit Windows", winjob.LimitExitWindows, true},
	} {
		if got := check.limit.Value(job); !check.limit.IsSet(job) || got != check.want {
			t.Errorf("%s: limit=%v, want %v", check.name, got, check.want)
		}
	}
	if limits := nativeJobLimits(NativeConfig{}); len(limits) != 1 || limits[0] != winjob.LimitKillOnJobClose {
		t.Errorf("zero values enabled extra limits: %v", limits)
	}
}

func TestNativeWindowsActiveJobLimits(t *testing.T) {
	cfg := nativeTestConfig(t)
	cfg.JobMemoryMB, cfg.JobProcs = 256, 7
	b, err := NewNativeBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req := nativeTestRequest(t, "sleep")
	cmd := exec.Command(req.Argv[0], req.Argv[1:]...)
	cmd.Dir = t.TempDir()
	cmd.Env = []string{nativeTestHelperEnv + "=1"}
	p, _, err := startNativeCommand(cmd, b.cfg)
	// Start may already have created a suspended process when assignment fails.
	if cmd.Process != nil {
		t.Cleanup(func() {
			if p == nil {
				if err := abortNativeStart(cmd); err != nil {
					t.Error(err)
				}
				_ = cmd.Wait()
				return
			}
			if err := p.kill(); err != nil {
				t.Error(err)
			}
			if _, err := p.wait(cmd); err != nil {
				t.Error(err)
			}
		})
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := p.job.QueryLimits(); err != nil {
		t.Fatal(err)
	}
	if got, want := winjob.LimitProcessMemory.Value(p.job), uintptr(cfg.JobMemoryMB)<<20; got != want {
		t.Errorf("active job process memory=%v, want %v", got, want)
	}
	if got, want := winjob.LimitActiveProcess.Value(p.job), uint32(cfg.JobProcs); got != want {
		t.Errorf("active job process count=%v, want %v", got, want)
	}
}
