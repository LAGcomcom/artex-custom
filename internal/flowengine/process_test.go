package flowengine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func helperProcessExecutor(t *testing.T, allowed ...int) *ProcessExecutor {
	t.Helper()
	t.Setenv(helperEnv, "1")
	registry := NewRegistry()
	spec := ProgramSpec{
		Name: "helper", Path: os.Args[0], AllowedExitCodes: allowed,
		Env: []string{helperEnv, "FLOWENGINE_ALLOWED"},
	}
	if err := registry.RegisterProgram(spec); err != nil {
		t.Fatal(err)
	}
	return NewProcessExecutor(registry)
}

func TestProcessExecutorRunsHelper(t *testing.T) {
	executor := helperProcessExecutor(t, 7)
	result, err := executor.Execute(t.Context(), Step{Program: "helper", Args: helperArgs("output")}, nil)
	stderr := result.Stderr
	if i := strings.Index(stderr, "warning: GOCOVERDIR"); i >= 0 {
		stderr = stderr[:i]
	}
	if err != nil || !result.OK || result.ExitCode != 7 || result.Stdout != "standard output" || stderr != "standard error" {
		t.Fatalf("result = %+v, error = %v", result, err)
	}
}

func TestProcessExecutorRejectsUnknownProgram(t *testing.T) {
	executor := NewProcessExecutor(NewRegistry())
	result, err := executor.Execute(t.Context(), Step{Program: "unknown"}, nil)
	if err == nil || result.OK || !strings.Contains(err.Error(), "unknown program") {
		t.Fatalf("result = %+v, error = %v", result, err)
	}
}

func TestProcessExecutorMetacharactersAreLiteral(t *testing.T) {
	executor := helperProcessExecutor(t)
	args := []string{"a;b", "c|d", "e&&f", "g h", "", "quoted\"text"}
	step := Step{ID: "process", Kind: "process", Program: "helper", Args: helperArgs(append([]string{"echo"}, args...)...)}
	state, err := New(executor.Registry, nil).Run(t.Context(), Flow{ID: "flow", Steps: []Step{step}}, nil)
	if err != nil || state.Steps[0].Result.Stdout != strings.Join(args, "\n") {
		t.Fatalf("state = %+v, error = %v", state, err)
	}
}

func TestProcessExecutorEnvironmentAndExitCode(t *testing.T) {
	executor := helperProcessExecutor(t)
	t.Setenv("FLOWENGINE_ALLOWED", "allowed")
	t.Setenv("FLOWENGINE_EXCLUDED", "excluded")
	result, err := executor.Execute(t.Context(), Step{Program: "helper", Args: helperArgs("environment")}, nil)
	if err != nil || result.Stdout != "allowed/" {
		t.Fatalf("result = %+v, error = %v", result, err)
	}
	result, err = executor.Execute(t.Context(), Step{Program: "helper", Args: helperArgs("output")}, nil)
	if err == nil || result.OK || result.ExitCode != 7 || !strings.Contains(result.Err, "exit code 7") {
		t.Fatalf("result = %+v, error = %v", result, err)
	}
}

func TestProcessExecutorTruncatesBothStreams(t *testing.T) {
	executor := helperProcessExecutor(t)
	result, err := executor.Execute(t.Context(), Step{Program: "helper", Args: helperArgs("large")}, nil)
	if err != nil || !result.OK || !result.Truncated || len(result.Stdout) != outputLimit || len(result.Stderr) != outputLimit || result.Err == "" {
		t.Fatalf("ok = %t, truncated = %t, stdout bytes = %d, stderr bytes = %d, error = %v", result.OK, result.Truncated, len(result.Stdout), len(result.Stderr), err)
	}
}

func TestProcessExecutorTimeout(t *testing.T) {
	executor := helperProcessExecutor(t)
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	result, err := executor.Execute(ctx, Step{Program: "helper", Args: helperArgs("sleep")}, nil)
	if !errors.Is(err, context.DeadlineExceeded) || result.OK || !strings.Contains(result.Err, "timed out") {
		t.Fatalf("result = %+v, error = %v", result, err)
	}
}

func TestProcessExecutorTerminatesDescendantAfterParentExit(t *testing.T) {
	executor := helperProcessExecutor(t)
	dir := t.TempDir()
	ready, completed := filepath.Join(dir, "ready"), filepath.Join(dir, "completed")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := executor.Execute(ctx, Step{Program: "helper", Args: helperArgs("tree", ready, completed)}, nil)
		done <- err
	}()
	waitForFile(t, ready)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want cancellation", err)
	}
	// A surviving descendant would write this file after its sleep.
	time.Sleep(2200 * time.Millisecond)
	if _, err := os.Stat(completed); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("descendant completion file should not exist: %v", err)
	}
}

func waitForFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("file %q did not appear", path)
}
