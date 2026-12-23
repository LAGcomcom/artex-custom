package flowengine

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type browserFunc func(context.Context, string, map[string]string) (Result, error)

func (f browserFunc) Run(ctx context.Context, script string, vars map[string]string) (Result, error) {
	return f(ctx, script, vars)
}

func TestBrowserExecutorWithFake(t *testing.T) {
	runner := browserFunc(func(ctx context.Context, script string, vars map[string]string) (Result, error) {
		if script != "read text" || vars["target"] != "text" {
			t.Fatalf("script = %q, vars = %v", script, vars)
		}
		return Result{OK: true, Stdout: "page text", Artifacts: []string{"screenshot.png"}, Values: map[string]string{"text": "page text"}}, nil
	})
	registry := NewRegistry()
	if err := registry.RegisterExecutor("browser", NewBrowserExecutor(runner)); err != nil {
		t.Fatal(err)
	}
	flow := Flow{ID: "flow", Steps: []Step{{ID: "browser", Kind: "browser", Script: "read ${target}"}}}
	state, err := New(registry, nil).Run(t.Context(), flow, map[string]string{"target": "text"})
	if err != nil {
		t.Fatal(err)
	}
	result := state.Steps[0].Result
	if !result.OK || result.Stdout != "page text" || !slices.Equal(result.Artifacts, []string{"screenshot.png"}) || state.Vars["text"] != "page text" {
		t.Fatalf("result = %+v, vars = %v", result, state.Vars)
	}
}

func TestCLIBrowserRunnerRunsHelper(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
	}{
		{"placeholders", helperArgs("browser", "{artifact_dir}", "{script}")},
		{"append script", helperArgs("script")},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			runner := CLIBrowserRunner{Command: os.Args[0], Env: []string{helperEnv + "=1"}, Args: test.args, WorkDir: dir}
			result, err := runner.Run(t.Context(), "test script", nil)
			if err != nil || !result.OK {
				t.Fatalf("result = %+v, error = %v", result, err)
			}
			entries, err := os.ReadDir(dir)
			if test.name == "append script" {
				if err != nil || len(entries) != 0 || result.Stdout != "test script" {
					t.Fatalf("work directory entries = %v, result = %+v, error = %v", entries, result, err)
				}
				return
			}
			if err != nil || len(entries) != 1 || !entries[0].IsDir() || result.Values["text"] != "page text" || len(result.Artifacts) != 1 || filepath.Base(result.Artifacts[0]) != "snapshot.txt" {
				t.Fatalf("work directory entries = %v, result = %+v, error = %v", entries, result, err)
			}
		})
	}
}

func TestCLIBrowserRunnerMissingExecutable(t *testing.T) {
	runner := CLIBrowserRunner{Command: filepath.Join(t.TempDir(), "missing-cli")}
	result, err := runner.Run(t.Context(), "script", nil)
	if err == nil || result.OK || result.Err == "" {
		t.Fatalf("result = %+v, error = %v", result, err)
	}
}
