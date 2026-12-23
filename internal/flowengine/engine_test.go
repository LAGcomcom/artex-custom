package flowengine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

type executorFunc func(context.Context, Step, map[string]string) (Result, error)

func (f executorFunc) Execute(ctx context.Context, step Step, vars map[string]string) (Result, error) {
	return f(ctx, step, vars)
}

func testEngine(t *testing.T, executor executorFunc) *Engine {
	t.Helper()
	engine := New(nil, nil)
	if err := engine.Registry.RegisterExecutor("test", executor); err != nil {
		t.Fatal(err)
	}
	return engine
}

func TestEngineRunsSequentialSteps(t *testing.T) {
	var visited []string
	engine := testEngine(t, func(ctx context.Context, step Step, vars map[string]string) (Result, error) {
		value := vars["value"]
		visited = append(visited, step.ID)
		input := step.Input["nested"].([]any)[0].(map[string]any)
		if step.Args[0] != value || input["value"] != value {
			t.Fatalf("step %q got args %v, input %v, vars %v", step.ID, step.Args, step.Input, vars)
		}
		vars["temporary"] = "local"
		return Result{OK: true, Values: map[string]string{"value": value + step.ID}}, nil
	})
	flow := Flow{ID: "flow"}
	for _, id := range []string{"one", "two", "three"} {
		flow.Steps = append(flow.Steps, Step{ID: id, Kind: "test", Args: []string{"${value}"}, Input: map[string]any{"nested": []any{map[string]any{"value": "${value}"}}}})
	}
	input := map[string]string{"value": "initial-"}
	state, err := engine.Run(t.Context(), flow, input)
	if err != nil || state.Status != "succeeded" || !slices.Equal(visited, []string{"one", "two", "three"}) {
		t.Fatalf("visited = %v, state = %+v, error = %v", visited, state, err)
	}
	if !maps.Equal(state.Vars, map[string]string{"value": "initial-onetwothree"}) || input["value"] != "initial-" || flow.Steps[0].Args[0] != "${value}" {
		t.Fatalf("vars = %v, input = %v, steps = %+v", state.Vars, input, flow.Steps)
	}
	snapshot, err := engine.Store.LoadRun(t.Context(), state.RunID)
	if err != nil || snapshot.Status != "succeeded" || len(snapshot.Steps) != 3 {
		t.Fatalf("snapshot = %+v, error = %v", snapshot, err)
	}
}

func TestEngineExtractAndAssert(t *testing.T) {
	engine := testEngine(t, func(context.Context, Step, map[string]string) (Result, error) {
		return Result{OK: true, ExitCode: 4, Stdout: "value=42", Stderr: "ready", Values: map[string]string{"count": "2"}}, nil
	})
	flow := Flow{ID: "flow", Steps: []Step{{
		ID: "step", Kind: "test",
		Assert: []Assertion{
			{Type: "contains", Field: "stdout", Value: "value="},
			{Type: "equals", Field: "value:count", Value: "2"},
			{Type: "regex", Field: "stderr", Value: "^ready$"},
			{Type: "exit_code", Value: "4"},
		},
		Extract: map[string]string{"value": `value=(\d+)`, "absent": "absent=(.*)"},
	}}}
	state, err := engine.Run(t.Context(), flow, nil)
	if err != nil || state.Vars["value"] != "42" || len(state.Steps[0].Warnings) != 1 {
		t.Fatalf("state = %+v, error = %v", state, err)
	}
	if _, exists := state.Vars["absent"]; exists {
		t.Fatalf("absent capture was written: %v", state.Vars)
	}
	flow.Steps[0].Assert[1].Value = "3"
	state, err = engine.Run(t.Context(), flow, nil)
	if err == nil || state.Status != "failed" || state.Steps[0].Result.OK || len(state.Vars) != 0 {
		t.Fatalf("state = %+v, error = %v", state, err)
	}
}

func TestEngineFailureBranch(t *testing.T) {
	firstErr, branchErr := errors.New("second failed"), errors.New("branch failed")
	var visited []string
	engine := testEngine(t, func(ctx context.Context, step Step, vars map[string]string) (Result, error) {
		visited = append(visited, step.ID)
		switch step.ID {
		case "second":
			return Result{}, firstErr
		case "end":
			return Result{}, branchErr
		}
		return Result{OK: true}, nil
	})
	flow := Flow{ID: "flow", Steps: []Step{
		{ID: "first", Kind: "test"},
		{ID: "second", Kind: "test", OnFailure: "branch"},
		{ID: "branch", Kind: "test"},
		{ID: "skip", Kind: "test"},
		{ID: "end", Kind: "test"},
	}}
	state, err := engine.Run(t.Context(), flow, nil)
	if !errors.Is(err, firstErr) || state.Status != "failed" || !slices.Equal(visited, []string{"first", "second", "branch"}) || state.Steps[1].Next != "branch" {
		t.Fatalf("visited = %v, state = %+v, error = %v", visited, state, err)
	}
	flow.Steps[2].Next = "end"
	visited = nil
	state, err = engine.Run(t.Context(), flow, nil)
	if !errors.Is(err, firstErr) || !errors.Is(err, branchErr) || state.Status != "failed" || !slices.Equal(visited, []string{"first", "second", "branch", "end"}) {
		t.Fatalf("visited = %v, state = %+v, error = %v", visited, state, err)
	}
}

func TestEngineRetry(t *testing.T) {
	calls := 0
	engine := testEngine(t, func(context.Context, Step, map[string]string) (Result, error) {
		calls++
		if calls < 3 {
			return Result{Err: "retry"}, nil
		}
		return Result{OK: true}, nil
	})
	store := &recordingStore{MemoryStore: NewMemoryStore()}
	engine.Store = store
	flow := Flow{ID: "flow", Steps: []Step{{ID: "step", Kind: "test", Retries: 2}}}
	state, err := engine.Run(t.Context(), flow, nil)
	if err != nil || state.Status != "succeeded" || calls != 3 || len(state.Steps) != 3 {
		t.Fatalf("calls = %d, state = %+v, error = %v", calls, state, err)
	}
	for i, step := range state.Steps {
		if step.Attempt != i+1 || step.Result.OK != (i == 2) {
			t.Fatalf("attempt %d = %+v", i+1, step)
		}
	}
	expected := []string{"running/0", "running/1", "running/1", "running/2", "running/2", "running/3", "succeeded/3"}
	if !slices.Equal(store.saved, expected) {
		t.Fatalf("saves = %v, want %v", store.saved, expected)
	}
}

type recordingStore struct {
	*MemoryStore
	saved []string
}

func (s *recordingStore) SaveRun(ctx context.Context, state *RunState) error {
	s.saved = append(s.saved, fmt.Sprintf("%s/%d", state.Status, len(state.Steps)))
	return s.MemoryStore.SaveRun(ctx, state)
}

func TestEngineExecutionLimit(t *testing.T) {
	engine := testEngine(t, func(context.Context, Step, map[string]string) (Result, error) {
		return Result{OK: true}, nil
	})
	engine.MaxExecutions = 3
	flow := Flow{ID: "flow", Steps: []Step{{ID: "step", Kind: "test", Next: "step"}}}
	state, err := engine.Run(t.Context(), flow, nil)
	if !errors.Is(err, ErrExecutionLimit) || state.Status != "failed" || len(state.Steps) != 3 {
		t.Fatalf("state = %+v, error = %v", state, err)
	}
}

func TestEngineMissingVariables(t *testing.T) {
	calls := 0
	engine := testEngine(t, func(ctx context.Context, step Step, vars map[string]string) (Result, error) {
		calls++
		if step.Args[0] != "${missing}" {
			t.Fatalf("args = %v", step.Args)
		}
		return Result{OK: true}, nil
	})
	flow := Flow{ID: "flow", Steps: []Step{{ID: "step", Kind: "test", Args: []string{"${missing}"}}}}
	state, err := engine.Run(t.Context(), flow, nil)
	if !errors.Is(err, ErrMissingVariable) || state.Status != "failed" || calls != 0 {
		t.Fatalf("state = %+v, calls = %d, error = %v", state, calls, err)
	}
	engine.AllowMissingVars = true
	state, err = engine.Run(t.Context(), flow, nil)
	if err != nil || state.Status != "succeeded" || calls != 1 {
		t.Fatalf("state = %+v, calls = %d, error = %v", state, calls, err)
	}
}

func TestEngineStepTimeout(t *testing.T) {
	engine := testEngine(t, func(ctx context.Context, step Step, vars map[string]string) (Result, error) {
		<-ctx.Done()
		return Result{OK: true}, nil
	})
	flow := Flow{ID: "flow", Steps: []Step{{ID: "step", Kind: "test", TimeoutMS: 10}}}
	state, err := engine.Run(t.Context(), flow, nil)
	if !errors.Is(err, context.DeadlineExceeded) || state.Status != "failed" || !strings.Contains(state.Steps[0].Result.Err, "timed out") {
		t.Fatalf("state = %+v, error = %v", state, err)
	}
}

func TestEngineTruncatesExecutorOutput(t *testing.T) {
	output := strings.Repeat("x", outputLimit+1)
	engine := testEngine(t, func(context.Context, Step, map[string]string) (Result, error) {
		return Result{OK: true, Stdout: output, Stderr: output}, nil
	})
	flow := Flow{ID: "flow", Steps: []Step{{ID: "step", Kind: "test"}}}
	state, err := engine.Run(t.Context(), flow, nil)
	if err != nil {
		t.Fatal(err)
	}
	step := state.Steps[0]
	if !step.Result.Truncated || len(step.Result.Stdout) != outputLimit || len(step.Result.Stderr) != outputLimit || len(step.Warnings) != 1 {
		t.Fatalf("truncated = %t, stdout = %d, stderr = %d, warnings = %v", step.Result.Truncated, len(step.Result.Stdout), len(step.Result.Stderr), step.Warnings)
	}
}

func TestEngineSavesCancelledRun(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	engine := testEngine(t, func(context.Context, Step, map[string]string) (Result, error) {
		cancel()
		return Result{OK: true}, nil
	})
	flow := Flow{ID: "flow", Steps: []Step{{ID: "step", Kind: "test", Retries: 2}}}
	state, err := engine.Run(ctx, flow, nil)
	if !errors.Is(err, context.Canceled) || state.Status != "cancelled" || len(state.Steps) != 1 {
		t.Fatalf("state = %+v, error = %v", state, err)
	}
	snapshot, err := engine.Store.LoadRun(t.Context(), state.RunID)
	if err != nil || snapshot.Status != "cancelled" || snapshot.Steps[0].Result.OK {
		t.Fatalf("snapshot = %+v, error = %v", snapshot, err)
	}
}
