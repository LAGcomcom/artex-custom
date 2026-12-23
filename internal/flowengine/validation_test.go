package flowengine

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestEngineValidation(t *testing.T) {
	engine := testEngine(t, func(context.Context, Step, map[string]string) (Result, error) {
		t.Fatal("invalid flow executed")
		return Result{}, nil
	})
	for _, test := range []struct {
		name    string
		step    Step
		message string
	}{
		{"kind", Step{ID: "step", Kind: "unknown"}, "unknown kind"},
		{"program", Step{ID: "step", Kind: "process", Program: "unknown"}, "unknown program"},
		{"generator", Step{ID: "step", Kind: "artifact", Generator: "unknown"}, "unknown generator"},
		{"next", Step{ID: "step", Kind: "test", Next: "unknown"}, "next step"},
		{"on_failure", Step{ID: "step", Kind: "test", OnFailure: "unknown"}, "on_failure step"},
		{"duplicate", Step{ID: "first", Kind: "test"}, "duplicate step ID"},
		{"empty ID", Step{Kind: "test"}, "empty ID"},
		{"assert regex", Step{ID: "step", Kind: "test", Assert: []Assertion{{Type: "regex", Field: "stdout", Value: "["}}}, "assertion 1"},
		{"extract groups", Step{ID: "step", Kind: "test", Extract: map[string]string{"name": "(a)(b)"}}, "exactly one capture group"},
	} {
		t.Run(test.name, func(t *testing.T) {
			flow := Flow{ID: "flow", Steps: []Step{{ID: "first", Kind: "test"}, test.step}}
			err := engine.Validate(flow)
			if !errors.Is(err, ErrInvalidFlow) || !strings.Contains(err.Error(), test.message) {
				t.Fatalf("validation error = %v, want %q", err, test.message)
			}
			if state, err := engine.Run(t.Context(), flow, nil); state != nil || !errors.Is(err, ErrInvalidFlow) {
				t.Fatalf("state = %+v, error = %v", state, err)
			}
		})
	}
	engine.MaxSteps = 1
	for _, flow := range []Flow{
		{ID: "flow"},
		{Steps: []Step{{ID: "step", Kind: "test"}}},
		{ID: "flow", Steps: []Step{{ID: "one", Kind: "test"}, {ID: "two", Kind: "test"}}},
	} {
		if err := engine.Validate(flow); !errors.Is(err, ErrInvalidFlow) {
			t.Fatalf("flow = %+v, error = %v", flow, err)
		}
	}
}

func TestRegistryCopiesProgramSpec(t *testing.T) {
	registry := NewRegistry()
	spec := ProgramSpec{Name: "helper", Path: os.Args[0], AllowedExitCodes: []int{7}, Env: []string{"VALUE"}}
	if err := registry.RegisterProgram(spec); err != nil {
		t.Fatal(err)
	}
	spec.AllowedExitCodes[0], spec.Env[0] = 8, "changed"
	first, err := registry.LookupProgram(spec.Name)
	if err != nil {
		t.Fatal(err)
	}
	first.AllowedExitCodes[0], first.Env[0] = 9, "changed again"
	second, err := registry.LookupProgram(spec.Name)
	if err != nil || second.AllowedExitCodes[0] != 7 || second.Env[0] != "VALUE" {
		t.Fatalf("program = %+v, error = %v", second, err)
	}
	if err := registry.RegisterProgram(spec); err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Fatalf("duplicate registration error = %v", err)
	}
}

func TestMemoryStore(t *testing.T) {
	store := NewMemoryStore()
	original := &RunState{RunID: "run", Vars: map[string]string{"key": "value"}, Steps: []StepResult{{
		StepID: "step", Warnings: []string{"warning"},
		Result: Result{Values: map[string]string{"key": "value"}, Artifacts: []string{"artifact"}},
	}}}
	if err := store.SaveRun(t.Context(), original); err != nil {
		t.Fatal(err)
	}
	original.Vars["key"] = "modified"
	original.Steps[0].Warnings[0] = "modified"
	original.Steps[0].Result.Artifacts[0] = "modified"
	original.Steps[0].Result.Values["key"] = "modified"
	snapshot, err := store.LoadRun(t.Context(), "run")
	if err != nil {
		t.Fatal(err)
	}
	step := snapshot.Steps[0]
	if snapshot.Vars["key"] != "value" || step.Warnings[0] != "warning" || step.Result.Artifacts[0] != "artifact" || step.Result.Values["key"] != "value" {
		t.Fatalf("snapshot = %+v", snapshot)
	}
	snapshot.Steps[0].Result.Values["key"] = "changed"
	reloaded, err := store.LoadRun(t.Context(), "run")
	if err != nil || reloaded.Steps[0].Result.Values["key"] != "value" {
		t.Fatalf("snapshot = %+v, error = %v", reloaded, err)
	}
	if _, err := store.LoadRun(t.Context(), "unknown"); !errors.Is(err, ErrRunNotFound) {
		t.Fatalf("missing run error = %v", err)
	}
}
