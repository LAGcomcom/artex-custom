package flowengine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type traceFixtureExecutor struct {
	calls int
}

func (e *traceFixtureExecutor) Execute(_ context.Context, step Step, _ map[string]string) (Result, error) {
	e.calls++
	return Result{OK: true, ExitCode: 0, Stdout: "output-" + step.ID, Values: map[string]string{"last": step.ID}}, nil
}

func TestTraceRecordAndReplay(t *testing.T) {
	flow := Flow{ID: "demo-flow", Steps: []Step{
		{ID: "one", Kind: "fake"},
		{ID: "two", Kind: "fake", Next: ""},
	}}
	exec := &traceFixtureExecutor{}
	reg := NewRegistry()
	if err := reg.RegisterExecutor("fake", exec); err != nil {
		t.Fatal(err)
	}
	recorder := NewTraceRecorder()
	engine := &Engine{Registry: reg, Store: NewMemoryStore(), Observer: recorder.Record}
	state, err := engine.Run(t.Context(), flow, map[string]string{"seed": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != "succeeded" || len(state.Steps) != 2 || exec.calls != 2 {
		t.Fatalf("original run = %+v, calls=%d", state, exec.calls)
	}

	trace := recorder.Trace(flow, map[string]string{"seed": "x"}, state.Status)
	path := filepath.Join(t.TempDir(), "trace.json")
	if err := WriteTrace(path, trace); err != nil {
		t.Fatal(err)
	}
	loaded, err := ReadTrace(path)
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := Replay(t.Context(), loaded, NewMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	if replayed.Status != "succeeded" || len(replayed.Steps) != 2 {
		t.Fatalf("replayed = %+v", replayed)
	}
	for i := range state.Steps {
		if replayed.Steps[i].StepID != state.Steps[i].StepID || replayed.Steps[i].Result.Stdout != state.Steps[i].Result.Stdout {
			t.Fatalf("step %d mismatch: %+v vs %+v", i, replayed.Steps[i], state.Steps[i])
		}
	}
	if exec.calls != 2 {
		t.Fatalf("replay executed the real executor: calls=%d", exec.calls)
	}
}

func TestReplayRejectsMissingResult(t *testing.T) {
	flow := Flow{ID: "demo", Steps: []Step{{ID: "one", Kind: "fake"}}}
	trace := Trace{Schema: TraceSchema, Flow: flow, Steps: nil}
	if _, err := Replay(t.Context(), trace, NewMemoryStore()); err == nil {
		t.Fatal("replay with no recorded result succeeded")
	}
}

func TestReadTraceRejectsWrongSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.json")
	body := "{\"schema\":99,\"flow\":{\"id\":\"x\",\"steps\":[{\"id\":\"a\",\"kind\":\"fake\"}]}}"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTrace(path); err == nil {
		t.Fatal("wrong schema accepted")
	}
}

// --- replay side-effect isolation -------------------------------------------

const replayHelperEnv = "GO_WANT_REPLAY_PROCESS_HELPER"

// TestReplayProcessHelper is the marker-writing child process used by
// TestReplaySkipsProcessAndArtifactExecutors. Like TestHelperProcess it is inert
// unless replayHelperEnv is set, so a plain "go test" run just passes.
func TestReplayProcessHelper(t *testing.T) {
	if os.Getenv(replayHelperEnv) != "1" {
		return
	}
	index := slices.Index(os.Args, "--")
	if index < 0 || len(os.Args) <= index+1 {
		os.Exit(2)
	}
	if err := os.WriteFile(os.Args[index+1], []byte("executed"), 0o600); err != nil {
		fmt.Fprint(os.Stderr, err)
		os.Exit(2)
	}
	// Exit explicitly so the testing framework does not print PASS into stdout.
	os.Exit(0)
}

// TestReplaySkipsProcessAndArtifactExecutors records a flow that really launches
// a process and really writes an artifact, deletes both side effects and replays
// the trace. A replay must only reach the replay executor, so neither the process
// nor the generator may run a second time.
func TestReplaySkipsProcessAndArtifactExecutors(t *testing.T) {
	t.Setenv(replayHelperEnv, "1")
	base := t.TempDir()
	marker := filepath.Join(base, "process-marker")
	artifactDir := filepath.Join(base, "artifacts")
	if err := os.MkdirAll(artifactDir, 0o755); err != nil {
		t.Fatal(err)
	}
	generated := 0
	registry := NewRegistry()
	if err := registry.RegisterProgram(ProgramSpec{Name: "helper", Path: os.Args[0], Env: []string{replayHelperEnv}}); err != nil {
		t.Fatal(err)
	}
	if err := registry.RegisterGenerator("generator", generatorFunc(func(context.Context, map[string]any, map[string]string) ([]Artifact, error) {
		generated++
		return []Artifact{{Name: "artifact.txt", Data: []byte("payload")}}, nil
	})); err != nil {
		t.Fatal(err)
	}
	// Registrations made before New win over the built-in executors.
	if err := registry.RegisterExecutor("artifact", NewArtifactExecutor(registry, artifactDir)); err != nil {
		t.Fatal(err)
	}
	flow := Flow{ID: "side-effects", Steps: []Step{
		{ID: "run", Kind: "process", Program: "helper", Args: []string{"-test.run=^TestReplayProcessHelper$", "--", marker}},
		{ID: "make", Kind: "artifact", Generator: "generator"},
	}}
	recorder := NewTraceRecorder()
	engine := New(registry, NewMemoryStore())
	engine.Observer = recorder.Record
	state, err := engine.Run(t.Context(), flow, nil)
	if err != nil || state.Status != "succeeded" || len(state.Steps) != 2 || generated != 1 {
		t.Fatalf("recorded run: state = %+v, generated = %d, error = %v", state, generated, err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("process step did not run during recording: %v", err)
	}
	created := state.Steps[1].Result.Artifacts
	if len(created) != 1 {
		t.Fatalf("recorded artifacts = %v", created)
	}
	if _, err := os.Stat(created[0]); err != nil {
		t.Fatalf("artifact step did not write during recording: %v", err)
	}

	trace := recordTrace(t, recorder, flow, nil, state.Status)
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(created[0]); err != nil {
		t.Fatal(err)
	}

	replayed, err := Replay(t.Context(), trace, NewMemoryStore())
	if err != nil || replayed.Status != "succeeded" || len(replayed.Steps) != 2 {
		t.Fatalf("replayed = %+v, error = %v", replayed, err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replay launched the process step again: %v", err)
	}
	if _, err := os.Stat(created[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replay wrote the artifact again: %v", err)
	}
	if generated != 1 {
		t.Fatalf("replay called the generator: generated = %d", generated)
	}
	for i, step := range replayed.Steps {
		recordedStep := state.Steps[i]
		if step.StepID != recordedStep.StepID || step.Result.OK != recordedStep.Result.OK ||
			step.Result.ExitCode != recordedStep.Result.ExitCode || step.Result.Stdout != recordedStep.Result.Stdout ||
			!slices.Equal(step.Result.Artifacts, recordedStep.Result.Artifacts) {
			t.Fatalf("step %d mismatch: replayed %+v, recorded %+v", i+1, step, recordedStep)
		}
	}
}

// --- retries and on_failure fidelity ---------------------------------------

func TestReplayReproducesRetries(t *testing.T) {
	attempts := 0
	registry := NewRegistry()
	if err := registry.RegisterExecutor("fake", executorFunc(func(context.Context, Step, map[string]string) (Result, error) {
		attempts++
		if attempts < 3 {
			return Result{ExitCode: 1, Err: "retry"}, nil
		}
		return Result{OK: true, Stdout: "ready"}, nil
	})); err != nil {
		t.Fatal(err)
	}
	recorder := NewTraceRecorder()
	engine := &Engine{Registry: registry, Store: NewMemoryStore(), Observer: recorder.Record}
	flow := Flow{ID: "retry-flow", Steps: []Step{{ID: "work", Kind: "fake", Retries: 2}}}
	state, err := engine.Run(t.Context(), flow, nil)
	if err != nil || state.Status != "succeeded" || len(state.Steps) != 3 || attempts != 3 {
		t.Fatalf("recorded run: state = %+v, attempts = %d, error = %v", state, attempts, err)
	}

	trace := recordTrace(t, recorder, flow, nil, state.Status)
	replayed, replayErr := Replay(t.Context(), trace, NewMemoryStore())
	if replayErr != nil || replayed.Status != "succeeded" || len(replayed.Steps) != 3 {
		t.Fatalf("replayed = %+v, error = %v", replayed, replayErr)
	}
	if attempts != 3 {
		t.Fatalf("replay called the executor again: attempts = %d", attempts)
	}
	for i, step := range replayed.Steps {
		recordedStep := state.Steps[i]
		if step.Attempt != i+1 || step.Attempt != recordedStep.Attempt ||
			step.Result.OK != recordedStep.Result.OK || step.Result.Err != recordedStep.Result.Err {
			t.Fatalf("attempt %d: replayed %+v, recorded %+v", i+1, step, recordedStep)
		}
	}
	if replayed.Steps[0].Result.Err != "retry" || replayed.Steps[2].Result.Stdout != "ready" {
		t.Fatalf("replayed steps = %+v", replayed.Steps)
	}
}

func TestReplayReproducesOnFailureBranch(t *testing.T) {
	var visited []string
	registry := NewRegistry()
	if err := registry.RegisterExecutor("fake", executorFunc(func(_ context.Context, step Step, _ map[string]string) (Result, error) {
		visited = append(visited, step.ID)
		if step.ID == "work" {
			return Result{ExitCode: 3, Err: "boom"}, nil
		}
		return Result{OK: true, Stdout: "recovered"}, nil
	})); err != nil {
		t.Fatal(err)
	}
	recorder := NewTraceRecorder()
	engine := &Engine{Registry: registry, Store: NewMemoryStore(), Observer: recorder.Record}
	flow := Flow{ID: "failure-flow", Steps: []Step{
		{ID: "work", Kind: "fake", Retries: 1, OnFailure: "recover"},
		{ID: "recover", Kind: "fake"},
		{ID: "skipped", Kind: "fake"},
	}}
	state, err := engine.Run(t.Context(), flow, nil)
	if err == nil || state.Status != "failed" || !slices.Equal(visited, []string{"work", "work", "recover"}) || len(state.Steps) != 3 {
		t.Fatalf("recorded run: visited = %v, state = %+v, error = %v", visited, state, err)
	}
	// A failed step jumps to its on_failure step, but the run stays failed and the
	// remaining steps are not visited.
	if state.Steps[0].Next != "work" || state.Steps[1].Next != "recover" || state.Steps[2].Next != "" {
		t.Fatalf("recorded next = %q/%q/%q", state.Steps[0].Next, state.Steps[1].Next, state.Steps[2].Next)
	}
	if !strings.Contains(state.Message, `step "work" attempt 2: boom`) {
		t.Fatalf("recorded message = %q", state.Message)
	}

	trace := recordTrace(t, recorder, flow, nil, state.Status)
	visited = nil
	replayed, replayErr := Replay(t.Context(), trace, NewMemoryStore())
	if replayErr == nil || replayed.Status != "failed" || len(replayed.Steps) != 3 {
		t.Fatalf("replayed = %+v, error = %v", replayed, replayErr)
	}
	if len(visited) != 0 {
		t.Fatalf("replay ran the original executor: %v", visited)
	}
	if replayed.Message != state.Message {
		t.Fatalf("replayed message = %q, recorded = %q", replayed.Message, state.Message)
	}
	for i := range state.Steps {
		got, want := replayed.Steps[i], state.Steps[i]
		if got.StepID != want.StepID || got.Attempt != want.Attempt || got.Next != want.Next ||
			got.Result.OK != want.Result.OK || got.Result.ExitCode != want.Result.ExitCode || got.Result.Err != want.Result.Err {
			t.Fatalf("step %d mismatch: replayed %+v, recorded %+v", i+1, got, want)
		}
	}
}

// --- trace paths, schema and empty flows -----------------------------------

func TestReplayHandlesFlowsUpToDefaultMaxSteps(t *testing.T) {
	trace := replayCapacityTrace(defaultMaxSteps)
	state, err := Replay(t.Context(), trace, nil)
	if err != nil || state.Status != "succeeded" || len(state.Steps) != defaultMaxSteps {
		t.Fatalf("state = %+v, error = %v", state, err)
	}
}

func TestWriteTraceCreatesDirectoriesAndOverwrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "deeper", "trace.json")
	// Schema 0 means "current schema".
	first := Trace{Flow: Flow{ID: "first", Steps: []Step{{ID: "a", Kind: "fake"}}}, Steps: []StepResult{{StepID: "a", Result: Result{OK: true}}}}
	if err := WriteTrace(path, first); err != nil {
		t.Fatalf("write trace: %v", err)
	}
	loaded, err := ReadTrace(path)
	if err != nil || loaded.Schema != TraceSchema || loaded.Flow.ID != "first" || len(loaded.Steps) != 1 {
		t.Fatalf("read trace = %+v, error = %v", loaded, err)
	}
	second := Trace{Schema: TraceSchema, Flow: Flow{ID: "second", Steps: []Step{{ID: "b", Kind: "fake"}}}}
	if err := WriteTrace(path, second); err != nil {
		t.Fatalf("overwrite trace: %v", err)
	}
	loaded, err = ReadTrace(path)
	if err != nil || loaded.Flow.ID != "second" {
		t.Fatalf("overwritten trace = %+v, error = %v", loaded, err)
	}
	// The atomic write leaves no temporary file behind.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 || entries[0].Name() != "trace.json" {
		t.Fatalf("trace directory = %v, error = %v", entries, err)
	}
	if err := WriteTrace(filepath.Join(dir, "future.json"), Trace{Schema: TraceSchema + 1, Flow: loaded.Flow}); err == nil {
		t.Fatal("unsupported schema was written")
	}
}

func TestWriteTraceRelativeAndEmptyPath(t *testing.T) {
	t.Chdir(t.TempDir())
	trace := Trace{Flow: Flow{ID: "relative", Steps: []Step{{ID: "a", Kind: "fake"}}}}
	if err := WriteTrace("trace.json", trace); err != nil {
		t.Fatalf("write relative trace: %v", err)
	}
	loaded, err := ReadTrace("trace.json")
	if err != nil || loaded.Flow.ID != "relative" || loaded.Schema != TraceSchema {
		t.Fatalf("read relative trace = %+v, error = %v", loaded, err)
	}
	if err := WriteTrace("", trace); err == nil {
		t.Fatal("empty trace path was accepted")
	}
	// The failed write must leave neither a trace nor a temporary file.
	entries, err := os.ReadDir(".")
	if err != nil || len(entries) != 1 || entries[0].Name() != "trace.json" {
		t.Fatalf("working directory = %v, error = %v", entries, err)
	}
}

func TestReadTraceErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadTrace(filepath.Join(dir, "absent.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing trace error = %v", err)
	}
	malformed := filepath.Join(dir, "malformed.json")
	if err := os.WriteFile(malformed, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTrace(malformed); err == nil {
		t.Fatal("malformed trace accepted")
	}
	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, []byte(`{"schema":1,"flow":{"id":"empty","steps":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTrace(empty); err == nil {
		t.Fatal("trace without flow steps accepted")
	}
}

func TestReplayRejectsInvalidTraces(t *testing.T) {
	steps := []StepResult{{StepID: "a", Attempt: 1, Result: Result{OK: true}}}
	cases := []struct {
		name  string
		trace Trace
	}{
		{"unsupported schema", Trace{Schema: TraceSchema + 1, Flow: Flow{ID: "f", Steps: []Step{{ID: "a", Kind: "fake"}}}, Steps: steps}},
		{"empty flow ID", Trace{Schema: TraceSchema, Flow: Flow{Steps: []Step{{ID: "a", Kind: "fake"}}}, Steps: steps}},
		{"empty flow", Trace{Schema: TraceSchema, Flow: Flow{ID: "f"}, Steps: steps}},
		{"step without kind", Trace{Schema: TraceSchema, Flow: Flow{ID: "f", Steps: []Step{{ID: "a"}}}, Steps: steps}},
		{"process step without program", Trace{Schema: TraceSchema, Flow: Flow{ID: "f", Steps: []Step{{ID: "a", Kind: "process"}}}, Steps: steps}},
		{"artifact step without generator", Trace{Schema: TraceSchema, Flow: Flow{ID: "f", Steps: []Step{{ID: "a", Kind: "artifact"}}}, Steps: steps}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Replay(t.Context(), tc.trace, nil); err == nil {
				t.Fatalf("replay accepted a trace with %s", tc.name)
			}
		})
	}
}

// --- helpers ---------------------------------------------------------------

// recordTrace round-trips a recorded trace through the on-disk format so these
// tests exercise the same path an archived cassette takes.
func recordTrace(t *testing.T, recorder *TraceRecorder, flow Flow, input map[string]string, status string) Trace {
	t.Helper()
	path := filepath.Join(t.TempDir(), "trace.json")
	if err := WriteTrace(path, recorder.Trace(flow, input, status)); err != nil {
		t.Fatalf("write trace: %v", err)
	}
	trace, err := ReadTrace(path)
	if err != nil {
		t.Fatalf("read trace: %v", err)
	}
	return trace
}

func replayCapacityTrace(stepCount int) Trace {
	flow := Flow{ID: "capacity"}
	results := make([]StepResult, 0, stepCount)
	for i := range stepCount {
		id := fmt.Sprintf("step-%d", i+1)
		flow.Steps = append(flow.Steps, Step{ID: id, Kind: "fake"})
		results = append(results, StepResult{StepID: id, Attempt: 1, Result: Result{OK: true, Stdout: id}})
	}
	return Trace{Schema: TraceSchema, Flow: flow, Steps: results}
}
