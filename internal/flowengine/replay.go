package flowengine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// TraceSchema is the on-disk deterministic trace format version.
const TraceSchema = 1

// Trace is a self-contained recording of one flow run: the exact flow, its
// input variables and every step result in execution order. It is deliberately
// data-only so it can be diffed, archived with a finding, or replayed in CI.
type Trace struct {
	Schema int               `json:"schema"`
	Flow   Flow              `json:"flow"`
	Input  map[string]string `json:"input,omitempty"`
	Steps  []StepResult      `json:"steps"`
	Status string            `json:"status,omitempty"`
	// Meta carries producer-specific context that is not part of the flow
	// semantics (for example the chain status when a chain_run call is turned
	// into a flow trace). Replay ignores it.
	Meta map[string]string `json:"meta,omitempty"`
	// Config records limits when a producer knows them. Replay derives safe
	// limits from the trace itself when this is omitted.
	Config TraceConfig `json:"config,omitempty"`
}

// TraceConfig is an optional record of the producer's Engine limits.
type TraceConfig struct {
	MaxSteps         int  `json:"max_steps,omitempty"`
	MaxExecutions    int  `json:"max_executions,omitempty"`
	AllowMissingVars bool `json:"allow_missing_vars,omitempty"`
}

// TraceRecorder captures StepResults through Engine.Observer. It is safe for
// concurrent use only at the level Engine uses it: one run at a time.
type TraceRecorder struct {
	mu    sync.Mutex
	steps []StepResult
}

func NewTraceRecorder() *TraceRecorder { return &TraceRecorder{} }

// Record implements the Engine observer callback.
func (r *TraceRecorder) Record(record StepResult) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.steps = append(r.steps, cloneStepRecord(record))
	return nil
}

// Steps returns a copy of the recorded step results.
func (r *TraceRecorder) Steps() []StepResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]StepResult, len(r.steps))
	for i := range r.steps {
		out[i] = cloneStepRecord(r.steps[i])
	}
	return out
}

// Trace builds a trace for a completed run.
func (r *TraceRecorder) Trace(flow Flow, input map[string]string, status string) Trace {
	return Trace{Schema: TraceSchema, Flow: flow, Input: cloneStringMap(input), Steps: r.Steps(), Status: status}
}

// WriteTrace writes a trace atomically.
func WriteTrace(path string, trace Trace) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("trace path is empty")
	}
	if trace.Schema == 0 {
		trace.Schema = TraceSchema
	}
	if err := validateTrace(trace); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".flow-trace-*")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp.Name())
		}
	}()
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(trace); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ReadTrace reads and validates a trace.
func ReadTrace(path string) (Trace, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Trace{}, err
	}
	var trace Trace
	if err := json.Unmarshal(raw, &trace); err != nil {
		return Trace{}, err
	}
	if err := validateTrace(trace); err != nil {
		return Trace{}, err
	}
	return trace, nil
}

func validateTrace(trace Trace) error {
	if trace.Schema != TraceSchema {
		return fmt.Errorf("unsupported trace schema %d", trace.Schema)
	}
	if strings.TrimSpace(trace.Flow.ID) == "" {
		return errors.New("trace flow ID is empty")
	}
	if len(trace.Flow.Steps) == 0 {
		return errors.New("trace has no flow steps")
	}
	return nil
}

// Replay runs the recorded flow against the recorded step results. It never
// touches the original executors, so a replay cannot launch a process, open a
// browser or write an artifact by accident. Assertions and variable extraction
// still run through the normal Engine path, which is what makes a trace useful
// for regression tests.
func Replay(ctx context.Context, trace Trace, store RunStore) (*RunState, error) {
	if err := validateTrace(trace); err != nil {
		return nil, err
	}
	reg := NewRegistry()
	seenKind := map[string]bool{}
	for _, step := range trace.Flow.Steps {
		if step.Kind == "" {
			return nil, fmt.Errorf("step %q has no kind", step.ID)
		}
		switch step.Kind {
		case "process":
			if step.Program == "" {
				return nil, fmt.Errorf("process step %q has no program", step.ID)
			}
		case "artifact":
			if step.Generator == "" {
				return nil, fmt.Errorf("artifact step %q has no generator", step.ID)
			}
		}
		if !seenKind[step.Kind] {
			if err := reg.RegisterExecutor(step.Kind, NewReplayExecutor(trace.Steps)); err != nil {
				return nil, err
			}
			seenKind[step.Kind] = true
		}
	}
	maxSteps := trace.Config.MaxSteps
	if maxSteps < defaultMaxSteps {
		maxSteps = defaultMaxSteps
	}
	if maxSteps < len(trace.Flow.Steps) {
		maxSteps = len(trace.Flow.Steps)
	}
	maxExecutions := trace.Config.MaxExecutions
	if maxExecutions < defaultMaxExecutions {
		maxExecutions = defaultMaxExecutions
	}
	if maxExecutions < len(trace.Steps) {
		maxExecutions = len(trace.Steps)
	}
	engine := &Engine{
		Registry:         reg,
		Store:            store,
		MaxSteps:         maxSteps,
		MaxExecutions:    maxExecutions,
		AllowMissingVars: true,
	}
	state, err := engine.Run(ctx, trace.Flow, cloneStringMap(trace.Input))
	if state != nil && trace.Status != "" && state.Status != trace.Status {
		statusErr := fmt.Errorf("replay status %q does not match recorded status %q", state.Status, trace.Status)
		if err != nil {
			return state, errors.Join(err, statusErr)
		}
		return state, statusErr
	}
	return state, err
}

// ReplayExecutor returns recorded results by step ID. Attempts for the same
// step are consumed in order, so a retry on the original run replays as a retry.
type ReplayExecutor struct {
	mu     sync.Mutex
	queues map[string][]Result
}

func NewReplayExecutor(steps []StepResult) *ReplayExecutor {
	e := &ReplayExecutor{queues: map[string][]Result{}}
	for _, s := range steps {
		e.queues[s.StepID] = append(e.queues[s.StepID], cloneResult(s.Result))
	}
	return e
}

// SkipProgramValidation tells the engine that recorded results are resolved by
// step ID; no process or artifact spec needs to exist in the replay registry.
func (*ReplayExecutor) SkipProgramValidation() bool { return true }

func (e *ReplayExecutor) Execute(ctx context.Context, step Step, _ map[string]string) (Result, error) {
	if err := ctx.Err(); err != nil {
		return failResult(Result{ExitCode: -1}, err)
	}
	e.mu.Lock()
	queue := e.queues[step.ID]
	if len(queue) == 0 {
		e.mu.Unlock()
		return failResult(Result{ExitCode: -1}, fmt.Errorf("no recorded result for step %q", step.ID))
	}
	result := cloneResult(queue[0])
	e.queues[step.ID] = queue[1:]
	e.mu.Unlock()
	if !result.OK {
		message := result.Err
		if message == "" {
			message = "recorded step failed"
		}
		return result, errors.New(message)
	}
	return result, nil
}

func cloneStepRecord(record StepResult) StepResult {
	record.Result = cloneResult(record.Result)
	record.Warnings = append([]string(nil), record.Warnings...)
	return record
}

func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
