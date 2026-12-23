package flowengine

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultMaxSteps      = 200
	defaultMaxExecutions = 1000
	defaultTimeout       = 30 * time.Second
	maxTimeout           = 5 * time.Minute
)

var variablePattern = regexp.MustCompile(`\$\{([^{}]+)\}`)

type Engine struct {
	Registry         *Registry
	Store            RunStore
	MaxSteps         int
	MaxExecutions    int
	AllowMissingVars bool
	// Observer receives every completed attempt after it is saved to the run
	// state. It is how TraceRecorder captures a reproducible cassette without
	// teaching the executor about persistence.
	Observer func(StepResult) error
}

func New(registry *Registry, store RunStore) *Engine {
	if registry == nil {
		registry = NewRegistry()
	}
	// Existing registrations take precedence over the built-ins.
	_ = registry.RegisterExecutor("process", NewProcessExecutor(registry))
	_ = registry.RegisterExecutor("artifact", NewArtifactExecutor(registry, ""))
	_ = registry.RegisterExecutor("browser", NewBrowserExecutor(CLIBrowserRunner{}))
	if isNil(store) {
		store = NewMemoryStore()
	}
	return &Engine{Registry: registry, Store: store, MaxSteps: defaultMaxSteps, MaxExecutions: defaultMaxExecutions}
}

type preparedStep struct {
	executor    Executor
	assertions  []preparedAssertion
	extractions []extraction
}

type preparedAssertion struct {
	Assertion
	pattern  *regexp.Regexp
	exitCode int
}

type extraction struct {
	name    string
	pattern *regexp.Regexp
}

func (e *Engine) Validate(flow Flow) error {
	_, _, err := e.prepare(flow)
	return err
}

func (e *Engine) prepare(flow Flow) ([]preparedStep, map[string]int, error) {
	if strings.TrimSpace(flow.ID) == "" {
		return nil, nil, fmt.Errorf("%w: flow ID is empty", ErrInvalidFlow)
	}
	if e.Registry == nil {
		return nil, nil, fmt.Errorf("%w: registry is nil", ErrInvalidFlow)
	}
	limit := e.MaxSteps
	if limit <= 0 {
		limit = defaultMaxSteps
	}
	if len(flow.Steps) == 0 || len(flow.Steps) > limit {
		return nil, nil, fmt.Errorf("%w: got %d steps, expected 1 to %d", ErrInvalidFlow, len(flow.Steps), limit)
	}
	indexes := make(map[string]int, len(flow.Steps))
	for i, step := range flow.Steps {
		if strings.TrimSpace(step.ID) == "" {
			return nil, nil, fmt.Errorf("%w: step %d has an empty ID", ErrInvalidFlow, i+1)
		}
		if _, exists := indexes[step.ID]; exists {
			return nil, nil, fmt.Errorf("%w: duplicate step ID %q", ErrInvalidFlow, step.ID)
		}
		indexes[step.ID] = i
	}
	prepared := make([]preparedStep, len(flow.Steps))
	for i, step := range flow.Steps {
		plan, err := e.prepareStep(step, indexes)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: step %q: %w", ErrInvalidFlow, step.ID, err)
		}
		prepared[i] = plan
	}
	return prepared, indexes, nil
}

func (e *Engine) prepareStep(step Step, indexes map[string]int) (preparedStep, error) {
	var plan preparedStep
	var err error
	plan.executor, err = e.Registry.LookupExecutor(step.Kind)
	if err != nil {
		return plan, err
	}
	if step.TimeoutMS < 0 || step.Retries < 0 {
		return plan, fmt.Errorf("timeout_ms and retries must be non-negative")
	}
	if step.Next != "" {
		if _, exists := indexes[step.Next]; !exists {
			return plan, fmt.Errorf("next step %q does not exist", step.Next)
		}
	}
	if step.OnFailure != "" {
		if _, exists := indexes[step.OnFailure]; !exists {
			return plan, fmt.Errorf("on_failure step %q does not exist", step.OnFailure)
		}
	}
	// Replay executors consume recorded results by step ID; they do not resolve
	// or launch a program/generator, so the registry's path checks must not run
	// for them. The normal executors keep the fail-closed lookup.
	skipProgramCheck := false
	if bypass, ok := plan.executor.(interface{ SkipProgramValidation() bool }); ok {
		skipProgramCheck = bypass.SkipProgramValidation()
	}
	if !skipProgramCheck {
		switch step.Kind {
		case "process":
			_, err = e.Registry.LookupProgram(step.Program)
		case "artifact":
			_, err = e.Registry.LookupGenerator(step.Generator)
		}
		if err != nil {
			return plan, err
		}
	}
	for i, assertion := range step.Assert {
		compiled, err := prepareAssertion(assertion)
		if err != nil {
			return plan, fmt.Errorf("assertion %d: %w", i+1, err)
		}
		plan.assertions = append(plan.assertions, compiled)
	}
	names := make([]string, 0, len(step.Extract))
	for name := range step.Extract {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		pattern, err := regexp.Compile(step.Extract[name])
		if err != nil {
			return plan, fmt.Errorf("extract %q: %w", name, err)
		}
		if name == "" || pattern.NumSubexp() != 1 {
			return plan, fmt.Errorf("extraction requires a variable name and exactly one capture group (%q)", name)
		}
		plan.extractions = append(plan.extractions, extraction{name, pattern})
	}
	return plan, nil
}

func prepareAssertion(assertion Assertion) (preparedAssertion, error) {
	compiled := preparedAssertion{Assertion: assertion}
	var err error
	switch assertion.Type {
	case "exit_code":
		compiled.exitCode, err = strconv.Atoi(assertion.Value)
		if err != nil {
			return compiled, fmt.Errorf("invalid exit code %q: %w", assertion.Value, err)
		}
		return compiled, nil
	case "equals", "contains", "regex":
		switch assertion.Field {
		case "stdout", "stderr", "exit_code":
		default:
			name, hasPrefix := strings.CutPrefix(assertion.Field, "value:")
			if !hasPrefix || name == "" {
				return compiled, fmt.Errorf("unknown field %q", assertion.Field)
			}
		}
		if assertion.Type == "regex" {
			compiled.pattern, err = regexp.Compile(assertion.Value)
		}
		return compiled, err
	default:
		return compiled, fmt.Errorf("unknown type %q", assertion.Type)
	}
}

func (a preparedAssertion) check(result Result) error {
	if a.Type == "exit_code" {
		if result.ExitCode == a.exitCode {
			return nil
		}
		return fmt.Errorf("exit_code is %d, expected %d", result.ExitCode, a.exitCode)
	}
	var value string
	switch a.Field {
	case "stdout":
		value = result.Stdout
	case "stderr":
		value = result.Stderr
	case "exit_code":
		value = strconv.Itoa(result.ExitCode)
	default:
		name := strings.TrimPrefix(a.Field, "value:")
		var exists bool
		value, exists = result.Values[name]
		if !exists {
			return fmt.Errorf("result field %q is missing", a.Field)
		}
	}
	matched := false
	switch a.Type {
	case "equals":
		matched = value == a.Value
	case "contains":
		matched = strings.Contains(value, a.Value)
	case "regex":
		matched = a.pattern.MatchString(value)
	}
	if !matched {
		return fmt.Errorf("%s assertion failed for %q", a.Type, a.Field)
	}
	return nil
}

func (e *Engine) Run(ctx context.Context, flow Flow, input map[string]string) (*RunState, error) {
	prepared, indexes, err := e.prepare(flow)
	if err != nil {
		return nil, err
	}
	store := e.Store
	if isNil(store) {
		store = NewMemoryStore()
	}
	vars := maps.Clone(input)
	if vars == nil {
		vars = make(map[string]string)
	}
	state := &RunState{RunID: rand.Text(), FlowID: flow.ID, Vars: vars, Status: "running"}
	// Persist attempt and final records even after the caller cancels the run.
	saveCtx := context.WithoutCancel(ctx)
	runErr := e.runSteps(ctx, saveCtx, store, state, flow, prepared, indexes)
	state.Status = "succeeded"
	if cancelErr := ctx.Err(); cancelErr != nil {
		state.Status = "cancelled"
		if !errors.Is(runErr, cancelErr) {
			runErr = errors.Join(runErr, cancelErr)
		}
	} else if runErr != nil {
		state.Status = "failed"
	}
	if runErr != nil {
		state.Message = runErr.Error()
	}
	if err := store.SaveRun(saveCtx, state); err != nil {
		runErr = errors.Join(runErr, fmt.Errorf("save final run: %w", err))
		if state.Status == "succeeded" {
			state.Status = "failed"
		}
		state.Message = runErr.Error()
	}
	return state, runErr
}

func (e *Engine) runSteps(ctx, saveCtx context.Context, store RunStore, state *RunState, flow Flow, prepared []preparedStep, indexes map[string]int) error {
	limit := e.MaxExecutions
	if limit <= 0 {
		limit = defaultMaxExecutions
	}
	index, attempt := 0, 1
	var flowErr error
	for index < len(flow.Steps) {
		if err := ctx.Err(); err != nil {
			return errors.Join(flowErr, err)
		}
		if len(state.Steps) >= limit {
			return errors.Join(flowErr, fmt.Errorf("%w (%d)", ErrExecutionLimit, limit))
		}
		step := flow.Steps[index]
		if err := store.SaveRun(saveCtx, state); err != nil {
			return errors.Join(flowErr, fmt.Errorf("save before step %q: %w", step.ID, err))
		}
		if err := ctx.Err(); err != nil {
			return errors.Join(flowErr, err)
		}
		record, err := e.runAttempt(ctx, step, prepared[index], state.Vars, attempt)
		next, nextAttempt := len(flow.Steps), 1
		switch {
		case ctx.Err() != nil:
			flowErr = errors.Join(flowErr, fmt.Errorf("step %q attempt %d: %w", step.ID, attempt, ctx.Err()))
		case err != nil && attempt <= step.Retries:
			next, nextAttempt = index, attempt+1
		case err != nil:
			flowErr = errors.Join(flowErr, fmt.Errorf("step %q attempt %d: %w", step.ID, attempt, err))
			if step.OnFailure != "" {
				next = indexes[step.OnFailure]
			}
		case step.Next != "":
			next = indexes[step.Next]
		case flowErr == nil:
			next = index + 1
		}
		if next < len(flow.Steps) {
			record.Next = flow.Steps[next].ID
		}
		state.Steps = append(state.Steps, record)
		if err := store.SaveRun(saveCtx, state); err != nil {
			return errors.Join(flowErr, fmt.Errorf("save after step %q attempt %d: %w", step.ID, attempt, err))
		}
		if e.Observer != nil {
			if err := e.Observer(cloneStepRecord(record)); err != nil {
				return errors.Join(flowErr, fmt.Errorf("observe step %q attempt %d: %w", step.ID, attempt, err))
			}
		}
		index, attempt = next, nextAttempt
	}
	return flowErr
}

func (e *Engine) runAttempt(ctx context.Context, step Step, plan preparedStep, vars map[string]string, attempt int) (StepResult, error) {
	record := StepResult{StepID: step.ID, Attempt: attempt, StartedAt: time.Now()}
	timeout := defaultTimeout
	if step.TimeoutMS > 0 {
		timeout = time.Duration(min(int(maxTimeout/time.Millisecond), step.TimeoutMS)) * time.Millisecond
	}
	stepCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resolved, err := e.resolveStep(step, vars)
	var result Result
	if err == nil && stepCtx.Err() == nil {
		result, err = plan.executor.Execute(stepCtx, resolved, maps.Clone(vars))
	}
	if len(result.Stdout) > outputLimit {
		result.Stdout = strings.Clone(result.Stdout[:outputLimit])
		result.Truncated = true
	}
	if len(result.Stderr) > outputLimit {
		result.Stderr = strings.Clone(result.Stderr[:outputLimit])
		result.Truncated = true
	}
	if contextErr := stepCtx.Err(); contextErr != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		} else if !errors.Is(err, context.DeadlineExceeded) {
			err = fmt.Errorf("step timed out after %s: %w", timeout, contextErr)
		}
	}
	if err == nil && !result.OK {
		message := result.Err
		if message == "" {
			message = "executor reported failure"
		}
		err = errors.New(message)
	}
	if err == nil {
		for i, assertion := range plan.assertions {
			if err = assertion.check(result); err != nil {
				err = fmt.Errorf("assertion %d: %w", i+1, err)
				break
			}
		}
	}
	if err != nil {
		result, _ = failResult(result, err)
	} else {
		maps.Copy(vars, result.Values)
		for _, extraction := range plan.extractions {
			match := extraction.pattern.FindStringSubmatchIndex(result.Stdout)
			if match == nil || match[2] < 0 {
				record.Warnings = append(record.Warnings, fmt.Sprintf("extract %q: no capture in stdout", extraction.name))
				continue
			}
			vars[extraction.name] = result.Stdout[match[2]:match[3]]
		}
	}
	if result.Truncated {
		record.Warnings = append(record.Warnings, "executor output was truncated")
	}
	record.Result = cloneResult(result)
	record.DurationMS = time.Since(record.StartedAt).Milliseconds()
	return record, err
}

func (e *Engine) resolveStep(step Step, vars map[string]string) (Step, error) {
	var missing error
	replace := func(value string) string {
		return variablePattern.ReplaceAllStringFunc(value, func(reference string) string {
			name := reference[2 : len(reference)-1]
			if replacement, exists := vars[name]; exists {
				return replacement
			}
			if !e.AllowMissingVars && missing == nil {
				missing = fmt.Errorf("%w %q", ErrMissingVariable, name)
			}
			return reference
		})
	}
	if step.Args != nil {
		args := make([]string, len(step.Args))
		for i, arg := range step.Args {
			args[i] = replace(arg)
		}
		step.Args = args
	}
	if step.Input != nil {
		step.Input = replaceInput(step.Input, replace).(map[string]any)
	}
	if step.Kind == "browser" {
		step.Script = replace(step.Script)
	}
	step.Assert = slices.Clone(step.Assert)
	step.Extract = maps.Clone(step.Extract)
	return step, missing
}

func replaceInput(input any, replace func(string) string) any {
	switch value := input.(type) {
	case string:
		return replace(value)
	case map[string]any:
		copy := make(map[string]any, len(value))
		for key, item := range value {
			copy[key] = replaceInput(item, replace)
		}
		return copy
	case []any:
		copy := make([]any, len(value))
		for i, item := range value {
			copy[i] = replaceInput(item, replace)
		}
		return copy
	case []string:
		copy := make([]string, len(value))
		for i, item := range value {
			copy[i] = replace(item)
		}
		return copy
	case map[string]string:
		copy := make(map[string]string, len(value))
		for key, item := range value {
			copy[key] = replace(item)
		}
		return copy
	default:
		return value
	}
}
