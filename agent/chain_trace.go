package agent

// Persist each chain_run call as a flowengine trace, and replay it without
// touching the network, a process, a browser or an artifact generator. The
// trace is deliberately stored below the task work directory: it is task data,
// not a public artifact, and chain_replay only resolves IDs inside that tree.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/arsenal"
	"github.com/Autumn-27/artex/internal/flowengine"
	actool "github.com/Autumn-27/norma/tool"
)

// SetTraceDir overrides where chain_run writes traces. Workers set it to their
// run directory; tests and planner runs can leave it empty to use the task
// directory default.
func (t *ToolSet) SetTraceDir(dir string) { t.traceDir = dir }

func (t *ToolSet) chainTraceDir() string {
	if t == nil {
		return ""
	}
	if t.traceDir != "" {
		return filepath.Clean(t.traceDir)
	}
	if t.workBase == "" || t.taskID <= 0 {
		return ""
	}
	return filepath.Join(t.workBase, "tasks", strconv.FormatInt(t.taskID, 10), "traces")
}

// recordChainTrace converts the executed portion of a chain_run call into a
// flowengine Trace and writes it atomically. A trace failure must never turn a
// successful probe into a failed chain call, so the error is returned in the
// response metadata instead of being raised.
func (t *ToolSet) recordChainTrace(plan arsenal.Chain, target string, fromStep int, chainStatus, reason string, ran []map[string]any, vars map[string]string) map[string]any {
	if t == nil || len(ran) == 0 {
		return nil
	}
	dir := t.chainTraceDir()
	if dir == "" {
		return nil
	}
	recorder := flowengine.NewTraceRecorder()
	flow := flowengine.Flow{ID: "chain:" + plan.ID}
	for _, item := range ran {
		stepNo := chainTraceInt(item["step"])
		if stepNo < 1 || stepNo > len(plan.Steps) {
			continue
		}
		s := plan.Steps[stepNo-1]
		if s.Probe == nil {
			continue
		}
		step := chainTraceStep(stepNo, s, target, vars)
		record := chainTraceResult(step.ID, item)
		if err := recorder.Record(record); err != nil {
			return map[string]any{"error": err.Error()}
		}
		flow.Steps = append(flow.Steps, step)
	}
	if len(flow.Steps) == 0 {
		return nil
	}
	traceStatus := "succeeded"
	for _, step := range recorder.Steps() {
		if !step.Result.OK {
			traceStatus = "failed"
			break
		}
	}
	trace := recorder.Trace(flow, redactTraceVars(vars), traceStatus)
	trace.Meta = map[string]string{
		"chain_id":     plan.ID,
		"target":       target,
		"chain_status": chainStatus,
		"from_step":    strconv.Itoa(fromStep),
	}
	if reason != "" {
		trace.Meta["reason"] = reason
	}
	id := sanitizeTraceID(plan.ID) + "-" + time.Now().UTC().Format("20060102T150405.000000000Z")
	path := filepath.Join(dir, id+".trace.json")
	if err := flowengine.WriteTrace(path, trace); err != nil {
		return map[string]any{"id": id, "error": err.Error()}
	}
	rel := path
	if t.workBase != "" {
		if r, err := filepath.Rel(t.workBase, path); err == nil {
			rel = r
		}
	}
	return map[string]any{
		"id":           id,
		"path":         filepath.ToSlash(rel),
		"status":       traceStatus,
		"steps":        len(trace.Steps),
		"chain_status": chainStatus,
	}
}

func chainTraceStep(stepNo int, s arsenal.Step, target string, vars map[string]string) flowengine.Step {
	p := s.Probe
	kind := "chain_" + p.ProtocolName()
	step := flowengine.Step{
		ID:    fmt.Sprintf("chain-step-%d", stepNo),
		Name:  s.Do,
		Kind:  kind,
		Input: map[string]any{"protocol": p.ProtocolName(), "do": s.Do, "request": s.Request, "expect": s.Expect},
	}
	switch p.ProtocolName() {
	case "command":
		program := flowProbeValue(target, vars, p.Command)
		if strings.TrimSpace(program) == "" {
			step.Kind = "chain_command"
			break
		}
		step.Kind = "process"
		step.Program = program
	case "artifact":
		step.Kind = "artifact"
		step.Generator = strings.TrimSpace(p.Generator)
		if step.Generator == "" {
			step.Generator = "text"
		}
	case "browser":
		step.Kind = "browser"
		step.Script = flowProbeValue(target, vars, p.Script)
	}
	return step
}

func redactTraceVars(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for key, value := range in {
		upper := strings.ToUpper(key)
		switch {
		case strings.Contains(upper, "PASS"),
			strings.Contains(upper, "SECRET"),
			strings.Contains(upper, "TOKEN"),
			strings.Contains(upper, "AUTH"),
			strings.Contains(upper, "KEY"):
			out[key] = "[redacted]"
		default:
			out[key] = value
		}
	}
	return out
}

func chainTraceResult(stepID string, item map[string]any) flowengine.StepResult {
	ok, _ := item["ok"].(bool)
	result := flowengine.Result{OK: ok, ExitCode: 0}
	if !ok {
		result.ExitCode = 1
		if msg := chainTraceString(item["error"]); msg != "" {
			result.Err = msg
		} else {
			result.Err = "recorded step did not meet its expectation"
		}
	}
	result.Stdout = chainTraceString(item["preview"])
	result.Values = map[string]string{}
	for _, key := range []string{"protocol", "status", "url", "address"} {
		if value := chainTraceString(item[key]); value != "" {
			result.Values[key] = value
		}
	}
	duration := chainTraceInt64(item["duration_ms"])
	return flowengine.StepResult{
		StepID:     stepID,
		Attempt:    1,
		Result:     result,
		StartedAt:  time.Now().Add(-time.Duration(duration) * time.Millisecond),
		DurationMS: duration,
	}
}

func chainTraceString(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	default:
		return fmt.Sprint(v)
	}
}

func chainTraceInt(value any) int {
	switch v := value.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	default:
		return 0
	}
}

func chainTraceInt64(value any) int64 {
	switch v := value.(type) {
	case int:
		return int64(v)
	case int64:
		return v
	case float64:
		return int64(v)
	default:
		return 0
	}
}

func sanitizeTraceID(id string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
			lastDash = r == '-'
			continue
		}
		if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "chain"
	}
	return out
}

func (t *ToolSet) resolveChainTracePath(traceID string) (string, error) {
	traceID = strings.TrimSpace(traceID)
	traceID = strings.TrimSuffix(traceID, ".trace.json")
	if traceID == "" {
		return "", errors.New("trace_id is required")
	}
	if filepath.Base(traceID) != traceID || traceID == "." || traceID == ".." {
		return "", errors.New("invalid trace_id: path separators are not allowed")
	}
	dir := t.chainTraceDir()
	if dir == "" {
		return "", errors.New("trace directory is not configured for this run")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	path := filepath.Join(absDir, traceID+".trace.json")
	rel, err := filepath.Rel(absDir, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("trace path escapes the trace directory")
	}
	return path, nil
}

func (t *ToolSet) chainReplay() actool.CoreTool {
	return readTool(
		"chain_replay",
		"Replay a trace written by chain_run without sending any request or starting any process/browser. Use it to re-check the recorded step order and pass/fail outcomes after a plan change or to verify that an archived trace is still internally consistent. Returns {ok, trace_id, flow_id, status, steps, vars, error?}; status is succeeded or failed, exactly as replay computed it.",
		obj(map[string]any{
			"trace_id": str("the trace id returned by chain_run in trace.id"),
		}, "trace_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TraceID string `json:"trace_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			path, err := t.resolveChainTracePath(a.TraceID)
			if err != nil {
				return actool.Errorf("chain_replay: " + err.Error()), nil
			}
			trace, err := flowengine.ReadTrace(path)
			if err != nil {
				return jsonResult(map[string]any{"ok": false, "trace_id": a.TraceID, "error": err.Error()})
			}
			state, replayErr := flowengine.Replay(ctx, trace, flowengine.NewMemoryStore())
			out := map[string]any{"ok": replayErr == nil, "trace_id": a.TraceID, "flow_id": trace.Flow.ID}
			if state != nil {
				out["status"] = state.Status
				out["steps"] = len(state.Steps)
				out["vars"] = state.Vars
			}
			if replayErr != nil {
				out["error"] = replayErr.Error()
			}
			return jsonResult(out)
		},
	)
}
