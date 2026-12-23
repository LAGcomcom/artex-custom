package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/arsenal"
	actool "github.com/Autumn-27/norma/tool"
)

// runToolProbe executes a chain step that names an ARTEX domain tool. It keeps
// the tool's own schema, permissions and working-directory logic in one place:
// the chain only supplies the tool name and an input object, exactly as the
// model would. This is the bridge that lets param_discover, jwt_forge and the
// heavy-tool wrappers participate in chain_run without duplicating their
// argument parsing here.
func (t *ToolSet) runToolProbe(
	ctx context.Context,
	p arsenal.Probe,
	target string,
	vars map[string]string,
	timeout time.Duration,
) (*chainProtocolResult, error) {
	name := strings.TrimSpace(flowProbeValue(target, vars, p.Tool))
	if name == "" {
		return nil, fmt.Errorf("tool probe needs a tool name")
	}
	switch name {
	case "chain_run", "chain_plan", "arsenal_search", "arsenal_record", "arsenal_list":
		return nil, fmt.Errorf("tool probe %q is recursive and not allowed from chain_run", name)
	}
	tool := t.findDomainTool(name)
	if tool == nil {
		return nil, fmt.Errorf("tool probe %q is not a registered ARTEX tool", name)
	}
	raw, err := json.Marshal(expandToolInput(p.ToolInput, target, vars))
	if err != nil {
		return nil, fmt.Errorf("tool probe %q input: %w", name, err)
	}
	runCtx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	res, err := tool.Call(runCtx, raw, &actool.ToolContext{WorkingDir: t.runDirFor(nil)})
	if err != nil {
		return nil, fmt.Errorf("tool probe %q: %w", name, err)
	}
	body := res.Flatten()
	if strings.TrimSpace(body) == "" {
		body = fmt.Sprintf("tool %s returned no text", name)
	}
	out := &chainProtocolResult{Status: 0, Body: body}
	if env, ok := parseToolEnvelope(body); ok {
		out.ExtraVars = env.Vars
	}
	return out, nil
}

// findDomainTool looks up a tool by its stable public name. chain_run executes
// inside a worker, so it must only reach the worker tool set: AllDomainTools
// also contains planner/main tools such as prove_goal and phase_control.
func (t *ToolSet) findDomainTool(name string) actool.CoreTool {
	if t == nil || strings.TrimSpace(name) == "" {
		return nil
	}
	for _, tool := range t.WorkerTools() {
		if tool != nil && tool.Name() == name {
			return tool
		}
	}
	return nil
}

// expandToolInput applies the chain's {{VAR}} substitution to every string in
// a tool input object, keeping the JSON shape intact. Values that are not
// strings are passed through.
func expandToolInput(v any, target string, vars map[string]string) any {
	switch x := v.(type) {
	case string:
		return flowProbeValue(target, vars, x)
	case []string:
		out := make([]any, 0, len(x))
		for _, item := range x {
			out = append(out, flowProbeValue(target, vars, item))
		}
		return out
	case []any:
		out := make([]any, 0, len(x))
		for _, item := range x {
			out = append(out, expandToolInput(item, target, vars))
		}
		return out
	case map[string]string:
		out := make(map[string]any, len(x))
		for k, item := range x {
			out[k] = flowProbeValue(target, vars, item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, item := range x {
			out[k] = expandToolInput(item, target, vars)
		}
		return out
	default:
		return v
	}
}
