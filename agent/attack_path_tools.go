package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Attack path tools (campaign layer, part 2). A path turns "what do we own"
// into "what do we still need": steps carry precondition/effect predicates the
// planner can check against attack state before dispatching an intent. Paths are
// persisted, so a cross-round chain survives planner sessions and restarts.

func (t *ToolSet) attackPathStore() (*db.AttackPathStore, error) {
	if t.ts == nil {
		return nil, fmt.Errorf("attack paths are not enabled: task store is not initialized")
	}
	taskID := t.taskID
	if taskID <= 0 {
		var err error
		taskID, err = t.ts.TaskID()
		if err != nil || taskID <= 0 {
			return nil, fmt.Errorf("attack paths are only available inside a task")
		}
		t.taskID = taskID
	}
	return t.ts.AttackPaths(taskID), nil
}

func (t *ToolSet) createAttackPath() actool.CoreTool {
	stepSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"title":         str("short step title"),
			"action":        str("concrete action to execute, including the target and the proof expected"),
			"preconditions": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "entity:<key> or finding:<vulnclass> predicates that must already hold; empty means executable now"},
			"effects":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "entity keys this step should produce when it succeeds; used to judge done"},
			"notes":         str("optional planning note"),
		},
		"required": []any{"title", "action"},
	}
	return t.writeExpTool("create_attack_path",
		"Create a persisted campaign path when the task has an unmet goal and no active path covers the next move. Work backwards from the objective: what must be true, and which step obtains it? Create 1-3 paths with different mechanisms, not a laundry list. Each step has preconditions (entity:<key> or finding:<vulnclass>) and effects (entity keys it should produce); a step with no preconditions is executable now. The planner dispatches only the earliest step whose preconditions hold.",
		obj(map[string]any{
			"name":       str("short path name, e.g. 'SSRF to internal admin'"),
			"objective":  str("the goal or sub-goal this path is trying to reach"),
			"goal_id":    idp("optional goal node id this path serves"),
			"priority":   intp("priority (higher first, default 0)"),
			"confidence": map[string]any{"type": "string", "enum": []string{"observed", "inferred"}, "description": "how well the path is supported by current evidence (default inferred)"},
			"notes":      str("optional path note"),
			"steps":      map[string]any{"type": "array", "items": stepSchema, "description": "ordered steps, 1-10"},
		}, "name", "objective", "steps"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a db.AttackPathInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			store, err := t.attackPathStore()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			p, err := store.Create(ctx, a)
			if err != nil {
				return actool.Errorf("create_attack_path failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"path": attackPathView(p, t.attackPathState(ctx), t.attackPathFindings(ctx))})
		})
}

func (t *ToolSet) listAttackPaths() actool.CoreTool {
	return t.readExpTool("list_attack_paths",
		"List this task's persisted attack paths with per-step status, readiness and missing preconditions. Read it before choosing intents: dispatch the earliest ready step of the highest-priority active path, not a fresh scan. A step is ready only when its preconditions hold in attack state and all earlier steps are done or skipped.",
		obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			return jsonResult(map[string]any{"paths": t.attackPathOverview(ctx)})
		})
}

func (t *ToolSet) updateAttackStep() actool.CoreTool {
	return t.writeExpTool("update_attack_step",
		"Update one attack-path step after a worker returns: mark it running when its intent is dispatched, done when its effects are visible in attack_state (pass the evidence node id), failed when evidence refutes it, or skipped when it is no longer on the path. Do not mark a step done from hope: an unverified step keeps the path blocked.",
		obj(map[string]any{
			"step_id":          idp("attack step id"),
			"status":           map[string]any{"type": "string", "enum": []string{"pending", "ready", "running", "done", "failed", "skipped"}},
			"intent_id":        idp("optional intent node id executing this step"),
			"evidence_node_id": idp("optional fact/finding node id proving the step's effect"),
			"notes":            str("optional note (empty keeps the existing note)"),
		}, "step_id", "status"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				StepID         json.RawMessage `json:"step_id"`
				Status         string          `json:"status"`
				IntentID       json.RawMessage `json:"intent_id"`
				EvidenceNodeID json.RawMessage `json:"evidence_node_id"`
				Notes          string          `json:"notes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			stepID := pid(a.StepID)
			if stepID == 0 {
				return actool.Errorf("step_id is required"), nil
			}
			var intentID, evidenceID *int64
			if v := pid(a.IntentID); v > 0 {
				intentID = &v
			}
			if v := pid(a.EvidenceNodeID); v > 0 {
				evidenceID = &v
			}
			store, err := t.attackPathStore()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := store.UpdateStep(ctx, stepID, a.Status, intentID, evidenceID, a.Notes); err != nil {
				return actool.Errorf("update_attack_step failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"step_id": stepID, "status": a.Status, "paths": t.attackPathOverview(ctx)})
		})
}

func (t *ToolSet) updateAttackPath() actool.CoreTool {
	return t.writeExpTool("update_attack_path",
		"Mark a whole attack path achieved (its objective goal was proven), abandoned (a precondition proved unreachable), or active again after new evidence. Keep the reason in notes when abandoning so a later round does not recreate the same dead end.",
		obj(map[string]any{
			"path_id": idp("attack path id"),
			"status":  map[string]any{"type": "string", "enum": []string{"active", "achieved", "abandoned"}},
			"notes":   str("optional note, required in practice when abandoning: why the path is dead"),
		}, "path_id", "status"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				PathID json.RawMessage `json:"path_id"`
				Status string          `json:"status"`
				Notes  string          `json:"notes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			pathID := pid(a.PathID)
			if pathID == 0 {
				return actool.Errorf("path_id is required"), nil
			}
			store, err := t.attackPathStore()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := store.SetStatus(ctx, pathID, a.Status, a.Notes); err != nil {
				return actool.Errorf("update_attack_path failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"path_id": pathID, "status": a.Status})
		})
}

func (t *ToolSet) attackPathState(ctx context.Context) *db.AttackOverview {
	if t.ts == nil || t.taskID <= 0 {
		return nil
	}
	o, err := t.ts.AttackState(t.taskID).Overview(ctx)
	if err != nil {
		return nil
	}
	return o
}

func (t *ToolSet) attackPathFindings(ctx context.Context) []*db.Node {
	if t.ts == nil {
		return nil
	}
	findings, _, err := t.ts.ListByKindPage(db.KindFinding, 0, 1000)
	if err != nil {
		return nil
	}
	return findings
}

// attackPathOverview renders paths with readiness computed against the current
// attack state. The planner receives this block every round; list_attack_paths
// returns the same structure on demand.
func (t *ToolSet) attackPathOverview(ctx context.Context) []map[string]any {
	store, err := t.attackPathStore()
	if err != nil {
		return nil
	}
	// Delegate the readiness judgement to the same renderer the console uses
	// (AttackPathViews), so the planner and the task detail page cannot disagree
	// about whether a step is executable.
	paths, err := store.List(ctx)
	if err != nil || len(paths) == 0 {
		return nil
	}
	state := t.attackPathState(ctx)
	findings := t.attackPathFindings(ctx)
	out := make([]map[string]any, 0, len(paths))
	for i := range paths {
		out = append(out, attackPathView(&paths[i], state, findings))
	}
	return out
}

func attackPathView(p *db.AttackPath, state *db.AttackOverview, findings []*db.Node) map[string]any {
	if p == nil {
		return nil
	}
	steps := make([]map[string]any, 0, len(p.Steps))
	previousOpen := false
	var nextID int64
	for _, st := range p.Steps {
		item := map[string]any{
			"id":            st.ID,
			"seq":           st.Seq,
			"title":         st.Title,
			"action":        st.Action,
			"status":        st.Status,
			"preconditions": st.Preconditions,
			"effects":       st.Effects,
		}
		if st.IntentID != nil {
			item["intent_id"] = *st.IntentID
		}
		ready := false
		if st.Status == "pending" || st.Status == "ready" {
			ok, missing := evalAttackPredicates(st.Preconditions, state, findings)
			if len(missing) > 0 {
				item["missing"] = missing
			}
			ready = ok && !previousOpen
			if ready && nextID == 0 {
				nextID = st.ID
			}
		}
		item["ready"] = ready
		if st.Status != "done" && st.Status != "skipped" {
			previousOpen = true
		}
		steps = append(steps, item)
	}
	out := map[string]any{
		"id":        p.ID,
		"name":      p.Name,
		"objective": p.Objective,
		"status":    p.Status,
		"priority":  p.Priority,
		"steps":     steps,
	}
	if p.GoalID != nil {
		out["goal_id"] = *p.GoalID
	}
	if p.Notes != "" {
		out["notes"] = p.Notes
	}
	if nextID > 0 {
		out["next_step_id"] = nextID
	}
	return out
}

// evalAttackPredicates evaluates the small path predicate language:
//   - entity:<key>            attack state owns exactly that entity key
//   - finding:<vulnclass>     a confirmed, non-blocked finding of that class exists
//
// Unknown predicates fail closed and are reported in missing.
func evalAttackPredicates(preds []string, state *db.AttackOverview, findings []*db.Node) (bool, []string) {
	missing := []string{}
	for _, raw := range preds {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		switch {
		case strings.HasPrefix(strings.ToLower(p), "entity:"):
			key := strings.TrimSpace(p[len("entity:"):])
			if !state.HasKey(key) {
				missing = append(missing, p)
			}
		case strings.HasPrefix(strings.ToLower(p), "finding:"):
			class := strings.ToLower(strings.TrimSpace(p[len("finding:"):]))
			found := false
			for _, f := range findings {
				var fp map[string]any
				_ = json.Unmarshal(f.Payload, &fp)
				vc, _ := fp["vulnclass"].(string)
				sum, _ := fp["summary"].(string)
				if classifyFindingVulnClass(vc, sum) == class && !findingTriageBlocksGoal(findingPayloadStatus(f)) {
					found = true
					break
				}
			}
			if !found {
				missing = append(missing, p)
			}
		default:
			missing = append(missing, "unknown predicate: "+p)
		}
	}
	return len(missing) == 0, missing
}
