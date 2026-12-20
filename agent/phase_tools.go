package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// phase_control is the only way the phases move. It is given to the planner and
// the human-facing main agent, never to a worker: a worker executes one intent,
// it does not decide that the engagement has entered a new stage.
//
// Every call writes a fact node, so the transition is in the graph and in the
// report trail — not only in task_phases.

func (t *ToolSet) phaseControl() actool.CoreTool {
	return t.writeExpTool("phase_control",
		"Move this task through its six phases (recon → surface → vuln → exploit → post → report). action=advance moves to the next phase and checks the current phase's gate first; action=skip marks a phase skipped (post with no foothold, report with nothing to report); action=reopen puts a phase back to active. The gate lists what is missing; force=true with a reason overrides it and is recorded. Read the current phase from graph_overview's phase block before calling.",
		obj(map[string]any{
			"action":   map[string]any{"type": "string", "enum": []string{"advance", "skip", "reopen"}, "description": "transition to perform"},
			"phase":    str("target phase (advance: the phase to enter; skip/reopen: the phase to skip or reopen)"),
			"reason":   str("why this transition is correct; required for skip/reopen and for a forced advance"),
			"evidence": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "optional node ids that justify the transition (findings/facts)"},
			"force":    map[string]any{"type": "boolean", "description": "advance despite an unsatisfied gate; requires a reason and is recorded"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action   string  `json:"action"`
				Phase    string  `json:"phase"`
				Reason   string  `json:"reason"`
				Evidence []int64 `json:"evidence"`
				Force    bool    `json:"force"`
			}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &a)
			}
			taskID := t.phaseTaskID()
			if taskID <= 0 || t.ts == nil {
				return actool.Errorf("phase_control is only available inside a task"), nil
			}
			if err := t.ts.SeedTaskPhases(taskID); err != nil {
				return actool.Errorf("phase_control: seed phases: " + err.Error()), nil
			}
			// Every action names a phase except "advance" without a target (the
			// successor is implied); validate the name here so a typo is a clear
			// error instead of a silent no-op deep in the store.
			if a.Action != "advance" && strings.TrimSpace(a.Phase) == "" {
				return actool.Errorf("phase_control " + a.Action + " requires a phase"), nil
			}
			if a.Phase != "" && !db.IsValidTaskPhase(a.Phase) {
				return actool.Errorf("phase_control: unknown phase " + a.Phase + " (want one of " + strings.Join(db.TaskPhaseOrder, ", ") + ")"), nil
			}
			switch a.Action {
			case "advance":
				return t.phaseAdvance(ctx, taskID, a.Phase, a.Reason, a.Evidence, a.Force)
			case "skip":
				if strings.TrimSpace(a.Reason) == "" {
					return actool.Errorf("phase_control skip requires a reason"), nil
				}
				terminal, err := t.ts.SkipTaskPhase(taskID, a.Phase, a.Reason)
				if err != nil {
					return actool.Errorf("phase_control skip: " + err.Error()), nil
				}
				t.recordPhaseFact(taskID, "skipped "+a.Phase, a.Reason, a.Evidence)
				// A skip that leaves no active phase is a finished spine: say so,
				// because every later phase_control call will report "no active
				// phase" and the agent must not read that as a bug.
				return jsonResult(map[string]any{
					"ok": true, "action": "skip", "phase": a.Phase, "reason": a.Reason,
					"terminal": terminal,
					"hint":     terminalHint(terminal),
				})
			case "reopen":
				if strings.TrimSpace(a.Reason) == "" {
					return actool.Errorf("phase_control reopen requires a reason"), nil
				}
				if err := t.ts.ReopenTaskPhase(taskID, a.Phase, a.Reason); err != nil {
					return actool.Errorf("phase_control reopen: " + err.Error()), nil
				}
				t.recordPhaseFact(taskID, "reopened "+a.Phase, a.Reason, a.Evidence)
				return jsonResult(map[string]any{"ok": true, "action": "reopen", "phase": a.Phase, "reason": a.Reason})
			default:
				return actool.Errorf("phase_control: action must be advance|skip|reopen"), nil
			}
		})
}

// terminalHint explains a terminal skip to the caller.
func terminalHint(terminal bool) string {
	if !terminal {
		return ""
	}
	return "no phase is active now: the six-phase spine is finished for this task"
}

func (t *ToolSet) phaseAdvance(ctx context.Context, taskID int64, target, reason string, evidence []int64, force bool) (actool.Result, error) {
	cur, err := t.ts.CurrentTaskPhase(taskID)
	if err != nil {
		return actool.Errorf("phase_control: read current phase: " + err.Error()), nil
	}
	if cur == nil {
		return actool.Errorf("phase_control: task has no active phase"), nil
	}
	if target == "" {
		if i := phaseIndex(cur.Phase); i >= 0 && i+1 < len(db.TaskPhaseOrder) {
			target = db.TaskPhaseOrder[i+1]
		}
	}
	if !db.IsValidTaskPhase(target) {
		return actool.Errorf("phase_control: unknown target phase " + target), nil
	}
	if phaseIndex(target) != phaseIndex(cur.Phase)+1 {
		return actool.Errorf(fmt.Sprintf("phase_control: cannot advance from %s to %s (only the next phase)", cur.Phase, target)), nil
	}
	missing := t.phaseGateMissing(ctx, cur.Phase)
	_ = t.ts.SetTaskPhaseGate(taskID, cur.Phase, map[string]any{"satisfied": len(missing) == 0, "missing": missing})
	if len(missing) > 0 && !force {
		return jsonResult(map[string]any{
			"ok":      false,
			"blocked": true,
			"from":    cur.Phase,
			"to":      target,
			"missing": missing,
			"hint":    "satisfy the missing items, or call again with force=true and a reason to override (recorded)",
		})
	}
	if len(missing) > 0 && strings.TrimSpace(reason) == "" {
		return actool.Errorf("phase_control: a forced advance requires a reason"), nil
	}
	if err := t.ts.AdvanceTaskPhase(taskID, cur.Phase, target, evidence, reason); err != nil {
		return actool.Errorf("phase_control advance: " + err.Error()), nil
	}
	t.recordPhaseFact(taskID, fmt.Sprintf("advanced %s → %s", cur.Phase, target), reason, evidence)
	return jsonResult(map[string]any{"ok": true, "action": "advance", "from": cur.Phase, "to": target, "forced": len(missing) > 0, "reason": reason})
}

// recordPhaseFact writes the audit trail node. Best-effort: the transition has
// already happened, and a failed fact must not report the transition as failed.
func (t *ToolSet) recordPhaseFact(taskID int64, what, reason string, evidence []int64) {
	if t.ts == nil {
		return
	}
	payload := map[string]any{
		"summary": "phase_control: " + what,
		"phase":   what,
		"reason":  reason,
	}
	if len(evidence) > 0 {
		payload["evidence"] = evidence
	}
	_, _ = t.ts.AddNode(db.KindFact, payload, 0, "active", "phase_control", nil)
}
