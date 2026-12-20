package agent

import (
	"context"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Phase Engine (agent side): the six-stage spine a task's planner works through.
// Storage lives in db/phases.go; this file owns rendering, the gate checks and
// the phase_control tool. The gate is advisory in the sense that the planner can
// force past it with a recorded reason — but it can never advance silently.

// phaseTaskID resolves the task id the tool set is bound to.
func (t *ToolSet) phaseTaskID() int64 {
	if t.taskID > 0 {
		return t.taskID
	}
	if t.ts != nil {
		if id, err := t.ts.TaskID(); err == nil {
			return id
		}
	}
	return 0
}

// phaseOverview renders the compact phase block for graph_overview. Nil when the
// task has no phase rows (feature not seeded / old task) so nothing changes.
func (t *ToolSet) phaseOverview(ctx context.Context) map[string]any {
	taskID := t.phaseTaskID()
	if taskID <= 0 || t.ts == nil {
		return nil
	}
	phases, err := t.ts.TaskPhases(taskID)
	if err != nil || len(phases) == 0 {
		return nil
	}
	var cur *db.TaskPhase
	history := make([]string, 0, len(phases))
	for i := range phases {
		p := phases[i]
		history = append(history, p.Phase+":"+p.Status)
		if p.Status == "active" {
			cur = &p
		}
	}
	out := map[string]any{"history": history}
	if cur == nil {
		out["current"] = ""
		return out
	}
	out["current"] = cur.Phase
	out["status"] = cur.Status
	if i := phaseIndex(cur.Phase); i >= 0 && i+1 < len(db.TaskPhaseOrder) {
		out["next"] = db.TaskPhaseOrder[i+1]
	}
	missing := t.phaseGateMissing(ctx, cur.Phase)
	if len(missing) == 0 {
		out["gate"] = map[string]any{"satisfied": true}
	} else {
		out["gate"] = map[string]any{"satisfied": false, "missing": missing}
	}
	return out
}

// phaseGateMissing lists what still blocks advancing out of phase. Empty means
// the gate is satisfied. Checks are cheap counts, not new per-asset queries.
func (t *ToolSet) phaseGateMissing(ctx context.Context, phase string) []string {
	var missing []string
	taskID := t.phaseTaskID()
	counts := map[string]int{}
	if t.as != nil && taskID > 0 {
		if c, err := t.as.CountsByTypeForTask(taskID); err == nil {
			counts = c
		}
	}
	assets := 0
	for _, n := range counts {
		assets += n
	}
	var findings int
	if t.ts != nil {
		if ns, err := t.ts.ListByKind(db.KindFinding, 1000); err == nil {
			findings = len(ns)
		}
	}
	switch phase {
	case db.TaskPhaseOrder[0]: // recon
		if assets == 0 {
			missing = append(missing, "no asset in the task scope (run recon and insert_assets)")
		}
	case db.TaskPhaseOrder[1]: // surface
		if counts["endpoint"] == 0 && counts["service"] == 0 {
			missing = append(missing, "no endpoint/service asset (map URLs, parameters and auth surface)")
		}
	case db.TaskPhaseOrder[2]: // vuln
		if findings == 0 {
			missing = append(missing, "no confirmed finding recorded")
		}
	case db.TaskPhaseOrder[3]: // exploit
		if findings == 0 {
			missing = append(missing, "no confirmed finding to prove/exploit")
		}
	case db.TaskPhaseOrder[4]: // post
		// A campaign_error-only block must not count as a foothold.
		if ov := t.campaignOverview(ctx); !campaignHasContent(ov) {
			missing = append(missing, "no loot, session or pivot recorded (skip post with a reason if there is no foothold)")
		}
	case db.TaskPhaseOrder[5]: // report
		// terminal; nothing blocks entering it
	}
	return missing
}

func phaseIndex(p string) int {
	for i, x := range db.TaskPhaseOrder {
		if x == p {
			return i
		}
	}
	return -1
}

// renderPhaseLine is the one-line hint injected into the planner prompt next to
// the intent list: "current=exploit, next=post (gate: 1 missing)".
func renderPhaseLine(ov map[string]any) string {
	if ov == nil {
		return ""
	}
	cur, _ := ov["current"].(string)
	if cur == "" {
		return ""
	}
	next, _ := ov["next"].(string)
	var gate string
	if g, ok := ov["gate"].(map[string]any); ok {
		if sat, _ := g["satisfied"].(bool); !sat {
			if miss, ok := g["missing"].([]string); ok && len(miss) > 0 {
				gate = fmt.Sprintf(" (gate blocked: %s)", strings.Join(miss, "; "))
			}
		}
	}
	if next == "" {
		return fmt.Sprintf("current phase=%s%s", cur, gate)
	}
	return fmt.Sprintf("current phase=%s, next=%s%s", cur, next, gate)
}
