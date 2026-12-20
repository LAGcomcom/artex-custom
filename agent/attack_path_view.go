package agent

import (
	"context"

	"github.com/Autumn-27/artex/db"
)

// AttackPathViews renders the task's attack paths with their readiness computed
// against the current attack state and findings.
//
// It exists so the console and the planner read the SAME judgement: the planner
// gets this block every round through list_attack_paths, and the task detail
// page's attack-path tab renders exactly the same structure through
// GET /api/campaign/paths. Two renderers would eventually disagree about
// whether a step is ready, and the operator would be looking at a lie.
//
// pg carries the attack state (what the task owns) and ts the exploration graph
// (the findings a "finding:<class>" predicate is checked against). A nil or
// unusable store degrades to "no paths", never to a partial verdict: a step is
// only marked ready when its predicates were actually evaluated.
func AttackPathViews(ctx context.Context, pg *db.DB, ts *db.ExplorationStore, taskID int64) []map[string]any {
	if pg == nil || taskID <= 0 {
		return nil
	}
	paths, err := pg.AttackPaths(taskID).List(ctx)
	if err != nil || len(paths) == 0 {
		return nil
	}
	var state *db.AttackOverview
	if o, serr := pg.AttackState(taskID).Overview(ctx); serr == nil {
		state = o
	}
	var findings []*db.Node
	if ts != nil {
		if list, _, ferr := ts.ListByKindPage(db.KindFinding, 0, 1000); ferr == nil {
			findings = list
		}
	}
	out := make([]map[string]any, 0, len(paths))
	for i := range paths {
		out = append(out, attackPathView(&paths[i], state, findings))
	}
	return out
}
