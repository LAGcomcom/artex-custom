package agent

import (
	"context"

	"github.com/Autumn-27/artex/db"
)

// Campaign-layer overview (parts 3-6): what the task collected, what it holds,
// how it reaches further, and how much of the authorization matrix is filled.
//
// The attack state graph already answers "what do we own" as keys. This block is
// the execution detail behind those keys: the loot entry a hash entity points at,
// the session bound to a live PTY, the proxy URL a pivot needs, and the cells a
// BOLA/BFLA report can state as covered. It is compact on purpose - the planner
// reads it every round - and every list is capped, with a *_truncated count so
// "not shown" never reads as "does not exist".
//
// Every read here is metadata-only: no loot value and no pivot proxy is
// decrypted on the way to a prompt. loot_get / pivot_get are the single-entry
// doors. A store error becomes a campaign_error category instead of a silently
// missing block, because an empty block tells the planner "nothing collected",
// which is a different fact from "the read failed".

const campaignOverviewCap = 12

// campaignOverview renders the compact block. Nil when the task holds nothing
// yet, so a fresh task does not carry four empty arrays in every prompt.
func (t *ToolSet) campaignOverview(ctx context.Context) map[string]any {
	taskID, err := t.campaignTaskID()
	if err != nil || taskID <= 0 {
		return nil
	}
	out := map[string]any{}
	failures := []string{}
	fail := func(category string) { failures = append(failures, category) }

	lootStore := t.ts.Loot(taskID)
	if items, lerr := lootStore.ListOptions(ctx, db.TaskLootListOptions{Limit: campaignOverviewCap}); lerr != nil {
		fail("loot: read failed")
	} else if len(items) > 0 {
		entries := make([]map[string]any, 0, len(items))
		for i := range items {
			// No value: the planner needs to know the material exists and what it
			// unlocks, not the hash itself. loot_get returns one on demand.
			entries = append(entries, lootView(&items[i], true))
		}
		out["loot"] = entries
		if total, cerr := lootStore.Count(ctx, "", ""); cerr == nil && total > len(entries) {
			out["loot_truncated"] = total - len(entries)
		}
	}

	sessionStore := t.ts.Sessions(taskID)
	if items, serr := sessionStore.ListLimit(ctx, "open", campaignOverviewCap); serr != nil {
		fail("open_sessions: read failed")
	} else if len(items) > 0 {
		entries := make([]map[string]any, 0, len(items))
		for i := range items {
			entries = append(entries, sessionView(&items[i]))
		}
		out["open_sessions"] = entries
		if total, cerr := sessionStore.Count(ctx, "open"); cerr == nil && total > len(entries) {
			out["open_sessions_truncated"] = total - len(entries)
		}
	}

	pivotStore := t.ts.Pivots(taskID)
	if items, perr := pivotStore.ListOptions(ctx, db.TaskPivotListOptions{Status: "active", Limit: campaignOverviewCap}); perr != nil {
		fail("active_pivots: read failed")
	} else if len(items) > 0 {
		entries := make([]map[string]any, 0, len(items))
		for i := range items {
			// proxy_set, never the proxy: the URL may carry user:pass.
			entries = append(entries, pivotView(&items[i], true))
		}
		out["active_pivots"] = entries
		if total, cerr := pivotStore.Count(ctx, "active"); cerr == nil && total > len(entries) {
			out["active_pivots_truncated"] = total - len(entries)
		}
	}

	if sum, aerr := t.ts.AuthzMatrix(taskID).Summary(ctx); aerr != nil {
		fail("authz: read failed")
	} else if sum.Total > 0 {
		out["authz"] = authzSummaryView(sum)
	}

	// Protocol evidence: how many non-HTTP captures exist, by proto. The planner
	// needs to know a claim has a capture behind it, not the transcript. Counting
	// in SQL keeps this off the transcript column entirely.
	if byProto, eerr := t.ts.ProtocolEvidence(taskID).CountByProto(ctx); eerr != nil {
		fail("evidence: read failed")
	} else if len(byProto) > 0 {
		total := 0
		for _, n := range byProto {
			total += n
		}
		out["evidence"] = map[string]any{"total": total, "by_proto": byProto}
	}

	if len(failures) > 0 {
		out["campaign_error"] = failures
	}
	if len(out) == 0 {
		return nil
	}
	out["note"] = "campaign layer: material held (loot), footholds (open_sessions), reachability (active_pivots) and access-control coverage (authz). " +
		"open means authentication succeeded; has_shell=false means no live PTY is attached. " +
		"loot values and pivot proxies are omitted here: loot_get / pivot_get return one entry on demand."
	return out
}

// campaignHasContent reports whether the block carries real campaign state, so a
// read failure does not read as "the task holds nothing" (and does not unblock a
// phase gate that is waiting for a foothold).
func campaignHasContent(ov map[string]any) bool {
	for _, k := range []string{"loot", "open_sessions", "active_pivots", "authz", "evidence"} {
		if _, ok := ov[k]; ok {
			return true
		}
	}
	return false
}
