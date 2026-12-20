package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/arsenal"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Arsenal tools: the payload shelf, the getshell chains, and the ledger of what
// was actually tried here.
//
// The playbook already hands a worker the tactics for a stack. These tools answer
// the next question — what exactly to send — and keep the answer that worked, so
// the second run against the same box does not rediscover it.

func (t *ToolSet) arsenalSearch() actool.CoreTool {
	// Pure data: the pack is embedded, so this one runs without a task store too
	// (the planner and a side question can both ask what a stack usually gives).
	return readTool("arsenal_search",
		"Search the payload shelf and the getshell chains for the stack in front of you. "+
			"Pass what the target has actually shown — a product name, a path, a parameter, an error string — not what you hope it is: the match is on those hints. "+
			"Every template is prior art, not a finding: run one only when the target's own response says the stack applies. "+
			"Entries this task already settled are ordered by their record here: a payload that worked rises, one that failed falls, and history tells you which. "+
			"Returns: {block, payloads:[id], chains:[id], history:{id:{worked,failed,attempts,rate_pct}}}.",
		obj(map[string]any{
			"query":  str("the stack evidence: product names, paths, parameters, error text"),
			"kind":   map[string]any{"type": "string", "enum": []string{"payload", "chain", "both"}, "description": "what to search (default both)"},
			"limit":  intp("optional: entries per kind, default 2, max 4"),
			"target": str("optional: the base URL or host, substituted for {{TARGET}} in the block"),
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Query  string `json:"query"`
				Kind   string `json:"kind"`
				Limit  int    `json:"limit"`
				Target string `json:"target"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			query := strings.TrimSpace(a.Query)
			if query == "" {
				return actool.Errorf("query is required: what has the target shown you"), nil
			}
			ix, err := arsenal.Load()
			if err != nil {
				return actool.Errorf("arsenal_search failed: " + err.Error()), nil
			}
			kind := strings.ToLower(strings.TrimSpace(a.Kind))
			if kind == "" {
				kind = "both"
			}
			limit := a.Limit
			if limit <= 0 {
				limit = arsenal.DefaultLimit
			}
			if limit > arsenal.MaxLimit {
				limit = arsenal.MaxLimit
			}
			// The candidate set is wider than the answer when history exists: a
			// payload that already worked here should outrank a better-wording
			// match that already failed here.
			var stats map[string]db.ArsenalStat
			if t.ts != nil {
				if taskID, err := t.campaignTaskID(); err == nil {
					stats, _ = t.ts.Arsenal(taskID).Stats(ctx)
				}
			}
			var payloads []arsenal.Payload
			var chains []arsenal.Chain
			var history map[string]any
			if kind == "payload" || kind == "both" {
				candidates := ix.MatchPayloadsAll(query)
				candidates = rankPayloadsByHistory(candidates, stats)
				if len(candidates) > limit {
					candidates = candidates[:limit]
				}
				payloads = candidates
				history = payloadHistory(payloads, stats)
			}
			if kind == "chain" || kind == "both" {
				chains = ix.MatchChains(query, limit)
			}
			if len(payloads) == 0 && len(chains) == 0 {
				return jsonResult(map[string]any{
					"matched": false,
					"note":    "nothing in the pack matches that wording. Describe the target by product, path or parameter and try again; do not invent a payload from this tool's silence.",
				})
			}
			var block strings.Builder
			if len(payloads) > 0 {
				block.WriteString(arsenal.Expand(arsenal.RenderPayloads(payloads, 0), a.Target))
			}
			if len(chains) > 0 {
				block.WriteString(arsenal.Expand(arsenal.RenderChains(chains, 0), a.Target))
			}
			ids := make([]string, 0, len(payloads))
			for _, p := range payloads {
				ids = append(ids, p.ID)
			}
			chainIDs := make([]string, 0, len(chains))
			for _, c := range chains {
				chainIDs = append(chainIDs, c.ID)
			}
			out := map[string]any{"matched": true, "block": block.String(), "payloads": ids, "chains": chainIDs}
			if len(history) > 0 {
				out["history"] = history
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) arsenalRecord() actool.CoreTool {
	return t.writeExpTool("arsenal_record",
		"Record what one payload did against one target. Call it after the response settles the question — worked, failed — not before: the next run reads this table first, and a row that says worked when nothing did is worse than no row. "+
			"The same (arsenal_id, target) is one history entry: re-trying updates its verdict instead of adding a second opinion. "+
			"Returns: {hit:{id, arsenal_id, target, result}}.",
		obj(map[string]any{
			"arsenal_id":       str("the shelf entry id, e.g. upload-bypass (arsenal_search returns them)"),
			"result":           map[string]any{"type": "string", "enum": db.TaskArsenalResults(), "description": "worked, failed, or unknown when the response did not settle it"},
			"target":           str("the host or URL it was sent to"),
			"payload":          str("the exact string that was sent, placeholders already filled"),
			"name":             str("optional: the entry's name, for a readable history"),
			"stack":            str("optional: the stack fingerprint, e.g. 'spring boot 2.3 + actuator'"),
			"evidence":         str("optional: the line of the response that proves it, verbatim"),
			"notes":            str("optional: what to change next time"),
			"evidence_node_id": idp("optional fact node id proving it (record_fact returns it)"),
		}, "arsenal_id", "result"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a db.TaskArsenalHitInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hit, err := t.ts.Arsenal(taskID).Record(ctx, a)
			if err != nil {
				return actool.Errorf("arsenal_record failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"hit": hit})
		})
}

func (t *ToolSet) arsenalList() actool.CoreTool {
	return t.readExpTool("arsenal_list",
		"Read what this task has already tried, ordered by each shelf entry's hit rate here (a payload that worked on most hosts first, one that failed on most last). Read it before re-running anything — a payload that already failed on this host will fail again, and one that worked is the path in. "+
			"Returns: {summary:{worked,failed,unknown}, count, hits:[...]}.",
		obj(map[string]any{
			"result": map[string]any{"type": "string", "enum": []string{"all", "worked", "failed", "unknown"}, "description": "filter (default all)"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Result string `json:"result"`
			}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &a)
			}
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			store := t.ts.Arsenal(taskID)
			hits, err := store.List(ctx, a.Result)
			if err != nil {
				return actool.Errorf("arsenal_list failed: " + err.Error()), nil
			}
			sum, err := store.Summary(ctx)
			if err != nil {
				return actool.Errorf("arsenal_list failed: " + err.Error()), nil
			}
			out := map[string]any{"summary": sum, "count": len(hits), "hits": hits}
			if stats, serr := store.Stats(ctx); serr == nil && len(stats) > 0 {
				out["rates"] = payloadHistoryFromStats(stats)
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) chainPlan() actool.CoreTool {
	// Pure data for the same reason as arsenal_search.
	return readTool("chain_plan",
		"Expand one getshell chain into the ordered requests for this target: each step says what to do, the request to send, and what success looks like. "+
			"Follow it in order and stop at the first step whose expectation does not hold — a chain is a hypothesis, not a checklist. "+
			"chain_run executes the steps that carry a machine-readable probe and stops at the first manual one; this tool is the full plan and the reasoning behind every step. "+
			"Placeholders the tool cannot fill (a listener address, a password) come back in missing: fill them before sending, never send a request that still contains braces. "+
			"After the foothold answers, record it with webshell_add: a shell that is not in the ledger is one the next run will not find. "+
			"Returns: {chain, entry, steps:[{do, request, expect}], verify, record, missing:[placeholder]}.",
		obj(map[string]any{
			"chain_id": str("the chain id from arsenal_search, e.g. upload-to-shell"),
			"target":   str("the base URL or host to substitute for {{TARGET}}"),
		}, "chain_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ChainID string `json:"chain_id"`
				Target  string `json:"target"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			ix, err := arsenal.Load()
			if err != nil {
				return actool.Errorf("chain_plan failed: " + err.Error()), nil
			}
			c, ok := ix.Chain(a.ChainID)
			if !ok {
				ids := make([]string, 0, len(ix.Chains()))
				for _, ch := range ix.Chains() {
					ids = append(ids, ch.ID)
				}
				return actool.Errorf(fmt.Sprintf("no chain %q; available: %s", a.ChainID, strings.Join(ids, ", "))), nil
			}
			plan := c.Plan(a.Target)
			return jsonResult(map[string]any{
				"chain":   plan.ID,
				"name":    plan.Name,
				"entry":   plan.Entry,
				"steps":   plan.Steps,
				"verify":  plan.Verify,
				"record":  plan.Record,
				"missing": plan.PlanMissing(a.Target),
			})
		})
}

// rankPayloadsByHistory keeps the text-match order as the baseline (a later
// match starts lower) and lets this task's own record move an entry: a worked
// payload gains, a failed one loses. It never invents candidates — only the
// entries the query already matched take part.
func rankPayloadsByHistory(items []arsenal.Payload, stats map[string]db.ArsenalStat) []arsenal.Payload {
	if len(stats) == 0 || len(items) < 2 {
		return items
	}
	type scored struct {
		p     arsenal.Payload
		score int
		order int
	}
	rows := make([]scored, len(items))
	for i, p := range items {
		s := (len(items) - i) * 10
		if st, ok := stats[p.ID]; ok {
			if attempts := st.Worked + st.Failed; attempts > 0 {
				s += st.Worked*40/attempts - 20 // rate: -20 (all failed) .. +20 (all worked)
			}
			s += st.Worked*5 - st.Failed*5
		}
		rows[i] = scored{p: p, score: s, order: i}
	}
	slices.SortStableFunc(rows, func(a, b scored) int {
		if a.score != b.score {
			return b.score - a.score
		}
		return a.order - b.order
	})
	out := make([]arsenal.Payload, len(rows))
	for i := range rows {
		out[i] = rows[i].p
	}
	return out
}

// payloadHistory is the readable half of rankPayloadsByHistory: the counts
// behind the order, only for the entries that were returned.
func payloadHistory(items []arsenal.Payload, stats map[string]db.ArsenalStat) map[string]any {
	if len(stats) == 0 {
		return nil
	}
	out := map[string]any{}
	for _, p := range items {
		st, ok := stats[p.ID]
		if !ok || st.Worked+st.Failed+st.Unknown == 0 {
			continue
		}
		out[p.ID] = onePayloadStat(st)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// payloadHistoryFromStats renders every entry in the task's history, for
// arsenal_list: the same shape payloadHistory uses for a search result.
func payloadHistoryFromStats(stats map[string]db.ArsenalStat) map[string]any {
	out := map[string]any{}
	for id, st := range stats {
		out[id] = onePayloadStat(st)
	}
	return out
}

func onePayloadStat(st db.ArsenalStat) map[string]any {
	attempts := st.Worked + st.Failed
	rate := 0
	if attempts > 0 {
		rate = st.Worked * 100 / attempts
	}
	return map[string]any{
		"worked": st.Worked, "failed": st.Failed, "unknown": st.Unknown,
		"attempts": attempts, "rate_pct": rate,
	}
}
