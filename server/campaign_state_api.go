package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Campaign state HTTP surface: the parts of the campaign layer the console had
// no way to read. They follow the same contract as campaign_api.go — read-only,
// redacted by default, ?reveal=1 for the sealed values — because the writes all
// belong to agent tools the model has to justify.
//
// The three of them answer the operator's questions the campaign plan is built
// around: what do we own (state), where are we (phase), what is the next move
// (paths), and who are we authenticated as (identities).

// campaignTaskRef resolves the request's task and returns both ids the campaign
// stores need: the PostgreSQL task id (every table here is keyed by it) and the
// exploration id (the findings a path predicate is checked against).
func (s *Server) campaignTaskRef(w http.ResponseWriter, r *http.Request) (taskID, expID int64, ok bool) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return 0, 0, false
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "the task id is not numeric")
		return 0, 0, false
	}
	return taskID, t.ExpID, true
}

// getCampaignState returns the third graph: the hosts, services, identities,
// credentials, sessions, privileges and pivots this task currently owns, plus
// the edges between them. Nothing here is a secret — state_update rejects
// passwords and tokens by design — so the payload is returned as stored.
func (s *Server) getCampaignState(w http.ResponseWriter, r *http.Request) {
	taskID, _, ok := s.campaignTaskRef(w, r)
	if !ok {
		return
	}
	pg := s.campaignStore(taskID)
	if pg == nil {
		writeJSON(w, 200, map[string]any{"entities": []any{}, "edges": []any{}, "counts": map[string]int{}})
		return
	}
	overview, err := pg.AttackState(taskID).Overview(r.Context())
	if err != nil {
		writeErr(w, 500, "could not read the task's attack state")
		return
	}
	if overview == nil {
		writeJSON(w, 200, map[string]any{"entities": []any{}, "edges": []any{}, "counts": map[string]int{}})
		return
	}
	writeJSON(w, 200, map[string]any{
		"task_id":  overview.TaskID,
		"entities": overview.Entities,
		"edges":    overview.Edges,
		"counts":   overview.Counts,
	})
}

// getCampaignPaths returns the persisted attack paths with readiness already
// evaluated. It calls the agent-layer renderer the planner reads, so the console
// and the model never disagree about whether a step is executable.
func (s *Server) getCampaignPaths(w http.ResponseWriter, r *http.Request) {
	taskID, expID, ok := s.campaignTaskRef(w, r)
	if !ok {
		return
	}
	pg := s.campaignStore(taskID)
	if pg == nil {
		writeJSON(w, 200, map[string]any{"paths": []any{}})
		return
	}
	var ts *db.ExplorationStore
	if expID > 0 {
		ts = pg.Exploration(expID)
	}
	paths := agent.AttackPathViews(r.Context(), pg, ts, taskID)
	if paths == nil {
		paths = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"count": len(paths), "paths": paths})
}

// getCampaignPhase returns the six-stage spine (recon → surface → vuln →
// exploit → post → report) in canonical order. A task created before the phase
// engine existed has no rows; the handler answers an empty list rather than
// seeding one, because seeding from a read would make GET mutate state.
func (s *Server) getCampaignPhase(w http.ResponseWriter, r *http.Request) {
	taskID, expID, ok := s.campaignTaskRef(w, r)
	if !ok {
		return
	}
	pg := s.campaignStore(taskID)
	if pg == nil || expID <= 0 {
		writeJSON(w, 200, map[string]any{"phases": []any{}, "current": ""})
		return
	}
	phases, err := pg.Exploration(expID).TaskPhases(taskID)
	if err != nil {
		writeErr(w, 500, "could not read the task's phases")
		return
	}
	current := ""
	for i := range phases {
		if phases[i].Status == "active" {
			current = phases[i].Phase
			break
		}
	}
	writeJSON(w, 200, map[string]any{
		"phases":  phases,
		"current": current,
		"order":   db.TaskPhaseOrder,
	})
}

// getCampaignIdentities lists the task's named HTTP identities. The material is
// sealed at rest and stays sealed on the wire unless the operator asks for it:
// the default form reports which headers and cookies are set and how many, so a
// list view never pulls a bearer token into the page. reveal=1 returns the
// values, exactly like loot.
func (s *Server) getCampaignIdentities(w http.ResponseWriter, r *http.Request) {
	taskID, _, ok := s.campaignTaskRef(w, r)
	if !ok {
		return
	}
	pg := s.campaignStore(taskID)
	if pg == nil {
		writeJSON(w, 200, map[string]any{"identities": []any{}, "revealed": false})
		return
	}
	reveal := r.URL.Query().Get("reveal") == "1"
	store := pg.HTTPIdentities(taskID)
	var items []db.HTTPIdentity
	var err error
	if reveal {
		// Only the explicit reveal path opens the sealed material (and audits it).
		items, err = store.List(r.Context())
	} else {
		items, err = store.ListMeta(r.Context())
	}
	if err != nil {
		writeErr(w, 500, "could not read the task's HTTP identities")
		return
	}
	if reveal {
		s.auditReveal(r, taskID, "http_identity", "")
	}
	out := make([]map[string]any, 0, len(items))
	for i := range items {
		it := &items[i]
		m := map[string]any{
			"id": it.ID, "name": it.Name, "source": it.Source,
			"created_at": it.CreatedAt, "updated_at": it.UpdatedAt,
		}
		if it.BaseURL != "" {
			m["base_url"] = it.BaseURL
		}
		if it.Note != "" {
			m["note"] = it.Note
		}
		if reveal {
			m["headers"] = it.Headers
			m["cookies"] = it.Cookies
			m["header_names"] = sortedKeys(it.Headers)
			m["cookie_names"] = sortedKeys(it.Cookies)
			m["header_count"] = len(it.Headers)
			m["cookie_count"] = len(it.Cookies)
		} else {
			// ListMeta never opens the sealed material, so the header/cookie
			// names are not available here. material_set says whether there is
			// anything to reveal; the reveal form returns names and values.
			m["material_set"] = it.MaterialSet
		}
		out = append(out, m)
	}
	writeJSON(w, 200, map[string]any{"count": len(out), "identities": out, "revealed": reveal})
}

// sortedKeys returns a map's keys in ascending order so the redacted response is
// stable between polls (a Go map iteration order would make every poll look like
// a change to the console's diffing reducers).
func sortedKeys(m map[string]string) []string {
	if len(m) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
