package server

import (
	"context"
	"net/http"
)

// Arsenal history HTTP surface: the payloads this task tried and how they went.
// Read-only like the rest of the campaign layer — the agent writes with
// arsenal_record, the operator reads the result here.

func (s *Server) getCampaignArsenal(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.campaignTask(w, r)
	if !ok {
		return
	}
	pg := s.campaignStore(taskID)
	if pg == nil {
		writeJSON(w, 200, map[string]any{"hits": []any{}, "summary": map[string]int{"worked": 0, "failed": 0, "unknown": 0}})
		return
	}
	store := pg.Arsenal(taskID)
	hits, err := store.List(context.Background(), r.URL.Query().Get("result"))
	if err != nil {
		writeErr(w, 500, "could not read the task's arsenal history")
		return
	}
	summary, err := store.Summary(context.Background())
	if err != nil {
		writeErr(w, 500, "could not read the task's arsenal history")
		return
	}
	rows := make([]map[string]any, 0, len(hits))
	for i := range hits {
		h := &hits[i]
		row := map[string]any{
			"id": h.ID, "arsenal_id": h.ArsenalID, "result": h.Result,
			"created_at": h.CreatedAt, "updated_at": h.UpdatedAt,
		}
		if h.Name != "" {
			row["name"] = h.Name
		}
		if h.Stack != "" {
			row["stack"] = h.Stack
		}
		if h.Target != "" {
			row["target"] = h.Target
		}
		if h.Payload != "" {
			row["payload"] = h.Payload
		}
		if h.Evidence != "" {
			row["evidence"] = h.Evidence
		}
		if h.Notes != "" {
			row["notes"] = h.Notes
		}
		rows = append(rows, row)
	}
	out := map[string]any{"count": len(rows), "hits": rows, "summary": summary}
	if stats, err := store.Stats(context.Background()); err == nil && len(stats) > 0 {
		rates := make(map[string]any, len(stats))
		for id, st := range stats {
			attempts := st.Worked + st.Failed
			rate := 0
			if attempts > 0 {
				rate = st.Worked * 100 / attempts
			}
			rates[id] = map[string]any{"worked": st.Worked, "failed": st.Failed, "unknown": st.Unknown, "attempts": attempts, "rate_pct": rate}
		}
		out["rates"] = rates
	}
	writeJSON(w, 200, out)
}
