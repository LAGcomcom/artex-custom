package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// Web shell ledger and reachability HTTP surface. Read-only like the rest of the
// campaign layer: the agent writes shells with webshell_add / webshell_status, the
// operator reads them here. Material is sealed at rest and redacted unless
// ?reveal=1.

func (s *Server) getCampaignWebshells(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.campaignTask(w, r)
	if !ok {
		return
	}
	pg := s.campaignStore(taskID)
	if pg == nil {
		writeJSON(w, 200, map[string]any{"webshells": []any{}})
		return
	}
	reveal := r.URL.Query().Get("reveal") == "1"
	items, err := pg.Webshells(taskID).List(context.Background(), r.URL.Query().Get("status"), reveal)
	if err != nil {
		writeErr(w, 500, "could not read the task's web shells")
		return
	}
	out := make([]map[string]any, 0, len(items))
	for i := range items {
		out = append(out, campaignWebshellRow(&items[i], reveal))
	}
	writeJSON(w, 200, map[string]any{"count": len(out), "webshells": out, "revealed": reveal})
}

// campaignWebshellRow renders one shell for the console. Without reveal the
// password and key are absent rather than empty, so the client can tell
// "not shown" from "stored blank".
func campaignWebshellRow(ws *db.TaskWebshell, reveal bool) map[string]any {
	m := map[string]any{
		"id": ws.ID, "url": ws.URL, "shell_type": ws.ShellType, "status": ws.Status,
		"created_at": ws.CreatedAt, "updated_at": ws.UpdatedAt,
	}
	if ws.Host != "" {
		m["host"] = ws.Host
	}
	if ws.Privilege != "" {
		m["privilege"] = ws.Privilege
	}
	if ws.ParamName != "" {
		m["param_name"] = ws.ParamName
	}
	if ws.Notes != "" {
		m["notes"] = ws.Notes
	}
	if ws.LastCheckedAt != nil {
		m["last_checked_at"] = ws.LastCheckedAt
	}
	if reveal {
		m["password"] = ws.Password
		m["key"] = ws.Key
	}
	return m
}

// postCampaignWebshellStatus records a liveness verdict the operator established
// themselves (they opened the URL in a browser). It is the only campaign write the
// console offers: a verdict is an observation, not a change to what we own.
func (s *Server) postCampaignWebshellStatus(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.campaignTask(w, r)
	if !ok {
		return
	}
	pg := s.campaignStore(taskID)
	if pg == nil {
		writeErr(w, 503, "the campaign layer needs the database")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid webshell id")
		return
	}
	var body struct {
		Status string `json:"status"`
		Notes  string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON body")
		return
	}
	if err := pg.Webshells(taskID).SetStatus(context.Background(), id, body.Status, body.Notes, true); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// TopologyNode is one node of the reachability map.
type TopologyNode struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"` // foothold | network | webshell | loot
	Label  string `json:"label"`
	State  string `json:"state,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// TopologyEdge is one "reaches / holds" relation.
type TopologyEdge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label,omitempty"`
}

// BuildTopology derives the reachability picture from the campaign tables. Nothing
// is stored separately, so the map cannot drift from what the engagement records:
// a session is a foothold, a pivot is a network its from_host reaches, a web shell
// is a foothold with a URL, and loot hangs off the host that yielded it.
//
// Pure on purpose — the handler is a thin reader, and the derivation is unit
// tested without a database.
func BuildTopology(sessions []db.TaskSession, pivots []db.TaskPivot, loot []db.TaskLoot, shells []db.TaskWebshell) ([]TopologyNode, []TopologyEdge) {
	nodes := make([]TopologyNode, 0, len(sessions)+len(pivots)+len(loot)+len(shells))
	edges := make([]TopologyEdge, 0, len(pivots)+len(sessions))
	seen := map[string]bool{}
	add := func(n TopologyNode) {
		if seen[n.ID] {
			return
		}
		seen[n.ID] = true
		nodes = append(nodes, n)
	}

	for _, it := range sessions {
		label := it.Host
		if it.Port > 0 {
			label += ":" + strconv.Itoa(it.Port)
		}
		detail := it.Proto
		if it.Privilege != "" {
			detail += " · " + it.Privilege
		}
		add(TopologyNode{ID: "host:" + it.Host, Kind: "foothold", Label: label, State: it.Status, Detail: detail})
	}
	for _, it := range shells {
		add(TopologyNode{
			ID: "ws:" + strconv.FormatInt(it.ID, 10), Kind: "webshell", Label: it.URL,
			State: it.Status, Detail: it.ShellType,
		})
	}
	for _, it := range pivots {
		net := "net:" + it.ToCIDR
		add(TopologyNode{ID: net, Kind: "network", Label: it.ToCIDR, State: it.Status, Detail: it.Method})
		edges = append(edges, TopologyEdge{From: "host:" + it.FromHost, To: net, Label: it.Method})
	}
	for _, it := range loot {
		id := "loot:" + strconv.FormatInt(it.ID, 10)
		label := it.Kind
		if it.Host != "" {
			label += " @ " + it.Host
			edges = append(edges, TopologyEdge{From: "host:" + it.Host, To: id, Label: "holds"})
		}
		add(TopologyNode{ID: id, Kind: "loot", Label: label, Detail: it.UsableFor})
	}
	return nodes, edges
}

// getCampaignTopology serves BuildTopology over the task's current tables.
func (s *Server) getCampaignTopology(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.campaignTask(w, r)
	if !ok {
		return
	}
	pg := s.campaignStore(taskID)
	if pg == nil {
		writeJSON(w, 200, map[string]any{"nodes": []any{}, "edges": []any{}})
		return
	}
	ctx := context.Background()
	sessions, err := pg.Sessions(taskID).List(ctx, "all")
	if err != nil {
		writeErr(w, 500, "could not read the task's sessions")
		return
	}
	pivots, err := pg.Pivots(taskID).List(ctx, "all")
	if err != nil {
		writeErr(w, 500, "could not read the task's pivots")
		return
	}
	loot, err := pg.Loot(taskID).List(ctx, "all", "")
	if err != nil {
		writeErr(w, 500, "could not read the task's loot")
		return
	}
	shells, err := pg.Webshells(taskID).List(ctx, "all", false)
	if err != nil {
		writeErr(w, 500, "could not read the task's web shells")
		return
	}
	nodes, edges := BuildTopology(sessions, pivots, loot, shells)
	writeJSON(w, 200, map[string]any{
		"nodes": nodes, "edges": edges,
		"count": map[string]any{
			"sessions": len(sessions), "pivots": len(pivots),
			"loot": len(loot), "webshells": len(shells),
		},
	})
}
