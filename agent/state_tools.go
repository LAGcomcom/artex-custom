package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Attack state tools: the third graph, "what we own". They are deliberately
// separate from the exploration graph tools: record_fact answers "what did we
// learn", state_update answers "what did we obtain". The planner reasons from
// the latter when choosing the next step of a chain, so the write path is strict
// about evidence and secrets.

func (t *ToolSet) attackStateStore() (*db.AttackStore, int64, error) {
	if t.ts == nil {
		return nil, 0, fmt.Errorf("attack state is not enabled: task store is not initialized")
	}
	taskID := t.taskID
	if taskID <= 0 {
		var err error
		taskID, err = t.ts.TaskID()
		if err != nil || taskID <= 0 {
			return nil, 0, fmt.Errorf("attack state is only available inside a task")
		}
		t.taskID = taskID
	}
	return t.ts.AttackState(taskID), taskID, nil
}

func (t *ToolSet) stateQuery() actool.CoreTool {
	return t.readExpTool("state_query",
		"Read this task's attack state: what the engagement currently owns — hosts, services, identities, credentials, sessions, privileges, pivots and the edges between them. This is the 'what we have' graph; use list_facts/graph_overview for 'what we tried'. Call it before acting on a host, before planning a chain step, and after a peer reports new access. Returns entity keys (stable identifiers) and non-secret metadata; credential passwords stay in list_task_credentials.",
		obj(map[string]any{
			"kind": map[string]any{"type": "string", "enum": append([]string{"all"}, db.AttackKindList()...), "description": "entity kind to return (default all)"},
			"host": str("optional host filter: matches entity keys/labels containing this host (case-insensitive)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Kind string `json:"kind"`
				Host string `json:"host"`
			}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &a)
			}
			store, _, err := t.attackStateStore()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			o, err := store.Overview(ctx)
			if err != nil {
				return actool.Errorf("state_query failed: " + err.Error()), nil
			}
			return jsonResult(attackStateView(o, a.Kind, a.Host))
		})
}

func (t *ToolSet) stateUpdate() actool.CoreTool {
	entitySchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"kind":             map[string]any{"type": "string", "enum": db.AttackKindList()},
			"key":              str("canonical entity key: host:<ip|hostname>, svc:<host>:<port>/<proto>, id:<domain\\user>, cred:<task_credentials.id>, sess:<proto>:<host>:<identity>, priv:<host>:<verb>:<holder>, pivot:<from_host>-><cidr>, role:<provider>:<name>"),
			"label":            str("optional human-readable label"),
			"asset_id":         idp("optional assets.id this entity belongs to (must be in this task's scope)"),
			"credential_id":    idp("required for kind=credential: task_credentials.id (the secret stays there)"),
			"loot_id":          idp("required for kind=loot: task_loot.id (the material stays there)"),
			"props":            map[string]any{"type": "object", "description": "non-secret metadata only (type, username, domain, verified, privilege, port, proto...). Passwords/tokens/cookies are rejected."},
			"confidence":       map[string]any{"type": "string", "enum": []string{"observed", "inferred"}, "description": "observed requires evidence_node_id; without it the write is stored as inferred"},
			"evidence_node_id": idp("id of the fact node that records this observation (record_fact returns it)"),
		},
		"required": []any{"kind", "key"},
	}
	edgeSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"src":              str("source entity key (must exist in this task's attack state)"),
			"rel":              map[string]any{"type": "string", "enum": []string{"runs_on", "has_service", "authenticates_as", "has_session", "holds_privilege", "pivots_to", "member_of", "trusts", "reachable_from", "exploits"}},
			"dst":              str("destination entity key"),
			"props":            map[string]any{"type": "object", "description": "non-secret edge metadata"},
			"confidence":       map[string]any{"type": "string", "enum": []string{"observed", "inferred"}},
			"evidence_node_id": idp("id of the fact node that records this observation"),
		},
		"required": []any{"src", "rel", "dst"},
	}
	return t.writeExpTool("state_update",
		"Record what this run has actually obtained into the task's attack state graph. Use it after a successful login gives you a session, after a credential is verified, after a privilege is obtained, or when a scan proves a service exists. This is not a plan or a guess: without evidence_node_id the entity is stored as inferred. Entities are keyed by their canonical string; edges reference entity keys, not database ids. Never put a password/token/cookie in props — store secrets with save_task_credential and reference credential_id here.",
		obj(map[string]any{
			"entities": map[string]any{"type": "array", "items": entitySchema, "description": "entities to insert or update (batch)"},
			"edges":    map[string]any{"type": "array", "items": edgeSchema, "description": "edges to insert or update (batch)"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Entities []db.AttackEntityInput `json:"entities"`
				Edges    []db.AttackEdgeInput   `json:"edges"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if len(a.Entities) == 0 && len(a.Edges) == 0 {
				return actool.Errorf("state_update requires at least one entity or edge"), nil
			}
			store, _, err := t.attackStateStore()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			n, m, err := store.Upsert(ctx, a.Entities, a.Edges)
			if err != nil {
				return actool.Errorf("state_update failed: " + err.Error()), nil
			}
			body := map[string]any{"entities_written": n, "edges_written": m}
			if o, oerr := store.Overview(ctx); oerr == nil {
				body["attack_state"] = attackStateView(o, "", "")
			}
			return jsonResult(body)
		})
}

// attackStateOverview renders the compact block injected into graph_overview and
// task_brief. It returns nil until there is something to show, so a fresh task
// does not carry an empty third graph in every prompt.
func (t *ToolSet) attackStateOverview(ctx context.Context) map[string]any {
	store, _, err := t.attackStateStore()
	if err != nil {
		return nil
	}
	o, err := store.Overview(ctx)
	if err != nil || o == nil || len(o.Entities) == 0 {
		return nil
	}
	return attackStateView(o, "", "")
}

func attackStateView(o *db.AttackOverview, kind, host string) map[string]any {
	kind = strings.ToLower(strings.TrimSpace(kind))
	host = strings.ToLower(strings.TrimSpace(host))
	if kind == "" {
		kind = "all"
	}
	match := func(e db.AttackEntity) bool {
		if kind != "all" && e.Kind != kind {
			return false
		}
		if host != "" {
			if strings.Contains(strings.ToLower(e.Key), host) || strings.Contains(strings.ToLower(e.Label), host) {
				return true
			}
			for _, v := range e.Props {
				if s, ok := v.(string); ok && strings.Contains(strings.ToLower(s), host) {
					return true
				}
			}
			return false
		}
		return true
	}
	group := func(k string) []map[string]any {
		out := []map[string]any{}
		for _, e := range o.Entities {
			if e.Kind != k || !match(e) {
				continue
			}
			item := map[string]any{
				"key":        e.Key,
				"confidence": e.Confidence,
				"updated_at": e.UpdatedAt,
			}
			if e.Label != "" {
				item["label"] = e.Label
			}
			if e.AssetID != nil {
				item["asset_id"] = *e.AssetID
			}
			if e.CredentialID != nil {
				item["credential_id"] = *e.CredentialID
			}
			if e.LootID != nil {
				item["loot_id"] = *e.LootID
			}
			if len(e.Props) > 0 {
				item["props"] = e.Props
			}
			out = append(out, item)
		}
		return out
	}
	counts := map[string]int{}
	keys := db.AttackKindList()
	for _, k := range keys {
		if n := len(group(k)); n > 0 {
			counts[k] = n
		}
	}
	out := map[string]any{"counts": counts}
	names := map[string]string{
		db.AttackKindHost: "hosts", db.AttackKindService: "services", db.AttackKindIdentity: "identities",
		db.AttackKindCredential: "credentials", db.AttackKindSession: "sessions",
		db.AttackKindPrivilege: "privileges", db.AttackKindPivot: "pivots", db.AttackKindCloudRole: "cloud_roles",
		db.AttackKindLoot: "loot",
	}
	const listCap = 25
	for _, k := range keys {
		items := group(k)
		if len(items) == 0 {
			continue
		}
		if len(items) > listCap {
			out[names[k]] = items[:listCap]
			out[names[k]+"_truncated"] = len(items) - listCap
			continue
		}
		out[names[k]] = items
	}
	const edgeCap = 50
	edges := []map[string]any{}
	for _, e := range o.Edges {
		if kind != "all" && !strings.HasPrefix(e.Src, attackKindPrefix(kind)) && !strings.HasPrefix(e.Dst, attackKindPrefix(kind)) {
			continue
		}
		if host != "" && !strings.Contains(strings.ToLower(e.Src), host) && !strings.Contains(strings.ToLower(e.Dst), host) {
			continue
		}
		item := map[string]any{"src": e.Src, "rel": e.Rel, "dst": e.Dst, "confidence": e.Confidence}
		if len(e.Props) > 0 {
			item["props"] = e.Props
		}
		edges = append(edges, item)
	}
	if len(edges) > 0 {
		if len(edges) > edgeCap {
			out["edges"] = edges[:edgeCap]
			out["edges_truncated"] = len(edges) - edgeCap
		} else {
			out["edges"] = edges
		}
	}
	out["note"] = "what this task currently owns, not what it tried. Use state_update after obtaining a host/service/identity/credential/session/privilege; use list_facts for exploration history."
	return out
}

func attackKindPrefix(kind string) string {
	switch kind {
	case db.AttackKindHost:
		return "host:"
	case db.AttackKindService:
		return "svc:"
	case db.AttackKindIdentity:
		return "id:"
	case db.AttackKindCredential:
		return "cred:"
	case db.AttackKindSession:
		return "sess:"
	case db.AttackKindPrivilege:
		return "priv:"
	case db.AttackKindPivot:
		return "pivot:"
	case db.AttackKindCloudRole:
		return "role:"
	case db.AttackKindLoot:
		return "loot:"
	default:
		return ""
	}
}
