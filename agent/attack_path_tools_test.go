package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestEvalAttackPredicates(t *testing.T) {
	state := &db.AttackOverview{Entities: []db.AttackEntity{
		{Key: "host:10.0.0.5", Kind: db.AttackKindHost},
		{Key: "cred:7", Kind: db.AttackKindCredential},
	}}
	findingPayload, _ := json.Marshal(map[string]any{"vulnclass": "ssrf", "summary": "SSRF confirmed"})
	findings := []*db.Node{{ID: 1, Kind: db.KindFinding, Payload: findingPayload}}

	ok, missing := evalAttackPredicates([]string{"entity:host:10.0.0.5", "finding:ssrf"}, state, findings)
	if !ok || len(missing) != 0 {
		t.Fatalf("expected predicates satisfied, missing=%v", missing)
	}
	ok, missing = evalAttackPredicates([]string{"entity:cred:9", "finding:xss"}, state, findings)
	if ok || len(missing) != 2 {
		t.Fatalf("expected two missing predicates, ok=%v missing=%v", ok, missing)
	}
	ok, missing = evalAttackPredicates([]string{"wat:nope"}, state, findings)
	if ok || len(missing) != 1 || missing[0] == "" {
		t.Fatalf("unknown predicate must fail closed, ok=%v missing=%v", ok, missing)
	}
}

func TestAttackPathViewReadiness(t *testing.T) {
	state := &db.AttackOverview{Entities: []db.AttackEntity{
		{Key: "host:10.0.0.5", Kind: db.AttackKindHost},
	}}
	path := &db.AttackPath{
		ID: 1, Name: "chain", Objective: "own the host", Status: "active", Priority: 5,
		Steps: []db.AttackStep{
			{ID: 11, Seq: 1, Title: "recon", Action: "scan", Status: "done"},
			{ID: 12, Seq: 2, Title: "login", Action: "use host", Status: "pending", Preconditions: []string{"entity:host:10.0.0.5"}},
			{ID: 13, Seq: 3, Title: "cred", Action: "dump", Status: "pending", Preconditions: []string{"entity:cred:7"}},
		},
	}
	v := attackPathView(path, state, nil)
	if v["next_step_id"] != int64(12) {
		t.Fatalf("next_step_id = %v, want 12; view=%v", v["next_step_id"], v)
	}
	steps := v["steps"].([]map[string]any)
	if steps[1]["ready"] != true {
		t.Fatalf("step 2 should be ready: %v", steps[1])
	}
	if steps[2]["ready"] != false {
		t.Fatalf("step 3 must not be ready before step 2: %v", steps[2])
	}
	missing, _ := steps[2]["missing"].([]string)
	if len(missing) != 1 || missing[0] != "entity:cred:7" {
		t.Fatalf("step 3 missing = %v", steps[2]["missing"])
	}
}

func TestAttackStateAndPathToolsRegistered(t *testing.T) {
	ts := NewToolSet(nil, "")
	worker := toolNameSet(ts.WorkerTools())
	for _, name := range []string{"state_query", "state_update"} {
		if !worker[name] {
			t.Fatalf("WorkerTools missing %s", name)
		}
	}
	planner := toolNameSet(ts.PlannerTools())
	for _, name := range []string{"state_query", "create_attack_path", "list_attack_paths", "update_attack_step", "update_attack_path"} {
		if !planner[name] {
			t.Fatalf("PlannerTools missing %s", name)
		}
	}
	if planner["state_update"] {
		t.Fatal("planner should not have state_update: workers write attack state")
	}
}
