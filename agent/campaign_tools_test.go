package agent

import (
	"testing"
)

// The campaign layer is only useful if the agents can reach it: a worker must be
// able to record what it obtained, and the planner must be able to read it before
// choosing the next step. The tools also have to survive the catalog's nil-store
// ToolSet, which constructs every tool just to read its name and schema.

func TestCampaignToolsRegistered(t *testing.T) {
	ts := NewToolSet(nil, "")
	worker := toolNameSet(ts.WorkerTools())
	for _, name := range []string{
		"loot_add", "loot_list", "loot_get",
		"session_add", "session_list", "session_update",
		"pivot_add", "pivot_list", "pivot_get",
		"authz_matrix_record", "authz_matrix",
		"campaign_ingest",
	} {
		if !worker[name] {
			t.Errorf("WorkerTools missing %s", name)
		}
	}
	planner := toolNameSet(ts.PlannerTools())
	for _, name := range []string{"loot_list", "loot_get", "session_list", "pivot_list", "pivot_get", "authz_matrix"} {
		if !planner[name] {
			t.Errorf("PlannerTools missing %s", name)
		}
	}
	// The planner reads the campaign layer; the workers write it.
	if planner["loot_add"] || planner["session_add"] {
		t.Error("planner should not write campaign state: workers own the footholds")
	}
	main := toolNameSet(ts.MainAgentTools())
	for _, name := range []string{"loot_list", "session_list", "pivot_list", "authz_matrix"} {
		if !main[name] {
			t.Errorf("MainAgentTools missing %s", name)
		}
	}
}

func TestCampaignToolsSeededWithoutStores(t *testing.T) {
	seeds := BuiltinToolSeeds()
	byKey := map[string]ToolSeed{}
	for _, s := range seeds {
		byKey[s.Key] = s
	}
	for _, name := range []string{"loot_add", "session_add", "pivot_add", "authz_matrix_record", "campaign_ingest"} {
		s, ok := byKey[name]
		if !ok {
			t.Errorf("%s not seeded", name)
			continue
		}
		if s.Desc == "" {
			t.Errorf("%s has no description", name)
		}
		if s.Schema == nil {
			t.Errorf("%s has no schema", name)
		}
	}
}
