package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// phase_control (PG): a fresh task starts in recon; advancing with an empty
// evidence base is blocked (not silently allowed); a forced advance with a reason
// succeeds; a non-successor target is refused; graph_overview carries the phase.
func TestPhaseControlPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("phase_control", "phase.example.com", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(store, "planner")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(d.Assets(), d.Companies())

	tool := tsx.phaseControl()
	call := func(in map[string]any) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(in)
		res, err := tool.Call(context.Background(), raw, &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.Unmarshal([]byte(res.Flatten()), &out)
		return out
	}

	out := call(map[string]any{"action": "advance", "phase": "surface"})
	if ok, _ := out["ok"].(bool); ok {
		t.Fatalf("empty recon gate must block the advance: %+v", out)
	}
	if missing, _ := out["missing"].([]any); len(missing) == 0 {
		t.Fatalf("blocked advance must name what is missing: %+v", out)
	}

	out = call(map[string]any{"action": "advance", "phase": "vuln"})
	if _, exists := out["ok"]; exists {
		t.Fatalf("non-successor advance must be refused: %+v", out)
	}

	out = call(map[string]any{"action": "advance", "phase": "surface", "force": true, "reason": "fixture: no assets in this synthetic task"})
	if ok, _ := out["ok"].(bool); !ok {
		t.Fatalf("forced advance should succeed: %+v", out)
	}
	cur, err := store.CurrentTaskPhase(task.ID)
	if err != nil || cur == nil || cur.Phase != "surface" {
		t.Fatalf("current phase should be surface: %+v err=%v", cur, err)
	}

	ov := tsx.phaseOverview(context.Background())
	if ov == nil || ov["current"] != "surface" {
		t.Fatalf("graph overview missing phase: %+v", ov)
	}
}
