package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The planner scratchpad is the only state a planner session carries between
// wake-ups. This test pins the two halves of its persistence: the first
// todoFor seeds from the database, and persistTodos writes the latest list back.
func TestPlannerTodoPersistenceSeedsAndSaves(t *testing.T) {
	loaded := []db.PlanTodo{
		{Content: "confirm the upload filter", Status: "completed"},
		{Content: "upload the bypass that survived", Status: "pending"},
	}
	var saved []db.PlanTodo
	var savedFor int64

	p := NewPlanner(nil, "", t.TempDir(), nil, 0, 0)
	p.SetTodoPersistence(
		func(_ context.Context, explorationID int64) ([]db.PlanTodo, error) {
			if explorationID != 42 {
				t.Fatalf("load called with exploration %d, want 42", explorationID)
			}
			return loaded, nil
		},
		func(_ context.Context, explorationID int64, items []db.PlanTodo) error {
			savedFor = explorationID
			saved = append([]db.PlanTodo(nil), items...)
			return nil
		},
	)

	store := p.todoFor(context.Background(), 42)
	got := store.List()
	if len(got) != 2 || got[0].Content != loaded[0].Content || got[1].Status != "pending" {
		t.Fatalf("seeded todos = %+v, want %+v", got, loaded)
	}

	raw, _ := json.Marshal(map[string]any{"todos": []map[string]string{
		{"content": "confirm the upload filter", "status": "completed"},
		{"content": "upload the bypass that survived", "status": "completed"},
		{"content": "request the file and prove execution", "status": "in_progress"},
	}})
	if _, err := store.Tool().Call(context.Background(), raw, nil); err != nil {
		t.Fatalf("TodoWrite: %v", err)
	}
	p.persistTodos(42)
	if savedFor != 42 {
		t.Fatalf("save called with exploration %d, want 42", savedFor)
	}
	if len(saved) != 3 || saved[2].Status != "in_progress" {
		t.Fatalf("saved todos = %+v, want the updated three-item list", saved)
	}
}

func TestPlannerTodoPersistenceWithoutStore(t *testing.T) {
	p := NewPlanner(nil, "", t.TempDir(), nil, 0, 0)
	// No persistence wired: todoFor still returns a usable in-memory store.
	store := p.todoFor(context.Background(), 7)
	if store == nil || len(store.List()) != 0 {
		t.Fatalf("memory-only todoFor = %+v, want an empty store", store)
	}
	// persistTodos must be a no-op rather than a panic.
	p.persistTodos(7)
}
