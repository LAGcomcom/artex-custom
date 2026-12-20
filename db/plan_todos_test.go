package db

import "testing"

func TestNormalizePlanTodosDropsEmptyAndCapsStatus(t *testing.T) {
	items := normalizePlanTodos([]PlanTodo{
		{Content: "  step one  ", Status: "completed"},
		{Content: "   ", Status: "pending"},
		{Content: "step two", Status: "weird"},
		{Content: "step three", Status: "IN_PROGRESS"},
	})
	if len(items) != 3 {
		t.Fatalf("items = %+v, want three non-empty entries", items)
	}
	if items[0].Content != "step one" || items[0].Status != "completed" {
		t.Fatalf("first = %+v", items[0])
	}
	if items[1].Status != "pending" || items[2].Status != "in_progress" {
		t.Fatalf("statuses = %+v", items)
	}
}
