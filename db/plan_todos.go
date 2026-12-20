package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// PlanTodo is one line of the planner's scratchpad. It is deliberately small:
// content is the model's own wording, status is one of pending/in_progress/
// completed. The table is per exploration (one task's plan), not global.
type PlanTodo struct {
	Content string `json:"content"`
	Status  string `json:"status"`
}

const (
	planTodoMaxItems   = 200
	planTodoMaxContent = 4000
)

func normalizePlanTodos(items []PlanTodo) []PlanTodo {
	if len(items) > planTodoMaxItems {
		items = items[:planTodoMaxItems]
	}
	out := make([]PlanTodo, 0, len(items))
	for _, it := range items {
		content := strings.TrimSpace(it.Content)
		if content == "" {
			continue
		}
		if runes := []rune(content); len(runes) > planTodoMaxContent {
			content = string(runes[:planTodoMaxContent])
		}
		status := strings.ToLower(strings.TrimSpace(it.Status))
		switch status {
		case "pending", "in_progress", "completed":
		default:
			status = "pending"
		}
		out = append(out, PlanTodo{Content: content, Status: status})
	}
	return out
}

// LoadPlanTodos returns the saved scratchpad for one exploration. Missing row
// is not an error: a task that never planned has no todos.
func (d *DB) LoadPlanTodos(ctx context.Context, explorationID int64) ([]PlanTodo, error) {
	if explorationID <= 0 {
		return nil, errors.New("plan todos require an exploration id")
	}
	var raw []byte
	err := d.QueryRowContext(ctx,
		`SELECT items FROM task_plan_todos WHERE exploration_id = $1`, explorationID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load plan todos: %w", err)
	}
	var items []PlanTodo
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("decode plan todos: %w", err)
	}
	return normalizePlanTodos(items), nil
}

// SavePlanTodos replaces the scratchpad atomically. An empty list deletes the
// row instead of leaving an empty JSON array behind.
func (d *DB) SavePlanTodos(ctx context.Context, explorationID int64, items []PlanTodo) error {
	if explorationID <= 0 {
		return errors.New("plan todos require an exploration id")
	}
	items = normalizePlanTodos(items)
	if len(items) == 0 {
		_, err := d.ExecContext(ctx, `DELETE FROM task_plan_todos WHERE exploration_id = $1`, explorationID)
		return err
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return fmt.Errorf("encode plan todos: %w", err)
	}
	_, err = d.ExecContext(ctx, `
		INSERT INTO task_plan_todos (exploration_id, items)
		VALUES ($1, $2)
		ON CONFLICT (exploration_id) DO UPDATE
		SET items = EXCLUDED.items, updated_at = now()`, explorationID, string(raw))
	if err != nil {
		return fmt.Errorf("save plan todos: %w", err)
	}
	return nil
}
