package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// AttackPath is a persisted campaign hypothesis: an objective plus ordered
// steps, each with preconditions and effects. It lives in the database rather
// than a planner session so a multi-step chain survives restarts, planner
// turnover, and worker handoffs.
type AttackPath struct {
	ID         int64        `json:"id"`
	TaskID     int64        `json:"task_id"`
	GoalID     *int64       `json:"goal_id,omitempty"`
	Name       string       `json:"name"`
	Objective  string       `json:"objective"`
	Status     string       `json:"status"`
	Priority   int          `json:"priority"`
	CreatedBy  string       `json:"created_by"`
	Confidence string       `json:"confidence"`
	Notes      string       `json:"notes,omitempty"`
	Steps      []AttackStep `json:"steps"`
	CreatedAt  time.Time    `json:"created_at"`
	UpdatedAt  time.Time    `json:"updated_at"`
}

// AttackStep is one ordered action of a path. Preconditions/Effects use the
// small predicate language documented in migration 0041: "entity:<key>" or
// "finding:<vulnclass>".
type AttackStep struct {
	ID             int64     `json:"id"`
	PathID         int64     `json:"path_id"`
	Seq            int       `json:"seq"`
	Title          string    `json:"title"`
	Action         string    `json:"action"`
	Preconditions  []string  `json:"preconditions"`
	Effects        []string  `json:"effects"`
	Status         string    `json:"status"`
	IntentID       *int64    `json:"intent_id,omitempty"`
	EvidenceNodeID *int64    `json:"evidence_node_id,omitempty"`
	Notes          string    `json:"notes,omitempty"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// AttackPathInput is accepted by create_attack_path.
type AttackPathInput struct {
	GoalID     *int64            `json:"goal_id,omitempty"`
	Name       string            `json:"name"`
	Objective  string            `json:"objective"`
	Priority   int               `json:"priority,omitempty"`
	Confidence string            `json:"confidence,omitempty"`
	Notes      string            `json:"notes,omitempty"`
	Steps      []AttackStepInput `json:"steps"`
}

// AttackStepInput is one step of a new path; seq is assigned from array order.
type AttackStepInput struct {
	Title         string   `json:"title"`
	Action        string   `json:"action"`
	Preconditions []string `json:"preconditions,omitempty"`
	Effects       []string `json:"effects,omitempty"`
	Notes         string   `json:"notes,omitempty"`
}

// AttackPathStore operates on a task's persisted attack paths.
type AttackPathStore struct {
	db     *DB
	taskID int64
}

func (d *DB) AttackPaths(taskID int64) *AttackPathStore {
	return &AttackPathStore{db: d, taskID: taskID}
}

func (s *ExplorationStore) AttackPaths(taskID int64) *AttackPathStore {
	return s.db.AttackPaths(taskID)
}

var attackStepStatuses = map[string]bool{
	"pending": true, "ready": true, "running": true, "done": true, "failed": true, "skipped": true,
}

var attackPathStatuses = map[string]bool{"active": true, "achieved": true, "abandoned": true}

func normalizeStringList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Create inserts a path and its steps atomically. Sequence numbers are assigned
// from the input order; the first step is not auto-started — the planner decides
// when it becomes ready.
func (s *AttackPathStore) Create(ctx context.Context, in AttackPathInput) (*AttackPath, error) {
	if s.taskID <= 0 {
		return nil, errors.New("attack path requires a task id")
	}
	in.Name = strings.TrimSpace(in.Name)
	in.Objective = strings.TrimSpace(in.Objective)
	if in.Name == "" || in.Objective == "" {
		return nil, errors.New("attack path name and objective are required")
	}
	if len(in.Steps) == 0 {
		return nil, errors.New("attack path needs at least one step")
	}
	if len(in.Steps) > 10 {
		return nil, errors.New("attack path supports at most 10 steps")
	}
	conf := strings.ToLower(strings.TrimSpace(in.Confidence))
	if conf == "" {
		conf = "inferred"
	}
	if conf != "observed" && conf != "inferred" {
		return nil, errors.New("confidence must be observed or inferred")
	}
	if in.GoalID != nil {
		var n int
		err := s.db.QueryRowContext(ctx, `
			SELECT 1 FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id
			WHERE n.id = $1 AND n.kind = 'goal' AND t.id = $2`, *in.GoalID, s.taskID).Scan(&n)
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("goal_id %d is not a goal node of task %d", *in.GoalID, s.taskID)
		}
		if err != nil {
			return nil, err
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var pathID int64
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO task_attack_paths (task_id, goal_id, name, objective, status, priority, created_by, confidence, notes)
		VALUES ($1, $2, $3, $4, 'active', $5, 'planner', $6, $7) RETURNING id`,
		s.taskID, in.GoalID, in.Name, in.Objective, in.Priority, conf, strings.TrimSpace(in.Notes)).Scan(&pathID); err != nil {
		return nil, err
	}
	for i, step := range in.Steps {
		title := strings.TrimSpace(step.Title)
		action := strings.TrimSpace(step.Action)
		if title == "" || action == "" {
			return nil, fmt.Errorf("steps[%d]: title and action are required", i)
		}
		pre, _ := json.Marshal(normalizeStringList(step.Preconditions))
		eff, _ := json.Marshal(normalizeStringList(step.Effects))
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO task_attack_steps (path_id, seq, title, action, preconditions, effects, status, notes)
			VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7)`,
			pathID, i+1, title, action, string(pre), string(eff), strings.TrimSpace(step.Notes)); err != nil {
			return nil, fmt.Errorf("steps[%d]: %w", i, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.Get(ctx, pathID)
}

// Get reads one path with its steps.
func (s *AttackPathStore) Get(ctx context.Context, pathID int64) (*AttackPath, error) {
	var p AttackPath
	var goal sql.NullInt64
	err := s.db.QueryRowContext(ctx, `
		SELECT id, task_id, goal_id, name, objective, status, priority, created_by, confidence, notes, created_at, updated_at
		FROM task_attack_paths WHERE id = $1 AND task_id = $2`, pathID, s.taskID).
		Scan(&p.ID, &p.TaskID, &goal, &p.Name, &p.Objective, &p.Status, &p.Priority, &p.CreatedBy, &p.Confidence, &p.Notes, &p.CreatedAt, &p.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, errors.New("attack path not found")
	}
	if err != nil {
		return nil, err
	}
	if goal.Valid {
		p.GoalID = &goal.Int64
	}
	steps, err := s.steps(ctx, pathID)
	if err != nil {
		return nil, err
	}
	p.Steps = steps
	return &p, nil
}

func (s *AttackPathStore) steps(ctx context.Context, pathID int64) ([]AttackStep, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, path_id, seq, title, action, preconditions, effects, status, intent_id, evidence_node_id, notes, updated_at
		FROM task_attack_steps WHERE path_id = $1 ORDER BY seq`, pathID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AttackStep{}
	for rows.Next() {
		var st AttackStep
		var pre, eff []byte
		var intent, evidence sql.NullInt64
		if err := rows.Scan(&st.ID, &st.PathID, &st.Seq, &st.Title, &st.Action, &pre, &eff, &st.Status, &intent, &evidence, &st.Notes, &st.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(pre, &st.Preconditions)
		_ = json.Unmarshal(eff, &st.Effects)
		if st.Preconditions == nil {
			st.Preconditions = []string{}
		}
		if st.Effects == nil {
			st.Effects = []string{}
		}
		if intent.Valid {
			st.IntentID = &intent.Int64
		}
		if evidence.Valid {
			st.EvidenceNodeID = &evidence.Int64
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// List returns all paths of the task, highest priority first.
func (s *AttackPathStore) List(ctx context.Context) ([]AttackPath, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id FROM task_attack_paths WHERE task_id = $1 ORDER BY priority DESC, id`, s.taskID)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	out := make([]AttackPath, 0, len(ids))
	for _, id := range ids {
		p, err := s.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, nil
}

// UpdateStep updates one step, scoped through its path's task. Empty notes keep
// the existing note; nil intent/evidence keep the existing value.
func (s *AttackPathStore) UpdateStep(ctx context.Context, stepID int64, status string, intentID, evidenceNodeID *int64, notes string) error {
	status = strings.ToLower(strings.TrimSpace(status))
	if !attackStepStatuses[status] {
		return fmt.Errorf("invalid step status %q", status)
	}
	if intentID != nil {
		var n int
		if err := s.db.QueryRowContext(ctx, `
			SELECT 1 FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id
			WHERE n.id = $1 AND n.kind = 'intent' AND t.id = $2`, *intentID, s.taskID).Scan(&n); err != nil {
			return fmt.Errorf("intent_id %d is not an intent node of task %d", *intentID, s.taskID)
		}
	}
	if evidenceNodeID != nil {
		var n int
		if err := s.db.QueryRowContext(ctx, `
			SELECT 1 FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id
			WHERE n.id = $1 AND t.id = $2`, *evidenceNodeID, s.taskID).Scan(&n); err != nil {
			return fmt.Errorf("evidence_node_id %d does not belong to task %d", *evidenceNodeID, s.taskID)
		}
	}
	tag, err := s.db.ExecContext(ctx, `
		UPDATE task_attack_steps st
		SET status = $1,
		    intent_id = COALESCE($2, st.intent_id),
		    evidence_node_id = COALESCE($3, st.evidence_node_id),
		    notes = CASE WHEN $4 = '' THEN st.notes ELSE $4 END,
		    updated_at = now()
		FROM task_attack_paths p
		WHERE st.path_id = p.id AND st.id = $5 AND p.task_id = $6`,
		status, intentID, evidenceNodeID, strings.TrimSpace(notes), stepID, s.taskID)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return errors.New("attack step not found")
	}
	return nil
}

// SetStatus updates a path's lifecycle state. Optional notes are kept with the
// path so an abandoned path records why it was abandoned.
func (s *AttackPathStore) SetStatus(ctx context.Context, pathID int64, status string, notes ...string) error {
	status = strings.ToLower(strings.TrimSpace(status))
	if !attackPathStatuses[status] {
		return fmt.Errorf("invalid path status %q", status)
	}
	note := ""
	if len(notes) > 0 {
		note = strings.TrimSpace(notes[0])
	}
	tag, err := s.db.ExecContext(ctx, `
		UPDATE task_attack_paths
		SET status = $1, notes = CASE WHEN $2 = '' THEN notes ELSE $2 END, updated_at = now()
		WHERE id = $3 AND task_id = $4`, status, note, pathID, s.taskID)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return errors.New("attack path not found")
	}
	return nil
}
