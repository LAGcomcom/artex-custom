package db

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// TaskArsenalHit is one payload that was tried against one target, and what came
// of it. The shelf (package arsenal) is generic; this row is the part that is
// true on this engagement.
type TaskArsenalHit struct {
	ID             int64     `json:"id"`
	TaskID         int64     `json:"task_id"`
	ArsenalID      string    `json:"arsenal_id"`
	Name           string    `json:"name,omitempty"`
	Stack          string    `json:"stack,omitempty"`
	Target         string    `json:"target,omitempty"`
	Payload        string    `json:"payload,omitempty"`
	Result         string    `json:"result"`
	Evidence       string    `json:"evidence,omitempty"`
	EvidenceNodeID *int64    `json:"evidence_node_id,omitempty"`
	Notes          string    `json:"notes,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// TaskArsenalHitInput is one record accepted by arsenal_record.
type TaskArsenalHitInput struct {
	ArsenalID      string `json:"arsenal_id"`
	Name           string `json:"name,omitempty"`
	Stack          string `json:"stack,omitempty"`
	Target         string `json:"target,omitempty"`
	Payload        string `json:"payload,omitempty"`
	Result         string `json:"result,omitempty"`
	Evidence       string `json:"evidence,omitempty"`
	EvidenceNodeID *int64 `json:"evidence_node_id,omitempty"`
	Notes          string `json:"notes,omitempty"`
}

// TaskArsenalResults mirrors the CHECK on task_arsenal_hits.result.
func TaskArsenalResults() []string { return []string{"worked", "failed", "unknown"} }

var taskArsenalResultSet = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range TaskArsenalResults() {
		m[k] = true
	}
	return m
}()

// ArsenalStore operates on one task's payload history.
type ArsenalStore struct {
	db     *DB
	taskID int64
}

func (d *DB) Arsenal(taskID int64) *ArsenalStore { return &ArsenalStore{db: d, taskID: taskID} }

func (s *ExplorationStore) Arsenal(taskID int64) *ArsenalStore { return s.db.Arsenal(taskID) }

func (s *ArsenalStore) TaskID() int64 { return s.taskID }

func (in TaskArsenalHitInput) normalize() (TaskArsenalHitInput, error) {
	in.ArsenalID = strings.TrimSpace(in.ArsenalID)
	in.Name = strings.TrimSpace(in.Name)
	in.Stack = strings.TrimSpace(in.Stack)
	in.Target = strings.TrimSpace(in.Target)
	in.Payload = strings.TrimSpace(in.Payload)
	in.Evidence = strings.TrimSpace(in.Evidence)
	in.Notes = strings.TrimSpace(in.Notes)
	if in.ArsenalID == "" {
		return in, errors.New("arsenal_id is required: which shelf entry this is")
	}
	in.Result = strings.ToLower(strings.TrimSpace(in.Result))
	if in.Result == "" {
		in.Result = "unknown"
	}
	if !taskArsenalResultSet[in.Result] {
		return in, errors.New("result must be worked, failed or unknown")
	}
	return in, nil
}

// Record writes one hit. The same (arsenal_id, target) updates the row in place:
// trying the same payload against the same host twice is one history entry with
// the later verdict, not two rows that disagree.
func (s *ArsenalStore) Record(ctx context.Context, in TaskArsenalHitInput) (*TaskArsenalHit, error) {
	if s.taskID <= 0 {
		return nil, errors.New("arsenal hits require a task id")
	}
	in, err := in.normalize()
	if err != nil {
		return nil, err
	}
	if in.EvidenceNodeID != nil {
		if err := CheckTaskNode(ctx, s.db, s.taskID, *in.EvidenceNodeID); err != nil {
			return nil, err
		}
	}
	var out TaskArsenalHit
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO task_arsenal_hits (task_id, arsenal_id, name, stack, target, payload, result, evidence, evidence_node_id, notes)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (task_id, arsenal_id, target) DO UPDATE
		SET name       = CASE WHEN EXCLUDED.name = '' THEN task_arsenal_hits.name ELSE EXCLUDED.name END,
		    stack      = CASE WHEN EXCLUDED.stack = '' THEN task_arsenal_hits.stack ELSE EXCLUDED.stack END,
		    payload    = CASE WHEN EXCLUDED.payload = '' THEN task_arsenal_hits.payload ELSE EXCLUDED.payload END,
		    result     = EXCLUDED.result,
		    evidence   = CASE WHEN EXCLUDED.evidence = '' THEN task_arsenal_hits.evidence ELSE EXCLUDED.evidence END,
		    evidence_node_id = COALESCE(EXCLUDED.evidence_node_id, task_arsenal_hits.evidence_node_id),
		    notes      = CASE WHEN EXCLUDED.notes = '' THEN task_arsenal_hits.notes ELSE EXCLUDED.notes END,
		    updated_at = now()
		RETURNING id, task_id, arsenal_id, name, stack, target, payload, result, evidence, evidence_node_id, notes, created_at, updated_at`,
		s.taskID, in.ArsenalID, in.Name, in.Stack, in.Target, in.Payload, in.Result, in.Evidence, in.EvidenceNodeID, in.Notes).
		Scan(&out.ID, &out.TaskID, &out.ArsenalID, &out.Name, &out.Stack, &out.Target, &out.Payload,
			&out.Result, &out.Evidence, &out.EvidenceNodeID, &out.Notes, &out.CreatedAt, &out.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// List returns the task's hits: worked first, then the rest, newest first, so a
// worker reading the history sees what to repeat before what to avoid.
func (s *ArsenalStore) List(ctx context.Context, result string) ([]TaskArsenalHit, error) {
	if s.taskID <= 0 {
		return nil, errors.New("arsenal hits require a task id")
	}
	result = strings.ToLower(strings.TrimSpace(result))
	q := `
		SELECT id, task_id, arsenal_id, name, stack, target, payload, result, evidence, evidence_node_id, notes, created_at, updated_at
		FROM task_arsenal_hits WHERE task_id = $1`
	args := []any{s.taskID}
	if result != "" && result != "all" {
		if !taskArsenalResultSet[result] {
			return nil, fmt.Errorf("result must be worked, failed, unknown or all")
		}
		q += " AND result = $2"
		args = append(args, result)
	}
	q += " ORDER BY CASE result WHEN 'worked' THEN 0 WHEN 'unknown' THEN 1 ELSE 2 END, updated_at DESC"
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskArsenalHit
	for rows.Next() {
		var h TaskArsenalHit
		if err := rows.Scan(&h.ID, &h.TaskID, &h.ArsenalID, &h.Name, &h.Stack, &h.Target, &h.Payload,
			&h.Result, &h.Evidence, &h.EvidenceNodeID, &h.Notes, &h.CreatedAt, &h.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	// Order by the entry's hit rate in this task, not just by this row's verdict:
	// a payload that worked on three of four hosts is a better bet than one that
	// worked once, even when the row you are looking at is that one success.
	if stats, serr := s.Stats(ctx); serr == nil && len(stats) > 0 {
		rate := func(id string) int {
			st, ok := stats[id]
			if !ok {
				return -1
			}
			if attempts := st.Worked + st.Failed; attempts > 0 {
				return st.Worked * 100 / attempts
			}
			return -1
		}
		sort.SliceStable(out, func(i, j int) bool {
			ri, rj := rate(out[i].ArsenalID), rate(out[j].ArsenalID)
			if ri != rj {
				return ri > rj
			}
			return resultRank(out[i].Result) < resultRank(out[j].Result)
		})
	}
	return out, nil
}

func resultRank(result string) int {
	switch result {
	case "worked":
		return 0
	case "unknown":
		return 1
	default:
		return 2
	}
}

// Summary counts the history by verdict, including zeroes, so a panel can render
// three fixed cells without inventing the missing ones.
func (s *ArsenalStore) Summary(ctx context.Context) (map[string]int, error) {
	out := map[string]int{"worked": 0, "failed": 0, "unknown": 0}
	rows, err := s.db.QueryContext(ctx, `SELECT result, count(*) FROM task_arsenal_hits WHERE task_id = $1 GROUP BY result`, s.taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

// ArsenalStat is one shelf entry's record in this task: how many of its targets
// worked, failed, or were left undecided. It is the denominator behind
// arsenal_search's ordering, not a claim that a payload is good.
type ArsenalStat struct {
	ArsenalID string `json:"arsenal_id"`
	Worked    int    `json:"worked"`
	Failed    int    `json:"failed"`
	Unknown   int    `json:"unknown"`
}

// Stats returns the per-entry verdict counts of this task's history.
func (s *ArsenalStore) Stats(ctx context.Context) (map[string]ArsenalStat, error) {
	if s.taskID <= 0 {
		return nil, errors.New("arsenal hits require a task id")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT arsenal_id,
		       count(*) FILTER (WHERE result = 'worked'),
		       count(*) FILTER (WHERE result = 'failed'),
		       count(*) FILTER (WHERE result = 'unknown')
		FROM task_arsenal_hits WHERE task_id = $1 GROUP BY arsenal_id`, s.taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ArsenalStat{}
	for rows.Next() {
		var st ArsenalStat
		if err := rows.Scan(&st.ArsenalID, &st.Worked, &st.Failed, &st.Unknown); err != nil {
			return nil, err
		}
		out[st.ArsenalID] = st
	}
	return out, rows.Err()
}
