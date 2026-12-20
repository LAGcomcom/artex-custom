package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// Task phases: the six-stage spine (recon → surface → vuln → exploit → post →
// report) a task's planner works through. The table is task-scoped; a task with
// no rows predates the feature and is treated as "phase engine off" — nothing
// about its behaviour changes until phase_control is first used.
//
// The phase is a planning boundary, not a permission check. The gate that must
// be satisfied before advancing lives in the agent layer (agent/phase_gate.go),
// because it reads graph/asset state, not just this table.

// TaskPhaseOrder is the canonical order. New tasks seed all six.
var TaskPhaseOrder = []string{"recon", "surface", "vuln", "exploit", "post", "report"}

// TaskPhase is one row.
type TaskPhase struct {
	TaskID      int64           `json:"task_id"`
	Phase       string          `json:"phase"`
	Status      string          `json:"status"`
	Gate        json.RawMessage `json:"gate,omitempty"`
	Evidence    []int64         `json:"evidence,omitempty"`
	SkipReason  string          `json:"skip_reason,omitempty"`
	EnteredAt   *time.Time      `json:"entered_at,omitempty"`
	CompletedAt *time.Time      `json:"completed_at,omitempty"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// IsValidTaskPhase reports whether p is one of the six canonical phases.
func IsValidTaskPhase(p string) bool {
	for _, x := range TaskPhaseOrder {
		if x == p {
			return true
		}
	}
	return false
}

// seedTaskPhasesTx inserts the six rows inside the task-creation transaction:
// recon active, the rest pending. ON CONFLICT DO NOTHING keeps retries harmless.
//
// A schema without task_phases (a database opened against a migration set older
// than 0048, as the migration-replay tests build on purpose) is not an error:
// the phase engine simply stays off for that database, exactly as it does for a
// task created before the feature existed.
func seedTaskPhasesTx(tx *sql.Tx, taskID int64) error {
	// Ask the catalog first rather than inserting and swallowing 42P01: an error
	// inside a transaction aborts it, so "INSERT and ignore" would leave the
	// caller's commit failing instead of the seed being skipped.
	var exists bool
	if err := tx.QueryRow(`SELECT to_regclass('public.task_phases') IS NOT NULL`).Scan(&exists); err != nil {
		return fmt.Errorf("probe task_phases: %w", err)
	}
	if !exists {
		return nil
	}
	for i, p := range TaskPhaseOrder {
		status := "pending"
		var entered any
		if i == 0 {
			status = "active"
			entered = time.Now()
		}
		if _, err := tx.Exec(`
INSERT INTO task_phases(task_id, phase, status, entered_at)
VALUES ($1,$2,$3,$4) ON CONFLICT (task_id, phase) DO NOTHING`, taskID, p, status, entered); err != nil {
			return fmt.Errorf("seed task phase %s: %w", p, err)
		}
	}
	return nil
}

// SeedTaskPhases is the store-bound form of the lazy seed, so tool code that
// only holds an ExplorationStore can still initialise a pre-feature task.
func (s *ExplorationStore) SeedTaskPhases(taskID int64) error { return s.db.SeedTaskPhases(taskID) }

// SeedTaskPhases is the lazy/external form: it creates the six rows if the task
// has none. Used by phase_control on tasks created before the feature existed.
func (d *DB) SeedTaskPhases(taskID int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM task_phases WHERE task_id=$1`, taskID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if err := seedTaskPhasesTx(tx, taskID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// TaskPhases returns all rows in canonical order.
func (s *ExplorationStore) TaskPhases(taskID int64) ([]TaskPhase, error) {
	rows, err := s.db.Query(`
SELECT task_id, phase, status, gate, evidence, skip_reason, entered_at, completed_at, updated_at
FROM task_phases WHERE task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byPhase := map[string]TaskPhase{}
	for rows.Next() {
		var p TaskPhase
		var gate, evidence []byte
		if err := rows.Scan(&p.TaskID, &p.Phase, &p.Status, &gate, &evidence, &p.SkipReason, &p.EnteredAt, &p.CompletedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		p.Gate = json.RawMessage(gate)
		_ = json.Unmarshal(evidence, &p.Evidence)
		byPhase[p.Phase] = p
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]TaskPhase, 0, len(byPhase))
	for _, name := range TaskPhaseOrder {
		if p, ok := byPhase[name]; ok {
			out = append(out, p)
		}
	}
	return out, nil
}

// CurrentTaskPhase returns the active phase, or nil when the task has no phase
// rows (feature not seeded) — callers must treat nil as "disabled", not as error.
func (s *ExplorationStore) CurrentTaskPhase(taskID int64) (*TaskPhase, error) {
	var p TaskPhase
	var gate, evidence []byte
	err := s.db.QueryRow(`
SELECT task_id, phase, status, gate, evidence, skip_reason, entered_at, completed_at, updated_at
FROM task_phases WHERE task_id=$1 AND status='active'`, taskID).
		Scan(&p.TaskID, &p.Phase, &p.Status, &gate, &evidence, &p.SkipReason, &p.EnteredAt, &p.CompletedAt, &p.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p.Gate = json.RawMessage(gate)
	_ = json.Unmarshal(evidence, &p.Evidence)
	return &p, nil
}

// AdvanceTaskPhase moves from → to in one statement pair. from must be the
// currently active phase and to must be its immediate successor; the compare is
// done in SQL (status='active') so two concurrent advances cannot both win.
func (s *ExplorationStore) AdvanceTaskPhase(taskID int64, from, to string, evidence []int64, reason string) error {
	if !IsValidTaskPhase(from) || !IsValidTaskPhase(to) {
		return fmt.Errorf("invalid phase transition %q → %q", from, to)
	}
	if phaseIndex(to) != phaseIndex(from)+1 {
		return fmt.Errorf("phase %q is not the successor of %q", to, from)
	}
	ev, _ := json.Marshal(evidence)
	if len(evidence) == 0 {
		ev = []byte("[]")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`
UPDATE task_phases SET status='done', completed_at=now(), updated_at=now(), evidence=$3
WHERE task_id=$1 AND phase=$2 AND status='active'`, taskID, from, string(ev))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("phase %q is not active (another advance won or the phase moved)", from)
	}
	res2, err := tx.Exec(`
UPDATE task_phases SET status='active', entered_at=now(), updated_at=now(), skip_reason=$3
WHERE task_id=$1 AND phase=$2 AND status='pending'`, taskID, to, reason)
	if err != nil {
		return err
	}
	if n, _ := res2.RowsAffected(); n != 1 {
		return fmt.Errorf("phase %q is not pending (was it skipped? reopen it first)", to)
	}
	return tx.Commit()
}

// SkipTaskPhase marks the ACTIVE phase skipped and activates its successor.
//
// Only the active phase may be skipped. The previous implementation accepted any
// pending row, so "skip surface" while recon was still active marked a future
// phase skipped, activated it in a second statement that could silently match no
// row, and returned nil with the task still on recon — a skip that reported
// success and changed nothing.
//
// The bool is terminal: true means no phase remained to activate, so the task now
// has no active phase. Callers must surface that instead of reporting an ordinary
// skip. Everything runs in one transaction with the task's phase rows locked, so
// two concurrent transitions cannot both succeed.
func (s *ExplorationStore) SkipTaskPhase(taskID int64, phase, reason string) (bool, error) {
	if !IsValidTaskPhase(phase) {
		return false, fmt.Errorf("invalid phase %q", phase)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck
	statuses, err := lockTaskPhaseStatuses(tx, taskID)
	if err != nil {
		return false, err
	}
	status, found := statuses[phase]
	if !found {
		return false, fmt.Errorf("phase %q not found", phase)
	}
	if status != "active" {
		return false, fmt.Errorf("phase %q is %s; only the active phase can be skipped", phase, status)
	}
	res, err := tx.Exec(`
UPDATE task_phases SET status='skipped', skip_reason=$3, completed_at=now(), updated_at=now()
WHERE task_id=$1 AND phase=$2 AND status='active'`, taskID, phase, reason)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return false, fmt.Errorf("phase %q is no longer active (another transition won)", phase)
	}
	next := ""
	for i := phaseIndex(phase) + 1; i < len(TaskPhaseOrder); i++ {
		if statuses[TaskPhaseOrder[i]] == "pending" {
			next = TaskPhaseOrder[i]
			break
		}
	}
	if next == "" {
		// The last phase: commit the skip, then tell the caller the spine is done.
		return true, tx.Commit()
	}
	res, err = tx.Exec(`
UPDATE task_phases SET status='active', entered_at=now(), updated_at=now()
WHERE task_id=$1 AND phase=$2 AND status='pending'`, taskID, next)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return false, fmt.Errorf("phase %q could not be activated (it is no longer pending)", next)
	}
	return false, tx.Commit()
}

// lockTaskPhaseStatuses locks the task's phase rows and returns phase → status.
// FOR UPDATE serialises skip/reopen against advance and against each other.
func lockTaskPhaseStatuses(tx *sql.Tx, taskID int64) (map[string]string, error) {
	rows, err := tx.Query(`SELECT phase, status FROM task_phases WHERE task_id=$1 FOR UPDATE`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	statuses := map[string]string{}
	for rows.Next() {
		var phase, status string
		if err := rows.Scan(&phase, &status); err != nil {
			return nil, err
		}
		statuses[phase] = status
	}
	return statuses, rows.Err()
}

// ReopenTaskPhase puts a done/skipped phase back to active and rewinds the
// spine: the phase that was active, and every later phase that had finished,
// return to pending, so exactly one phase stays active and the order holds.
//
// Reopening a pending phase (a future one) is rejected: it would activate a
// phase after the current one and leave the earlier phase still active, which is
// the double-active state this function must never produce.
func (s *ExplorationStore) ReopenTaskPhase(taskID int64, phase, reason string) error {
	if !IsValidTaskPhase(phase) {
		return fmt.Errorf("invalid phase %q", phase)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	statuses, err := lockTaskPhaseStatuses(tx, taskID)
	if err != nil {
		return err
	}
	status, found := statuses[phase]
	if !found {
		return fmt.Errorf("phase %q not found", phase)
	}
	switch status {
	case "active":
		return fmt.Errorf("phase %q is already active", phase)
	case "pending":
		return fmt.Errorf("phase %q is pending; advance to it instead of reopening", phase)
	}
	// Rewind: the running phase and every finished phase after the target go back
	// to pending. A skipped phase keeps its deliberate skip.
	for _, later := range TaskPhaseOrder[phaseIndex(phase)+1:] {
		if statuses[later] != "active" && statuses[later] != "done" {
			continue
		}
		if _, err := tx.Exec(`
UPDATE task_phases SET status='pending', completed_at=NULL, updated_at=now()
WHERE task_id=$1 AND phase=$2 AND status IN ('active','done')`, taskID, later); err != nil {
			return err
		}
	}
	res, err := tx.Exec(`
UPDATE task_phases SET status='active', entered_at=now(), completed_at=NULL, skip_reason=$3, updated_at=now()
WHERE task_id=$1 AND phase=$2`, taskID, phase, reason)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("phase %q not found", phase)
	}
	return tx.Commit()
}

// SetTaskPhaseGate stores the last gate result (advisory, for display).
func (s *ExplorationStore) SetTaskPhaseGate(taskID int64, phase string, gate map[string]any) error {
	raw, _ := json.Marshal(gate)
	_, err := s.db.Exec(`UPDATE task_phases SET gate=$3, updated_at=now() WHERE task_id=$1 AND phase=$2`, taskID, phase, string(raw))
	return err
}

func phaseIndex(p string) int {
	for i, x := range TaskPhaseOrder {
		if x == p {
			return i
		}
	}
	return -1
}

// nextPendingPhase returns the first pending phase after p (or "").
func nextPendingPhase(p string) string {
	i := phaseIndex(p)
	if i < 0 {
		return ""
	}
	if i+1 < len(TaskPhaseOrder) {
		return TaskPhaseOrder[i+1]
	}
	return ""
}
