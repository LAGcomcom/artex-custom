package db

import (
	"errors"
	"testing"
)

// Phase engine tests need PostgreSQL (ARTEX_PG_DSN); they skip without it.

func phaseFixture(t *testing.T) (*DB, *ExplorationStore, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("phase fixture", "walk the phases", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return d, d.Exploration(task.ExplorationID), task.ID
}

func TestTaskPhasesSeededOnCreate(t *testing.T) {
	_, s, taskID := phaseFixture(t)
	phases, err := s.TaskPhases(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(phases) != len(TaskPhaseOrder) {
		t.Fatalf("expected %d phases, got %d", len(TaskPhaseOrder), len(phases))
	}
	if phases[0].Phase != "recon" || phases[0].Status != "active" {
		t.Fatalf("recon must start active: %+v", phases[0])
	}
	for _, p := range phases[1:] {
		if p.Status != "pending" {
			t.Fatalf("phase %s should be pending, got %s", p.Phase, p.Status)
		}
	}
}

func TestAdvanceTaskPhase(t *testing.T) {
	_, s, taskID := phaseFixture(t)
	if err := s.AdvanceTaskPhase(taskID, "recon", "surface", []int64{1, 2}, ""); err != nil {
		t.Fatal(err)
	}
	cur, err := s.CurrentTaskPhase(taskID)
	if err != nil || cur == nil || cur.Phase != "surface" {
		t.Fatalf("expected surface active, got %+v err=%v", cur, err)
	}
	phases, _ := s.TaskPhases(taskID)
	if phases[0].Status != "done" || phases[0].CompletedAt == nil {
		t.Fatalf("recon not marked done: %+v", phases[0])
	}
	if len(phases[0].Evidence) != 2 {
		t.Fatalf("evidence not stored: %+v", phases[0].Evidence)
	}
}

func TestAdvanceTaskPhaseRejectsNonSuccessor(t *testing.T) {
	_, s, taskID := phaseFixture(t)
	if err := s.AdvanceTaskPhase(taskID, "recon", "vuln", nil, ""); err == nil {
		t.Fatal("advancing two phases at once must fail")
	}
	if err := s.AdvanceTaskPhase(taskID, "surface", "vuln", nil, ""); err == nil {
		t.Fatal("advancing from an inactive phase must fail")
	}
}

func TestAdvanceTaskPhaseConcurrentOneWins(t *testing.T) {
	_, s, taskID := phaseFixture(t)
	errs := make(chan error, 2)
	for range 2 {
		go func() { errs <- s.AdvanceTaskPhase(taskID, "recon", "surface", nil, "") }()
	}
	var ok, fail int
	for range 2 {
		if err := <-errs; err != nil {
			fail++
		} else {
			ok++
		}
	}
	if ok != 1 || fail != 1 {
		t.Fatalf("expected exactly one winner, ok=%d fail=%d", ok, fail)
	}
}

// A skip only moves the spine from the ACTIVE phase. The old implementation
// accepted a pending row, so "skip surface" while recon was active returned nil
// and left recon active: the caller believed surface was skipped and the task
// never moved.
func TestSkipTaskPhaseRejectsPendingPhase(t *testing.T) {
	_, s, taskID := phaseFixture(t)
	if _, err := s.SkipTaskPhase(taskID, "surface", "not this one"); err == nil {
		t.Fatal("skipping a pending phase must fail")
	}
	cur, err := s.CurrentTaskPhase(taskID)
	if err != nil || cur == nil || cur.Phase != "recon" {
		t.Fatalf("a rejected skip must not move the spine: %+v %v", cur, err)
	}
	phases, _ := s.TaskPhases(taskID)
	for _, p := range phases {
		if p.Phase == "surface" && p.Status != "pending" {
			t.Fatalf("surface changed by a rejected skip: %+v", p)
		}
	}
}

func TestSkipTaskPhaseMovesToSuccessor(t *testing.T) {
	_, s, taskID := phaseFixture(t)
	terminal, err := s.SkipTaskPhase(taskID, "recon", "nothing to recon")
	if err != nil || terminal {
		t.Fatalf("skip recon: terminal=%v err=%v", terminal, err)
	}
	cur, err := s.CurrentTaskPhase(taskID)
	if err != nil || cur == nil || cur.Phase != "surface" {
		t.Fatalf("surface should be active after skipping recon: %+v %v", cur, err)
	}
	phases, _ := s.TaskPhases(taskID)
	if phases[0].Status != "skipped" || phases[0].SkipReason != "nothing to recon" {
		t.Fatalf("recon not recorded as skipped: %+v", phases[0])
	}
}

// Skipping the last phase leaves no active row; the caller must be told instead
// of getting an ordinary success.
func TestSkipTaskPhaseLastPhaseIsTerminal(t *testing.T) {
	_, s, taskID := phaseFixture(t)
	for i := 0; i+1 < len(TaskPhaseOrder); i++ {
		if err := s.AdvanceTaskPhase(taskID, TaskPhaseOrder[i], TaskPhaseOrder[i+1], nil, ""); err != nil {
			t.Fatal(err)
		}
	}
	terminal, err := s.SkipTaskPhase(taskID, "report", "nothing to report")
	if err != nil {
		t.Fatal(err)
	}
	if !terminal {
		t.Fatal("skipping the last phase must report a terminal spine")
	}
	cur, err := s.CurrentTaskPhase(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if cur != nil {
		t.Fatalf("no phase should be active after the terminal skip, got %+v", cur)
	}
}

// Reopen rewinds the spine: exactly one phase stays active, and reopening a
// pending future phase is refused instead of producing two active rows.
func TestReopenTaskPhaseKeepsOneActive(t *testing.T) {
	_, s, taskID := phaseFixture(t)
	if err := s.AdvanceTaskPhase(taskID, "recon", "surface", nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.ReopenTaskPhase(taskID, "vuln", "jump ahead"); err == nil {
		t.Fatal("reopening a pending phase must fail")
	}
	if err := s.ReopenTaskPhase(taskID, "recon", "start over"); err != nil {
		t.Fatal(err)
	}
	phases, err := s.TaskPhases(taskID)
	if err != nil {
		t.Fatal(err)
	}
	active := 0
	for _, p := range phases {
		if p.Status == "active" {
			active++
			if p.Phase != "recon" {
				t.Fatalf("unexpected active phase after reopen: %+v", p)
			}
		}
	}
	if active != 1 {
		t.Fatalf("active phases after reopen = %d, want 1", active)
	}
	if err := s.ReopenTaskPhase(taskID, "recon", "again"); err == nil {
		t.Fatal("reopening the already active phase must fail")
	}
}

func TestSeedTaskPhasesIdempotent(t *testing.T) {
	_, s, taskID := phaseFixture(t)
	if err := s.SeedTaskPhases(taskID); err != nil {
		t.Fatal(err)
	}
	phases, _ := s.TaskPhases(taskID)
	if len(phases) != len(TaskPhaseOrder) {
		t.Fatalf("idempotent seed changed row count: %d", len(phases))
	}
}

// ErrTaskNotFound sanity: DeleteTask then phases must be gone (cascade).
func TestTaskPhasesCascadeDelete(t *testing.T) {
	d, s, taskID := phaseFixture(t)
	if err := d.DeleteTask(taskID); err != nil {
		t.Fatal(err)
	}
	phases, err := s.TaskPhases(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(phases) != 0 {
		t.Fatalf("phases survived task delete: %d", len(phases))
	}
	_ = errors.Is
}
