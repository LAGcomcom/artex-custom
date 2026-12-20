-- Task phases: the six-stage spine the planner plans against.
--
-- One active phase per task (enforced by the partial unique index below). A phase
-- is a *planning* boundary, not a permission: it tells the planner which work
-- class is current and what must exist before advancing. Old tasks have no rows
-- here and behave exactly as before; rows are seeded at task creation and lazily
-- for tasks created before this migration.

CREATE TABLE IF NOT EXISTS task_phases (
    task_id      BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    phase        TEXT NOT NULL CHECK (phase IN ('recon','surface','vuln','exploit','post','report')),
    status       TEXT NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending','active','done','skipped')),
    gate         JSONB NOT NULL DEFAULT '{}',
    evidence     JSONB NOT NULL DEFAULT '[]',
    skip_reason  TEXT NOT NULL DEFAULT '',
    entered_at   TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, phase)
);

-- At most one active phase per task.
CREATE UNIQUE INDEX IF NOT EXISTS uq_task_phase_active
    ON task_phases(task_id) WHERE status = 'active';
